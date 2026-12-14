//! Fetching rooted identities' certificates (`docs/spec/identity.md`,
//! "Certificates").
//!
//! A rooted signer travels as a reference (SID + certificate id). A node
//! missing the certificate asks the neighbour that handed it the reference
//! (a node that forwards a reference must serve the certificate: it verified
//! the signature, so it has it), then the DHT, where every rooted identity
//! publishes its certificate in its ZoneKey descriptor.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use tokio::sync::{oneshot, watch, Semaphore};

use super::Node;
use crate::identity::{CertStore, Lookup};
use crate::types::{PeerId, Result};
use crate::wire::{CertChunkMsg, CertRequestMsg};
use tarnet_api::bundle::RootedRef;

/// Concurrent certificate fetches. Each costs a DHT walk or a neighbour
/// round trip; past this, references needing a fetch are refused.
const MAX_FETCHES: usize = 16;
/// DHT searches for replaced certificates running at once.
const MAX_ARCHIVE_SEARCHES: usize = 2;
/// Retained messages waiting for a certificate, including deduplicated followers.
const MAX_PENDING_VERIFICATIONS: usize = 64;
/// How long a failed fetch is remembered, so a stream of references to an
/// unknown certificate doesn't start a walk each.
const FAILED_TTL: Duration = Duration::from_secs(30);
/// Longest wait for one chunk.
const CHUNK_TIMEOUT: Duration = Duration::from_secs(10);
/// First wait for a chunk, before it doubles on each miss (but never below
/// twice the chunk's airtime on the link it comes over).
const CHUNK_FIRST_WAIT: Duration = Duration::from_secs(2);
/// Times a chunk is asked for before the fetch gives up on that source.
const CHUNK_TRIES: u32 = 5;
/// The whole fetch from one source (a neighbour or a circuit): a 35 KB
/// certificate at 1 KB/s, with room to spare. Past it the source is dropped
/// even if it is still trickling bytes, so it can't hold a fetch permit.
const FETCH_DEADLINE: Duration = Duration::from_secs(60);
/// Least a chunk must carry unless it is the last: a source can't stretch a
/// fetch into thousands of round trips.
const MIN_CHUNK: usize = 1024;
/// Fetches one neighbour's references may run at once, so one neighbour
/// can't hold every fetch permit.
const MAX_FETCHES_PER_PEER: usize = 4;
/// How much of a certificate one `CertChunk` or `CertData` relay message
/// carries when we serve it (the wire allows any chunk that fits one
/// message). Small enough to cross a 1 KB/s
/// link, shared with other traffic, within `CHUNK_TIMEOUT`: a 35 KB
/// certificate on a slow radio link must still arrive.
const SERVE_CHUNK: usize = 4 * 1024;
/// Wait for the DHT.
const DHT_TIMEOUT: Duration = Duration::from_secs(10);
/// Chunks we serve one neighbour or one circuit in a burst (a 35 KB
/// certificate is 9), and per second after it. A request is one cell and
/// its answer a few: past this, requests go unanswered and the asker's
/// retry finds a refilled budget.
const SERVE_BURST: f64 = 32.0;
const SERVE_PER_SEC: f64 = 8.0;
/// Requesters whose serving budget is remembered.
const MAX_SERVE_BUCKETS: usize = 4096;

/// Who a certificate chunk is served to: a neighbour, or a circuit (the
/// neighbour it runs through, none for one we built, and its id).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Requester {
    Peer(PeerId),
    Circuit(Option<PeerId>, u32),
}

/// Token buckets for serving, per requester.
#[derive(Default)]
struct ServeBudget(HashMap<Requester, (f64, Instant)>);

impl ServeBudget {
    fn allow(&mut self, who: Requester, now: Instant) -> bool {
        if self.0.len() >= MAX_SERVE_BUCKETS && !self.0.contains_key(&who) {
            // Forget the full buckets: they are the ones nothing is lost by.
            self.0.retain(|_, (tokens, at)| {
                *tokens + now.saturating_duration_since(*at).as_secs_f64() * SERVE_PER_SEC < SERVE_BURST
            });
            if self.0.len() >= MAX_SERVE_BUCKETS {
                return false;
            }
        }
        let (tokens, at) = self.0.entry(who).or_insert((SERVE_BURST, now));
        *tokens = (*tokens + now.saturating_duration_since(*at).as_secs_f64() * SERVE_PER_SEC).min(SERVE_BURST);
        *at = now;
        if *tokens < 1.0 {
            return false;
        }
        *tokens -= 1.0;
        true
    }
}

type ChunkKey = (PeerId, RootedRef, u32);
/// The neighbour a circuit runs through (none for a circuit we built: its
/// ids are ours alone), the circuit id, the certificate id and the offset.
type CircuitChunkKey = (Option<PeerId>, u32, RootedRef, u32);
/// Fetches waiting for a chunk. Two fetches can wait for the same chunk; a
/// reply goes to the first still waiting.
type Waiters<K> = StdMutex<HashMap<K, Vec<oneshot::Sender<CertChunkMsg>>>>;
/// Fetches in progress by certificate id; later fetches of the same
/// certificate wait for the first one's outcome.
type InFlight = StdMutex<HashMap<RootedRef, watch::Receiver<Option<bool>>>>;

struct ChunkWaiter<'a, K: Hash + Eq> {
    waiters: &'a Waiters<K>,
    key: K,
    rx: oneshot::Receiver<CertChunkMsg>,
}

impl<K: Hash + Eq> Drop for ChunkWaiter<'_, K> {
    fn drop(&mut self) {
        self.rx.close();
        forget_waiter(self.waiters, &self.key);
    }
}

fn wait_chunk<K: Hash + Eq + Copy>(waiters: &Waiters<K>, key: K) -> ChunkWaiter<'_, K> {
    let (tx, rx) = oneshot::channel();
    waiters.lock().unwrap().entry(key).or_default().push(tx);
    ChunkWaiter { waiters, key, rx }
}

/// Remove the waiters whose receiver is gone (call after dropping yours).
fn forget_waiter<K: Hash + Eq>(waiters: &Waiters<K>, key: &K) {
    let mut w = waiters.lock().unwrap();
    if let Some(v) = w.get_mut(key) {
        v.retain(|tx| !tx.is_closed());
        if v.is_empty() {
            w.remove(key);
        }
    }
}

/// Hand a chunk to the first fetch still waiting for it.
fn deliver<K: Hash + Eq>(waiters: &Waiters<K>, key: &K, mut chunk: CertChunkMsg) {
    let mut w = waiters.lock().unwrap();
    let Some(v) = w.get_mut(key) else { return };
    while !v.is_empty() {
        match v.remove(0).send(chunk) {
            Ok(()) => break,
            Err(back) => chunk = back,
        }
    }
    if v.is_empty() {
        w.remove(key);
    }
}

enum Turn<'a> {
    Lead(Lead<'a>),
    Follow(watch::Receiver<Option<bool>>),
}

/// The first fetch of a certificate. Dropping it (finished or cancelled)
/// releases those waiting for it.
struct Lead<'a> {
    map: &'a InFlight,
    id: RootedRef,
    tx: watch::Sender<Option<bool>>,
}

impl Lead<'_> {
    fn finish(self, ok: bool) -> bool {
        let _ = self.tx.send(Some(ok));
        ok
    }
}

impl Drop for Lead<'_> {
    fn drop(&mut self) {
        self.map.lock().unwrap().remove(&self.id);
    }
}

fn take_turn(map: &InFlight, id: RootedRef) -> Turn<'_> {
    let mut m = map.lock().unwrap();
    if let Some(rx) = m.get(&id) {
        return Turn::Follow(rx.clone());
    }
    let (tx, rx) = watch::channel(None);
    m.insert(id, rx);
    Turn::Lead(Lead { map, id, tx })
}

/// A counted share of something per key, released on drop.
pub(super) struct Slot<K: Hash + Eq + Copy> {
    map: Arc<StdMutex<HashMap<K, usize>>>,
    key: K,
}

impl<K: Hash + Eq + Copy> Slot<K> {
    pub(super) fn take(map: &Arc<StdMutex<HashMap<K, usize>>>, key: K, max: usize) -> Option<Self> {
        let mut m = map.lock().unwrap();
        let n = m.entry(key).or_insert(0);
        if *n >= max {
            return None;
        }
        *n += 1;
        Some(Self { map: map.clone(), key })
    }
}

impl<K: Hash + Eq + Copy> Drop for Slot<K> {
    fn drop(&mut self) {
        let mut m = self.map.lock().unwrap();
        if let Some(n) = m.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.key);
            }
        }
    }
}

/// Collects a certificate chunk by chunk and refuses a source that changes
/// the total, sends past it, or sends too little at a time.
#[derive(Default)]
struct Collect {
    bytes: Vec<u8>,
    total: Option<usize>,
}

impl Collect {
    fn offset(&self) -> u32 {
        self.bytes.len() as u32
    }

    /// Add a chunk. `Err` ends the fetch from this source; `Ok(true)` means
    /// complete.
    fn add(&mut self, chunk: &CertChunkMsg) -> std::result::Result<bool, ()> {
        let total = chunk.total as usize;
        if total == 0 || total > tarnet_api::cert::MAX_CERT || self.total.is_some_and(|t| t != total) {
            return Err(());
        }
        self.total = Some(total);
        let remaining = total - self.bytes.len();
        if chunk.data.len() > remaining || chunk.data.len() < remaining.min(MIN_CHUNK) {
            return Err(());
        }
        self.bytes.extend_from_slice(&chunk.data);
        Ok(self.bytes.len() == total)
    }
}

/// Which end of a circuit we are, to send a certificate message the right
/// way.
#[derive(Debug, Clone, Copy)]
pub(crate) enum CircuitEnd {
    /// We are the circuit's endpoint; `from` is the hop before us.
    Endpoint { from: PeerId, circuit_id: u32 },
    /// We built the circuit.
    Initiator { circuit_id: u32 },
}

impl CircuitEnd {
    fn circuit_id(&self) -> u32 {
        match self {
            Self::Endpoint { circuit_id, .. } | Self::Initiator { circuit_id } => *circuit_id,
        }
    }

    fn neighbour(&self) -> Option<PeerId> {
        match self {
            Self::Endpoint { from, .. } => Some(*from),
            Self::Initiator { .. } => None,
        }
    }
}

struct PublishedCertificate {
    id: [u8; 32],
    descriptor_at: Instant,
    archives_at: Option<Instant>,
}

pub(crate) struct CertFetchState {
    /// When each of our identities last published its certificate, and
    /// which one.
    published: tokio::sync::Mutex<HashMap<tarnet_api::types::ServiceId, PublishedCertificate>>,
    permits: Arc<Semaphore>,
    failed: StdMutex<crate::bounded::BoundedMap<RootedRef, ()>>,
    /// Replaced certificates a DHT archive search recently failed to find.
    archive_failed: StdMutex<crate::bounded::BoundedMap<RootedRef, ()>>,
    /// Archive searches running at once (each walks the DHT).
    archive_searches: Arc<Semaphore>,
    pending_verifications: Arc<Semaphore>,
    pending_per_peer: Arc<StdMutex<HashMap<PeerId, usize>>>,
    pending_per_circuit: Arc<StdMutex<HashMap<crate::circuit::CircuitKey, usize>>>,
    waiters: Waiters<ChunkKey>,
    circuit_waiters: Waiters<CircuitChunkKey>,
    in_flight: InFlight,
    circuit_in_flight: InFlight,
    /// Fetches running per neighbour that handed us the reference.
    per_peer: Arc<StdMutex<HashMap<PeerId, usize>>>,
    /// Circuits with a fetch running (one each).
    per_circuit: Arc<StdMutex<HashMap<(Option<PeerId>, u32), usize>>>,
    serve_budget: StdMutex<ServeBudget>,
}

impl Default for CertFetchState {
    fn default() -> Self {
        Self {
            published: tokio::sync::Mutex::new(HashMap::new()),
            permits: Arc::new(Semaphore::new(MAX_FETCHES)),
            pending_verifications: Arc::new(Semaphore::new(MAX_PENDING_VERIFICATIONS)),
            failed: StdMutex::new(crate::bounded::BoundedMap::new(4096, FAILED_TTL)),
            archive_failed: StdMutex::new(crate::bounded::BoundedMap::new(4096, FAILED_TTL)),
            archive_searches: Arc::new(Semaphore::new(MAX_ARCHIVE_SEARCHES)),
            waiters: StdMutex::new(HashMap::new()),
            circuit_waiters: StdMutex::new(HashMap::new()),
            in_flight: StdMutex::new(HashMap::new()),
            circuit_in_flight: StdMutex::new(HashMap::new()),
            pending_per_peer: Arc::default(),
            pending_per_circuit: Arc::default(),
            per_peer: Arc::default(),
            per_circuit: Arc::default(),
            serve_budget: StdMutex::new(ServeBudget::default()),
        }
    }
}

/// Ask a source for the certificate `r` names, slice by slice, and return
/// its bytes if they are the certificate `r` names. `key` is the waiter key
/// for a slice's offset, `send` sends one request. A lost slice is asked for
/// again (a few times, waiting longer each time); a source that misbehaves,
/// or takes past [`FETCH_DEADLINE`], is dropped. A request that cannot be
/// sent counts as a miss if `retry_send`, else ends the fetch.
async fn fetch_chunks<K, Fut>(
    r: &RootedRef,
    waiters: &Waiters<K>,
    key: impl Fn(u32) -> K,
    floor: Duration,
    retry_send: bool,
    send: impl Fn(CertRequestMsg) -> Fut,
) -> Option<Vec<u8>>
where
    K: Hash + Eq + Copy,
    Fut: std::future::Future<Output = Result<()>>,
{
    let deadline = tokio::time::Instant::now() + FETCH_DEADLINE;
    let mut got = Collect::default();
    let mut misses = 0;
    loop {
        if tokio::time::Instant::now() >= deadline {
            return None;
        }
        let offset = got.offset();
        let mut waiter = wait_chunk(waiters, key(offset));
        let req = CertRequestMsg {
            ext: Default::default(),
            sid: r.sid.0,
            cert_id: r.cert_id,
            offset,
        };
        let sent = tokio::time::timeout_at(deadline, send(req)).await;
        let wait = deadline.min(tokio::time::Instant::now() + chunk_wait(misses, floor));
        let chunk = match sent {
            Ok(Ok(())) => tokio::time::timeout_at(wait, &mut waiter.rx).await.ok().and_then(|c| c.ok()),
            _ if retry_send => None,
            _ => return None,
        };
        drop(waiter);
        let Some(chunk) = chunk else {
            misses += 1;
            if misses >= CHUNK_TRIES || tokio::time::Instant::now() >= deadline {
                return None;
            }
            continue;
        };
        match got.add(&chunk) {
            Ok(true) => break,
            Ok(false) => misses = 0,
            Err(()) => return None,
        }
    }
    let bytes = got.bytes;
    (tarnet_api::cert::sid_of(&bytes) == Some(r.sid)
        && tarnet_api::cert::cert_id(&bytes) == r.cert_id)
        .then_some(bytes)
}

/// How long to wait for a chunk after `misses` unanswered asks: doubling
/// from [`CHUNK_FIRST_WAIT`] (or `floor`, if longer) up to [`CHUNK_TIMEOUT`].
/// A lost request costs a short wait, not the longest.
fn chunk_wait(misses: u32, floor: Duration) -> Duration {
    (CHUNK_FIRST_WAIT.max(floor) * 2u32.pow(misses.min(4))).min(CHUNK_TIMEOUT.max(floor))
}

impl Node {
    /// Time to receive one served chunk over the link to `peer`.
    async fn chunk_airtime(&self, peer: &PeerId) -> Duration {
        self.links
            .lock()
            .await
            .get(peer)
            .map(|l| l.message_airtime(SERVE_CHUNK + 128))
            .unwrap_or_default()
    }

    /// Reserve space before retaining a message in a background verification.
    pub(super) fn reserve_cert_verification(
        &self,
        peer: PeerId,
    ) -> Option<(tokio::sync::OwnedSemaphorePermit, Slot<PeerId>)> {
        let permit = self.cert_fetch.pending_verifications.clone().try_acquire_owned().ok()?;
        let slot = Slot::take(&self.cert_fetch.pending_per_peer, peer, MAX_FETCHES_PER_PEER * 2)?;
        Some((permit, slot))
    }

    pub(super) fn reserve_circuit_cert_verification(
        &self,
        key: crate::circuit::CircuitKey,
    ) -> Option<(Slot<crate::circuit::CircuitKey>, tokio::sync::OwnedSemaphorePermit, Slot<PeerId>)> {
        let slot = Slot::take(&self.cert_fetch.pending_per_circuit, key, 1)?;
        let (permit, peer) = self.reserve_cert_verification(key.from_peer)?;
        Some((slot, permit, peer))
    }

    /// The node's certificate store.
    pub fn certs(&self) -> &CertStore {
        &self.certs
    }

    /// Make sure a rooted identity of ours has its certificate in the DHT (its
    /// ZoneKey descriptor) before it signs something a stranger must verify:
    /// a client authentication, an intro point registration. Republished
    /// when half its lifetime has passed or the certificate changed.
    pub(crate) async fn ensure_cert_published(&self, kp: &crate::identity::Keypair) {
        if kp.identity.signing.cert().is_none() || self.cert_recently_published(kp).await {
            return;
        }
        let sid = kp.identity.service_id();
        let ttl = self.record_ttl();
        let _guard = self.zone_publication.lock().await;
        // Someone else may have published it while we waited.
        if self.cert_recently_published(kp).await {
            return;
        }
        let (_, sequence) = self.zone_signing_snapshot(&sid).await;
        let replaced = self.cert_archives_due(kp).await;
        let descriptor = crate::dht::VerifiedRecord::new_zone_descriptors(
            kp, sequence, ttl, replaced.as_deref().unwrap_or_default(),
        );
        match self.dht_publish_tns_batch(&sid, descriptor).await {
            Ok(()) => self.note_cert_published(kp, replaced.is_some()).await,
            Err(e) => log::debug!("publishing the certificate of {:?} failed: {}", sid, e),
        }
    }

    /// Whether `kp`'s current certificate went into the DHT less than half
    /// a descriptor lifetime ago: a ZoneKey descriptor then adds nothing
    /// but its size (a certificate is 9 to 35 KB) to a publication.
    pub(crate) async fn cert_recently_published(&self, kp: &crate::identity::Keypair) -> bool {
        let Some(cert) = kp.identity.signing.cert() else {
            return false;
        };
        let ttl = self.record_ttl();
        self.cert_fetch
            .published
            .lock()
            .await
            .get(&kp.identity.service_id())
            .is_some_and(|last| last.id == cert.id() && last.descriptor_at.elapsed() < ttl / 2)
    }

    /// Record that `kp`'s current certificate was just published. Not while
    /// isolated: the descriptor then went no further than our own store, and
    /// counting it would keep the certificate off the network for half a
    /// record lifetime after the first link comes up.
    pub(crate) async fn note_cert_published(&self, kp: &crate::identity::Keypair, sent_archives: bool) {
        if self.links.lock().await.is_empty() {
            return;
        }
        if let Some(cert) = kp.identity.signing.cert() {
            let mut published = self.cert_fetch.published.lock().await;
            let sid = kp.identity.service_id();
            let id = cert.id();
            let now = Instant::now();
            let archives_at = if sent_archives {
                Some(now)
            } else {
                published.get(&sid).filter(|last| last.id == id).and_then(|last| last.archives_at)
            };
            published.insert(sid, PublishedCertificate { id, descriptor_at: now, archives_at });
        }
    }

    /// Archives change on certificate rotation. Between rotations, renew
    /// them on the first descriptor publication after a third of their TTL.
    pub(crate) async fn cert_archives_due(&self, kp: &crate::identity::Keypair) -> Option<Vec<Vec<u8>>> {
        let cert = kp.identity.signing.cert()?;
        let sid = kp.identity.service_id();
        let ttl = self.record_ttl().max(crate::dht::MIN_CERT_ARCHIVE_TTL);
        let fresh = self.cert_fetch.published.lock().await.get(&sid).is_some_and(|last| {
            last.id == cert.id()
                && last.archives_at.is_some_and(|at| at.elapsed() < ttl / 3)
        });
        if fresh {
            return None;
        }
        Some(self.replaced_certs(&sid).await)
    }

    /// Certificates identity `sid` replaced, to publish beside its
    /// descriptor. None for a throwaway or without a database.
    pub(crate) async fn replaced_certs(&self, sid: &tarnet_api::types::ServiceId) -> Vec<Vec<u8>> {
        match self.db_for(sid).await {
            Some(db) => db.replaced_certs(sid).unwrap_or_default(),
            None => Vec::new(),
        }
    }

    /// Make sure certificate `r` is held, current or replaced, for checking
    /// a stored signature: the current one as [`fetch_cert`](Self::fetch_cert)
    /// does, else the copy its identity keeps at
    /// [`cert_archive_key`](crate::dht::cert_archive_key). Replaced
    /// certificates are fetched only here (application requests), never on
    /// a peer's say-so.
    pub async fn fetch_replaced_cert(&self, r: RootedRef) -> bool {
        if self.certs.holds_historic(&r) || self.fetch_cert(r, None).await || self.certs.holds_historic(&r) {
            return true;
        }
        // Apps verify signatures handed to them by others, so the DHT
        // search behind this is bounded: a few at once, and a miss is
        // remembered for a while.
        if self.cert_fetch.archive_failed.lock().unwrap().contains_key(&r) {
            return false;
        }
        let Ok(_search) = self.cert_fetch.archive_searches.clone().try_acquire_owned() else {
            return false;
        };
        let found = self.search_cert_archive(r).await;
        if !found {
            let _ = self.cert_fetch.archive_failed.lock().unwrap().upsert(r, ());
        }
        found
    }

    async fn search_cert_archive(&self, r: RootedRef) -> bool {
        let deadline = Instant::now() + DHT_TIMEOUT;
        let mut search = self.dht_search(crate::dht::cert_archive_key(&r.sid, &r.cert_id), deadline).await;
        while let Some(record) = search.next().await {
            let rec = record.record().clone();
            if rec.record_type != crate::types::RecordType::CertArchive
                || tarnet_api::types::ServiceId::from_signing_pubkey(&rec.signer_pubkey) != r.sid
                || crate::dht::cert_archive_id(&rec.value) != Some(r.cert_id)
            {
                continue;
            }
            // Signed under the identity's current certificate: get it first.
            let certs = self.certs.clone();
            let check = rec.clone();
            match crate::cpu::offload(move || crate::dht::VerifiedRecord::check_incoming(check, &certs)).await {
                Ok(_) => {}
                Err(crate::dht::Rejected::NeedCert(current)) => {
                    if !self.fetch_cert(current, None).await {
                        continue;
                    }
                    let certs = self.certs.clone();
                    let check = rec.clone();
                    if crate::cpu::offload(move || crate::dht::VerifiedRecord::check_incoming(check, &certs)).await.is_err() {
                        continue;
                    }
                }
                Err(_) => continue,
            }
            let bytes = match crate::dht::CertPointer::parse(&rec.value) {
                Some(Ok(pointer)) => {
                    let Some(bytes) = self.fetch_pointed_bytes(&pointer, deadline).await else {
                        continue;
                    };
                    bytes
                }
                Some(Err(_)) => continue,
                None => rec.value.clone(),
            };
            if tarnet_api::cert::cert_id(&bytes) != r.cert_id {
                continue;
            }
            let certs = self.certs.clone();
            if crate::cpu::offload(move || certs.insert_historic(&bytes)).await.is_ok() && self.certs.holds_historic(&r) {
                return true;
            }
        }
        self.certs.holds_historic(&r)
    }

    /// The certificate a pointer names, gathered chunk by chunk before
    /// `deadline`. `None` if a chunk is missing or the length is off; the
    /// caller checks the certificate id.
    pub(crate) async fn fetch_pointed_bytes(&self, pointer: &crate::dht::CertPointer, deadline: Instant) -> Option<Vec<u8>> {
        let mut bytes = Vec::with_capacity(pointer.len as usize);
        for key in &pointer.chunks {
            let mut search = self.dht_search(*key, deadline).await;
            loop {
                let record = search.next().await?;
                if record.record().record_type != crate::types::RecordType::Content {
                    continue;
                }
                let Some(chunk) = crate::dht::cert_chunk_bytes(&record.record().value) else { continue };
                if bytes.len() + chunk.len() > pointer.len as usize {
                    return None;
                }
                bytes.extend_from_slice(chunk);
                break;
            }
        }
        (bytes.len() == pointer.len as usize).then_some(bytes)
    }

    pub(super) async fn forget_cert_publication(&self, sid: &tarnet_api::types::ServiceId) {
        self.cert_fetch.published.lock().await.remove(sid);
    }

    /// Make sure the certificate `r` names is in the store: ask `from`, then
    /// the DHT. Returns whether it is there now.
    pub async fn fetch_cert(&self, r: RootedRef, from: Option<PeerId>) -> bool {
        if self.certs.holds(&r) {
            return true;
        }
        if self.certs.is_superseded(&r) || self.cert_fetch.failed.lock().unwrap().contains_key(&r) {
            return false;
        }
        let lead = match take_turn(&self.cert_fetch.in_flight, r) {
            Turn::Follow(mut rx) => {
                let _ = rx.wait_for(|v| v.is_some()).await;
                return self.certs.holds(&r);
            }
            Turn::Lead(lead) => lead,
        };
        // References a neighbour handed us are fetched on its share only.
        let _slot = match from {
            Some(peer) => match Slot::take(&self.cert_fetch.per_peer, peer, MAX_FETCHES_PER_PEER) {
                Some(slot) => Some(slot),
                None => {
                    log::debug!("certificate fetch for {:?} refused: {:?} has too many in progress", r.sid, peer);
                    return lead.finish(false);
                }
            },
            None => None,
        };
        let Ok(_permit) = self.cert_fetch.permits.clone().try_acquire_owned() else {
            log::debug!("certificate fetch for {:?} refused: too many in progress", r.sid);
            return lead.finish(false);
        };
        if let Some(peer) = from {
            match self.fetch_cert_from(peer, &r).await {
                Ok(true) => return lead.finish(true),
                Ok(false) => {}
                Err(e) => log::debug!("certificate fetch from {:?} failed: {}", peer, e),
            }
        }
        // The identity's descriptor: verifying it accepts its certificate.
        let mut search = self.dht_search(crate::dht::zone_key(&r.sid), Instant::now() + DHT_TIMEOUT).await;
        while let Some(record) = search.next().await {
            let rec = record.record();
            if rec.record_type == crate::types::RecordType::ZoneKey {
                // Held records weren't checked against this store.
                let (rec, certs) = (rec.clone(), self.certs.clone());
                let _ = crate::cpu::offload(move || crate::dht::VerifiedRecord::verify_incoming(rec, &certs)).await;
            }
            if self.certs.holds(&r) {
                return lead.finish(true);
            }
        }
        let found = self.certs.holds(&r);
        if !found {
            let _ = self.cert_fetch.failed.lock().unwrap().upsert(r, ());
        }
        lead.finish(found)
    }

    async fn fetch_cert_from(&self, peer: PeerId, r: &RootedRef) -> Result<bool> {
        let floor = self.chunk_airtime(&peer).await * 2;
        // A send that fails costs a try, like a lost reply.
        let Some(bytes) = fetch_chunks(
            r,
            &self.cert_fetch.waiters,
            |offset| (peer, *r, offset),
            floor,
            true,
            |req| async move { self.send_to_peer(&peer, &req.to_wire().encode()).await },
        )
        .await
        else {
            return Ok(false);
        };
        Ok(self.insert_fetched(bytes, r.sid, &format!("from {peer:?}")).await)
    }

    /// Accept a fetched certificate into the store. Network fetches take
    /// current certificates only; replaced ones reach the store through
    /// `import_certificate`.
    async fn insert_fetched(&self, bytes: Vec<u8>, sid: tarnet_api::types::ServiceId, source: &str) -> bool {
        let certs = self.certs.clone();
        match crate::cpu::offload(move || certs.insert(&bytes)).await {
            Ok(c) => c.sid == sid,
            Err(e) => {
                log::debug!("certificate {} refused: {}", source, e);
                false
            }
        }
    }

    /// Serve a certificate we hold (any we verified a reference with).
    pub(super) async fn handle_cert_request(&self, from: PeerId, payload: &[u8]) -> Result<()> {
        let req = CertRequestMsg::from_bytes(payload)?;
        if !self.cert_fetch.serve_budget.lock().unwrap().allow(Requester::Peer(from), Instant::now()) {
            return Ok(());
        }
        let r = RootedRef {
            sid: tarnet_api::types::ServiceId(req.sid),
            cert_id: req.cert_id,
        };
        let chunk = self.serve_chunk(&req, &r).await;
        self.send_to_peer_deferred(&from, &chunk.to_wire().encode()).await
    }

    /// The chunk of a certificate a request asks for, or an empty answer
    /// (`total` 0) when we don't have it or won't serve it. A hidden
    /// identity of ours is never served: anyone could otherwise ask a node
    /// whether it hosts that identity. Its certificate is in the DHT.
    async fn serve_chunk(&self, req: &CertRequestMsg, r: &RootedRef) -> CertChunkMsg {
        let hidden = matches!(
            self.identity_store.lock().await.get_by_service_id(&r.sid).map(|id| &id.privacy),
            Some(tarnet_api::types::PrivacyLevel::Hidden { .. })
        );
        // Replaced certificates are served too: stored application
        // signatures name them, and anyone can check a copy against its id.
        let (total, data) = match self.certs.lookup_historic(r) {
            Lookup::Found(c) if !hidden => {
                let start = (req.offset as usize).min(c.bytes.len());
                let end = (start + SERVE_CHUNK).min(c.bytes.len());
                (c.bytes.len() as u32, c.bytes[start..end].to_vec())
            }
            _ => (0, Vec::new()),
        };
        CertChunkMsg {
            ext: Default::default(),
            sid: req.sid,
            cert_id: req.cert_id,
            total,
            offset: req.offset,
            data,
        }
    }

    /// A chunk we asked for. Unsolicited chunks are dropped.
    pub(super) fn handle_cert_chunk(&self, from: PeerId, payload: &[u8]) -> Result<()> {
        let chunk = CertChunkMsg::from_bytes(payload)?;
        let key = (from, chunk.rooted_ref(), chunk.offset);
        deliver(&self.cert_fetch.waiters, &key, chunk);
        Ok(())
    }

    /// Ask the other end of a circuit for the certificate `r` names (a client
    /// authenticating, a service registering), slice by slice. Falls back to
    /// the DHT. Returns whether the certificate is in the store now.
    pub(crate) async fn fetch_cert_over_circuit(&self, end: CircuitEnd, r: RootedRef) -> bool {
        if self.certs.holds(&r) {
            return true;
        }
        if self.certs.is_superseded(&r) {
            return false;
        }
        // A retransmitted request, or a second circuit naming the same
        // certificate, waits for the fetch already running.
        let lead = match take_turn(&self.cert_fetch.circuit_in_flight, r) {
            Turn::Follow(mut rx) => {
                let _ = rx.wait_for(|v| v.is_some()).await;
                return self.certs.holds(&r);
            }
            Turn::Lead(lead) => lead,
        };
        // One fetch per circuit: a circuit naming certificate after
        // certificate can't take every permit.
        let Some(_slot) = Slot::take(&self.cert_fetch.per_circuit, (end.neighbour(), end.circuit_id()), 1) else {
            return lead.finish(false);
        };
        let _peer_slot = match end.neighbour() {
            Some(peer) => match Slot::take(&self.cert_fetch.per_peer, peer, MAX_FETCHES_PER_PEER) {
                Some(slot) => Some(slot),
                None => return lead.finish(false),
            },
            None => None,
        };
        if let Ok(_permit) = self.cert_fetch.permits.clone().try_acquire_owned() {
            if self.fetch_cert_from_circuit(end, &r).await {
                return lead.finish(true);
            }
        }
        let found = self.fetch_cert(r, None).await;
        lead.finish(found)
    }

    async fn fetch_cert_from_circuit(&self, end: CircuitEnd, r: &RootedRef) -> bool {
        let via = match end.neighbour() {
            Some(peer) => Some(peer),
            None => self.circuits.outbound.lock().await.get(&end.circuit_id()).map(|c| c.leg().0),
        };
        let floor = match via {
            Some(peer) => self.chunk_airtime(&peer).await * 2,
            None => Duration::ZERO,
        };
        // A send that fails ends the fetch: the circuit is gone.
        let Some(bytes) = fetch_chunks(
            r,
            &self.cert_fetch.circuit_waiters,
            |offset| (end.neighbour(), end.circuit_id(), *r, offset),
            floor,
            false,
            |req| async move {
                self.send_cert_cell(end, crate::circuit::RelayCellCommand::CertRequest, &req.to_bytes()).await
            },
        )
        .await
        else {
            return false;
        };
        self.insert_fetched(bytes, r.sid, "over circuit").await
    }

    pub(super) async fn send_cert_cell(&self, end: CircuitEnd, cmd: crate::circuit::RelayCellCommand, data: &[u8]) -> Result<()> {
        match end {
            CircuitEnd::Endpoint { from, circuit_id } => self.send_endpoint_relay_cell(from, circuit_id, cmd, data).await,
            CircuitEnd::Initiator { circuit_id } => {
                // Both directions carry authentication control. Keep the
                // initiator's fragments out of the droppable bulk data queue.
                let cell = crate::circuit::RelayCell {
                    command: cmd,
                    stream_id: 0,
                    data: data.to_vec(),
                };
                self.send_to_last_hop(circuit_id, &cell).await.map(|_| ())
            }
        }
    }

    /// The other end of a circuit asks for a certificate we hold (our own
    /// identity's, normally).
    pub(super) async fn handle_circuit_cert_request(&self, end: CircuitEnd, payload: &[u8]) -> Result<()> {
        let req = CertRequestMsg::from_bytes(payload)?;
        let who = Requester::Circuit(end.neighbour(), end.circuit_id());
        if !self.cert_fetch.serve_budget.lock().unwrap().allow(who, Instant::now()) {
            return Ok(());
        }
        let r = RootedRef {
            sid: tarnet_api::types::ServiceId(req.sid),
            cert_id: req.cert_id,
        };
        let chunk = self.serve_chunk(&req, &r).await;
        self.send_cert_cell(end, crate::circuit::RelayCellCommand::CertData, &chunk.to_bytes())
            .await
    }

    /// A certificate slice we asked a circuit for.
    /// `from` is the neighbour the circuit runs through when we are its
    /// endpoint, none when we built it.
    pub(super) fn handle_circuit_cert_data(&self, from: Option<PeerId>, circuit_id: u32, payload: &[u8]) -> Result<()> {
        let chunk = CertChunkMsg::from_bytes(payload)?;
        let key = (from, circuit_id, chunk.rooted_ref(), chunk.offset);
        deliver(&self.cert_fetch.circuit_waiters, &key, chunk);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(total: u32, offset: u32, len: usize) -> CertChunkMsg {
        CertChunkMsg {
            ext: Default::default(),
            sid: [0; 64],
            cert_id: [0; 32],
            total,
            offset,
            data: vec![7; len],
        }
    }

    #[test]
    fn collect_refuses_trickles_and_changing_totals() {
        let mut c = Collect::default();
        assert_eq!(c.add(&chunk(5000, 0, 4096)), Ok(false));
        // Less than MIN_CHUNK while more remains: a trickle.
        assert_eq!(c.add(&chunk(5000, 4096, 10)), Err(()));
        let mut c = Collect::default();
        assert_eq!(c.add(&chunk(5000, 0, 4096)), Ok(false));
        assert_eq!(c.add(&chunk(6000, 4096, 904)), Err(()));
        let mut c = Collect::default();
        assert_eq!(c.add(&chunk(5000, 0, 4096)), Ok(false));
        // The short last chunk completes it.
        assert_eq!(c.add(&chunk(5000, 4096, 904)), Ok(true));
        assert_eq!(Collect::default().add(&chunk(10, 0, 11)), Err(()));
    }

    #[test]
    fn two_fetches_waiting_for_one_chunk_dont_break_each_other() {
        let waiters: Waiters<u32> = StdMutex::new(HashMap::new());
        let a = wait_chunk(&waiters, 1);
        let mut b = wait_chunk(&waiters, 1);
        // A gives up; B's waiter must survive A's cleanup.
        drop(a);
        deliver(&waiters, &1, chunk(1, 0, 1));
        assert!(b.rx.try_recv().is_ok());
        assert!(waiters.lock().unwrap().is_empty());
    }

    #[test]
    fn chunk_waits_grow_from_short_and_respect_slow_links() {
        assert_eq!(chunk_wait(0, Duration::ZERO), CHUNK_FIRST_WAIT);
        assert_eq!(chunk_wait(1, Duration::ZERO), CHUNK_FIRST_WAIT * 2);
        assert_eq!(chunk_wait(9, Duration::ZERO), CHUNK_TIMEOUT);
        // A 4 KiB chunk on a 1 KB/s link: never wait less than it takes.
        let slow = Duration::from_secs(9);
        assert_eq!(chunk_wait(0, slow), slow);
        assert_eq!(chunk_wait(3, slow), CHUNK_TIMEOUT);
    }

    #[test]
    fn serving_is_rate_limited_per_requester() {
        let mut b = ServeBudget::default();
        let t0 = Instant::now();
        let a = Requester::Circuit(None, 1);
        for _ in 0..SERVE_BURST as usize {
            assert!(b.allow(a, t0));
        }
        assert!(!b.allow(a, t0));
        assert!(b.allow(Requester::Circuit(None, 2), t0));
        assert!(b.allow(a, t0 + Duration::from_secs_f64(1.0 / SERVE_PER_SEC)));
    }

    #[tokio::test]
    async fn a_second_fetch_waits_for_the_first() {
        let map: InFlight = StdMutex::new(HashMap::new());
        let reference = RootedRef { sid: tarnet_api::types::ServiceId([2; 64]), cert_id: [1; 32] };
        let Turn::Lead(lead) = take_turn(&map, reference) else { panic!("first must lead") };
        let Turn::Follow(mut rx) = take_turn(&map, reference) else { panic!("second must follow") };
        lead.finish(true);
        assert_eq!(*rx.wait_for(|v| v.is_some()).await.unwrap(), Some(true));
        assert!(map.lock().unwrap().is_empty());
        assert!(matches!(take_turn(&map, reference), Turn::Lead(_)));
    }
}
