//! Fetching rooted identities' certificates (`docs/spec/identity.md`,
//! "Certificates").
//!
//! A rooted signer travels as a reference (SID + certificate id). A node
//! missing the certificate asks the neighbour that handed it the reference
//! (a node that forwards a reference must serve the certificate: it verified
//! the signature, so it has it), then the DHT, where every rooted identity
//! publishes its certificate in its ZoneKey descriptor.

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use tokio::sync::{oneshot, Semaphore};

use super::Node;
use crate::identity::{CertStore, Lookup};
use crate::types::{PeerId, Result};
use crate::wire::{CertChunkMsg, CertRequestMsg};
use tarnet_api::bundle::RootedRef;

/// Concurrent certificate fetches. Each costs a DHT walk or a neighbour
/// round trip; past this, references needing a fetch are refused.
const MAX_FETCHES: usize = 16;
/// How long a failed fetch is remembered, so a stream of references to an
/// unknown certificate doesn't start a walk each.
const FAILED_TTL: Duration = Duration::from_secs(30);
/// Wait for one chunk from a neighbour.
const CHUNK_TIMEOUT: Duration = Duration::from_secs(10);
/// How much of a certificate one `CertChunk` or `CertData` relay message
/// carries when we serve it (the wire allows up to
/// [`crate::wire::CERT_CHUNK`]). Small enough to cross a 1 KB/s
/// link, shared with other traffic, within `CHUNK_TIMEOUT`: a 35 KB
/// certificate on a slow radio link must still arrive.
const SERVE_CHUNK: usize = 4 * 1024;
/// Wait for the DHT.
const DHT_TIMEOUT: Duration = Duration::from_secs(10);

type ChunkKey = (PeerId, [u8; 32], u32);
type CircuitChunkKey = (u32, [u8; 32], u32);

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
}

pub(crate) struct CertFetchState {
    /// When each of our identities last published its certificate, and
    /// which one.
    published: tokio::sync::Mutex<HashMap<tarnet_api::types::ServiceId, ([u8; 32], Instant)>>,
    permits: Arc<Semaphore>,
    failed: StdMutex<crate::bounded::BoundedMap<[u8; 32], ()>>,
    waiters: StdMutex<HashMap<ChunkKey, oneshot::Sender<CertChunkMsg>>>,
    circuit_waiters: StdMutex<HashMap<CircuitChunkKey, oneshot::Sender<CertChunkMsg>>>,
}

impl Default for CertFetchState {
    fn default() -> Self {
        Self {
            published: tokio::sync::Mutex::new(HashMap::new()),
            permits: Arc::new(Semaphore::new(MAX_FETCHES)),
            failed: StdMutex::new(crate::bounded::BoundedMap::new(4096, FAILED_TTL)),
            waiters: StdMutex::new(HashMap::new()),
            circuit_waiters: StdMutex::new(HashMap::new()),
        }
    }
}

impl Node {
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
        let ttl = Duration::from_secs(crate::tns::publication::TTL as u64);
        let _guard = self.zone_publication.lock().await;
        // Someone else may have published it while we waited.
        if self.cert_recently_published(kp).await {
            return;
        }
        let (_, sequence) = self.zone_signing_snapshot(&sid).await;
        let descriptor = crate::dht::VerifiedRecord::new_zone_key(kp, sequence, ttl);
        match self.dht_publish_tns_batch(&sid, vec![descriptor]).await {
            Ok(()) => self.note_cert_published(kp).await,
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
        let ttl = Duration::from_secs(crate::tns::publication::TTL as u64);
        self.cert_fetch
            .published
            .lock()
            .await
            .get(&kp.identity.service_id())
            .is_some_and(|(id, at)| *id == cert.id() && at.elapsed() < ttl / 2)
    }

    /// Record that `kp`'s current certificate was just published.
    pub(crate) async fn note_cert_published(&self, kp: &crate::identity::Keypair) {
        if let Some(cert) = kp.identity.signing.cert() {
            self.cert_fetch
                .published
                .lock()
                .await
                .insert(kp.identity.service_id(), (cert.id(), Instant::now()));
        }
    }

    /// Make sure the certificate `r` names is in the store: ask `from`, then
    /// the DHT. Returns whether it is there now.
    pub async fn fetch_cert(&self, r: RootedRef, from: Option<PeerId>) -> bool {
        if matches!(self.certs.lookup(&r), Lookup::Found(_)) {
            return true;
        }
        if self.certs.is_superseded(&r) || self.cert_fetch.failed.lock().unwrap().contains_key(&r.cert_id) {
            return false;
        }
        let Ok(_permit) = self.cert_fetch.permits.clone().try_acquire_owned() else {
            log::debug!("certificate fetch for {:?} refused: too many in progress", r.sid);
            return false;
        };
        if let Some(peer) = from {
            match self.fetch_cert_from(peer, &r).await {
                Ok(true) => return true,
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
            if matches!(self.certs.lookup(&r), Lookup::Found(_)) {
                return true;
            }
        }
        let found = matches!(self.certs.lookup(&r), Lookup::Found(_));
        if !found {
            let _ = self.cert_fetch.failed.lock().unwrap().upsert(r.cert_id, ());
        }
        found
    }

    async fn fetch_cert_from(&self, peer: PeerId, r: &RootedRef) -> Result<bool> {
        let mut bytes = Vec::new();
        loop {
            let offset = bytes.len() as u32;
            let key = (peer, r.cert_id, offset);
            let (tx, rx) = oneshot::channel();
            self.cert_fetch.waiters.lock().unwrap().insert(key, tx);
            let req = CertRequestMsg {
                sid: r.sid.0,
                cert_id: r.cert_id,
                offset,
            };
            let sent = self.send_to_peer(&peer, &req.to_wire().encode()).await;
            let chunk = match sent {
                Ok(()) => tokio::time::timeout(CHUNK_TIMEOUT, rx).await.ok().and_then(|c| c.ok()),
                Err(_) => None,
            };
            self.cert_fetch.waiters.lock().unwrap().remove(&key);
            let Some(chunk) = chunk else {
                return Ok(false);
            };
            let total = chunk.total as usize;
            if total == 0 || total > tarnet_api::cert::MAX_CERT || bytes.len() + chunk.data.len() > total {
                return Ok(false);
            }
            if chunk.data.is_empty() && bytes.len() < total {
                return Ok(false);
            }
            bytes.extend_from_slice(&chunk.data);
            if bytes.len() == total {
                break;
            }
        }
        if tarnet_api::cert::cert_id(&bytes) != r.cert_id {
            return Ok(false);
        }
        let certs = self.certs.clone();
        match crate::cpu::offload(move || certs.insert(&bytes)).await {
            Ok(c) => Ok(c.sid == r.sid),
            Err(e) => {
                log::debug!("certificate from {:?} refused: {}", peer, e);
                Ok(false)
            }
        }
    }

    /// Serve a certificate we hold (any we verified a reference with).
    pub(super) async fn handle_cert_request(&self, from: PeerId, payload: &[u8]) -> Result<()> {
        let req = CertRequestMsg::from_bytes(payload)?;
        let r = RootedRef {
            sid: tarnet_api::types::ServiceId(req.sid),
            cert_id: req.cert_id,
        };
        let (total, data) = match self.certs.lookup(&r) {
            Lookup::Found(c) => {
                let start = (req.offset as usize).min(c.bytes.len());
                let end = (start + SERVE_CHUNK).min(c.bytes.len());
                (c.bytes.len() as u32, c.bytes[start..end].to_vec())
            }
            Lookup::Missing => (0, Vec::new()),
        };
        let chunk = CertChunkMsg {
            sid: req.sid,
            cert_id: req.cert_id,
            total,
            offset: req.offset,
            data,
        };
        self.send_to_peer_deferred(&from, &chunk.to_wire().encode()).await
    }

    /// A chunk we asked for. Unsolicited chunks are dropped.
    pub(super) fn handle_cert_chunk(&self, from: PeerId, payload: &[u8]) -> Result<()> {
        let chunk = CertChunkMsg::from_bytes(payload)?;
        let key = (from, chunk.cert_id, chunk.offset);
        if let Some(tx) = self.cert_fetch.waiters.lock().unwrap().remove(&key) {
            let _ = tx.send(chunk);
        }
        Ok(())
    }

    /// Ask the other end of a circuit for the certificate `r` names (a client
    /// authenticating, a service registering), slice by slice. Falls back to
    /// the DHT. Returns whether the certificate is in the store now.
    pub(crate) async fn fetch_cert_over_circuit(&self, end: CircuitEnd, r: RootedRef) -> bool {
        if matches!(self.certs.lookup(&r), Lookup::Found(_)) {
            return true;
        }
        if self.certs.is_superseded(&r) {
            return false;
        }
        {
            let Ok(_permit) = self.cert_fetch.permits.clone().try_acquire_owned() else {
                return false;
            };
            let mut bytes = Vec::new();
            loop {
                let offset = bytes.len() as u32;
                let key = (end.circuit_id(), r.cert_id, offset);
                let (tx, rx) = oneshot::channel();
                self.cert_fetch.circuit_waiters.lock().unwrap().insert(key, tx);
                let req = CertRequestMsg {
                    sid: r.sid.0,
                    cert_id: r.cert_id,
                    offset,
                };
                let sent = self
                    .send_cert_cell(end, crate::circuit::RelayCellCommand::CertRequest, &req.to_bytes())
                    .await;
                let chunk = match sent {
                    Ok(()) => tokio::time::timeout(CHUNK_TIMEOUT, rx).await.ok().and_then(|c| c.ok()),
                    Err(_) => None,
                };
                self.cert_fetch.circuit_waiters.lock().unwrap().remove(&key);
                let Some(chunk) = chunk else { break };
                let total = chunk.total as usize;
                if total == 0
                    || total > tarnet_api::cert::MAX_CERT
                    || chunk.data.is_empty()
                    || bytes.len() + chunk.data.len() > total
                {
                    break;
                }
                bytes.extend_from_slice(&chunk.data);
                if bytes.len() == total {
                    if tarnet_api::cert::cert_id(&bytes) == r.cert_id {
                        let certs = self.certs.clone();
                        match crate::cpu::offload(move || certs.insert(&bytes)).await {
                            Ok(c) if c.sid == r.sid => return true,
                            Ok(_) => {}
                            Err(e) => log::debug!("certificate over circuit refused: {}", e),
                        }
                    }
                    break;
                }
            }
        }
        self.fetch_cert(r, None).await
    }

    async fn send_cert_cell(&self, end: CircuitEnd, cmd: crate::circuit::RelayCellCommand, data: &[u8]) -> Result<()> {
        match end {
            CircuitEnd::Endpoint { from, circuit_id } => self.send_endpoint_relay_cell(from, circuit_id, cmd, data).await,
            CircuitEnd::Initiator { circuit_id } => self.send_circuit_data_cmd(circuit_id, cmd, data).await,
        }
    }

    /// The other end of a circuit asks for a certificate we hold (our own
    /// identity's, normally).
    pub(super) async fn handle_circuit_cert_request(&self, end: CircuitEnd, payload: &[u8]) -> Result<()> {
        let req = CertRequestMsg::from_bytes(payload)?;
        let r = RootedRef {
            sid: tarnet_api::types::ServiceId(req.sid),
            cert_id: req.cert_id,
        };
        let (total, data) = match self.certs.lookup(&r) {
            Lookup::Found(c) => {
                let start = (req.offset as usize).min(c.bytes.len());
                let end = (start + SERVE_CHUNK).min(c.bytes.len());
                (c.bytes.len() as u32, c.bytes[start..end].to_vec())
            }
            Lookup::Missing => (0, Vec::new()),
        };
        let chunk = CertChunkMsg {
            sid: req.sid,
            cert_id: req.cert_id,
            total,
            offset: req.offset,
            data,
        };
        self.send_cert_cell(end, crate::circuit::RelayCellCommand::CertData, &chunk.to_bytes())
            .await
    }

    /// A certificate slice we asked a circuit for.
    pub(super) fn handle_circuit_cert_data(&self, circuit_id: u32, payload: &[u8]) -> Result<()> {
        let chunk = CertChunkMsg::from_bytes(payload)?;
        let key = (circuit_id, chunk.cert_id, chunk.offset);
        if let Some(tx) = self.cert_fetch.circuit_waiters.lock().unwrap().remove(&key) {
            let _ = tx.send(chunk);
        }
        Ok(())
    }
}
