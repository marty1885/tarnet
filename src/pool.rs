//! Resource pool (virtual cluster) local membership store + key derivation.
//!
//! A pool is a shared, multi-writer TNS zone: trusted machines join, each claims
//! a named service it owns, and consumers discover the endpoint set and round-robin.
//! See memory `project_resource_pool.md` for the full design.
//!
//! Phase 1 implements the **closed** pool: keyed by a symmetric key `K` distributed
//! out-of-band. `pool_root = ServiceId(H("tarnet pool root v2", K))` is
//! unguessable to non-members, so the registry is both unlistable and unreadable
//! without `K`. Per-member authenticity comes from each member signing its own claim.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use tarnet_api::service::{PoolEndpoint, PoolKind, TnsRecord};
use tarnet_api::types::{PeerId, ServiceId};

use crate::identity::Keypair;
use crate::node::Node;
use crate::tns::publication::{self, SealDomain};
use crate::tns::{build_peer_record, deserialize_record_set, serialize_record_set};
use crate::types::{DhtId, Error, Result};

/// Reserved label carrying the list of service names members offer (browse/enumerate).
pub const CATALOG_LABEL: &str = "_catalog";

/// Label of the closed-pool root identifier.
const POOL_ROOT_CONTEXT: &str = "tarnet pool root v2";

/// Derive the pool root ServiceId for a closed pool from its shared key: a
/// name every member computes alone, so `H`.
pub fn closed_pool_root(key: &[u8; 32]) -> ServiceId {
    ServiceId(tarnet_api::bundle::h(POOL_ROOT_CONTEXT, &[key]))
}

/// Derive the pool root for any pool kind.
pub fn pool_root(kind: &PoolKind) -> ServiceId {
    match kind {
        PoolKind::Closed { key } => closed_pool_root(key),
    }
}

/// A pool this node participates in, keyed by a local name.
#[derive(Clone)]
pub struct PoolEntry {
    pub name: String,
    pub kind: PoolKind,
    /// Cached derived root (namespace identifier and, for open pools, trust root).
    pub root: ServiceId,
}

/// Local name → pool membership. Sibling to the identity store; persisted to the DB.
pub struct PoolStore {
    pools: HashMap<String, PoolEntry>,
}

impl PoolStore {
    pub fn new() -> Self {
        Self {
            pools: HashMap::new(),
        }
    }

    /// Import a pool under a local name (idempotent on name). Returns the pool root.
    pub fn join(&mut self, name: &str, kind: PoolKind) -> ServiceId {
        let root = pool_root(&kind);
        self.pools.insert(
            name.to_string(),
            PoolEntry {
                name: name.to_string(),
                kind,
                root,
            },
        );
        root
    }

    /// Remove a pool by local name. Returns true if it existed.
    pub fn leave(&mut self, name: &str) -> bool {
        self.pools.remove(name).is_some()
    }

    pub fn get(&self, name: &str) -> Option<&PoolEntry> {
        self.pools.get(name)
    }

    /// (local name, pool root) for every joined pool.
    pub fn list(&self) -> Vec<(String, ServiceId)> {
        self.pools
            .values()
            .map(|e| (e.name.clone(), e.root))
            .collect()
    }
}

impl Default for PoolStore {
    fn default() -> Self {
        Self::new()
    }
}

// ── Pool record layers ──
//
// A pool record is a bundle (authenticity: the member's master signature)
// sealed under a key derived from the pool name (confidentiality).

/// Domain separator for the inner master signature that authenticates a record
/// set to its namespace owner.
const TNS_RECORD_DOMAIN: &[u8] = b"tarnet tns record v3";
/// Version byte for the authenticity bundle wire format.
const TNS_BUNDLE_VERSION: u8 = 3;

/// Location of one lane of a pool label: a name every member computes
/// alone, so `H`. Each lane is its own location, as in TNS, so a location
/// holds one record per member (a DHT key holds 16).
pub fn pool_location(zone: &ServiceId, label: &str, lane: u8) -> DhtId {
    DhtId(crate::dht::h64(
        "tarnet pool location v2",
        &[zone.as_bytes(), &(label.len() as u16).to_be_bytes(), label.as_bytes(), &[lane]],
    ))
}

// ── Confidentiality layer (seal/unseal) ──
//
// AEAD under a key derived from the *public* name (namespace + label). This hides
// the record from storage nodes and the network; it is NOT authentication —
// anyone who knows the name derives the same key. Authentication is the inner
// master signature (see the bundle layer below).

/// Run `f` with the pool seal's domain: the name is namespace, label and
/// lane, and the associated data binds the record's location.
fn with_pool_domain<T>(namespace: &ServiceId, label: &str, lane: u8, f: impl FnOnce(&SealDomain) -> T) -> T {
    f(&SealDomain {
        name_kdf: "tarnet pool encryption v2",
        seal_kdf: "tarnet pool seal v2",
        name: &[namespace.as_bytes(), &(label.len() as u16).to_be_bytes(), label.as_bytes(), &[lane]],
        aad: pool_location(namespace, label, lane).as_bytes(),
    })
}

/// Seal plaintext under the name-derived key and `suite`. Returns
/// `hash(u16) || cipher(u16) || salt(32) || aead`.
pub(crate) fn seal_with(suite: crate::suite::Choice, namespace: &ServiceId, label: &str, lane: u8, plaintext: &[u8]) -> Vec<u8> {
    with_pool_domain(namespace, label, lane, |d| publication::seal(suite, d, plaintext))
}

/// Reverse of [`seal_with`]; refuses a pair our policy refuses.
pub(crate) fn unseal(namespace: &ServiceId, label: &str, lane: u8, blob: &[u8]) -> Result<Vec<u8>> {
    with_pool_domain(namespace, label, lane, |d| publication::open_sealed(d, blob))
        .ok_or_else(|| Error::Crypto("pool record could not be opened".into()))
}

// ── Authenticity layer (bundle) ──
//
// The bundle carries the namespace owner's master public key and a signature
// over the record set, *inside* the sealed blob. The resolver checks the
// signature to authenticate; storage nodes never see the master pubkey in clear.
// No homomorphic key-blinding is used, so this is fully PQ (the master signature
// is Falcon when the zone is PQ).

/// A parsed bundle: `ver(1) || algo(1) || pk_len(4) || master_pubkey || seq(8) ||
/// expires_at(8) || recs_len(4) || records || ext || sig_len(4) || master_sig`.
struct Bundle {
    algo: u8,
    pubkey: Vec<u8>,
    sequence: u64,
    expires_at: u64,
    records: Vec<u8>,
    ext: tarnet_api::ext::Ext,
    sig: Vec<u8>,
}

impl Bundle {
    fn parse(plaintext: &[u8]) -> Option<Self> {
        let mut r = crate::codec::Reader::new(plaintext);
        if r.read_u8().ok()? != TNS_BUNDLE_VERSION {
            return None;
        }
        let algo = r.read_u8().ok()?;
        let pubkey = r.read_vec().ok()?;
        let sequence = r.read_u64().ok()?;
        let expires_at = r.read_u64().ok()?;
        let recs_len = r.read_u32().ok()? as usize;
        // Bound before Reader's pos+n arithmetic, including on 32-bit clients.
        if recs_len > r.remaining() {
            return None;
        }
        let records = r.read_bytes(recs_len).ok()?;
        let ext = r.read_ext(&[]).ok()?;
        let sig = r.read_vec().ok()?;
        r.finish().ok()?;
        Some(Self { algo, pubkey, sequence, expires_at, records, ext, sig })
    }
}

/// Canonical message the master signature covers. Binds namespace + label +
/// sequence so a record can't be replayed into another name or rolled within
/// one, and the expiry, so a storage node can't keep serving it past its life
/// (the DHT TTL isn't signed).
fn bundle_signable(namespace: &ServiceId, label: &str, sequence: u64, expires_at: u64, records_ser: &[u8], ext: &tarnet_api::ext::Ext) -> Vec<u8> {
    let mut m = Vec::with_capacity(TNS_RECORD_DOMAIN.len() + 32 + 2 + label.len() + 16 + 4 + records_ser.len() + ext.encoded_len());
    m.extend_from_slice(TNS_RECORD_DOMAIN);
    m.extend_from_slice(namespace.as_bytes());
    m.extend_from_slice(&(label.len() as u16).to_be_bytes());
    m.extend_from_slice(label.as_bytes());
    m.extend_from_slice(&sequence.to_be_bytes());
    m.extend_from_slice(&expires_at.to_be_bytes());
    m.extend_from_slice(&(records_ser.len() as u32).to_be_bytes());
    m.extend_from_slice(records_ser);
    ext.encode(&mut m);
    m
}

/// Build the self-authenticating bundle (plaintext, before [`seal_with`]).
/// The signature covers `ext`.
pub(crate) fn build_bundle(
    owner: &Keypair,
    namespace: &ServiceId,
    label: &str,
    sequence: u64,
    expires_at: u64,
    records: &[TnsRecord],
) -> Vec<u8> {
    let records_ser = serialize_record_set(records);
    let pubkey = owner.identity.signing.signing_pubkey_bytes();
    let algo = owner.identity.signing_algo() as u8;
    let ext = tarnet_api::ext::Ext::new();
    let sig = owner.identity.sign(&bundle_signable(namespace, label, sequence, expires_at, &records_ser, &ext));

    let mut b = Vec::with_capacity(1 + 1 + 4 + pubkey.len() + 16 + 4 + records_ser.len() + ext.encoded_len() + 4 + sig.len());
    b.push(TNS_BUNDLE_VERSION);
    b.push(algo);
    crate::codec::write_vec(&mut b, &pubkey);
    b.extend_from_slice(&sequence.to_be_bytes());
    b.extend_from_slice(&expires_at.to_be_bytes());
    b.extend_from_slice(&(records_ser.len() as u32).to_be_bytes());
    b.extend_from_slice(&records_ser);
    ext.encode(&mut b);
    crate::codec::write_vec(&mut b, &sig);
    b
}

/// The rooted reference a bundle's author signs with, if it is one (to
/// fetch its certificate before [`open_bundle`]).
pub(crate) fn bundle_signer_ref(plaintext: &[u8]) -> Option<tarnet_api::bundle::RootedRef> {
    tarnet_api::bundle::RootedRef::parse(&Bundle::parse(plaintext)?.pubkey)
}

/// Parse and verify a bundle. Returns `(records, sequence, author)` only if the
/// inner master signature is valid. When `require_owner` is true (single-owner
/// zones), the author's ServiceId must equal `namespace`; pools pass false
/// (any member who knows the pool key may write, bound to the pool root).
pub(crate) fn open_bundle(
    certs: &crate::identity::CertStore,
    namespace: &ServiceId,
    label: &str,
    plaintext: &[u8],
    require_owner: bool,
) -> Option<(Vec<TnsRecord>, u64, ServiceId)> {
    let b = Bundle::parse(plaintext)?;
    // Past its signed expiry (with the TNS clock-skew allowance): gone.
    if crate::dht::unix_secs() > b.expires_at.saturating_add(publication::CLOCK_SKEW) {
        return None;
    }
    let signable = bundle_signable(namespace, label, b.sequence, b.expires_at, &b.records, &b.ext);
    // The author is whoever holds the key; owners are checked below.
    if !crate::identity::verify_signed(certs, crate::identity::SignedBy::AnyIdentity, Some(b.algo), &b.pubkey, &signable, &b.sig) {
        return None;
    }
    let author = ServiceId::from_signing_pubkey(&b.pubkey);
    if require_owner && author != *namespace {
        return None;
    }
    let records = deserialize_record_set(&b.records).ok()?;
    Some((records, b.sequence, author))
}

// ── Claim publish / resolve (closed pool) ──
//
// A claim is published at `pool_location(pool_root, service, lane)` for every
// lane as a SignedContent
// record carrying a TNS authenticity bundle: the record SET is sealed under the
// pool-root-derived key (so only members holding K, from which the unguessable
// pool_root is derived, can locate and read it) and the bundle is signed by the
// member's own master identity key (so claims are attributable). The DHT record
// is signed by the member's disposable per-label key, so members never expose
// their master pubkey on the DHT. Consumers authenticate via `open_bundle` with
// `require_owner = false`: any member's signature is accepted, bound to pool_root.

/// Assemble a claim record set: Identity(owner) + Peer{owner→peer} + Service{..}.
/// `peer_id` is the node serving it (the identity's own id is not a peer).
fn build_claim_records(
    member_keypair: &Keypair,
    peer_id: &PeerId,
    port: &str,
    weight: u16,
    meta: Vec<u8>,
) -> Vec<TnsRecord> {
    let owner = member_keypair.identity.service_id();
    let peer_id = *peer_id;
    vec![
        TnsRecord::Identity(owner),
        build_peer_record(member_keypair, &peer_id),
        TnsRecord::Service {
            port: port.to_string(),
            weight,
            meta,
        },
    ]
}

/// Publish (or refresh) this member's endpoint claim for `service` into the pool.
pub async fn publish_claim(
    node: &Node,
    pool_root: &ServiceId,
    member_keypair: &Keypair,
    service: &str,
    port: &str,
    weight: u16,
    meta: Vec<u8>,
    ttl_secs: u32,
) -> Result<()> {
    let records = build_claim_records(member_keypair, &node.peer_id(), port, weight, meta);
    publish_record_set(node, pool_root, member_keypair, service, &records, ttl_secs).await
}

/// Withdraw this member's claim by publishing an empty (tombstone) record set with a
/// fresh (higher) sequence. It lives as long as a claim can, so a storage node the
/// withdraw missed can't bring the claim back after the tombstone expired elsewhere.
pub async fn withdraw_claim(
    node: &Node,
    pool_root: &ServiceId,
    member_keypair: &Keypair,
    service: &str,
) -> Result<()> {
    let ttl = crate::dht::MAX_RECORD_TTL.as_secs() as u32;
    publish_record_set(node, pool_root, member_keypair, service, &[], ttl).await
}

/// Low-level: seal a member's authenticity bundle under the pool key and put it
/// signed by the member's disposable per-label key. The bundle is signed by the
/// member's own master key and bound to `pool_root`; consumers authenticate it
/// with [`open_bundle`] (any member who knows the pool key may write — confidentiality
/// is K-gated because the pool root is unguessable without K).
async fn publish_record_set(
    node: &Node,
    pool_root: &ServiceId,
    member_keypair: &Keypair,
    label: &str,
    records: &[TnsRecord],
    ttl_secs: u32,
) -> Result<()> {
    let sequence = node.next_dht_sequence().await;
    let expires_at = crate::dht::unix_secs().saturating_add(ttl_secs as u64);
    let bundle = build_bundle(member_keypair, pool_root, label, sequence, expires_at, records);
    // One copy per lane, each at its own location, as TNS does, so members
    // whose policies refuse any one hash and one cipher still read it.
    // Every lane, even when two share a pair, so no lane a reader searches
    // is empty. Readers keep one set per member (the same sequence on every
    // copy).
    let policy = crate::suite::policy();
    let mut result = Ok(());
    for lane in 0..publication::LANES {
        let pair = publication::lane_pair(&policy, lane);
        let value = seal_with(pair, pool_root, label, lane, &bundle);
        // Per member, pool, label and lane, derived from the member's key:
        // a republish replaces this member's copy instead of piling up next
        // to it, and storage nodes still never see who the member is.
        let record_key = member_keypair.derive_disposable(&[b"pool", pool_root.as_bytes(), label.as_bytes(), &[lane]]);
        let location = pool_location(pool_root, label, lane);
        if let Err(e) = node.dht_put_signed_at_key(&record_key, location, &value, sequence, ttl_secs).await {
            result = Err(e);
        }
    }
    result
}

/// Decrypt and authenticate every member's record set at the pool key, one per
/// member. `require_owner` is false: any member's master signature is accepted,
/// since pool authority is membership (knowing K), bound to `pool_root`.
///
/// Records are signed by disposable DHT keys derived per member, label and
/// lane, so a republish replaces the member's copy; every lane carries the
/// same set, and a copy under an older algorithm can linger until it
/// expires, so we dedup by author (the member's master identity), keeping
/// each member's highest-sequence set, so a stale slot can't shadow a fresh
/// one or double-count an endpoint.
fn decrypt_all_sets(
    certs: &crate::identity::CertStore,
    node_records: &[(u8, crate::dht::DhtRecord)],
    pool_root: &ServiceId,
    label: &str,
) -> Vec<(ServiceId, Vec<TnsRecord>)> {
    let mut latest: HashMap<ServiceId, (u64, Vec<TnsRecord>)> = HashMap::new();
    for (lane, record) in node_records {
        if record.record_type != crate::types::RecordType::SignedContent {
            continue;
        }
        let plaintext = match unseal(pool_root, label, *lane, &record.value) {
            Ok(v) => v,
            Err(_) => continue,
        };
        if let Some((set, seq, author)) = open_bundle(certs, pool_root, label, &plaintext, false) {
            match latest.get(&author) {
                Some((best_seq, _)) if *best_seq >= seq => {}
                _ => {
                    latest.insert(author, (seq, set));
                }
            }
        }
    }
    latest.into_iter().map(|(author, (_, set))| (author, set)).collect()
}

/// Turn one member's decrypted record set into a routable endpoint, if it
/// is one. The set's signer (`author`) must be the identity it claims, and
/// its Peer record must be signed by that identity: a member can't publish
/// an endpoint in another's name.
fn record_set_to_endpoint(certs: &crate::identity::CertStore, author: &ServiceId, set: &[TnsRecord]) -> Option<PoolEndpoint> {
    let mut owner: Option<ServiceId> = None;
    let mut peer_id: Option<PeerId> = None;
    let mut svc: Option<(String, u16, Vec<u8>)> = None;
    for rec in set {
        match rec {
            TnsRecord::Identity(sid) => owner = Some(*sid),
            rec @ TnsRecord::Peer { .. } => {
                peer_id = crate::tns::verify_peer_record(certs, rec, author).ok();
            }
            TnsRecord::Service { port, weight, meta } => {
                svc = Some((port.clone(), *weight, meta.clone()))
            }
            _ => {}
        }
    }
    let owner = owner?;
    if owner != *author {
        return None;
    }
    let (port, weight, meta) = svc?;
    Some(PoolEndpoint {
        owner,
        port,
        weight,
        meta,
        peer_id,
    })
}

/// The record sets members published under `label`, searched for at every
/// lane until `timeout`. Once one lane has its records, the others get as
/// long again as it took, then the search stops with what has arrived.
async fn search_sets(node: &Node, pool_root: &ServiceId, label: &str, timeout: Duration) -> Vec<(ServiceId, Vec<TnsRecord>)> {
    use futures_util::stream::{FuturesUnordered, StreamExt as _};
    let start = Instant::now();
    let deadline = start + timeout;
    let found = std::sync::Mutex::new(Vec::new());
    let found = &found;
    // Each lane collects until its search ends; the grace cutoff below
    // decides when to stop waiting for the rest.
    let mut lanes: FuturesUnordered<_> = (0..publication::LANES)
        .map(|lane| async move {
            let mut search = node.dht_search(pool_location(pool_root, label, lane), deadline).await;
            while let Some(rec) = search.next().await {
                found.lock().unwrap().push((lane, rec.into_inner()));
            }
        })
        .collect();
    let mut cutoff = deadline;
    loop {
        // Wake at least every 50 ms to notice the first record arriving.
        let wake = cutoff.min(Instant::now() + Duration::from_millis(50));
        match tokio::time::timeout_at(wake.into(), lanes.next()).await {
            Ok(None) => break,
            _ if Instant::now() >= cutoff => break,
            _ => {}
        }
        if cutoff == deadline && !found.lock().unwrap().is_empty() {
            cutoff = (Instant::now() + start.elapsed().max(Duration::from_secs(1))).min(deadline);
        }
    }
    drop(lanes);
    let records = std::mem::take(&mut *found.lock().unwrap());
    // Members' rooted identities sign their sets: fetch certificates this
    // node hasn't seen, all at once, within what is left of the deadline.
    let refs: std::collections::HashSet<_> = records
        .iter()
        .filter_map(|(lane, rec)| unseal(pool_root, label, *lane, &rec.value).ok())
        .filter_map(|pt| bundle_signer_ref(&pt))
        .collect();
    let fetches = refs.into_iter().map(|r| node.fetch_cert(r, None));
    let _ = tokio::time::timeout_at(deadline.max(Instant::now() + Duration::from_secs(1)).into(), futures_util::future::join_all(fetches)).await;
    decrypt_all_sets(node.certs(), &records, pool_root, label)
}

/// Resolve the live endpoint set for `service` in the pool. One endpoint per member.
pub async fn resolve_endpoints(
    node: &Node,
    pool_root: &ServiceId,
    service: &str,
    timeout: Duration,
) -> Vec<PoolEndpoint> {
    search_sets(node, pool_root, service, timeout)
        .await
        .iter()
        .filter_map(|(author, s)| record_set_to_endpoint(node.certs(), author, s))
        .collect()
}

/// Resolve the pool catalog: the union of service names members have published.
pub async fn resolve_catalog(node: &Node, pool_root: &ServiceId, timeout: Duration) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for (_, set) in search_sets(node, pool_root, CATALOG_LABEL, timeout).await {
        for rec in set {
            if let TnsRecord::Text(name) = rec {
                if !names.contains(&name) {
                    names.push(name);
                }
            }
        }
    }
    names
}

/// Publish this member's catalog contribution: the list of service names it offers.
pub async fn publish_catalog(
    node: &Node,
    pool_root: &ServiceId,
    member_keypair: &Keypair,
    services: &[String],
    ttl_secs: u32,
) -> Result<()> {
    let records: Vec<TnsRecord> = services
        .iter()
        .map(|s| TnsRecord::Text(s.clone()))
        .collect();
    publish_record_set(node, pool_root, member_keypair, CATALOG_LABEL, &records, ttl_secs).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closed_root_is_deterministic_and_key_dependent() {
        let a = closed_pool_root(&[1u8; 32]);
        let b = closed_pool_root(&[1u8; 32]);
        let c = closed_pool_root(&[2u8; 32]);
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn join_list_leave() {
        let mut store = PoolStore::new();
        let root = store.join("mycluster", PoolKind::Closed { key: [9u8; 32] });
        assert_eq!(store.list(), vec![("mycluster".to_string(), root)]);
        assert!(store.get("mycluster").is_some());
        assert!(store.leave("mycluster"));
        assert!(!store.leave("mycluster"));
        assert!(store.list().is_empty());
    }

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let zone = ServiceId::from_signing_pubkey(&[0x42; 32]);
        let label = "www";
        let records = vec![
            TnsRecord::Identity(ServiceId::from_signing_pubkey(&[1; 32])),
            TnsRecord::Identity(ServiceId::from_signing_pubkey(&[2; 32])),
        ];
        let blob = seal_with(crate::suite::policy().preferred(), &zone, label, 0, &serialize_record_set(&records));
        let decrypted = deserialize_record_set(&unseal(&zone, label, 0, &blob).unwrap()).unwrap();
        assert!(unseal(&zone, label, 1, &blob).is_err(), "each lane has its own seal");
        assert_eq!(decrypted, records);
    }

    #[test]
    fn bundle_authenticates_owner_and_binding() {
        let owner = Keypair::generate_light_identity();
        let attacker = Keypair::generate_light_identity();
        let certs = crate::identity::CertStore::new();
        for kp in [&owner, &attacker] {
            certs.insert(&kp.identity.signing.cert().unwrap().bytes).unwrap();
        }
        let zone = owner.identity.service_id();
        let label = "www";
        let recs = vec![TnsRecord::Text("ok".into())];
        let later = crate::dht::unix_secs() + 600;
        let b = build_bundle(&owner, &zone, label, 7, later, &recs);

        // Valid: right owner, right (zone,label).
        let (got, seq, author) = open_bundle(&certs, &zone, label, &b, true).unwrap();
        assert_eq!(got, recs);
        assert_eq!(seq, 7);
        assert_eq!(author, zone);

        // Cross-label and cross-zone replay are rejected (signature binds both).
        assert!(open_bundle(&certs, &zone, "mail", &b, true).is_none());
        let other = ServiceId::from_signing_pubkey(&[0x99; 32]);
        assert!(open_bundle(&certs, &other, label, &b, true).is_none());

        // Tamper: flip a byte in the records region → signature fails.
        let mut tampered = b.clone();
        let n = tampered.len();
        tampered[n / 2] ^= 0xFF;
        assert!(open_bundle(&certs, &zone, label, &tampered, true).is_none());

        // A bundle signed by a NON-owner for `zone` is rejected under require_owner
        // (the forgery hole), but accepted in pool mode (any member may write).
        let evil = build_bundle(&attacker, &zone, label, 8, later, &recs);
        assert!(open_bundle(&certs, &zone, label, &evil, true).is_none());
        assert!(open_bundle(&certs, &zone, label, &evil, false).is_some());

        // Past its signed expiry (beyond the skew allowance) it no longer opens.
        let past = crate::dht::unix_secs() - publication::CLOCK_SKEW - 1;
        let expired = build_bundle(&owner, &zone, label, 9, past, &recs);
        assert!(open_bundle(&certs, &zone, label, &expired, true).is_none());
    }

    #[test]
    fn wrong_zone_cannot_decrypt() {
        let zone = ServiceId::from_signing_pubkey(&[0x42; 32]);
        let wrong_zone = ServiceId::from_signing_pubkey(&[0x43; 32]);
        let label = "www";
        let records = vec![TnsRecord::Identity(ServiceId::from_signing_pubkey(&[1; 32]))];
        let blob = seal_with(crate::suite::policy().preferred(), &zone, label, 0, &serialize_record_set(&records));
        assert!(unseal(&wrong_zone, label, 0, &blob).is_err());
    }

    #[test]
    fn wrong_label_cannot_decrypt() {
        let zone = ServiceId::from_signing_pubkey(&[0x42; 32]);
        let records = vec![TnsRecord::Identity(ServiceId::from_signing_pubkey(&[1; 32]))];
        let blob = seal_with(crate::suite::policy().preferred(), &zone, "www", 0, &serialize_record_set(&records));
        assert!(unseal(&zone, "mail", 0, &blob).is_err());
    }

    #[test]
    fn pool_seal_names_its_pair() {
        use crate::suite::{CipherId, Choice, HashId};
        let zone = ServiceId([5; 32]);
        for &hash in HashId::ALL {
            for &cipher in CipherId::ALL {
                let suite = Choice { hash, cipher };
                let blob = seal_with(suite, &zone, "svc", 0, b"members");
                assert_eq!(&blob[..4], &suite.to_bytes());
                assert_eq!(unseal(&zone, "svc", 0, &blob).unwrap(), b"members");
                let mut relabelled = blob.clone();
                relabelled[3] ^= 1;
                assert!(unseal(&zone, "svc", 0, &relabelled).is_err());
            }
        }
    }

    #[test]
    fn a_member_signs_one_label_with_one_stable_disposable_key() {
        let member = Keypair::generate();
        let ctx = |label: &str| member.derive_disposable(&[b"pool", &[7; 32], label.as_bytes(), &[0, 1], &[0, 2]]);
        assert_eq!(ctx("svc").peer_id(), ctx("svc").peer_id(), "a republish replaces the same signer's record");
        assert_ne!(ctx("svc").peer_id(), ctx("other").peer_id());
        assert_ne!(ctx("svc").peer_id(), member.peer_id(), "storage nodes can't tell who the member is");
        assert_ne!(ctx("svc").peer_id(), Keypair::generate().derive_disposable(&[b"pool", &[7; 32], b"svc", &[0, 1], &[0, 2]]).peer_id());
    }

    #[test]
    fn dht_key_deterministic() {
        let zone = ServiceId::from_signing_pubkey(&[0x42; 32]);
        assert_eq!(pool_location(&zone, "www", 0), pool_location(&zone, "www", 0));
    }

    #[test]
    fn dht_key_differs_by_label() {
        let zone = ServiceId::from_signing_pubkey(&[0x42; 32]);
        assert_ne!(pool_location(&zone, "www", 0), pool_location(&zone, "mail", 0));
    }

    #[test]
    fn dht_key_differs_by_zone() {
        let zone1 = ServiceId::from_signing_pubkey(&[0x42; 32]);
        let zone2 = ServiceId::from_signing_pubkey(&[0x43; 32]);
        assert_ne!(pool_location(&zone1, "www", 0), pool_location(&zone2, "www", 0));
    }
}
