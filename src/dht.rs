use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use rand::Rng;

use crate::identity::{dht_id_from_peer_id, Keypair};
use crate::state::{PersistedRecord, StorageLimits};
use crate::types::{ContentHandle, DhtId, PeerId, RecordType, Result};
use crate::wire::{walk_flags, WalkHeader};
use tarnet_api::types::{ServiceId, SigningAlgo};

/// Replaced certificates a storage node keeps per signer: four times what
/// an identity publishes today (`crate::state::MAX_REPLACED_CERTS`).
pub const STORE_MAX_ARCHIVED_CERTS: usize = 4 * crate::state::MAX_REPLACED_CERTS;
pub(crate) const MIN_CERT_ARCHIVE_TTL: Duration = Duration::from_secs(30 * 60);

/// A 64-byte name in the DHT keyspace: `H(label, parts, 64)`. Locations are
/// names every node computes alone, so they use `H`, the identity layer's
/// frozen hash (`docs/spec/agility.md`, "The two roles").

pub fn h64(label: &str, parts: &[&[u8]]) -> [u8; 64] {
    let mut out = [0u8; 64];
    tarnet_api::bundle::h_into(label, parts, &mut out);
    out
}

/// Probability that a node receiving a walking message ends the random phase
/// (spec: *q*). Mean random-phase length is 1/q hops.
pub const WALK_END_PROBABILITY: f64 = 1.0 / 3.0;

/// Greedy steps a walk may take after its random phase. Greedy steps strictly
/// approach the key, so this only bounds `DELIVER` detours and misbehaving
/// peers.
pub const GREEDY_BUDGET: u8 = 32;

/// Upper bound on walks per PUT, and per GET/WATCH round.
pub const MAX_WALKS: usize = 32;

/// Number of independent walks for one PUT, or one GET/WATCH round (spec: ρ).
///
/// With greedy routing over direct links a key has about N/(d+1) local minima.
/// ρ PUT walks and ρ GET walks meet with probability ≈ 1 − e^(−ρ²(d+1)/N), so
/// ρ = √(3N/(d+1)) targets ≈ 95% per round.
pub fn walk_count(network_size: usize, degree: usize) -> usize {
    let n = network_size.max(1) as f64;
    let d = degree.max(1) as f64;
    ((3.0 * n / (d + 1.0)).sqrt().ceil() as usize).clamp(2, MAX_WALKS)
}

/// A direct link as the DHT sees it.
#[derive(Debug, Clone, Copy)]
pub struct DhtNeighbor {
    pub peer: PeerId,
    pub id: DhtId,
    /// Whether the neighbour stores records for others (from its `DhtNeighbor`
    /// message; assumed true until one arrives).
    pub stores: bool,
    /// Whether the neighbour carries other nodes' walks (same message, same
    /// default). Walks are never sent to one that does not.
    pub transit: bool,
}

impl DhtNeighbor {
    pub fn new(peer: PeerId, stores: bool) -> Self {
        Self {
            peer,
            id: dht_id_from_peer_id(&peer),
            stores,
            transit: true,
        }
    }

    /// A neighbour that asked to be left out of walks. It is not offered
    /// records either, whatever it says about storing.
    pub fn no_transit(peer: PeerId) -> Self {
        Self {
            transit: false,
            ..Self::new(peer, false)
        }
    }
}

/// What a node does with a walk it received. See `docs/spec/dht.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalkStep {
    /// This node is the end of the walk.
    End,
    /// Forward to the peer with the updated header.
    Forward(PeerId, WalkHeader),
    /// No usable neighbour; the walk stops here without an end node.
    Drop,
}

/// Decide the next step of a PUT/GET/WATCH walk at `local`, which received it
/// from `from`.
pub fn walk_step<R: Rng + ?Sized>(
    local: &PeerId,
    local_stores: bool,
    key: &DhtId,
    header: &WalkHeader,
    from: &PeerId,
    neighbors: &[DhtNeighbor],
    rng: &mut R,
) -> WalkStep {
    use rand::seq::SliceRandom;

    // Neighbours that asked to be left out of walks do not exist for routing:
    // not as a random hop, not as a closer node, not as a detour.
    let transit: Vec<DhtNeighbor>;
    let neighbors = if neighbors.iter().all(|n| n.transit) {
        neighbors
    } else {
        transit = neighbors.iter().filter(|n| n.transit).copied().collect();
        &transit
    };

    let mut h = header.clone();
    // The budget is the sender's to spend, but never more than an honest
    // walk starts with.
    h.greedy_budget = h.greedy_budget.min(GREEDY_BUDGET);
    if h.walking() {
        // A node whose only neighbour is the sender ends the random phase:
        // bouncing back adds traffic on that one link and no mixing.
        if !rng.gen_bool(WALK_END_PROBABILITY) {
            let others: Vec<&DhtNeighbor> = neighbors.iter().filter(|n| n.peer != *from).collect();
            if let Some(n) = others.choose(rng) {
                return WalkStep::Forward(n.peer, h);
            }
        }
        h.flags &= !walk_flags::WALKING;
        h.greedy_budget = GREEDY_BUDGET;
    }

    if h.deliver() {
        if local_stores {
            return WalkStep::End;
        }
        return deliver_step(local, key, h, neighbors, rng);
    }

    if h.greedy_budget == 0 {
        return if local_stores { WalkStep::End } else { WalkStep::Drop };
    }
    let local_dist = dht_id_from_peer_id(local).xor_distance(key);
    if let Some(best) = neighbors.iter().min_by_key(|n| n.id.xor_distance(key)) {
        if best.id.xor_distance(key) < local_dist {
            h.greedy_budget -= 1;
            return WalkStep::Forward(best.peer, h);
        }
    }
    if local_stores {
        return WalkStep::End;
    }
    // A relay-only local minimum hands the walk to its closest storing
    // neighbour, the same one whichever side the walk came from.
    h.flags |= walk_flags::DELIVER;
    deliver_step(local, key, h, neighbors, rng)
}

/// `DELIVER` forwarding at a relay-only node: record ourselves in the bloom and
/// pass to the closest storing neighbour not yet visited (else the closest
/// unvisited neighbour).
fn deliver_step<R: Rng + ?Sized>(
    local: &PeerId,
    key: &DhtId,
    mut h: WalkHeader,
    neighbors: &[DhtNeighbor],
    rng: &mut R,
) -> WalkStep {
    if h.greedy_budget == 0 {
        return WalkStep::Drop;
    }
    h.greedy_budget -= 1;
    if h.bloom == [0u8; 256] {
        h.bloom_salt = rng.gen();
    }
    let mut bloom = BloomFilter::from_bytes(h.bloom);
    bloom.insert(h.bloom_salt, local);
    h.bloom = bloom.to_bytes();

    let unvisited = || {
        neighbors
            .iter()
            .filter(|n| n.peer != *local && !bloom.contains(h.bloom_salt, &n.peer))
    };
    let target = unvisited()
        .filter(|n| n.stores)
        .min_by_key(|n| n.id.xor_distance(key))
        .or_else(|| unvisited().min_by_key(|n| n.id.xor_distance(key)));
    match target {
        Some(n) => WalkStep::Forward(n.peer, h),
        None => WalkStep::Drop,
    }
}

/// A stored DHT record.
#[derive(Debug, Clone)]
pub struct DhtRecord {
    pub key: DhtId,
    pub record_type: RecordType,
    pub sequence: u64,
    pub signer: PeerId,
    pub signer_algo: u8,
    pub signer_pubkey: Vec<u8>,
    /// Signed extension block (`docs/spec/dht.md`); stored and served as
    /// received, so fields added later reach nodes that don't know them.
    pub ext: tarnet_api::ext::Ext,
    pub value: Vec<u8>,
    /// When the record expires here, on this node's monotonic clock. Nodes
    /// share no clock: the wire carries the remaining `ttl` instead.
    pub expires: Instant,
    /// When this node stored it (eviction order only).
    pub stored_at: Instant,
    pub signature: Vec<u8>,
}

/// The `expires` of a record that has `ttl` left from now.
pub fn expires_in(ttl: Duration) -> Instant {
    Instant::now() + ttl
}

impl DhtRecord {
    /// A record as received off the wire (a PUT or a GET response record),
    /// with its unsigned `ttl` clamped to the ceiling for its type. Not yet
    /// checked: pass it through [`VerifiedRecord::check_incoming`].
    #[allow(clippy::too_many_arguments)]
    fn received(
        key: DhtId,
        record_type: RecordType,
        sequence: u64,
        signer: PeerId,
        signer_algo: u8,
        signer_pubkey: &[u8],
        ext: tarnet_api::ext::Ext,
        value: &[u8],
        ttl: u32,
        signature: &[u8],
    ) -> Self {
        Self {
            ext,
            key,
            record_type,
            sequence,
            signer,
            signer_algo,
            signer_pubkey: signer_pubkey.to_vec(),
            value: value.to_vec(),
            expires: expires_in(clamp_ttl(record_type, ttl)),
            stored_at: Instant::now(),
            signature: signature.to_vec(),
        }
    }

    pub fn is_expired(&self) -> bool {
        Instant::now() >= self.expires
    }

    /// Build the wire `DhtResponseRecord` for this stored record. Copies *every*
    /// signed field (notably `signer_pubkey`) by construction, so a GET response
    /// can never silently drop a field the verifier needs — the original
    /// "resolution only works via push" bug was a hand-copy that omitted it.
    pub fn to_response_record(&self) -> crate::wire::DhtResponseRecord {
        crate::wire::DhtResponseRecord {
            ext: self.ext.clone(),
            record_type: self.record_type,
            sequence: self.sequence,
            signer: self.signer,
            ttl: self.wire_ttl(),
            value: self.value.clone(),
            signature: self.signature.clone(),
            signer_algo: self.signer_algo,
            signer_pubkey: self.signer_pubkey.clone(),
        }
    }

    /// Build a wire `DhtPutMsg` to (re)propagate this stored record, with the
    /// originator seeded into the bloom filter. Same guarantee as
    /// [`to_response_record`](Self::to_response_record): all signed fields are
    /// copied, never re-derived or omitted.
    ///
    /// Carries the *remaining* TTL, so however often a record is relayed or
    /// republished it ages toward one deadline. The TTL is not signed (nodes
    /// share no clock, so nothing absolute could be); see [`DhtStore`] for what
    /// stops a replay from extending a record.
    pub fn to_put_msg(&self) -> crate::wire::DhtPutMsg {
        crate::wire::DhtPutMsg {
            ext: self.ext.clone(),
            walk: WalkHeader::origin(),
            key: *self.key.as_bytes(),
            record_type: self.record_type,
            sequence: self.sequence,
            signer: self.signer,
            ttl: self.wire_ttl(),
            value: self.value.clone(),
            signature: self.signature.clone(),
            signer_algo: self.signer_algo,
            signer_pubkey: self.signer_pubkey.clone(),
        }
    }

    /// Time left until `expires`.
    pub fn remaining_ttl(&self) -> Duration {
        self.expires.saturating_duration_since(Instant::now())
    }

    /// Remaining whole seconds, as carried on the wire.
    fn wire_ttl(&self) -> u32 {
        self.remaining_ttl().as_secs().min(u32::MAX as u64) as u32
    }
}

/// Seconds since the Unix epoch (0 if the clock is before it). Used only as
/// a floor for publication counters, never compared across nodes.
pub(crate) fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Compare certificate generations before publication counters for rooted
/// descriptors. Other record types use only their publication counter.
fn record_version(record: &DhtRecord) -> (u64, u64) {
    use tarnet_api::bundle::RootedRef;
    let certificate_sequence = if record.record_type == RecordType::ZoneKey
        && RootedRef::parse(&record.signer_pubkey).is_some()
    {
        match CertPointer::parse(&record.value) {
            Some(Ok(p)) => p.cert_seq,
            Some(Err(_)) => 0,
            None => tarnet_api::cert::sequence_of(&record.value).unwrap_or(0),
        }
    } else {
        0
    };
    (certificate_sequence, record.sequence)
}

/// Canonical bytes covered by a signed DHT record's signature:
/// `"tarnet dht record v2" || key || record_type || sequence(BE) || ext ||
/// value_len(u32 BE) || value`. The value is length-prefixed so nothing
/// signed can become ambiguous if a field is ever appended.
///
/// Single source of truth: [`crate::wire::DhtPutMsg::signable_bytes`] and
/// [`verify_incoming_record`] both build the signable through this, so the signed
/// layout can never drift between the signing side and the verifying side.
///
/// The TTL is not covered: each hop carries the *remaining* TTL, so it changes
/// in transit. Nodes clamp it to the type's cap, and the store never lets a
/// copy extend a record it holds or bring back one that expired here.
pub fn record_signable(
    key: &[u8; 64],
    record_type: RecordType,
    sequence: u64,
    ext: &tarnet_api::ext::Ext,
    value: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(20 + 64 + 1 + 8 + ext.encoded_len() + 4 + value.len());
    // Domain-separated from everything else the same identity key signs.
    buf.extend_from_slice(b"tarnet dht record v2");
    buf.extend_from_slice(key);
    buf.push(record_type.as_u8());
    buf.extend_from_slice(&sequence.to_be_bytes());
    ext.encode(&mut buf);
    buf.extend_from_slice(&(value.len() as u32).to_be_bytes());
    buf.extend_from_slice(value);
    buf
}

/// Build and sign a `DhtRecord`: derives `signer` / `signer_algo` /
/// `signer_pubkey` from the keypair and signs the canonical signable. This is
/// the single place publish-side signing happens, so `signer` can never drift
/// from the pubkey that signed (the binding the ingest gate re-checks).
fn sign_record(
    kp: &Keypair,
    key: DhtId,
    record_type: RecordType,
    sequence: u64,
    value: Vec<u8>,
    ttl: Duration,
) -> DhtRecord {
    let expires = expires_in(ttl.min(max_ttl(record_type)));
    let ext = tarnet_api::ext::Ext::new();
    let signature = kp.sign(&record_signable(key.as_bytes(), record_type, sequence, &ext, &value));
    DhtRecord {
        key,
        record_type,
        sequence,
        signer: kp.peer_id(),
        signer_algo: kp.identity.signing.algo() as u8,
        signer_pubkey: kp.identity.signing.signing_pubkey_bytes(),
        ext,
        value,
        expires,
        stored_at: Instant::now(),
        signature,
    }
}

/// Why an inbound record was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejected {
    /// The record is invalid (reason, suitable for logging).
    Invalid(&'static str),
    /// Signed by a rooted identity whose certificate this node doesn't have.
    /// The node that sent the record must serve it (link `CertRequest`).
    NeedCert(tarnet_api::bundle::RootedRef),
}

impl From<&'static str> for Rejected {
    fn from(why: &'static str) -> Self {
        Self::Invalid(why)
    }
}

impl Rejected {
    /// A short reason, for logging and for callers that treat a missing
    /// certificate as a failure.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Invalid(why) => why,
            Self::NeedCert(_) => "signer's certificate unknown",
        }
    }
}

impl std::fmt::Display for Rejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.reason())
    }
}

/// Room a DHT record needs beyond its value, signature and signer key (key,
/// type, sequence, lengths, walk header) when deciding whether a certificate
/// fits inline in a ZoneKey descriptor.
const RECORD_OVERHEAD: usize = 1024;
/// Plaintext per certificate chunk.
const CERT_CHUNK: usize = 48 * 1024;
const CERT_CHUNK_TAG: &[u8] = b"tarnet public cert chunk v0\0";

/// Certificate chunks are public. Their DHT key authenticates the blob's
/// location, and the assembled certificate is checked against the signed
/// descriptor and the identity's roots.
pub(crate) fn cert_chunk_bytes(blob: &[u8]) -> Option<&[u8]> {
    blob.strip_prefix(CERT_CHUNK_TAG)
}
/// Most chunks a reader accepts in a certificate pointer.
const CERT_POINTER_READ_MAX_CHUNKS: usize = 32;
/// Largest certificate a reader fetches through a pointer.
const CERT_POINTER_READ_MAX_LEN: usize = 1024 * 1024;
/// A ZoneKey value naming a certificate stored as content-addressed chunks:
/// `magic(8) || cert_id(32) || cert_seq(u64) || len(u32) || n(u8) ||
/// key(64) × n`. The keys name public content-addressed chunks.
/// `cert_seq` orders descriptors at storage nodes.
///
/// Storage nodes check the descriptor like any rooted-signed record (they
/// fetch a certificate they lack from the sender, `NeedCert`); readers that
/// lack it fetch the chunks, which are checked by their own hashes and, put
/// together, by `cert_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertPointer {
    pub cert_id: [u8; 32],
    pub cert_seq: u64,
    pub len: u32,
    pub chunks: Vec<DhtId>,
}

impl CertPointer {
    const MAGIC: &'static [u8; 8] = b"tarnetCP";

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(45 + 64 * self.chunks.len());
        out.extend_from_slice(Self::MAGIC);
        out.extend_from_slice(&self.cert_id);
        out.extend_from_slice(&self.cert_seq.to_be_bytes());
        out.extend_from_slice(&self.len.to_be_bytes());
        out.push(self.chunks.len() as u8);
        for h in &self.chunks {
            out.extend_from_slice(h.as_bytes());
        }
        out
    }

    /// `None` if `value` isn't a pointer (an inline certificate or a marker);
    /// `Some(Err)` if it is one but malformed.
    pub fn parse(value: &[u8]) -> Option<std::result::Result<Self, Rejected>> {
        let rest = value.strip_prefix(Self::MAGIC.as_slice())?;
        Some((|| {
            let mut r = crate::codec::Reader::new(rest);
            let cert_id = r.read_array::<32>().ok()?;
            let cert_seq = r.read_u64().ok()?;
            let len = r.read_u32().ok()?;
            let n = r.read_u8().ok()? as usize;
            // Readers take any split up to a looser bound than writers use,
            // so the chunk size can change; the fetch checks the total
            // length and the certificate id.
            if n == 0 || n > CERT_POINTER_READ_MAX_CHUNKS || len as usize > CERT_POINTER_READ_MAX_LEN {
                return None;
            }
            let chunks = (0..n)
                .map(|_| r.read_array::<64>().ok().map(DhtId))
                .collect::<Option<Vec<_>>>()?;
            r.finish().ok()?;
            Some(Self { cert_id, cert_seq, len, chunks })
        })()
        .ok_or(Rejected::Invalid("malformed certificate pointer")))
    }
}

/// A ZoneKey descriptor's value: a rooted identity's certificate (the one
/// its reference names, accepted into `certs` here), or the marker for a
/// direct identity.
///
/// Checked cheapest first: the certificate's id and SID, then the record's
/// signature under the certificate's signing key, and only then the roots'
/// signatures (SLH-DSA, the costly part). A forged descriptor is refused
/// before the roots are checked, so it can't make this node pay for them.
fn check_zone_key(
    value: &[u8],
    signer: &PeerId,
    signer_algo: u8,
    signer_pubkey: &[u8],
    signable: &[u8],
    signature: &[u8],
    certs: &crate::identity::CertStore,
) -> std::result::Result<bool, Rejected> {
    use tarnet_api::bundle::Signer;
    match Signer::parse(signer_pubkey) {
        Some(Signer::Rooted(r)) => {
            let signed_by = |cert: &tarnet_api::cert::Cert| {
                cert.sid == r.sid
                    && certs.check_signature(&cert.sign_key_refs(), &crate::identity::policy::signing(), signable, signature)
            };
            if r.sid.0 != signer.0 || signer_algo != SigningAlgo::Rooted as u8 {
                return Err("zone descriptor signer mismatch".into());
            }
            if let Some(pointer) = CertPointer::parse(value) {
                // The certificate lives in chunks: check the descriptor with
                // the one we hold, or ask the sender for it.
                let pointer = pointer?;
                if pointer.cert_id != r.cert_id {
                    return Err("zone descriptor points to another certificate".into());
                }
                let crate::identity::Lookup::Found(cert) = certs.lookup(&r) else {
                    return Err(Rejected::NeedCert(r));
                };
                if cert.seq != pointer.cert_seq {
                    return Err("certificate pointer names the wrong sequence".into());
                }
                if !signed_by(&cert) {
                    return Err("not signed by its signer".into());
                }
                return Ok(true);
            }
            if tarnet_api::cert::cert_id(value) != r.cert_id {
                return Err("zone descriptor doesn't carry its signer's certificate".into());
            }
            let cert = match certs.lookup(&r) {
                crate::identity::Lookup::Found(cert) => cert,
                crate::identity::Lookup::Missing => std::sync::Arc::new(tarnet_api::cert::Cert::parse(value)
                    .map_err(|_| Rejected::Invalid("invalid zone descriptor certificate"))?),
            };
            if !signed_by(&cert) {
                return Err("not signed by its signer".into());
            }
            certs.insert(value).map_err(|e| match e {
                crate::identity::CertError::Stale => Rejected::Invalid("zone descriptor certificate superseded"),
                crate::identity::CertError::Conflict => Rejected::Invalid("zone descriptor certificate conflicts"),
                _ => Rejected::Invalid("invalid zone descriptor certificate"),
            })?;
            // The descriptor delivers the root-signed retirement certificate
            // even though the identity can no longer sign any other record.
            Ok(true)
        }
        Some(Signer::Bundle(b)) if b.kind == tarnet_api::bundle::Kind::Direct => {
            if value != crate::tns::publication::KEY_MARKER {
                return Err("invalid TNS public key descriptor".into());
            }
            Ok(false)
        }
        _ => Err("zone descriptor not signed by an identity".into()),
    }
}

/// The single gate every inbound signed record must pass before it is trusted or
/// stored. Returns `Err(reason)` (suitable for logging) when the record must be
/// dropped.
///
/// Every DHT ingest path — `DhtPut`, `DhtGetResponse`, `DhtWatchNotify` — routes
/// through here, so the invariants (signer pubkey present, pubkey bound to the
/// claimed signer PeerId, signature valid over the canonical signable) are
/// enforced identically. Previously these were hand-coded per handler and had
/// drifted: GET responses verified against an absent pubkey, and watch notifies
/// skipped the pubkey↔signer binding entirely.
pub fn verify_incoming_record(
    key: &[u8; 64],
    record_type: RecordType,
    sequence: u64,
    ext: &tarnet_api::ext::Ext,
    value: &[u8],
    signer: &PeerId,
    signer_algo: u8,
    signer_pubkey: &[u8],
    signature: &[u8],
    certs: &crate::identity::CertStore,
) -> std::result::Result<(), Rejected> {
    // Relays pass records with extensions they don't know; the node that
    // stores or uses one refuses it if an unknown entry is critical.
    if ext.unknown_critical(&[]).is_some() {
        return Err("record carries an unknown critical extension".into());
    }
    if record_type == RecordType::ZoneRoot {
        return Err("legacy TNS zone roots are disabled".into());
    }
    if record_type == RecordType::TnsLabel {
        if value.len() > crate::tns::publication::READ_MAX_VALUE_BYTES {
            return Err("TNS candidate exceeds the publication limit".into());
        }
        // Candidate ids name immutable ciphertext, not the signing key.
        // Keep this exception confined to the explicit TNS admission gate.
        let record = DhtRecord {
            ext: ext.clone(),
            key: DhtId(*key),
            record_type,
            sequence,
            signer: *signer,
            signer_algo,
            signer_pubkey: signer_pubkey.to_vec(),
            value: value.to_vec(),
            signature: signature.to_vec(),
            expires: Instant::now(),
            stored_at: Instant::now(),
        };
        // A pure check of the record's bytes (a work puzzle and a P-521
        // signature), so a copy already checked here passes on its digest.
        let id = crate::identity::check_id(
            "tarnet tns envelope check v2",
            &[
                key,
                &[record_type.as_u8(), signer_algo],
                &sequence.to_be_bytes(),
                signer.as_bytes(),
                signer_pubkey,
                &ext.to_bytes(),
                value,
                signature,
            ],
        );
        let mut why = "invalid TNS candidate";
        if certs.remembered(id, || match crate::tns::publication::verify_envelope(&record) {
            Ok(()) => true,
            Err(e) => {
                why = e;
                false
            }
        }) {
            return Ok(());
        }
        return Err(why.into());
    }
    if record_type == RecordType::Content {
        // These fields participate in storage identity and watch deduplication.
        // Unsigned content has exactly one canonical identity and version.
        if *signer != PeerId([0; 32])
            || sequence != 0
            || signer_algo != 0
            || !signer_pubkey.is_empty()
            || !signature.is_empty()
            // Nothing authenticates an unsigned record's extensions, so
            // there are none: anything later must be named by the blob.
            || !ext.is_empty()
        {
            return Err("noncanonical unsigned content metadata".into());
        }
        // Unsigned but self-certifying: the blob's hash fixes its key.
        if content_key_of_blob(value).as_bytes() != key {
            return Err("content not stored at its own key".into());
        }
        return Ok(());
    }
    if signer_pubkey.is_empty() {
        return Err("missing signer pubkey".into());
    }
    // Public-key descriptors must live at the hash of their own
    // signer's ServiceId. This is the anti-flood / anti-squat invariant: a
    // record at `zone_key(sid)` is accepted only if its signer's pubkey
    // hashes to `sid`, so only the zone-key holder can ever write there and no
    // foreign signer can pile junk at the location to evict the real record.
    if record_type.is_self_addressed() {
        let expected = zone_key(&ServiceId::from_signing_pubkey(signer_pubkey));
        if expected.as_bytes() != key {
            return Err("self-addressed record not stored at its own key".into());
        }
    }
    // Hellos are identity-addressed: every hello this node mints lives at
    // `identity_address_key(signer)`. Holding foreign hellos to the same rule
    // stops anyone stacking hellos at another peer's key to crowd its real one
    // out (the store also never evicts a hello for other records at its key).
    if record_type == RecordType::Hello && identity_address_key(signer).as_bytes() != key {
        return Err("hello not stored at its signer's identity key".into());
    }
    // A replaced certificate lives where only its identity can write.
    if record_type == RecordType::CertArchive {
        let Some(id) = cert_archive_id(value) else {
            return Err("malformed replaced certificate".into());
        };
        let sid = ServiceId::from_signing_pubkey(signer_pubkey);
        // An inline certificate must be the signer's own; a pointer's chunks
        // are checked by whoever fetches them.
        if CertPointer::parse(value).is_none()
            && tarnet_api::cert::Cert::parse(value).ok().map(|c| c.sid) != Some(sid)
        {
            return Err("replaced certificate isn't its signer's".into());
        }
        if cert_archive_key(&sid, &id).as_bytes() != key {
            return Err("replaced certificate not stored at its identity's key".into());
        }
    }
    let signable = record_signable(key, record_type, sequence, ext, value);
    if record_type == RecordType::ZoneKey
        && check_zone_key(value, signer, signer_algo, signer_pubkey, &signable, signature, certs)?
    {
        return Ok(());
    }
    match crate::identity::check_signed(
        certs,
        crate::identity::SignedBy::Signer(&signer.0),
        Some(signer_algo),
        signer_pubkey,
        &signable,
        signature,
    ) {
        crate::identity::Verdict::Valid => Ok(()),
        crate::identity::Verdict::Invalid => Err("not signed by its signer".into()),
        crate::identity::Verdict::NeedCert(r) => Err(Rejected::NeedCert(r)),
    }
}

/// A [`DhtRecord`] that is safe to store: it either passed the trust gate
/// ([`verify_incoming`](Self::verify_incoming)) or was minted by this node
/// through a typed constructor.
///
/// This is "parse, don't validate" applied to the DHT store: the inner record is
/// private; production constructors either verify a received record or mint
/// and sign a new one. The unchecked fixture constructor exists only in tests.
/// Because [`DhtStore::put`] accepts *only* `VerifiedRecord`, it is impossible —
/// on any present or future code path — to store a record whose signature was
/// never checked. The compiler enforces what call-site discipline used to.
#[derive(Clone)]
pub struct VerifiedRecord(DhtRecord);

impl VerifiedRecord {
    /// Trust gate for records arriving from the network. Routes through
    /// [`verify_incoming_record`]; returns `Err(reason)` (suitable for logging)
    /// when the record must be dropped. This is the ONLY way an inbound,
    /// attacker-influenced record can become storable.
    pub fn verify_incoming(record: DhtRecord, certs: &crate::identity::CertStore) -> std::result::Result<Self, &'static str> {
        Self::check_incoming(record, certs).map_err(|e| e.reason())
    }

    /// [`verify_incoming`](Self::verify_incoming), telling a missing
    /// certificate apart from an invalid record.
    pub fn check_incoming(record: DhtRecord, certs: &crate::identity::CertStore) -> std::result::Result<Self, Rejected> {
        verify_incoming_record(
            record.key.as_bytes(),
            record.record_type,
            record.sequence,
            &record.ext,
            &record.value,
            &record.signer,
            record.signer_algo,
            &record.signer_pubkey,
            &record.signature,
            certs,
        )?;
        Ok(Self(record))
    }

    /// Unchecked fixtures exist only in unit-test builds. Production callers
    /// must use verification or one of the typed signing constructors.
    #[cfg(test)]
    fn locally_trusted(record: DhtRecord) -> Self {
        Self(record)
    }

    // ── Typed publish constructors ──
    //
    // Each mints a record that is valid *by construction*: it derives the key,
    // applies the encryption appropriate to the record type, and signs (where
    // the type is signed) with fields derived from the keypair. Because these
    // return a `VerifiedRecord` and `DhtStore::put` accepts only `VerifiedRecord`,
    // a publish path physically cannot store a record that skipped encryption or
    // signing. This is the publish-side mirror of [`verify_incoming`].

    /// Mint an unsigned, content-addressed record (a content-hash key, see
    /// [`content_address_put`]): storage nodes hold only an opaque blob, and
    /// can check it belongs at its key. Returns the record and the content handle a reader needs to fetch and
    /// decrypt it.
    pub fn new_content(plaintext: &[u8], ttl: Duration) -> (Self, ContentHandle) {
        let (key, blob, inner_hash) = content_address_put(plaintext);
        (Self::content_record(key, blob, ttl), inner_hash)
    }

    fn content_record(key: DhtId, blob: Vec<u8>, ttl: Duration) -> Self {
        Self(DhtRecord {
            ext: Default::default(),
            key,
            record_type: RecordType::Content,
            sequence: 0,
            signer: PeerId([0u8; 32]),
            signer_algo: 0,
            signer_pubkey: Vec::new(),
            value: blob,
            expires: expires_in(ttl.min(MAX_RECORD_TTL)),
            stored_at: Instant::now(),
            signature: Vec::new(),
        })
    }

    /// Mint a signed, content-addressed record: the content blob, signed by
    /// `signer`. Returns the record and the content handle a reader needs to
    /// fetch and decrypt it.
    pub fn new_signed_content(
        signer: &Keypair,
        plaintext: &[u8],
        sequence: u64,
        ttl: Duration,
    ) -> (Self, ContentHandle) {
        let (key, blob, inner_hash) = content_address_put(plaintext);
        let record = sign_record(signer, key, RecordType::SignedContent, sequence, blob, ttl);
        (Self(record), inner_hash)
    }

    /// Mint a signed record at an arbitrary lookup key (TNS / pool). `value` is
    /// the caller's payload, stored verbatim — the caller is responsible for any
    /// confidentiality (e.g. the TNS layer AEAD-seals a self-authenticating
    /// bundle). `signer` here is a *disposable* per-label key, not the zone's
    /// master key, so the master signing pubkey never appears on the DHT.
    pub fn new_signed_at_key(
        signer: &Keypair,
        key: DhtId,
        value: &[u8],
        sequence: u64,
        ttl: Duration,
    ) -> Self {
        Self(sign_record(
            signer,
            key,
            RecordType::SignedContent,
            sequence,
            value.to_vec(),
            ttl,
        ))
    }

    /// An identity's descriptor at `zone_key(sid)`: its certificate (rooted
    /// identities; how any node learns it), or a marker (direct identities).
    ///
    /// Returns the descriptor first, then the records it depends on: a
    /// certificate too large for one message travels as content-addressed
    /// chunks and the descriptor carries a [`CertPointer`] to them. Publish
    /// all of them.
    pub fn new_zone_key(zone_keypair: &Keypair, sequence: u64, ttl: Duration) -> Vec<Self> {
        let key = zone_key(&zone_keypair.identity.service_id());
        let Some(cert) = zone_keypair.identity.signing.cert() else {
            let value = crate::tns::publication::KEY_MARKER.to_vec();
            return vec![Self(sign_record(zone_keypair, key, RecordType::ZoneKey, sequence, value, ttl))];
        };
        Self::certificate_record(
            zone_keypair,
            key,
            RecordType::ZoneKey,
            sequence,
            &cert.bytes,
            tarnet_api::cert::cert_id(&cert.bytes),
            cert.seq,
            ttl,
        )
    }

    /// A record at `key` carrying certificate `cert` (id `cert_id`,
    /// sequence `cert_seq`): inline if it fits one message, else a signed
    /// [`CertPointer`] to content-addressed chunks, which follow the record.
    #[allow(clippy::too_many_arguments)]
    fn certificate_record(
        zone_keypair: &Keypair,
        key: DhtId,
        record_type: RecordType,
        sequence: u64,
        cert: &[u8],
        cert_id: [u8; 32],
        cert_seq: u64,
        ttl: Duration,
    ) -> Vec<Self> {
        let inline = sign_record(zone_keypair, key, record_type, sequence, cert.to_vec(), ttl);
        if inline.value.len() <= crate::tns::publication::MAX_VALUE_BYTES
            && inline.value.len() + inline.signature.len() + inline.signer_pubkey.len() + RECORD_OVERHEAD
                <= crate::wire::MAX_PAYLOAD
        {
            return vec![Self(inline)];
        }
        let chunks: Vec<_> = cert.chunks(CERT_CHUNK).map(|chunk| {
            let blob = [CERT_CHUNK_TAG, chunk].concat();
            Self::content_record(content_key_of_blob(&blob), blob, ttl)
        }).collect();
        let pointer = CertPointer {
            cert_id,
            cert_seq,
            len: cert.len() as u32,
            chunks: chunks.iter().map(|chunk| chunk.record().key).collect(),
        };
        let record = Self(sign_record(zone_keypair, key, record_type, sequence, pointer.to_bytes(), ttl));
        std::iter::once(record).chain(chunks).collect()
    }

    /// The identity's descriptor ([`new_zone_key`](Self::new_zone_key))
    /// followed by the records keeping each certificate in `replaced`
    /// fetchable ([`new_cert_archive`](Self::new_cert_archive)).
    pub fn new_zone_descriptors(
        zone_keypair: &Keypair,
        sequence: u64,
        ttl: Duration,
        replaced: &[Vec<u8>],
    ) -> Vec<Self> {
        let archive_ttl = ttl.max(MIN_CERT_ARCHIVE_TTL);
        let mut out = Self::new_zone_key(zone_keypair, sequence, ttl);
        for old in replaced {
            out.extend(Self::new_cert_archive(zone_keypair, old, sequence, archive_ttl));
        }
        out
    }

    /// Records keeping certificate `old` (one `zone_keypair` replaced)
    /// fetchable at [`cert_archive_key`]: the record first, then chunks if
    /// the certificate doesn't fit one record. Signed under the current
    /// certificate. Empty if `old` isn't one of this identity's.
    pub fn new_cert_archive(zone_keypair: &Keypair, old: &[u8], sequence: u64, ttl: Duration) -> Vec<Self> {
        let sid = zone_keypair.identity.service_id();
        let Ok(cert) = tarnet_api::cert::Cert::parse(old) else {
            return Vec::new();
        };
        if cert.sid != sid {
            return Vec::new();
        }
        let key = cert_archive_key(&sid, &cert.id());
        Self::certificate_record(zone_keypair, key, RecordType::CertArchive, sequence, old, cert.id(), cert.seq, ttl)
    }

    /// Mint a Hello record at the identity-addressed key for `identity`,
    /// signed by `identity`. Hellos are public by design.
    pub fn new_hello(identity: &Keypair, hello_bytes: &[u8], sequence: u64, ttl: Duration) -> Self {
        let key = identity_address_key(&identity.peer_id());
        Self(sign_record(
            identity,
            key,
            RecordType::Hello,
            sequence,
            hello_bytes.to_vec(),
            ttl,
        ))
    }

    // ── Ingest constructors ──
    //
    // Build a record from a wire message and run it through the trust gate in one
    // step, so the inbound handlers never hand-assemble a `DhtRecord` literal
    // (the historical source of dropped-field bugs).

    /// Build and verify a record from an inbound [`DhtPutMsg`](crate::wire::DhtPutMsg).
    pub fn from_put_msg(
        put: &crate::wire::DhtPutMsg,
        certs: &crate::identity::CertStore,
    ) -> std::result::Result<Self, Rejected> {
        Self::check_incoming(DhtRecord::received(
            DhtId(put.key),
            put.record_type,
            put.sequence,
            put.signer,
            put.signer_algo,
            &put.signer_pubkey,
            put.ext.clone(),
            &put.value,
            put.ttl,
            &put.signature,
        ), certs)
    }

    /// Build and verify a record from an inbound
    /// [`DhtResponseRecord`](crate::wire::DhtResponseRecord) at `key`.
    pub fn from_response_record(
        key: DhtId,
        rec: &crate::wire::DhtResponseRecord,
        certs: &crate::identity::CertStore,
    ) -> std::result::Result<Self, Rejected> {
        Self::check_incoming(DhtRecord::received(
            key,
            rec.record_type,
            rec.sequence,
            rec.signer,
            rec.signer_algo,
            &rec.signer_pubkey,
            rec.ext.clone(),
            &rec.value,
            rec.ttl,
            &rec.signature,
        ), certs)
    }

    /// Borrow the inner record (e.g. to persist it).
    pub fn record(&self) -> &DhtRecord {
        &self.0
    }

    /// Consume and yield the inner record.
    pub fn into_inner(self) -> DhtRecord {
        self.0
    }
}

/// Local DHT storage. Supports multiple records per key (supplemental).
/// Who handed this node a stored record. Eviction is fair-shared across
/// sources, so concentrated floods are preferentially charged to that link's
/// share. Sybil sources and global capacity exhaustion remain possible.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecordSource {
    /// Minted by this node, or reloaded from its own database.
    Local,
    /// Delivered by this direct link peer.
    Peer(PeerId),
}

#[derive(Debug, Clone)]
struct StoredRecord {
    record: DhtRecord,
    source: RecordSource,
    /// What it counts against the byte limits, fixed when stored.
    cost: usize,
}

/// Bookkeeping per stored record beyond its encoding: map slot, times,
/// source, vector headers.
const STORED_OVERHEAD: usize = 128;

impl StoredRecord {
    /// The cost is the record's own wire encoding (every field, signer key
    /// included, whatever fields records gain later) plus bookkeeping, so the
    /// byte limits can't drift from what a record actually holds.
    fn new(record: DhtRecord, source: RecordSource) -> Self {
        let cost = record.to_put_msg().record_bytes().len() + STORED_OVERHEAD;
        Self { record, source, cost }
    }
}

/// Longest lifetime any record may hold in the store. The TTL is unsigned, so
/// every node clamps whatever a sender claims to this.
pub const MAX_RECORD_TTL: Duration = Duration::from_secs(24 * 3600);

/// Ceiling for hello records, which are republished every few minutes and
/// carry reachability data that goes stale quickly.
pub const MAX_HELLO_TTL: Duration = Duration::from_secs(3600);

/// The TTL ceiling for a record type.
pub fn max_ttl(record_type: RecordType) -> Duration {
    match record_type {
        RecordType::Hello => MAX_HELLO_TTL,
        // The longest lifetime a zone may choose for its publications
        // (most keep the far shorter default). A replay gains no extension
        // at a node already holding the same immutable candidate, and a
        // label's signed expiry holds whatever TTL a replay claims.
        RecordType::ZoneKey | RecordType::TnsLabel | RecordType::CertArchive => {
            Duration::from_secs(crate::tns::publication::MAX_TTL as u64)
        }
        _ => MAX_RECORD_TTL,
    }
}

/// A wire TTL, clamped to the ceiling for its record type.
pub fn clamp_ttl(record_type: RecordType, ttl: u32) -> Duration {
    Duration::from_secs(ttl as u64).min(max_ttl(record_type))
}

/// [`clamp_ttl`] in wire seconds, for a message forwarded on.
pub fn clamp_ttl_secs(record_type: RecordType, ttl: u32) -> u32 {
    clamp_ttl(record_type, ttl).as_secs() as u32
}

/// What [`DhtStore::put_record`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PutOutcome {
    /// The record is in the store now (new, newer, or an equal copy already
    /// held) and survived the storage limits.
    pub stored: bool,
    /// It is a version this store did not hold before: news for watchers.
    pub news: bool,
}

/// The records this node holds: those PUT walks ended here with, and its
/// own. A node with a database keeps it a mirror of the store: every change
/// to the store is written there by the store itself, under the same lock,
/// so the two can't disagree.
pub struct DhtStore {
    records: HashMap<[u8; 64], Vec<StoredRecord>>,
    local_id: DhtId,
    limits: StorageLimits,
    db: Option<std::sync::Arc<crate::state::StateDb>>,
    /// Records that expired here, by (key, signer): the highest dead
    /// version, and when to forget it (the type's TTL cap after the latest
    /// death).
    /// TTLs are unsigned and nodes share no clock, so a copy arriving later
    /// (a replay, or a slow relay) can't be told apart from a fresh one by its
    /// TTL; instead, a record that died here is never stored here again,
    /// unless its owner signs a higher sequence. Remembered for the type's
    /// TTL cap, the longest any copy could claim to live.
    dead: crate::bounded::BoundedMap<([u8; 64], [u8; 32]), ((u64, u64), Instant)>,
    /// Records (key, signer) that must never reach the database: a
    /// throwaway identity's. They live in memory only.
    memory_only: std::collections::HashSet<([u8; 64], [u8; 32])>,
    /// Last-known addresses for isolation recovery, independent of record expiry.
    recovery_hellos: VecDeque<RecoveryHello>,
}

const RECOVERY_PEERS: usize = 16;
const RECOVERY_ADDRESSES_PER_PEER: usize = 2;
const RECOVERY_ADDRESS_MAX_BYTES: usize = 1024;

struct RecoveryHello {
    peer: PeerId,
    sequence: u64,
    addresses: Vec<String>,
}

impl DhtStore {
    /// Capacity preflight for a small local TNS batch. Called under the same
    /// store lock as admission; foreign replicas can be evicted, pinned local
    /// publications and owner-bound bootstrap records cannot.
    pub(crate) fn can_publish_local_batch(&mut self, records: &[VerifiedRecord]) -> bool {
        self.expire();
        let incoming: Vec<_> = records
            .iter()
            .map(|r| StoredRecord::new(r.record().clone(), RecordSource::Local))
            .collect();
        let keys: std::collections::HashSet<_> = incoming.iter().map(|e| e.record.key).collect();
        if keys.len() != incoming.len() {
            return false;
        }
        if incoming.iter().any(|e| {
            // A descriptor's certificate chunks (Content) and replaced
            // certificates travel with it.
            !matches!(
                e.record.record_type,
                RecordType::ZoneKey | RecordType::TnsLabel | RecordType::Content | RecordType::CertArchive
            ) || e.record.value.len() > self.limits.max_value_bytes
                || e.record.is_expired()
                || self.died_here(&e.record)
        }) {
            return false;
        }
        let replaced = |old: &StoredRecord| {
            incoming.iter().any(|new| {
                old.record.key == new.record.key
                    && (old.record.signer == new.record.signer
                        || (old.source == RecordSource::Local
                            && old.record.record_type == RecordType::TnsLabel
                            && new.record.record_type == RecordType::TnsLabel))
            })
        };
        let pinned: Vec<_> = self
            .records
            .values()
            .flatten()
            .filter(|e| e.source == RecordSource::Local && !replaced(e))
            .collect();
        if pinned.len() + incoming.len() > self.limits.max_records
            || pinned.iter().map(|e| e.cost).sum::<usize>()
                + incoming.iter().map(|e| e.cost).sum::<usize>()
                > self.limits.max_total_bytes
        {
            return false;
        }
        for new in &incoming {
            let same_new: Vec<_> = incoming
                .iter()
                .filter(|e| e.record.key == new.record.key)
                .collect();
            let same_old: Vec<_> = self
                .records
                .get(new.record.key.as_bytes())
                .into_iter()
                .flatten()
                .filter(|e| {
                    !replaced(e)
                        && (e.source == RecordSource::Local || is_owner_bound(e.record.record_type))
                })
                .collect();
            if same_new.len() + same_old.len() > self.limits.max_records_per_key
                || same_new.iter().map(|e| e.cost).sum::<usize>()
                    + same_old.iter().map(|e| e.cost).sum::<usize>()
                    > self.limits.max_bytes_per_key
            {
                return false;
            }
        }
        // Replacements of owner-bound descriptors must actually advance.
        incoming.iter().all(|new| {
            self.records
                .get(new.record.key.as_bytes())
                .into_iter()
                .flatten()
                .filter(|old| old.record.signer == new.record.signer)
                .all(|old| {
                    record_version(&new.record) > record_version(&old.record)
                        || (record_version(&new.record) == record_version(&old.record)
                            && new.record.value == old.record.value)
                })
        })
    }

    /// Reserve all replaced local label slots before inserting the batch.
    /// Otherwise a growing descriptor could temporarily exhaust capacity
    /// before a later, shrinking label candidate releases its old slot.
    pub(crate) fn put_tns_local_batch(&mut self, records: &[VerifiedRecord]) -> bool {
        if !self.can_publish_local_batch(records) {
            return false;
        }
        let snapshots: Vec<_> = records
            .iter()
            .map(|r| {
                let key = *r.record().key.as_bytes();
                (key, self.records.get(&key).cloned())
            })
            .collect();
        let mut removed = Vec::new();
        for incoming in records {
            let new = incoming.record();
            if new.record_type != RecordType::TnsLabel {
                continue;
            }
            if let Some(entries) = self.records.get_mut(new.key.as_bytes()) {
                entries.retain(|e| {
                    let replace = e.source == RecordSource::Local
                        && e.record.record_type == RecordType::TnsLabel
                        && e.record.signer != new.signer;
                    if replace {
                        removed.push(e.record.clone());
                    }
                    !replace
                });
            }
        }
        for r in &removed {
            self.mirror_delete(r.key.as_bytes(), r.signer.as_bytes());
        }
        for incoming in records {
            if self
                .put_record(incoming.clone(), RecordSource::Local)
                .stored
            {
                continue;
            }
            // Defensive rollback, e.g. if a long system suspension expires
            // a candidate between preflight and insertion. Unrelated cache
            // evictions need not be resurrected; restore the affected slots.
            for (key, old) in snapshots {
                if let Some(current) = self.records.remove(&key) {
                    for e in current {
                        self.mirror_delete(&key, e.record.signer.as_bytes());
                    }
                }
                if let Some(mut old) = old {
                    old.retain(|e| !e.record.is_expired());
                    for e in &old {
                        self.mirror_put(e);
                    }
                    if !old.is_empty() {
                        self.records.insert(key, old);
                    }
                }
            }
            return false;
        }
        true
    }

    pub fn new(local_peer: &PeerId) -> Self {
        Self::with_limits(local_peer, StorageLimits::default())
    }

    pub fn with_limits(local_peer: &PeerId, limits: StorageLimits) -> Self {
        Self {
            records: HashMap::new(),
            local_id: dht_id_from_peer_id(local_peer),
            limits,
            db: None,
            dead: crate::bounded::BoundedMap::new(limits.max_records.saturating_mul(2), MAX_RECORD_TTL),
            memory_only: std::collections::HashSet::new(),
            recovery_hellos: VecDeque::new(),
        }
    }

    /// A store mirrored in `db`, loaded from it. Rows the store no longer
    /// admits (expired, failing verification, over the limits, or written
    /// under a clock that has since gone back) are deleted.
    pub fn open(
        local_peer: &PeerId,
        limits: StorageLimits,
        db: std::sync::Arc<crate::state::StateDb>,
        certs: &crate::identity::CertStore,
        own: impl Fn(&PeerId) -> Option<Keypair>,
    ) -> Self {
        let mut store = Self::with_limits(local_peer, limits);
        if let Err(e) = db.delete_expired_dht_records() {
            log::warn!("Failed to delete expired DHT records: {}", e);
        }
        let rows = db.load_dht_records().unwrap_or_default();
        store.db = Some(db);
        store.import_records_resigning(rows, certs, own);
        store
    }

    fn mirror_put(&self, e: &StoredRecord) {
        let Some(db) = &self.db else { return };
        if self
            .memory_only
            .contains(&(*e.record.key.as_bytes(), *e.record.signer.as_bytes()))
        {
            return;
        }
        if let Some(row) = PersistedRecord::from_stored(&e.record, e.source) {
            if let Err(err) = db.upsert_dht_record(&row) {
                log::warn!("Failed to persist DHT record: {}", err);
            }
        }
    }

    fn mirror_delete(&self, key: &[u8; 64], signer: &[u8; 32]) {
        let Some(db) = &self.db else { return };
        if let Err(e) = db.delete_dht_record(key, signer) {
            log::warn!("Failed to delete DHT record: {}", e);
        }
    }

    /// Keep a record that is about to be published only in memory: it never
    /// reaches the database (a throwaway identity's).
    pub fn mark_memory_only(&mut self, key: &[u8; 64], signer: &[u8; 32]) {
        self.memory_only.insert((*key, *signer));
    }

    /// Forget this node's own record at (key, signer): it stops being
    /// republished and is gone from the database. Copies already in the
    /// network run out their TTL. Returns whether one was held.
    pub fn forget_local(&mut self, key: &[u8; 64], signer: &[u8; 32]) -> bool {
        self.memory_only.remove(&(*key, *signer));
        let mut found = false;
        if let Some(entries) = self.records.get_mut(key) {
            entries.retain(|e| {
                let mine = e.source == RecordSource::Local && e.record.signer.as_bytes() == signer;
                found |= mine;
                !mine
            });
            if entries.is_empty() {
                self.records.remove(key);
            }
        }
        if found {
            self.mirror_delete(key, signer);
        }
        found
    }

    /// This node's own records signed by `signer`, as (key, signer).
    pub fn local_records_by(&self, signer: &PeerId) -> Vec<([u8; 64], [u8; 32])> {
        self.records
            .values()
            .flatten()
            .filter(|e| e.source == RecordSource::Local && e.record.signer == *signer)
            .map(|e| (*e.record.key.as_bytes(), *e.record.signer.as_bytes()))
            .collect()
    }

    /// Store a record this node minted itself. See [`put_record`](Self::put_record).
    pub fn put(&mut self, record: VerifiedRecord) -> bool {
        self.put_record(record, RecordSource::Local).stored
    }

    /// [`put_record`](Self::put_record), reporting only whether the record is
    /// now stored.
    pub fn put_from(&mut self, record: VerifiedRecord, source: RecordSource) -> bool {
        self.put_record(record, source).stored
    }

    /// Store a record, attributing it to `source` for fair-share eviction.
    /// One version per signer at a key; a higher sequence replaces it.
    /// `SignedContent` and `Content` accept a repeat of the version held
    /// without extending it. Unsigned content is self-certifying (the ingest
    /// gate checks its key), so it has one valid version per key. Our own
    /// records ([`RecordSource::Local`]) are never evicted for others'.
    pub fn put_record(&mut self, record: VerifiedRecord, source: RecordSource) -> PutOutcome {
        let record = record.into_inner();
        self.expire();
        let refused = PutOutcome {
            stored: false,
            news: false,
        };
        if record.value.len() > self.limits.max_value_bytes {
            return refused;
        }
        if record.is_expired() || self.died_here(&record) {
            return refused;
        }

        let key = *record.key.as_bytes();
        let (signer, record_type) = (record.signer, record.record_type);
        // Reserve the space that eviction cannot recover. Refuse a new local
        // publication before mutating anything if pinned records exhaust a cap.
        let candidate = StoredRecord::new(record, source);
        let record = &candidate.record;
        let cost = candidate.cost;
        if cost > self.limits.max_bytes_per_key || cost > self.limits.max_total_bytes {
            return refused;
        }
        let owned = source == RecordSource::Local
            || self.records.get(&key).is_some_and(|v| {
                v.iter()
                    .any(|e| e.record.signer == signer && e.source == RecordSource::Local)
            });
        let replacing = |e: &&StoredRecord| {
            e.record.key == record.key
                && (e.record.signer == signer
                    || (source == RecordSource::Local
                        && record_type == RecordType::TnsLabel
                        && e.source == RecordSource::Local
                        && e.record.record_type == RecordType::TnsLabel))
        };
        let pinned: Vec<&StoredRecord> = self
            .records
            .values()
            .flatten()
            .filter(|e| !replacing(e) && e.source == RecordSource::Local)
            .collect();
        if owned
            && (pinned.len() + 1 > self.limits.max_records
                || pinned.iter().map(|e| e.cost).sum::<usize>() + cost
                    > self.limits.max_total_bytes)
        {
            return refused;
        }
        // Replaced certificates sit at a key per certificate, so the per-key
        // limits don't bound one identity; cap them per signer instead. Room
        // above what this release publishes (`MAX_REPLACED_CERTS`), so a
        // later release can keep more history and today's nodes store it.
        if record_type == RecordType::CertArchive
            && self
                .records
                .iter()
                .filter(|(k, _)| **k != key)
                .flat_map(|(_, v)| v)
                .filter(|e| e.record.record_type == RecordType::CertArchive && e.record.signer == signer)
                .count()
                >= STORE_MAX_ARCHIVED_CERTS
        {
            return refused;
        }
        let key_pinned: Vec<&StoredRecord> = self
            .records
            .get(&key)
            .into_iter()
            .flatten()
            .filter(|e| {
                !replacing(e)
                    && (e.source == RecordSource::Local || is_owner_bound(e.record.record_type))
            })
            .collect();
        if (owned || is_owner_bound(record_type))
            && (key_pinned.len() + 1 > self.limits.max_records_per_key
                || key_pinned.iter().map(|e| e.cost).sum::<usize>() + cost
                    > self.limits.max_bytes_per_key)
        {
            return refused;
        }
        let entries = self.records.entry(key).or_default();
        let was_local = entries
            .iter()
            .any(|e| e.record.signer == signer && e.source == RecordSource::Local);
        let held = entries
            .iter()
            .find(|e| e.record.signer == signer)
            .map(|e| record_version(&e.record));
        let version = record_version(record);
        // `SignedContent` and `Content` also accept a repeat of the version
        // held (it keeps the deadline held).
        let allow_equal = matches!(
            record_type,
            RecordType::SignedContent | RecordType::Content | RecordType::TnsLabel
        );
        if !upsert_by_signer(entries, candidate, allow_equal) {
            self.records.retain(|_, v| !v.is_empty());
            return refused;
        }
        let mut replaced_local = Vec::new();
        if source == RecordSource::Local && record_type == RecordType::TnsLabel {
            entries.retain(|e| {
                let remove = e.source == RecordSource::Local
                    && e.record.record_type == RecordType::TnsLabel
                    && e.record.signer != signer;
                if remove {
                    replaced_local.push(e.record.clone());
                }
                !remove
            });
        }
        let mut evicted = replaced_local;
        self.enforce_key_limits(&key, &mut evicted);
        self.enforce_global_limits(&mut evicted);
        for r in &evicted {
            self.mirror_delete(r.key.as_bytes(), r.signer.as_bytes());
        }
        let Some(e) = self.records.get(&key).and_then(|entries| {
            entries.iter().find(|e| {
                e.record.signer == signer
                    && record_version(&e.record) == version
                    && e.record.record_type == record_type
            })
        }) else {
            return refused;
        };
        let news = held.map_or(true, |previous| version > previous);
        if news || (!was_local && e.source == RecordSource::Local) {
            self.mirror_put(e);
        }
        if record_type == RecordType::Hello && dht_id_from_peer_id(&signer) != self.local_id {
            if let Some(hello) = hello_from_record(&signer, &e.record) {
                self.remember_recovery_hello(hello, e.record.sequence);
            }
        }
        PutOutcome { stored: true, news }
    }

    fn remember_recovery_hello(&mut self, hello: crate::wire::HelloRecord, sequence: u64) {
        let peer = hello.peer_id;
        if let Some(index) = self
            .recovery_hellos
            .iter()
            .position(|entry| entry.peer == peer)
        {
            if sequence <= self.recovery_hellos[index].sequence {
                return;
            }
            self.recovery_hellos.remove(index);
        }

        let mut addresses = Vec::new();
        for address in hello
            .global_addresses
            .iter()
            .filter_map(|addr| addr.to_connect_string())
        {
            if address.len() <= RECOVERY_ADDRESS_MAX_BYTES && !addresses.contains(&address) {
                addresses.push(address);
                if addresses.len() == RECOVERY_ADDRESSES_PER_PEER {
                    break;
                }
            }
        }

        // Keep an empty entry for a peer that withdrew its addresses so an
        // older HELLO cannot restore them while the entry is still cached.
        if self.recovery_hellos.len() == RECOVERY_PEERS {
            self.recovery_hellos.pop_back();
        }
        self.recovery_hellos.push_front(RecoveryHello {
            peer,
            sequence,
            addresses,
        });
    }

    pub(crate) fn recovery_addresses(&self) -> impl Iterator<Item = (PeerId, &str)> + '_ {
        self.recovery_hellos.iter().flat_map(|entry| {
            entry
                .addresses
                .iter()
                .map(|address| (entry.peer, address.as_str()))
        })
    }

    /// A relay-only node keeps only its own records: drop everyone else's.
    pub fn drop_replicas(&mut self) {
        self.recovery_hellos.clear();
        let mut gone = Vec::new();
        for entries in self.records.values_mut() {
            entries.retain(|e| {
                if e.source == RecordSource::Local {
                    return true;
                }
                gone.push((*e.record.key.as_bytes(), *e.record.signer.as_bytes()));
                false
            });
        }
        self.records.retain(|_, v| !v.is_empty());
        for (key, signer) in &gone {
            self.mirror_delete(key, signer);
        }
    }

    /// `peer`'s hello, from its newest hello record here: signed by `peer`
    /// (the store only holds verified records), and naming `peer` itself.
    pub fn hello_of(&self, peer: &PeerId) -> Option<crate::wire::HelloRecord> {
        let key = identity_address_key(peer);
        self.get(&key)
            .into_iter()
            .filter(|r| r.record_type == RecordType::Hello && r.signer == *peer)
            .max_by_key(|r| r.sequence)
            .and_then(|r| hello_from_record(peer, r))
    }

    /// Every hello held here, each checked as [`hello_of`](Self::hello_of)
    /// checks it.
    pub fn hellos(&self) -> Vec<crate::wire::HelloRecord> {
        let signers: std::collections::HashSet<PeerId> = self
            .records
            .values()
            .flatten()
            .filter(|e| e.record.record_type == RecordType::Hello)
            .map(|e| e.record.signer)
            .collect();
        signers.iter().filter_map(|p| self.hello_of(p)).collect()
    }

    /// Retrieve all non-expired records at a key.
    pub fn get(&self, key: &DhtId) -> Vec<&DhtRecord> {
        match self.records.get(key.as_bytes()) {
            Some(entries) => entries
                .iter()
                .map(|e| &e.record)
                .filter(|r| !r.is_expired())
                .collect(),
            None => Vec::new(),
        }
    }

    /// Verified snapshots from the store's private, already verified entries.
    pub(crate) fn verified_at(&self, key: &DhtId) -> Vec<VerifiedRecord> {
        self.get(key)
            .into_iter()
            .map(|r| VerifiedRecord(r.clone()))
            .collect()
    }

    /// Remove expired records, remembering each as dead here. Unsigned
    /// content is not remembered: it has no sequence an owner could raise,
    /// so remembering it would refuse its republish, and a replay can only
    /// bring back the one immutable blob its key admits.
    pub fn expire(&mut self) {
        let now = Instant::now();
        let mut gone = Vec::new();
        for entries in self.records.values_mut() {
            entries.retain(|e| {
                if e.record.is_expired() {
                    gone.push(e.record.clone());
                    false
                } else {
                    true
                }
            });
        }
        self.records.retain(|_, v| !v.is_empty());
        for r in &gone {
            self.mirror_delete(r.key.as_bytes(), r.signer.as_bytes());
            if r.record_type == RecordType::Content {
                continue;
            }
            // The lifetime restarts with each death: a later sequence that
            // died is remembered for its type's cap after it died, the
            // longest any copy could claim to live. Full even then: a
            // replay of this one may be stored again.
            let k = (*r.key.as_bytes(), *r.signer.as_bytes());
            let version = record_version(r);
            let seq = self
                .dead
                .get(&k)
                .filter(|(_, forget)| *forget > now)
                .map_or(version, |(s, _)| (*s).max(version));
            let entry = (seq, now + max_ttl(r.record_type));
            if self.dead.upsert(k, entry).is_err() {
                // Full: make room from entries already past their own
                // type's cap (the map only ages them out at the longest).
                self.dead.retain(|_, (_, forget)| *forget > now);
                let _ = self.dead.upsert(k, entry);
            }
        }
        self.dead.expire(now);
    }

    /// The record (or an older sequence of it) expired here.
    fn died_here(&self, record: &DhtRecord) -> bool {
        self.dead
            .get(&(*record.key.as_bytes(), *record.signer.as_bytes()))
            .is_some_and(|(version, forget)| *forget > Instant::now() && record_version(record) <= *version)
    }

    /// Our DHT ID.
    pub fn local_id(&self) -> &DhtId {
        &self.local_id
    }

    pub fn limits(&self) -> StorageLimits {
        self.limits
    }

    /// Number of distinct keys with non-expired records.
    pub fn key_count(&self) -> usize {
        self.records
            .iter()
            .filter(|(_, v)| v.iter().any(|e| !e.record.is_expired()))
            .count()
    }

    /// Total number of non-expired records across all keys.
    pub fn record_count(&self) -> usize {
        self.records
            .values()
            .flat_map(|v| v.iter())
            .filter(|e| !e.record.is_expired())
            .count()
    }

    /// Our own non-expired records ([`RecordSource::Local`]).
    pub fn own_records(&self) -> Vec<&DhtRecord> {
        self.records
            .values()
            .flatten()
            .filter(|e| e.source == RecordSource::Local && !e.record.is_expired())
            .map(|e| &e.record)
            .collect()
    }

    /// Load persisted records, re-verifying each on the way back in (DB
    /// corruption or tampering): signed fields round-trip faithfully, so a
    /// record that passed when first accepted passes again. Rows no longer
    /// stored are deleted from the mirror.
    ///
    /// Re-signs this node's own signed content whose signer's certificate
    /// was replaced since it was stored (an identity recertified at
    /// startup): `own` gives the keypair of each of this node's identities.
    /// The record keeps its key, value, sequence and remaining lifetime;
    /// only the signature changes.
    pub fn import_records_resigning(
        &mut self,
        records: Vec<PersistedRecord>,
        certs: &crate::identity::CertStore,
        own: impl Fn(&PeerId) -> Option<Keypair>,
    ) {
        // Descriptors first: they carry the certificates the other records'
        // rooted signers need.
        let (mut records, rest): (Vec<_>, Vec<_>) =
            records.into_iter().partition(|r| RecordType::from_u8(r.record_type) == RecordType::ZoneKey);
        records.extend(rest);
        for row in records {
            let (key, signer) = (row.key, row.signer);
            // Each record comes back with who handed it to us: a replica a
            // peer delivered stays a peer's after a restart, and is never
            // republished as ours.
            let stored = match row.into_stored() {
                None => false,
                Some((live, source)) => match VerifiedRecord::check_incoming(live.clone(), certs) {
                    Ok(verified) => self.put_record(verified, source).stored,
                    Err(Rejected::NeedCert(_))
                        if source == RecordSource::Local
                            && live.record_type == RecordType::SignedContent
                            && live.ext.is_empty() =>
                    {
                        match own(&live.signer).filter(|kp| kp.peer_id() == live.signer) {
                            Some(kp) => {
                                let ttl = live.expires.saturating_duration_since(Instant::now());
                                let fresh = sign_record(&kp, live.key, live.record_type, live.sequence, live.value, ttl);
                                match VerifiedRecord::verify_incoming(fresh, certs) {
                                    Ok(verified) => {
                                        let stored = self.put_record(verified, source).stored;
                                        if stored {
                                            log::info!("re-signed own record under its identity's new certificate");
                                        }
                                        stored
                                    }
                                    Err(reason) => {
                                        log::warn!("dropping persisted DHT record on load: re-signing failed: {}", reason);
                                        false
                                    }
                                }
                            }
                            None => {
                                log::warn!("dropping persisted DHT record on load: signer's certificate unknown");
                                false
                            }
                        }
                    }
                    Err(reason) => {
                        log::warn!(
                            "dropping persisted {:?} record on load ({}): {}",
                            live.record_type,
                            if source == RecordSource::Local { "own" } else { "replica" },
                            reason.reason()
                        );
                        false
                    }
                },
            };
            if !stored {
                self.mirror_delete(&key, &signer);
            }
        }
    }

    fn total_record_count(&self) -> usize {
        self.records.values().map(Vec::len).sum()
    }

    fn total_bytes(&self) -> usize {
        self.records
            .values()
            .flat_map(|entries| entries.iter())
            .map(|e| e.cost)
            .sum()
    }

    /// Bring one key back within its record/byte budget. Owner-bound records
    /// (a key descriptor, or a hello at its signer's own key — the only places those
    /// types can be stored) are never evicted to make room for other records at
    /// the same key: they are the reason the key exists, and foreign records
    /// piling onto it must not be able to push them out.
    fn enforce_key_limits(&mut self, key: &[u8; 64], evicted: &mut Vec<DhtRecord>) {
        let max_records_per_key = self.limits.max_records_per_key;
        let max_bytes_per_key = self.limits.max_bytes_per_key;

        if let Some(entries) = self.records.get_mut(key) {
            let mut byte_total: usize = entries.iter().map(|e| e.cost).sum();
            while entries.len() > max_records_per_key || byte_total > max_bytes_per_key {
                // Other record types cannot buy a TNS candidate's slot by
                // choosing its key. Within a candidate bucket, retain one
                // expiring incumbent while rotating the remaining history.
                let has_labels = entries
                    .iter()
                    .any(|e| e.record.record_type == RecordType::TnsLabel);
                let generic = entries.iter().any(|e| {
                    !is_owner_bound(e.record.record_type)
                        && e.record.record_type != RecordType::TnsLabel
                        && e.source != RecordSource::Local
                });
                let incumbent = if !generic && has_labels && self.limits.max_records_per_key > 1 {
                    entries
                        .iter()
                        .enumerate()
                        .filter(|(_, e)| e.record.record_type == RecordType::TnsLabel)
                        .min_by_key(|(_, e)| e.record.stored_at)
                        .map(|(i, _)| i)
                } else {
                    None
                };
                let victim = fair_share_victim(entries.iter().enumerate().filter(|(i, e)| {
                    !is_owner_bound(e.record.record_type)
                        && (!has_labels || !generic || e.record.record_type != RecordType::TnsLabel)
                        && incumbent != Some(*i)
                }));
                let Some(idx) = victim else {
                    break;
                };
                byte_total -= entries[idx].cost;
                evicted.push(entries.remove(idx).record);
            }
        }

        self.records.retain(|_, v| !v.is_empty());
    }

    fn enforce_global_limits(&mut self, evicted: &mut Vec<DhtRecord>) {
        let mut record_count = self.total_record_count();
        let mut byte_count = self.total_bytes();

        while record_count > self.limits.max_records || byte_count > self.limits.max_total_bytes {
            let victim = fair_share_victim(self.records.iter().flat_map(|(key, entries)| {
                entries.iter().enumerate().map(move |(idx, e)| ((*key, idx), e))
            }));
            let Some((key, idx)) = victim else {
                break;
            };
            if let Some(entries) = self.records.get_mut(&key) {
                byte_count -= entries[idx].cost;
                evicted.push(entries.remove(idx).record);
                record_count -= 1;
                if entries.is_empty() {
                    self.records.remove(&key);
                }
            }
        }
    }
}

/// `peer`'s hello from a verified record: a hello at `peer`'s own key,
/// signed by `peer`, naming `peer`.
pub fn hello_from_record(peer: &PeerId, r: &DhtRecord) -> Option<crate::wire::HelloRecord> {
    let key = identity_address_key(peer);
    if r.record_type != RecordType::Hello || r.signer != *peer || r.key != key {
        return None;
    }
    crate::wire::HelloRecord::from_bytes(&r.value)
        .ok()
        .filter(|h| h.peer_id == *peer)
}

/// Record types that only the key's owner can write (enforced at ingest by
/// [`verify_incoming_record`]).
fn is_owner_bound(record_type: RecordType) -> bool {
    matches!(record_type, RecordType::Hello | RecordType::ZoneKey | RecordType::CertArchive)
}

/// Pick the record to evict: the oldest record from whichever source holds the
/// most of the candidates. Under normal load this approximates oldest-first;
/// under a flood from one link it evicts that link's records before anyone
/// else's. Our own records are never candidates: they are what we publish,
/// and nothing would put them back.
fn fair_share_victim<'a, I: Copy>(
    candidates: impl Iterator<Item = (I, &'a StoredRecord)> + Clone,
) -> Option<I> {
    let candidates = candidates.filter(|(_, e)| e.source != RecordSource::Local);
    let mut counts: HashMap<RecordSource, usize> = HashMap::new();
    for (_, e) in candidates.clone() {
        *counts.entry(e.source).or_default() += 1;
    }
    let heaviest = counts.into_iter().max_by_key(|(_, n)| *n)?.0;
    candidates
        .filter(|(_, e)| e.source == heaviest)
        .min_by_key(|(_, e)| e.record.stored_at)
        .map(|(id, _)| id)
}

/// Upsert a record by signer: if a record with the same signer exists, replace it
/// if the new sequence is higher (or equal when `allow_equal` is true); otherwise append.
/// Returns whether the record was stored.
fn upsert_by_signer(
    entries: &mut Vec<StoredRecord>,
    mut incoming: StoredRecord,
    allow_equal: bool,
) -> bool {
    let record = &incoming.record;
    let source = incoming.source;
    if let Some(existing) = entries
        .iter_mut()
        .find(|e| e.record.signer == record.signer)
    {
        // A strictly higher sequence is a genuinely newer record (sequence is
        // signed, so only the owner can produce one) — take it wholesale.
        let version = record_version(record);
        let existing_version = record_version(&existing.record);
        if version > existing_version {
            if existing.source == RecordSource::Local {
                incoming.source = RecordSource::Local;
            }
            *existing = incoming;
            return true;
        }
        // An equal sequence is the same signed record again (a republish, or
        // a replay by anyone who saw it). `ttl` is not signed, so the copy
        // gains nothing: the record keeps its absolute deadline, which only a
        // higher sequence (signed, so only the owner's) can renew.
        if (allow_equal || source == RecordSource::Local)
            && version == existing_version
            && record.record_type == existing.record.record_type
            && record.value == existing.record.value
            && record.signer_algo == existing.record.signer_algo
            && record.signer_pubkey == existing.record.signer_pubkey
        {
            if source == RecordSource::Local {
                existing.source = RecordSource::Local;
            }
            return true;
        }
        // The same signed content under a different signature: its owner
        // re-signed it under a new certificate (an algorithm migration keeps
        // the sequence). The incoming copy verified against the certificates
        // known now, so take its signature; the deadline stays the one held.
        // A replay of the old copy can only swap back to another valid
        // signature by the same owner over the same bytes.
        if (allow_equal || source == RecordSource::Local)
            && version == existing_version
            && record.record_type == existing.record.record_type
            && record.value == existing.record.value
            && record.ext == existing.record.ext
        {
            let expires = existing.record.expires;
            let stored_at = existing.record.stored_at;
            if existing.source == RecordSource::Local {
                incoming.source = RecordSource::Local;
            }
            *existing = incoming;
            existing.record.expires = expires;
            existing.record.stored_at = stored_at;
            return true;
        }
        false
    } else {
        entries.push(incoming);
        true
    }
}

/// A remote watch on a DHT key, identified by query_token for anonymous
/// notification routing. The storing node never learns the watcher's identity.
#[derive(Debug, Clone)]
pub struct DhtWatch {
    /// Opaque token used to route notifications back hop-by-hop.
    pub query_token: [u8; 32],
    /// Direct neighbor that forwarded this watch (for sending notifications).
    pub via_peer: PeerId,
    /// Where we passed the watch on: notifications relayed back must come
    /// from it. `None` if the walk ended here.
    pub next: Option<PeerId>,
    pub expires_at: Instant,
    /// Newest sequence notified per signer, so a re-PUT of a record the
    /// watcher already has (a republish) notifies nothing.
    pub notified: HashMap<[u8; 32], u64>,
}

/// Signers whose last notified sequence a watch remembers. Past this the
/// oldest-looking entry is forgotten (it may then be notified once more).
const MAX_NOTIFIED_SIGNERS: usize = 64;

/// Cap on a watch's lifetime, regardless of the (wire-supplied) request.
/// Watchers relaunch their walks every minute asking for two minutes, so an
/// honest registration never needs this; it bounds how long an abandoned or
/// forged one can squat memory (a u32::MAX request would otherwise pin an
/// entry for ~136 years).
pub const MAX_WATCH_EXPIRATION_SECS: u32 = 3600;

/// Per-via_peer cap on distinct watches. A single neighbor proxies many local
/// app watches (one query_token per watched key), but 256 distinct keys from one
/// link is already generous; beyond it we assume abuse and refuse new entries.
const MAX_WATCHES_PER_PEER: usize = 256;

/// Per-via_peer cap on watches of one key: a neighbour needs a handful (its
/// own apps share one), not one per token. Each watch gets its own copy of
/// every notification, so without this one PUT fans out 256 times.
const MAX_WATCHES_PER_PEER_KEY: usize = 4;

/// Global cap across all peers, bounding total watch memory independent of how
/// many peers participate (worst case ~8192 * (96B entry + 64B key) ≈ low MB).
const MAX_WATCHES_TOTAL: usize = 8192;

/// Table of remote watches on DHT keys, indexed by query_token.
pub struct DhtWatchTable {
    watches: HashMap<[u8; 64], Vec<DhtWatch>>,
    /// Running count of watches per via_peer, kept in sync with `watches` so the
    /// per-peer cap is O(1) to check instead of scanning every key on insert.
    per_peer_count: HashMap<PeerId, usize>,
    /// Running total of all watch entries (sum of `per_peer_count`), for the
    /// global cap without an O(total) scan.
    total_count: usize,
}

impl DhtWatchTable {
    pub fn new() -> Self {
        Self {
            watches: HashMap::new(),
            per_peer_count: HashMap::new(),
            total_count: 0,
        }
    }

    /// Total number of active remote watch subscriptions.
    pub fn watch_count(&self) -> usize {
        self.watches.values().map(|v| v.len()).sum()
    }

    /// Set or cancel a watch. expiration_secs=0 cancels by query_token.
    /// Returns false if a *new* watch was refused for exceeding a cap; refreshing
    /// an existing (key, query_token) and cancelling always succeed (return true).
    pub fn set_watch(
        &mut self,
        key: [u8; 64],
        query_token: [u8; 32],
        via_peer: PeerId,
        expiration_secs: u32,
    ) -> bool {
        // A watch belongs to the neighbour that registered it: only that
        // neighbour can cancel or refresh it, so a node that saw a token
        // can't cancel someone's watch or point its notifications elsewhere.
        let ours = |w: &DhtWatch| w.query_token == query_token && w.via_peer == via_peer;
        if expiration_secs == 0 {
            // Collect the via_peers of the entries being dropped first, then
            // decrement the per-peer/total counters — avoids holding a mutable
            // borrow on `self.watches` while touching `self.per_peer_count`.
            if let Some(entries) = self.watches.get_mut(&key) {
                let dropped: Vec<PeerId> = entries
                    .iter()
                    .filter(|w| ours(w))
                    .map(|w| w.via_peer)
                    .collect();
                entries.retain(|w| !ours(w));
                let empty = entries.is_empty();
                for peer in &dropped {
                    self.decr_peer(peer);
                }
                self.total_count = self.total_count.saturating_sub(dropped.len());
                if empty {
                    self.watches.remove(&key);
                }
            }
            return true;
        }

        // Clamp the wire-supplied lifetime so a forged-large value can't pin an
        // entry effectively forever. 0 is handled above (cancel), so we never
        // clamp a cancel up into a live watch.
        let expiration_secs = expiration_secs.min(MAX_WATCH_EXPIRATION_SECS);
        let expires_at = Instant::now() + Duration::from_secs(expiration_secs as u64);
        // An expired registration neither blocks its token nor comes back.
        self.prune(&key);
        if let Some(entries) = self.watches.get_mut(&key) {
            // Refresh (must always succeed, so a legit periodic refresh isn't
            // broken once a peer is at its cap).
            if let Some(existing) = entries.iter_mut().find(|w| ours(w)) {
                existing.expires_at = expires_at;
                return true;
            }
            // The token is someone else's.
            if entries.iter().any(|w| w.query_token == query_token) {
                return false;
            }
        }

        if self
            .watches
            .get(&key)
            .is_some_and(|e| e.iter().filter(|w| w.via_peer == via_peer).count() >= MAX_WATCHES_PER_PEER_KEY)
        {
            return false;
        }

        // New entry: enforce the per-peer and global caps, counting only
        // live watches.
        let full = |t: &Self| {
            t.per_peer_count.get(&via_peer).copied().unwrap_or(0) >= MAX_WATCHES_PER_PEER
                || t.total_count >= MAX_WATCHES_TOTAL
        };
        if full(self) {
            self.expire();
            if full(self) {
                return false;
            }
        }
        let entries = self.watches.entry(key).or_default();
        entries.push(DhtWatch {
            query_token,
            via_peer,
            next: None,
            expires_at,
            notified: HashMap::new(),
        });
        *self.per_peer_count.entry(via_peer).or_insert(0) += 1;
        self.total_count += 1;
        true
    }

    /// Drop `key`'s expired registrations.
    fn prune(&mut self, key: &[u8; 64]) {
        let now = Instant::now();
        let Some(entries) = self.watches.get_mut(key) else { return };
        let mut dropped = Vec::new();
        entries.retain(|w| {
            let live = w.expires_at > now;
            if !live {
                dropped.push(w.via_peer);
            }
            live
        });
        if entries.is_empty() {
            self.watches.remove(key);
        }
        self.total_count = self.total_count.saturating_sub(dropped.len());
        for peer in &dropped {
            self.decr_peer(peer);
        }
    }

    /// Decrement the per-peer counter for `peer`, removing the map entry at zero.
    /// Saturating so a fixture that inserts straight into `watches` (bypassing the
    /// counters) can't drive a count below zero.
    fn decr_peer(&mut self, peer: &PeerId) {
        if let Some(c) = self.per_peer_count.get_mut(peer) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                self.per_peer_count.remove(peer);
            }
        }
    }

    /// Whether a live watch with this token is registered for `key`.
    pub fn has_token(&self, key: &[u8; 64], query_token: &[u8; 32]) -> bool {
        self.via_for_token(key, query_token).is_some()
    }

    /// The previous hop a watch walk with this token arrived from.
    pub fn via_for_token(&self, key: &[u8; 64], query_token: &[u8; 32]) -> Option<PeerId> {
        let now = Instant::now();
        self.watches.get(key)?.iter().find_map(|w| {
            (w.query_token == *query_token && w.expires_at > now).then_some(w.via_peer)
        })
    }

    /// Where to relay a notification under `query_token` that `from` sent:
    /// the watch's previous hop, if `from` is where the watch went next.
    pub fn relay_for(&self, key: &[u8; 64], query_token: &[u8; 32], from: &PeerId) -> Option<PeerId> {
        let now = Instant::now();
        self.watches.get(key)?.iter().find_map(|w| {
            (w.query_token == *query_token && w.expires_at > now && w.next == Some(*from))
                .then_some(w.via_peer)
        })
    }

    /// Record where a watch walk went next.
    pub fn set_next(&mut self, key: &[u8; 64], query_token: &[u8; 32], next: PeerId) {
        if let Some(w) = self
            .watches
            .get_mut(key)
            .and_then(|e| e.iter_mut().find(|w| w.query_token == *query_token))
        {
            w.next = Some(next);
        }
    }

    /// Get all non-expired watchers for a key: returns (query_token, via_peer).
    #[cfg(test)]
    pub fn get_watchers(&self, key: &[u8; 64]) -> Vec<([u8; 32], PeerId)> {
        let now = Instant::now();
        match self.watches.get(key) {
            Some(entries) => entries
                .iter()
                .filter(|w| w.expires_at > now)
                .map(|w| (w.query_token, w.via_peer))
                .collect(),
            None => Vec::new(),
        }
    }

    /// Watchers of `key` that have not accepted this version yet.  This is a
    /// read-only admission check: delivery is committed separately, after the
    /// notification has entered the outgoing queue.
    pub fn watchers_needing_news(
        &self,
        key: &[u8; 64],
        signer: &[u8; 32],
        sequence: u64,
    ) -> Vec<([u8; 32], PeerId)> {
        let now = Instant::now();
        let Some(entries) = self.watches.get(key) else {
            return Vec::new();
        };
        entries
            .iter()
            .filter(|w| {
                w.expires_at > now
                    && !w.notified.get(signer).is_some_and(|s| *s >= sequence)
            })
            .map(|w| (w.query_token, w.via_peer))
            .collect()
    }

    /// Commit successful queue admission of a notification.  Matching the
    /// peer as well as the token prevents a stale send completion from
    /// advancing a replacement registration that reused the token.
    pub fn mark_notified(
        &mut self,
        key: &[u8; 64],
        query_token: &[u8; 32],
        via_peer: &PeerId,
        signer: &[u8; 32],
        sequence: u64,
    ) {
        let now = Instant::now();
        let Some(w) = self.watches.get_mut(key).and_then(|entries| {
            entries.iter_mut().find(|w| {
                w.query_token == *query_token
                    && w.via_peer == *via_peer
                    && w.expires_at > now
            })
        }) else {
            return;
        };
        if w.notified.get(signer).is_some_and(|s| *s >= sequence) {
            return;
        }
        if !w.notified.contains_key(signer) && w.notified.len() >= MAX_NOTIFIED_SIGNERS {
            if let Some(k) = w.notified.iter().min_by_key(|(_, s)| **s).map(|(k, _)| *k) {
                w.notified.remove(&k);
            }
        }
        w.notified.insert(*signer, sequence);
    }

    /// Someone is watching `key`.
    pub fn is_watched(&self, key: &[u8; 64]) -> bool {
        let now = Instant::now();
        self.watches
            .get(key)
            .is_some_and(|entries| entries.iter().any(|w| w.expires_at > now))
    }

    /// Remove expired watches.
    pub fn expire(&mut self) {
        let now = Instant::now();
        let per_peer = &mut self.per_peer_count;
        let mut removed = 0usize;
        for entries in self.watches.values_mut() {
            entries.retain(|w| {
                let keep = w.expires_at > now;
                if !keep {
                    if let Some(c) = per_peer.get_mut(&w.via_peer) {
                        *c = c.saturating_sub(1);
                    }
                    removed += 1;
                }
                keep
            });
        }
        per_peer.retain(|_, c| *c != 0);
        // saturating: fixtures may insert into `watches` without bumping the count.
        self.total_count = self.total_count.saturating_sub(removed);
        self.watches.retain(|_, v| !v.is_empty());
    }

    /// Remove all watches routed through a specific peer (link went down).
    pub fn remove_peer(&mut self, peer: &PeerId) {
        for entries in self.watches.values_mut() {
            let before = entries.len();
            entries.retain(|w| w.via_peer != *peer);
            self.total_count = self.total_count.saturating_sub(before - entries.len());
        }
        self.per_peer_count.remove(peer);
        self.watches.retain(|_, v| !v.is_empty());
    }
}

// ── K-Bucket Routing Table ──

/// Simple 256-byte (2048-bit) bloom filter with 4 hash functions.
#[derive(Debug, Clone)]
pub struct BloomFilter {
    pub bits: [u8; 256],
}

impl BloomFilter {
    pub fn new() -> Self {
        Self { bits: [0u8; 256] }
    }

    pub fn from_bytes(bytes: [u8; 256]) -> Self {
        Self { bits: bytes }
    }

    fn peer_hash(salt: u32, peer: &PeerId) -> [u8; 64] {
        h64("tarnet dht bloom v2", &[&salt.to_be_bytes(), peer.as_bytes()])
    }

    /// Insert a PeerId into the bloom filter under `salt`.
    pub fn insert(&mut self, salt: u32, peer: &PeerId) {
        let hash = Self::peer_hash(salt, peer);
        for i in 0..4 {
            let idx = u16::from_be_bytes([hash[i * 2], hash[i * 2 + 1]]) as usize % 2048;
            self.bits[idx / 8] |= 1 << (idx % 8);
        }
    }

    /// Check if a PeerId might be in the bloom filter under `salt`.
    pub fn contains(&self, salt: u32, peer: &PeerId) -> bool {
        let hash = Self::peer_hash(salt, peer);
        for i in 0..4 {
            let idx = u16::from_be_bytes([hash[i * 2], hash[i * 2 + 1]]) as usize % 2048;
            if self.bits[idx / 8] & (1 << (idx % 8)) == 0 {
                return false;
            }
        }
        true
    }

    pub fn to_bytes(&self) -> [u8; 256] {
        self.bits
    }
}

impl Default for BloomFilter {
    fn default() -> Self {
        Self::new()
    }
}

/// Content-hash keys (CHK), as in Freenet. A content **handle** is
/// `enc_key(32) || chk(32)`: the key that decrypts the blob, and the hash of
/// the blob itself. The DHT key is derived from `chk` alone, so a storing
/// node, which sees only the opaque blob, can check that the blob belongs at
/// its key ([`content_key_of_blob`]) and refuses anything else: exactly one
/// blob is valid per key, and junk can't compete with it. Convergent per
/// (hash, cipher): the same plaintext under the same pair always gives the
/// same handle, blob and key, so honest copies from every publisher are
/// identical.
///
/// ```text
/// blob    = hash(u16) || cipher(u16) || cipher.aead(enc_key, 0, hash || cipher, plaintext)
/// enc_key = hash("tarnet content v4 key", hash || cipher || plaintext)
/// chk     = H("tarnet content chk v3", blob)
/// ```
///
/// `chk` is under `H` and `enc_key` under the blob's hash, so with the
/// BLAKE3 entry, substituting content under a handle needs second preimages
/// of two unrelated hashes together (`docs/spec/agility.md`, "Content").
///
/// Returns the DHT key, the blob to store, and the handle a reader needs.
pub fn content_address_put(value: &[u8]) -> (DhtId, Vec<u8>, ContentHandle) {
    content_address_put_with(crate::suite::policy().preferred(), value)
}

/// [`content_address_put`] under a given pair.
pub fn content_address_put_with(suite: crate::suite::Choice, value: &[u8]) -> (DhtId, Vec<u8>, ContentHandle) {
    use crate::suite::{CipherOps as _, HashOps as _};
    // The key only ever seals this one plaintext, so the zero nonce is safe,
    // and makes the blob a pure function of the content.
    // The pair is in the key, so the same plaintext never seals under one
    // key with two ciphers.
    let pair = suite.to_bytes();
    let enc_key = suite.hash.kdf("tarnet content v4 key", &[&pair, value]);
    let ciphertext = suite.cipher.seal(&enc_key, &crate::suite::ZERO_NONCE, &pair, value);
    let mut blob = Vec::with_capacity(4 + ciphertext.len());
    blob.extend_from_slice(&pair);
    blob.extend_from_slice(&ciphertext);

    let chk = content_chk(&blob);
    let mut handle = [0u8; 64];
    handle[..32].copy_from_slice(&*enc_key);
    handle[32..].copy_from_slice(&chk);
    let handle = ContentHandle(handle);
    (content_key(&handle), blob, handle)
}

fn content_chk(blob: &[u8]) -> [u8; 32] {
    tarnet_api::bundle::h("tarnet content chk v3", &[blob])
}

/// The DHT key of the content a handle names.
pub fn content_key(handle: &ContentHandle) -> DhtId {
    content_key_of_chk(&handle.0[32..])
}

/// The only DHT key `blob` may be stored at as content.
pub fn content_key_of_blob(blob: &[u8]) -> DhtId {
    content_key_of_chk(&content_chk(blob))
}

fn content_key_of_chk(chk: &[u8]) -> DhtId {
    DhtId(h64("tarnet content key v3", &[chk]))
}

/// Content-addressed GET: check the blob against the handle, refuse a pair
/// our policy refuses, decrypt, and check the handle's key against the
/// plaintext.
pub fn content_address_get(handle: &ContentHandle, blob: &[u8]) -> Result<Vec<u8>> {
    use crate::suite::{CipherOps as _, HashOps as _};
    use subtle::ConstantTimeEq;
    let handle = handle.as_bytes();
    if content_chk(blob)[..] != handle[32..] {
        return Err(crate::types::Error::Crypto("content blob does not match its handle".into()));
    }
    let Some(((hash, cipher), sealed)) = crate::suite::Choice::decode_raw(blob) else {
        return Err(crate::types::Error::Wire("content blob too short".into()));
    };
    let suite = crate::suite::policy().accept(hash, cipher).ok_or_else(|| {
        crate::types::Error::Crypto(format!(
            "content sealed under hash {hash:#06x}, cipher {cipher:#06x}, which we refuse; it must be published again"
        ))
    })?;
    let mut enc_key = zeroize::Zeroizing::new([0u8; 32]);
    enc_key.copy_from_slice(&handle[..32]);
    let plaintext = suite
        .cipher
        .open(&enc_key, &crate::suite::ZERO_NONCE, &blob[..4], sealed)
        .ok_or_else(|| crate::types::Error::Crypto("content AEAD decryption failed".into()))?;
    let derived = suite.hash.kdf("tarnet content v4 key", &[&blob[..4], &plaintext]);
    if !bool::from(derived.ct_eq(&*enc_key)) {
        return Err(crate::types::Error::Crypto("content handle does not match its plaintext".into()));
    }
    Ok(plaintext)
}

/// Identity-addressed key: the peer's DHT id.
pub fn identity_address_key(peer_id: &PeerId) -> DhtId {
    dht_id_from_peer_id(peer_id)
}

/// Self-addressed public-key bootstrap location. Its descriptor carries no
/// label directory or private record values. The complete signing public key
/// must hash to the SID and its identity signature must verify.
pub fn zone_key(sid: &ServiceId) -> DhtId {
    DhtId(h64("tarnet tns zone-key v3", &[sid.as_bytes()]))
}

/// Where identity `sid` keeps certificate `cert_id` after replacing it.
/// Only `sid` can write there (checked at ingest), so nobody can squat it.
pub fn cert_archive_key(sid: &ServiceId, cert_id: &[u8; 32]) -> DhtId {
    DhtId(h64("tarnet replaced cert v1", &[sid.as_bytes(), cert_id]))
}

/// The certificate id a CertArchive value names: a pointer's, or the
/// inline certificate's own.
pub fn cert_archive_id(value: &[u8]) -> Option<[u8; 32]> {
    match CertPointer::parse(value) {
        Some(Ok(p)) => Some(p.cert_id),
        Some(Err(_)) => None,
        None => tarnet_api::cert::Cert::parse(value).ok().map(|c| c.id()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Keypair;
    use crate::state::StorageLimits;
    use rand::RngCore;

    /// Store a hand-built record in tests without going through the signature
    /// gate. These fixtures carry dummy signatures by design; `locally_trusted`
    /// is the sanctioned bypass for records the test itself constructs.
    /// Store a record as one a neighbour delivered (ours are never evicted).
    fn put(store: &mut DhtStore, record: DhtRecord) {
        store.put_from(VerifiedRecord::locally_trusted(record), RecordSource::Peer(PeerId([0xEE; 32])));
    }

    #[test]
    fn unknown_critical_record_ext_is_refused_where_it_is_used() {
        let kp = Keypair::generate();
        let mut rec = signed_record(&kp, DhtId([1; 64]), RecordType::Hello, 1, b"v".to_vec());
        rec.ext.set(0x8123, vec![]);
        let certs = crate::identity::CertStore::new();
        assert_eq!(
            VerifiedRecord::verify_incoming(rec, &certs).err(),
            Some("record carries an unknown critical extension")
        );
    }

    #[test]
    fn cert_pointer_carries_its_sequence() {
        let p = CertPointer {
            cert_id: [4; 32],
            cert_seq: 77,
            len: 100_000,
            chunks: vec![DhtId([1; 64]), DhtId([2; 64])],
        };
        let back = CertPointer::parse(&p.to_bytes()).unwrap().unwrap();
        assert_eq!(back, p);
        assert_eq!(tarnet_api::cert::sequence_of(&p.to_bytes()), None);
    }

    /// Mint a genuinely-signed record, exactly as the publish path builds one:
    /// `signer`, `signer_algo`, and `signer_pubkey` are derived from `kp`, and the
    /// signature actually covers the canonical signable — so it passes the gate.
    fn signed_record(
        kp: &Keypair,
        key: DhtId,
        record_type: RecordType,
        sequence: u64,
        value: Vec<u8>,
    ) -> DhtRecord {
        signed_record_expiring(kp, key, record_type, sequence, value, expires_in(Duration::from_secs(600)))
    }

    fn signed_record_expiring(
        kp: &Keypair,
        key: DhtId,
        record_type: RecordType,
        sequence: u64,
        value: Vec<u8>,
        expires: Instant,
    ) -> DhtRecord {
        let mut record = sign_record(kp, key, record_type, sequence, value, Duration::ZERO);
        record.expires = expires;
        record
    }

    // ── Trust gate: VerifiedRecord::verify_incoming ──

    #[test]
    fn verify_incoming_accepts_genuine_signed_record() {
        let kp = Keypair::generate();
        let rec = signed_record(&kp, DhtId([0x01; 64]), RecordType::SignedContent, 1, b"payload".to_vec());
        assert!(VerifiedRecord::verify_incoming(rec, &crate::identity::CertStore::new()).is_ok());
    }

    #[test]
    fn verify_incoming_rejects_empty_pubkey() {
        // The exact field the original DhtGet responder stripped: an otherwise
        // valid record with no signer pubkey must be rejected, never stored.
        let kp = Keypair::generate();
        let mut rec = signed_record(&kp, DhtId([0x02; 64]), RecordType::SignedContent, 1, b"x".to_vec());
        rec.signer_pubkey = Vec::new();
        assert_eq!(
            VerifiedRecord::verify_incoming(rec, &crate::identity::CertStore::new()).err(),
            Some("missing signer pubkey")
        );
    }

    #[test]
    fn verify_incoming_rejects_pubkey_not_bound_to_signer() {
        // The DhtWatchNotify forgery hole: a valid pubkey + signature pair, but
        // the record claims a *different* signer PeerId than the pubkey hashes to.
        let attacker = Keypair::generate();
        let victim = Keypair::generate();
        let mut rec = signed_record(&attacker, DhtId([0x03; 64]), RecordType::SignedContent, 1, b"x".to_vec());
        rec.signer = victim.peer_id();
        assert_eq!(
            VerifiedRecord::verify_incoming(rec, &crate::identity::CertStore::new()).err(),
            Some("not signed by its signer")
        );
    }

    #[test]
    fn zone_root_accepts_owner_at_self_address() {
        // A zone root signed by the zone key and stored at zone_key(its sid)
        // passes the gate — the legitimate publish path.
        let zone = Keypair::generate_throwaway();
        let key = zone_key(&zone.identity.service_id());
        let rec = signed_record(&zone, key, RecordType::ZoneKey, 1, crate::tns::publication::KEY_MARKER.to_vec());
        assert!(VerifiedRecord::verify_incoming(rec, &crate::identity::CertStore::new()).is_ok());
    }

    #[test]
    fn zone_root_rejects_foreign_signer_flood() {
        // The anti-flood invariant: an attacker who knows the victim's zone sid
        // computes zone_key(sid) and tries to plant junk there, signed by
        // their OWN key. The gate rejects it — the location is writable only by
        // the holder of the zone key, so there is no foreign-signer record to
        // accumulate and no per-key eviction race (Finding 1, closed).
        let victim = Keypair::generate_throwaway();
        let attacker = Keypair::generate_throwaway();
        let victim_root = zone_key(&victim.identity.service_id());
        // Attacker signs a record for the victim's zone-root location.
        let rec = signed_record(&attacker, victim_root, RecordType::ZoneKey, 99, crate::tns::publication::KEY_MARKER.to_vec());
        assert_eq!(
            VerifiedRecord::verify_incoming(rec, &crate::identity::CertStore::new()).err(),
            Some("self-addressed record not stored at its own key")
        );
    }

    #[test]
    fn hello_rejected_at_foreign_identity_key() {
        let victim = Keypair::generate();
        let attacker = Keypair::generate();
        let victim_key = identity_address_key(&victim.peer_id());
        let rec = signed_record(&attacker, victim_key, RecordType::Hello, 1, b"junk".to_vec());
        assert_eq!(
            VerifiedRecord::verify_incoming(rec, &crate::identity::CertStore::new()).err(),
            Some("hello not stored at its signer's identity key")
        );
        // The owner's own hello at its own key passes.
        let own = signed_record(&victim, victim_key, RecordType::Hello, 1, b"hi".to_vec());
        assert!(VerifiedRecord::verify_incoming(own, &crate::identity::CertStore::new()).is_ok());
    }

    // ── Store: eviction and slot policy ──

    fn small_limits() -> StorageLimits {
        StorageLimits {
            max_records: 6,
            max_total_bytes: 1 << 20,
            max_records_per_key: 4,
            max_bytes_per_key: 1 << 20,
            max_value_bytes: 1024,
        }
    }

    #[test]
    fn owner_bound_record_survives_flood_at_its_key() {
        let owner = Keypair::generate_throwaway();
        let key = zone_key(&owner.identity.service_id());
        let mut store = DhtStore::with_limits(&PeerId([1; 32]), small_limits());
        let root = signed_record(&owner, key, RecordType::ZoneKey, 1, crate::tns::publication::KEY_MARKER.to_vec());
        store.put_from(VerifiedRecord::verify_incoming(root, &crate::identity::CertStore::new()).unwrap(), RecordSource::Peer(PeerId([2; 32])));

        // A flood of foreign SignedContent at the same key, each newer than the root.
        for _ in 0..10 {
            let junk = signed_record(&Keypair::generate_throwaway(), key, RecordType::SignedContent, 1, b"junk".to_vec());
            store.put_from(VerifiedRecord::verify_incoming(junk, &crate::identity::CertStore::new()).unwrap(), RecordSource::Peer(PeerId([3; 32])));
        }
        let at_key = store.get(&key);
        assert_eq!(at_key.len(), 4);
        assert!(at_key.iter().any(|r| r.record_type == RecordType::ZoneKey));
    }

    #[test]
    fn global_eviction_targets_the_flooding_source() {
        let mut store = DhtStore::with_limits(&PeerId([1; 32]), small_limits());
        let honest = RecordSource::Peer(PeerId([2; 32]));
        let flooder = RecordSource::Peer(PeerId([3; 32]));
        let rec = |i: u8| DhtRecord {
            ext: Default::default(),
            key: DhtId([i; 64]),
            record_type: RecordType::Unknown(9),
            sequence: 1,
            signer: PeerId([i; 32]),
            signer_algo: 1,
            signer_pubkey: vec![],
            value: vec![i; 8],
            expires: expires_in(Duration::from_secs(600)),
            stored_at: Instant::now(),
            signature: vec![0u8; 64],
        };
        // Honest records arrive first, so oldest-first eviction would drop them.
        for i in 0..2 {
            store.put_from(VerifiedRecord::locally_trusted(rec(i)), honest);
        }
        for i in 10..30 {
            store.put_from(VerifiedRecord::locally_trusted(rec(i)), flooder);
        }
        assert_eq!(store.record_count(), 6);
        for i in 0..2 {
            assert_eq!(store.get(&DhtId([i; 64])).len(), 1, "honest record {} evicted", i);
        }
    }

    #[test]
    fn byte_limits_count_the_whole_record() {
        // Everything a record holds counts, signer key included (a hybrid
        // post-quantum key is most of a small record).
        let kp = Keypair::generate();
        let rec = signed_record(&kp, DhtId([0x61; 64]), RecordType::SignedContent, 1, b"v".to_vec());
        let pk = rec.signer_pubkey.len();
        let stored = StoredRecord::new(rec.clone(), RecordSource::Local);
        assert!(stored.cost >= pk + rec.signature.len() + rec.value.len() + 64);

        let limits = StorageLimits {
            max_total_bytes: stored.cost * 3,
            ..StorageLimits::default()
        };
        let mut store = DhtStore::with_limits(&PeerId([0; 32]), limits);
        for i in 0..10u8 {
            let r = signed_record(&kp, DhtId([i; 64]), RecordType::SignedContent, 1, b"v".to_vec());
            store.put_from(VerifiedRecord::verify_incoming(r, &crate::identity::CertStore::new()).unwrap(), RecordSource::Peer(PeerId([7; 32])));
        }
        // Falcon signatures vary in length: two or three fit.
        assert!((2..=3).contains(&store.record_count()), "{} records", store.record_count());
        assert!(store.total_bytes() <= limits.max_total_bytes);
    }

    #[test]
    fn content_is_accepted_only_at_its_own_key() {
        // Self-certifying content: a storing node checks the blob against
        // the key, so junk can't sit at someone's content key and compete.
        let (genuine, handle) = VerifiedRecord::new_content(b"the real thing", Duration::from_secs(600));
        let key = genuine.record().key;
        assert_eq!(key, content_key(&handle));
        assert!(VerifiedRecord::verify_incoming(genuine.record().clone(), &crate::identity::CertStore::new()).is_ok());
        let mut junk = genuine.record().clone();
        junk.value = vec![7; 48];
        assert!(VerifiedRecord::verify_incoming(junk, &crate::identity::CertStore::new()).is_err());

        let mut store = DhtStore::new(&PeerId([1; 32]));
        assert!(store.put(genuine.clone()));
        assert!(store.put(genuine.clone()), "repeat of the one valid blob refused");
        assert_eq!(store.get(&key).len(), 1);
    }

    #[test]
    fn content_blob_is_deterministic() {
        let (k1, b1, h1) = content_address_put(b"same bytes");
        let (k2, b2, h2) = content_address_put(b"same bytes");
        assert_eq!((k1, &b1, h1), (k2, &b2, h2));
        assert_eq!(content_address_get(&h1, &b1).unwrap(), b"same bytes");
    }

    #[test]
    fn wire_ttl_is_clamped_per_type() {
        // The TTL is unsigned: whatever a sender claims, a hello lives at most
        // MAX_HELLO_TTL here, and minting clamps too.
        let kp = Keypair::generate();
        let key = identity_address_key(&kp.peer_id());
        let rec = signed_record(&kp, key, RecordType::Hello, 1, b"h".to_vec());
        let mut put = rec.to_put_msg();
        put.ttl = u32::MAX;
        let got = VerifiedRecord::from_put_msg(&put, &crate::identity::CertStore::new()).unwrap();
        assert!(got.record().remaining_ttl() <= MAX_HELLO_TTL);
        assert_eq!(clamp_ttl_secs(RecordType::ZoneKey, u32::MAX), crate::tns::publication::MAX_TTL);
        assert_eq!(clamp_ttl_secs(RecordType::TnsLabel, 3600), 3600);
        assert_eq!(clamp_ttl_secs(RecordType::SignedContent, u32::MAX), MAX_RECORD_TTL.as_secs() as u32);
        let minted = VerifiedRecord::new_hello(&kp, b"h", 2, Duration::from_secs(u32::MAX as u64));
        assert!(minted.record().remaining_ttl() <= MAX_HELLO_TTL);
    }

    #[test]
    fn zone_root_rejects_owner_at_wrong_key() {
        // Even the real zone key cannot place a zone root anywhere but its own
        // self-address — prevents a root from masquerading at another zone's slot.
        let zone = Keypair::generate_throwaway();
        let wrong = zone_key(&Keypair::generate_throwaway().identity.service_id());
        let rec = signed_record(&zone, wrong, RecordType::ZoneKey, 1, crate::tns::publication::KEY_MARKER.to_vec());
        assert_eq!(
            VerifiedRecord::verify_incoming(rec, &crate::identity::CertStore::new()).err(),
            Some("self-addressed record not stored at its own key")
        );
    }

    #[test]
    fn verify_incoming_rejects_tampered_value() {
        let kp = Keypair::generate();
        let mut rec = signed_record(&kp, DhtId([0x04; 64]), RecordType::SignedContent, 1, b"original".to_vec());
        rec.value = b"tampered".to_vec(); // signature no longer covers the value
        assert_eq!(
            VerifiedRecord::verify_incoming(rec, &crate::identity::CertStore::new()).err(),
            Some("not signed by its signer")
        );
    }

    #[test]
    fn verify_incoming_rejects_tampered_sequence() {
        let kp = Keypair::generate();
        let mut rec = signed_record(&kp, DhtId([0x05; 64]), RecordType::SignedContent, 1, b"v".to_vec());
        rec.sequence = 999; // signable includes the sequence, so the sig breaks
        assert_eq!(
            VerifiedRecord::verify_incoming(rec, &crate::identity::CertStore::new()).err(),
            Some("not signed by its signer")
        );
    }

    #[test]
    fn verify_incoming_rejects_unknown_algo() {
        let kp = Keypair::generate();
        let mut rec = signed_record(&kp, DhtId([0x06; 64]), RecordType::SignedContent, 1, b"v".to_vec());
        rec.signer_algo = 0xFF;
        assert_eq!(
            VerifiedRecord::verify_incoming(rec, &crate::identity::CertStore::new()).err(),
            Some("not signed by its signer")
        );
    }

    #[test]
    fn unsigned_content_needs_no_signature_but_its_own_key() {
        let (rec, _) = VerifiedRecord::new_content(b"blob", Duration::from_secs(60));
        let rec = rec.into_inner();
        assert!(rec.signature.is_empty() && rec.signer_pubkey.is_empty());
        assert!(VerifiedRecord::verify_incoming(rec.clone(), &crate::identity::CertStore::new()).is_ok());
        let mut elsewhere = rec;
        elsewhere.key = DhtId([0x07; 64]);
        assert!(VerifiedRecord::verify_incoming(elsewhere, &crate::identity::CertStore::new()).is_err());
    }

    // ── DB reload re-verification: import_records_resigning ──

    /// The store's records as persisted rows.
    pub(super) fn export_records(store: &DhtStore) -> Vec<PersistedRecord> {
        store
            .records
            .values()
            .flatten()
            .filter_map(|e| PersistedRecord::from_stored(&e.record, e.source))
            .collect()
    }

    #[test]
    fn import_records_keeps_valid_persisted_record() {
        let kp = Keypair::generate();
        let key = DhtId([0x08; 64]);
        let mut store = DhtStore::new(&kp.peer_id());
        put(&mut store, signed_record(&kp, key, RecordType::SignedContent, 1, b"persist".to_vec()));

        let exported = export_records(&store);
        assert_eq!(exported.len(), 1);

        let mut reloaded = DhtStore::new(&kp.peer_id());
        reloaded.import_records_resigning(exported, &crate::identity::CertStore::new(), |_| None);
        assert_eq!(reloaded.get(&key).len(), 1, "valid persisted record survives reload");
    }

    #[test]
    fn import_records_drops_tampered_persisted_record() {
        let kp = Keypair::generate();
        let key = DhtId([0x09; 64]);
        let mut store = DhtStore::new(&kp.peer_id());
        put(&mut store, signed_record(&kp, key, RecordType::SignedContent, 1, b"genuine".to_vec()));

        let mut exported = export_records(&store);
        assert_eq!(exported.len(), 1);
        // Corrupt the on-disk value so its stored signature no longer matches.
        exported[0].value = b"corrupted on disk".to_vec();

        let mut reloaded = DhtStore::new(&kp.peer_id());
        reloaded.import_records_resigning(exported, &crate::identity::CertStore::new(), |_| None);
        assert!(reloaded.get(&key).is_empty(), "tampered persisted record is dropped on load");
    }

    // ── Construction helpers: guard against re-stripping signed fields ──

    #[test]
    fn to_response_record_round_trips_through_verify() {
        // The exact regression that broke vhost: a GET response that dropped
        // signer_pubkey could never re-verify on the receiving node. Rebuild a
        // DhtRecord from the response fields and confirm it clears the gate.
        let kp = Keypair::generate();
        let key = DhtId([0x0A; 64]);
        let original = signed_record(&kp, key, RecordType::SignedContent, 1, b"resp".to_vec());
        let resp = original.to_response_record();
        assert!(!resp.signer_pubkey.is_empty(), "response must carry the signer pubkey");

        let rebuilt = DhtRecord {
            ext: resp.ext.clone(),
            key,
            record_type: resp.record_type,
            sequence: resp.sequence,
            signer: resp.signer,
            signer_algo: resp.signer_algo,
            signer_pubkey: resp.signer_pubkey.clone(),
            value: resp.value.clone(),
            expires: expires_in(clamp_ttl(resp.record_type, resp.ttl)),
            stored_at: Instant::now(),
            signature: resp.signature.clone(),
        };
        assert!(VerifiedRecord::verify_incoming(rebuilt, &crate::identity::CertStore::new()).is_ok());
    }

    #[test]
    fn to_put_msg_carries_pubkey_and_matching_signable() {
        let kp = Keypair::generate();
        let key = DhtId([0x0B; 64]);
        let rec = signed_record(&kp, key, RecordType::SignedContent, 1, b"put".to_vec());
        let put = rec.to_put_msg();

        assert!(!put.signer_pubkey.is_empty(), "put msg must carry the signer pubkey");
        // Signing side (wire) and verifying side (dht) must agree on the bytes.
        assert_eq!(
            put.signable_bytes(),
            record_signable(&put.key, put.record_type, put.sequence, &put.ext, &put.value)
        );
    }

    #[test]
    fn to_put_msg_carries_the_remaining_ttl() {
        // Relays and republishes carry what is left, so a record ages toward
        // one deadline however often it is passed on.
        let kp = Keypair::generate();
        let rec = signed_record_expiring(
            &kp,
            DhtId([0x0C; 64]),
            RecordType::SignedContent,
            1,
            b"v".to_vec(),
            expires_in(Duration::from_secs(40)),
        );
        let put = rec.to_put_msg();
        assert!((38..=40).contains(&put.ttl), "carried {}s", put.ttl);
    }

    #[test]
    fn dead_records_are_forgotten_after_their_types_cap() {
        // A record is remembered as dead for its own type's TTL cap, not
        // the longest any type has: a full table makes room from entries
        // past that, so short-lived churn (TNS candidates) can't fill it
        // and switch replay protection off for everything else.
        let kp = Keypair::generate();
        let mut limits = StorageLimits::default();
        limits.max_records = 2; // dead table holds 4
        let mut store = DhtStore::with_limits(&PeerId([0u8; 32]), limits);
        let now = Instant::now();
        for i in 0..4u8 {
            let _ = store.dead.upsert(([i; 64], [i; 32]), ((0, 9), now));
        }
        let key = DhtId([0x0E; 64]);
        let short = signed_record_expiring(
            &kp,
            key,
            RecordType::SignedContent,
            3,
            b"v".to_vec(),
            expires_in(Duration::from_millis(20)),
        );
        assert!(store.put(VerifiedRecord::locally_trusted(short)));
        std::thread::sleep(Duration::from_millis(30));
        store.expire();
        // The stale entries made room; this death is remembered.
        let replay = signed_record(&kp, key, RecordType::SignedContent, 3, b"v".to_vec());
        assert!(store.died_here(&replay));
        assert!(!store.put(VerifiedRecord::verify_incoming(replay, &crate::identity::CertStore::new()).unwrap()));
        // An entry past its own deadline no longer refuses anything.
        let stale = DhtRecord { key: DhtId([0; 64]), signer: PeerId([0; 32]), ..signed_record(&kp, key, RecordType::SignedContent, 1, b"x".to_vec()) };
        let _ = store.dead.upsert(([0; 64], [0; 32]), ((0, 9), Instant::now()));
        assert!(!store.died_here(&stale));
    }

    #[test]
    fn a_record_that_expired_here_is_not_stored_again() {
        // A replay (or a slow relay) of a record that died here carries a TTL
        // nobody can check; the store refuses it unless the owner signed a
        // higher sequence.
        let kp = Keypair::generate();
        let key = DhtId([0x0D; 64]);
        let mut store = DhtStore::new(&PeerId([0u8; 32]));
        let short = signed_record_expiring(
            &kp,
            key,
            RecordType::SignedContent,
            3,
            b"v".to_vec(),
            expires_in(Duration::from_millis(20)),
        );
        assert!(store.put(VerifiedRecord::locally_trusted(short)));
        std::thread::sleep(Duration::from_millis(30));
        store.expire();
        assert!(store.get(&key).is_empty());

        let replay = signed_record(&kp, key, RecordType::SignedContent, 3, b"v".to_vec());
        assert!(!store.put(VerifiedRecord::verify_incoming(replay, &crate::identity::CertStore::new()).unwrap()));
        let older = signed_record(&kp, key, RecordType::SignedContent, 2, b"v".to_vec());
        assert!(!store.put(VerifiedRecord::verify_incoming(older, &crate::identity::CertStore::new()).unwrap()));
        let newer = signed_record(&kp, key, RecordType::SignedContent, 4, b"v'".to_vec());
        assert!(store.put(VerifiedRecord::verify_incoming(newer, &crate::identity::CertStore::new()).unwrap()));

        // Unsigned content has no sequence to raise, so it isn't remembered:
        // its owner can publish it again.
        let (content, _) = VerifiedRecord::new_content(b"blob", Duration::from_millis(20));
        assert!(store.put(content));
        std::thread::sleep(Duration::from_millis(30));
        store.expire();
        let (again, _) = VerifiedRecord::new_content(b"blob", Duration::from_secs(600));
        assert!(store.put(again));
    }

    #[test]
    fn content_address_roundtrip() {
        let data = b"hello content-addressed DHT";
        let (key, blob, handle) = content_address_put(data);
        // The key follows from the blob alone (what a storing node checks)
        // and from the handle (what a reader has).
        assert_eq!(key, content_key_of_blob(&blob));
        assert_eq!(key, content_key(&handle));
        assert_eq!(content_address_get(&handle, &blob).unwrap(), data);
    }

    #[test]
    fn content_address_wrong_handle() {
        let (_key, blob, handle) = content_address_put(b"secret data");
        assert!(content_address_get(&ContentHandle([0u8; 64]), &blob).is_err());
        // Right blob hash, wrong decryption key.
        let mut wrong = handle;
        wrong.0[0] ^= 1;
        assert!(content_address_get(&wrong, &blob).is_err());
        // A blob that isn't the one the handle names.
        let (_, other, _) = content_address_put(b"other data");
        assert!(content_address_get(&handle, &other).is_err());
    }

    #[test]
    fn dht_store_expiry() {
        let peer = PeerId([1u8; 32]);
        let mut store = DhtStore::new(&peer);
        let key = DhtId([0u8; 64]);
        put(&mut store, DhtRecord {
            ext: Default::default(),
            key,
            record_type: RecordType::Content,
            sequence: 0,
            signer: PeerId([0u8; 32]),
            value: vec![1, 2, 3],
            expires: expires_in(Duration::from_secs(0)), // already expired
            stored_at: Instant::now() - Duration::from_secs(1),
            signer_algo: 1,
            signer_pubkey: vec![],
            signature: vec![0u8; 64],
        });
        assert!(store.get(&key).is_empty()); // expired
        store.expire();
        assert_eq!(store.records.len(), 0);
    }


    #[test]
    fn recovery_addresses_survive_hello_expiry_and_respect_withdrawal() {
        use crate::types::{AddressScope, ScopedAddress, TransportType};
        use crate::wire::HelloRecord;

        let identity = Keypair::generate();
        let peer = identity.peer_id();
        let key = identity_address_key(&peer);
        let mut store = DhtStore::new(&PeerId([1; 32]));
        let mut hello = HelloRecord {
            peer_id: peer,
            capabilities: 0,
            signaling_secret: [0; 16],
            offer: crate::suite::SuitePolicy::default().offer(),
            ext: tarnet_api::ext::Ext::new(),
            transports: vec![TransportType::Tcp4],
            introducers: Vec::new(),
            global_addresses: vec![ScopedAddress {
                scope: AddressScope::Global,
                transport_type: TransportType::Tcp4,
                address: vec![203, 0, 113, 5, 0x1f, 0x0a],
            }],
        };

        assert!(
            store
                .put_record(
                    VerifiedRecord::new_hello(
                        &identity,
                        &hello.to_bytes(),
                        1,
                        Duration::from_secs(600),
                    ),
                    RecordSource::Peer(peer),
                )
                .stored
        );
        let entry = &mut store.records.get_mut(key.as_bytes()).unwrap()[0];
        entry.record.expires = expires_in(Duration::ZERO);
        store.expire();
        assert!(store.hello_of(&peer).is_none());
        assert_eq!(
            store.recovery_addresses().collect::<Vec<_>>(),
            vec![(peer, "203.0.113.5:7946")]
        );

        hello.global_addresses.clear();
        assert!(
            store
                .put_record(
                    VerifiedRecord::new_hello(
                        &identity,
                        &hello.to_bytes(),
                        2,
                        Duration::from_secs(600),
                    ),
                    RecordSource::Peer(peer),
                )
                .stored
        );
        assert!(store.recovery_addresses().next().is_none());
    }

    #[test]
    fn hello_higher_sequence_replaces() {
        let peer = PeerId([1u8; 32]);
        let mut store = DhtStore::new(&peer);
        let key = DhtId([0xAA; 64]);
        let signer = PeerId([0x11; 32]);

        put(&mut store, DhtRecord {
            ext: Default::default(),
            key,
            record_type: RecordType::Hello,
            sequence: 1,
            signer,
            value: b"old hello".to_vec(),
            expires: expires_in(Duration::from_secs(600)),
            stored_at: Instant::now(),
            signer_algo: 1,
            signer_pubkey: vec![],
            signature: vec![0u8; 64],
        });
        assert_eq!(store.get(&key).len(), 1);
        assert_eq!(store.get(&key)[0].value, b"old hello");

        // Higher sequence replaces
        put(&mut store, DhtRecord {
            ext: Default::default(),
            key,
            record_type: RecordType::Hello,
            sequence: 5,
            signer,
            value: b"new hello".to_vec(),
            expires: expires_in(Duration::from_secs(600)),
            stored_at: Instant::now(),
            signer_algo: 1,
            signer_pubkey: vec![],
            signature: vec![0u8; 64],
        });
        assert_eq!(store.get(&key).len(), 1);
        assert_eq!(store.get(&key)[0].value, b"new hello");
        assert_eq!(store.get(&key)[0].sequence, 5);
    }

    #[test]
    fn hello_lower_sequence_ignored() {
        let peer = PeerId([1u8; 32]);
        let mut store = DhtStore::new(&peer);
        let key = DhtId([0xBB; 64]);
        let signer = PeerId([0x22; 32]);

        put(&mut store, DhtRecord {
            ext: Default::default(),
            key,
            record_type: RecordType::Hello,
            sequence: 10,
            signer,
            value: b"current".to_vec(),
            expires: expires_in(Duration::from_secs(600)),
            stored_at: Instant::now(),
            signer_algo: 1,
            signer_pubkey: vec![],
            signature: vec![0u8; 64],
        });

        // Lower sequence should be ignored
        put(&mut store, DhtRecord {
            ext: Default::default(),
            key,
            record_type: RecordType::Hello,
            sequence: 3,
            signer,
            value: b"stale".to_vec(),
            expires: expires_in(Duration::from_secs(600)),
            stored_at: Instant::now(),
            signer_algo: 1,
            signer_pubkey: vec![],
            signature: vec![0u8; 64],
        });
        assert_eq!(store.get(&key).len(), 1);
        assert_eq!(store.get(&key)[0].value, b"current");
        assert_eq!(store.get(&key)[0].sequence, 10);
    }

    #[test]
    fn signed_content_supplemental() {
        let peer = PeerId([1u8; 32]);
        let mut store = DhtStore::new(&peer);
        let key = DhtId([0xCC; 64]);

        // Two different signers → both stored (supplemental)
        put(&mut store, DhtRecord {
            ext: Default::default(),
            key,
            record_type: RecordType::SignedContent,
            sequence: 0,
            signer: PeerId([0x11; 32]),
            value: b"from signer A".to_vec(),
            expires: expires_in(Duration::from_secs(3600)),
            stored_at: Instant::now(),
            signer_algo: 1,
            signer_pubkey: vec![],
            signature: vec![0u8; 64],
        });
        put(&mut store, DhtRecord {
            ext: Default::default(),
            key,
            record_type: RecordType::SignedContent,
            sequence: 0,
            signer: PeerId([0x22; 32]),
            value: b"from signer B".to_vec(),
            expires: expires_in(Duration::from_secs(3600)),
            stored_at: Instant::now(),
            signer_algo: 1,
            signer_pubkey: vec![],
            signature: vec![0u8; 64],
        });
        assert_eq!(store.get(&key).len(), 2);
    }

    #[test]
    fn signed_content_same_signer_replaced_only_by_higher_sequence() {
        let peer = PeerId([1u8; 32]);
        let mut store = DhtStore::new(&peer);
        let key = DhtId([0xDD; 64]);
        let signer = PeerId([0x33; 32]);

        put(&mut store, DhtRecord {
            ext: Default::default(),
            key,
            record_type: RecordType::SignedContent,
            sequence: 0,
            signer,
            value: b"version 1".to_vec(),
            expires: expires_in(Duration::from_secs(3600)),
            stored_at: Instant::now(),
            signer_algo: 1,
            signer_pubkey: vec![],
            signature: vec![0u8; 64],
        });
        put(&mut store, DhtRecord {
            ext: Default::default(),
            key,
            record_type: RecordType::SignedContent,
            sequence: 0,
            signer,
            value: b"version 2".to_vec(),
            expires: expires_in(Duration::from_secs(3600)),
            stored_at: Instant::now(),
            signer_algo: 1,
            signer_pubkey: vec![],
            signature: vec![0u8; 64],
        });
        // Equal sequence: the copy held is kept.
        assert_eq!(store.get(&key).len(), 1);
        assert_eq!(store.get(&key)[0].value, b"version 1");
        put(&mut store, DhtRecord {
            ext: Default::default(),
            key,
            record_type: RecordType::SignedContent,
            sequence: 1,
            signer,
            value: b"version 3".to_vec(),
            expires: expires_in(Duration::from_secs(3600)),
            stored_at: Instant::now(),
            signer_algo: 1,
            signer_pubkey: vec![],
            signature: vec![0u8; 64],
        });
        assert_eq!(store.get(&key).len(), 1);
        assert_eq!(store.get(&key)[0].value, b"version 3");
    }

    #[test]
    fn signed_content_lower_sequence_ignored() {
        let peer = PeerId([1u8; 32]);
        let mut store = DhtStore::new(&peer);
        let key = DhtId([0xDD; 64]);
        let signer = PeerId([0x44; 32]);

        put(&mut store, DhtRecord {
            ext: Default::default(),
            key,
            record_type: RecordType::SignedContent,
            sequence: 10,
            signer,
            value: b"current".to_vec(),
            expires: expires_in(Duration::from_secs(3600)),
            stored_at: Instant::now(),
            signer_algo: 1,
            signer_pubkey: vec![],
            signature: vec![0u8; 64],
        });
        // Lower sequence should be ignored
        put(&mut store, DhtRecord {
            ext: Default::default(),
            key,
            record_type: RecordType::SignedContent,
            sequence: 3,
            signer,
            value: b"stale".to_vec(),
            expires: expires_in(Duration::from_secs(3600)),
            stored_at: Instant::now(),
            signer_algo: 1,
            signer_pubkey: vec![],
            signature: vec![0u8; 64],
        });
        assert_eq!(store.get(&key).len(), 1);
        assert_eq!(store.get(&key)[0].value, b"current");
        assert_eq!(store.get(&key)[0].sequence, 10);
    }

    #[test]
    fn signed_content_higher_sequence_replaces() {
        let peer = PeerId([1u8; 32]);
        let mut store = DhtStore::new(&peer);
        let key = DhtId([0xDD; 64]);
        let signer = PeerId([0x55; 32]);

        put(&mut store, DhtRecord {
            ext: Default::default(),
            key,
            record_type: RecordType::SignedContent,
            sequence: 1,
            signer,
            value: b"old".to_vec(),
            expires: expires_in(Duration::from_secs(3600)),
            stored_at: Instant::now(),
            signer_algo: 1,
            signer_pubkey: vec![],
            signature: vec![0u8; 64],
        });
        put(&mut store, DhtRecord {
            ext: Default::default(),
            key,
            record_type: RecordType::SignedContent,
            sequence: 5,
            signer,
            value: b"new".to_vec(),
            expires: expires_in(Duration::from_secs(3600)),
            stored_at: Instant::now(),
            signer_algo: 1,
            signer_pubkey: vec![],
            signature: vec![0u8; 64],
        });
        assert_eq!(store.get(&key).len(), 1);
        assert_eq!(store.get(&key)[0].value, b"new");
        assert_eq!(store.get(&key)[0].sequence, 5);
    }

    #[test]
    fn signed_content_self_authenticating_roundtrip() {
        // Simulate the full flow: content_address_put + multiple signers + content_address_get
        let topic = b"secret-group-key||llama-70b";

        // Two providers encrypt the same topic
        let (key1, blob1, _) = content_address_put(topic);
        let (key2, blob2, _) = content_address_put(topic);

        // Keys must be identical (same content)
        assert_eq!(key1, key2);
        // Blobs are identical too: the nonce is derived from the content, so
        // honest copies dedupe in storage.
        assert_eq!(blob1, blob2);

        let mut store = DhtStore::new(&PeerId([0u8; 32]));
        put(&mut store, DhtRecord {
            ext: Default::default(),
            key: key1,
            record_type: RecordType::SignedContent,
            sequence: 1,
            signer: PeerId([0x11; 32]),
            value: blob1.clone(),
            expires: expires_in(Duration::from_secs(600)),
            stored_at: Instant::now(),
            signer_algo: 1,
            signer_pubkey: vec![],
            signature: vec![0u8; 64],
        });
        put(&mut store, DhtRecord {
            ext: Default::default(),
            key: key1,
            record_type: RecordType::SignedContent,
            sequence: 1,
            signer: PeerId([0x22; 32]),
            value: blob2.clone(),
            expires: expires_in(Duration::from_secs(600)),
            stored_at: Instant::now(),
            signer_algo: 1,
            signer_pubkey: vec![],
            signature: vec![0u8; 64],
        });

        // Both stored (different signers)
        let records = store.get(&key1);
        assert_eq!(records.len(), 2);

        // Both decrypt correctly with the handle
        let (_, _, handle) = content_address_put(topic);
        for record in records {
            let plaintext = content_address_get(&handle, &record.value).unwrap();
            assert_eq!(plaintext, topic);
        }

        // Garbage blob at same key fails
        let garbage = vec![0xDEu8; 100];
        assert!(content_address_get(&handle, &garbage).is_err());
    }

    #[test]
    fn get_empty_key_returns_empty() {
        let peer = PeerId([1u8; 32]);
        let store = DhtStore::new(&peer);
        let key = DhtId([0xFF; 64]);
        assert!(store.get(&key).is_empty());
    }

    #[test]
    fn dht_store_unknown_record_type() {
        let peer = PeerId([1u8; 32]);
        let mut store = DhtStore::new(&peer);
        let key = DhtId([0xAA; 64]);
        let signer = PeerId([0x11; 32]);

        put(&mut store, DhtRecord {
            ext: Default::default(),
            key,
            record_type: RecordType::Unknown(7),
            sequence: 1,
            signer,
            value: b"unknown v1".to_vec(),
            expires: expires_in(Duration::from_secs(600)),
            stored_at: Instant::now(),
            signer_algo: 1,
            signer_pubkey: vec![],
            signature: vec![0u8; 64],
        });
        assert_eq!(store.get(&key).len(), 1);
        assert_eq!(store.get(&key)[0].value, b"unknown v1");

        // Higher sequence replaces
        put(&mut store, DhtRecord {
            ext: Default::default(),
            key,
            record_type: RecordType::Unknown(7),
            sequence: 5,
            signer,
            value: b"unknown v2".to_vec(),
            expires: expires_in(Duration::from_secs(600)),
            stored_at: Instant::now(),
            signer_algo: 1,
            signer_pubkey: vec![],
            signature: vec![0u8; 64],
        });
        assert_eq!(store.get(&key).len(), 1);
        assert_eq!(store.get(&key)[0].value, b"unknown v2");
        assert_eq!(store.get(&key)[0].sequence, 5);
    }

    #[test]
    fn watch_table_add_and_get() {
        let mut table = DhtWatchTable::new();
        let key = [0xAA; 64];
        let token = [0x11; 32];
        let peer = PeerId([1u8; 32]);
        table.set_watch(key, token, peer, 300);
        let watchers = table.get_watchers(&key);
        assert_eq!(watchers.len(), 1);
        assert_eq!(watchers[0], (token, peer));
    }

    #[test]
    fn watch_table_cancel() {
        let mut table = DhtWatchTable::new();
        let key = [0xBB; 64];
        let token = [0x22; 32];
        let peer = PeerId([2u8; 32]);
        table.set_watch(key, token, peer, 300);
        assert_eq!(table.get_watchers(&key).len(), 1);
        table.set_watch(key, token, peer, 0); // cancel
        assert!(table.get_watchers(&key).is_empty());
    }

    #[test]
    fn watchers_are_notified_only_of_news() {
        let mut table = DhtWatchTable::new();
        let key = [0xAB; 64];
        let (a, b) = ([1u8; 32], [2u8; 32]);
        assert!(table.set_watch(key, a, PeerId([3; 32]), 60));
        let (signer, other) = ([7u8; 32], [8u8; 32]);
        assert_eq!(table.watchers_needing_news(&key, &signer, 5).len(), 1);
        // Admission alone does not suppress a retry after a failed send.
        assert_eq!(table.watchers_needing_news(&key, &signer, 5).len(), 1);
        table.mark_notified(&key, &a, &PeerId([3; 32]), &signer, 5);
        // A republish of the same record, or an older one: nothing.
        assert!(table.watchers_needing_news(&key, &signer, 5).is_empty());
        assert!(table.watchers_needing_news(&key, &signer, 4).is_empty());
        // Newer, or another signer: news.
        assert_eq!(table.watchers_needing_news(&key, &signer, 6).len(), 1);
        table.mark_notified(&key, &a, &PeerId([3; 32]), &signer, 6);
        assert_eq!(table.watchers_needing_news(&key, &other, 1).len(), 1);
        // A refreshed watch keeps what it was told; a new watcher hears it.
        assert!(table.set_watch(key, a, PeerId([3; 32]), 60));
        assert!(table.set_watch(key, b, PeerId([4; 32]), 60));
        let news = table.watchers_needing_news(&key, &signer, 6);
        assert_eq!(news, vec![(b, PeerId([4; 32]))]);
    }

    #[test]
    fn watch_table_expiry() {
        let mut table = DhtWatchTable::new();
        let key = [0xCC; 64];
        let peer = PeerId([3u8; 32]);

        // Add a watch that's already expired
        let entries = table.watches.entry(key).or_default();
        entries.push(DhtWatch {
            query_token: [0x33; 32],
            via_peer: peer,
            next: None,
            expires_at: Instant::now() - Duration::from_secs(1),
            notified: HashMap::new(),
        });

        // Should not return expired watcher
        assert!(table.get_watchers(&key).is_empty());

        // Expire should clean up
        table.expire();
        assert!(table.watches.is_empty());
    }

    #[test]
    fn watch_table_remove_peer() {
        let mut table = DhtWatchTable::new();
        let key = [0xDD; 64];
        let peer_a = PeerId([4u8; 32]);
        let peer_b = PeerId([5u8; 32]);
        table.set_watch(key, [0x44; 32], peer_a, 300);
        table.set_watch(key, [0x55; 32], peer_b, 300);
        assert_eq!(table.get_watchers(&key).len(), 2);

        table.remove_peer(&peer_a);
        let watchers = table.get_watchers(&key);
        assert_eq!(watchers.len(), 1);
        assert_eq!(watchers[0], ([0x55; 32], peer_b));
    }

    #[test]
    fn watch_table_duplicate_refresh() {
        let mut table = DhtWatchTable::new();
        let key = [0xEE; 64];
        let token = [0x66; 32];
        let peer = PeerId([6u8; 32]);
        table.set_watch(key, token, peer, 300);
        table.set_watch(key, token, peer, 600); // refresh
        let watchers = table.get_watchers(&key);
        assert_eq!(watchers.len(), 1); // still only one entry
    }

    // ── F3: watch table is bounded against a single-peer flood ──

    #[test]
    fn watch_table_clamps_expiration() {
        // A forged u32::MAX lifetime must be clamped to MAX_WATCH_EXPIRATION_SECS,
        // not honored as ~136 years — otherwise the entry is effectively permanent.
        let mut table = DhtWatchTable::new();
        let key = [0x01; 64];
        let peer = PeerId([1u8; 32]);
        assert!(table.set_watch(key, [0xAB; 32], peer, u32::MAX));
        let expires_at = table.watches[&key][0].expires_at;
        let cap = Instant::now() + Duration::from_secs(MAX_WATCH_EXPIRATION_SECS as u64);
        // Allow a little slack for the clock advancing between the two `now`s.
        assert!(expires_at <= cap + Duration::from_secs(1));
    }

    #[test]
    fn watch_table_zero_still_cancels_after_clamp() {
        // expiration_secs == 0 must keep its cancel semantics, never be clamped up.
        let mut table = DhtWatchTable::new();
        let key = [0x02; 64];
        let token = [0xCD; 32];
        let peer = PeerId([2u8; 32]);
        table.set_watch(key, token, peer, 300);
        assert_eq!(table.watch_count(), 1);
        table.set_watch(key, token, peer, 0);
        assert!(table.get_watchers(&key).is_empty());
        assert_eq!(table.watch_count(), 0);
    }

    #[test]
    fn watch_table_per_peer_cap_refuses_new_but_allows_refresh() {
        let mut table = DhtWatchTable::new();
        let peer = PeerId([3u8; 32]);
        // Fill the per-peer cap with distinct tokens (distinct keys to be safe).
        for i in 0..MAX_WATCHES_PER_PEER {
            let mut token = [0u8; 32];
            token[0] = (i & 0xff) as u8;
            token[1] = (i >> 8) as u8;
            let mut k = [0u8; 64];
            k[0..2].copy_from_slice(&token[0..2]);
            assert!(table.set_watch(k, token, peer, 300));
        }
        assert_eq!(table.watch_count(), MAX_WATCHES_PER_PEER);
        // One more *new* watch from the same peer is refused.
        assert!(!table.set_watch([0xFF; 64], [0xFF; 32], peer, 300));
        assert_eq!(table.watch_count(), MAX_WATCHES_PER_PEER);
        // But refreshing an existing watch still succeeds even at the cap.
        let mut existing_token = [0u8; 32];
        existing_token[0] = 0;
        let mut existing_key = [0u8; 64];
        existing_key[0..2].copy_from_slice(&existing_token[0..2]);
        assert!(table.set_watch(existing_key, existing_token, peer, 600));
        assert_eq!(table.watch_count(), MAX_WATCHES_PER_PEER);
    }

    #[test]
    fn watch_table_global_cap_refuses_new() {
        let mut table = DhtWatchTable::new();
        // Spread across many peers so the per-peer cap never trips first.
        let mut inserted = 0usize;
        'outer: for p in 0..=255u8 {
            let peer = PeerId([p; 32]);
            for i in 0..MAX_WATCHES_PER_PEER {
                if inserted >= MAX_WATCHES_TOTAL {
                    break 'outer;
                }
                let mut token = [0u8; 32];
                token[0] = p;
                token[1] = (i & 0xff) as u8;
                token[2] = (i >> 8) as u8;
                let mut k = [0u8; 64];
                k[0..3].copy_from_slice(&token[0..3]);
                assert!(table.set_watch(k, token, peer, 300));
                inserted += 1;
            }
        }
        assert_eq!(table.watch_count(), MAX_WATCHES_TOTAL);
        // A new watch from a fresh peer is refused at the global cap.
        let fresh = PeerId([0xAA; 32]);
        assert!(!table.set_watch([0xBE; 64], [0xEF; 32], fresh, 300));
        assert_eq!(table.watch_count(), MAX_WATCHES_TOTAL);
    }

    #[test]
    fn watch_table_counts_stay_consistent_through_cancel_and_remove_peer() {
        let mut table = DhtWatchTable::new();
        let peer_a = PeerId([7u8; 32]);
        let peer_b = PeerId([8u8; 32]);
        table.set_watch([0x10; 64], [0x10; 32], peer_a, 300);
        table.set_watch([0x11; 64], [0x11; 32], peer_a, 300);
        table.set_watch([0x12; 64], [0x12; 32], peer_b, 300);
        assert_eq!(table.watch_count(), 3);
        // Cancel frees a slot so a new watch is accepted again (count tracked).
        table.set_watch([0x10; 64], [0x10; 32], peer_a, 0);
        assert_eq!(table.watch_count(), 2);
        // remove_peer drops peer_a's remaining watch and clears its per-peer count.
        table.remove_peer(&peer_a);
        assert_eq!(table.watch_count(), 1);
        table.set_watch([0x13; 64], [0x13; 32], peer_a, 300);
        assert_eq!(table.watch_count(), 2);
    }

    #[test]
    fn only_a_newer_version_is_news() {
        // What watchers hear of is decided by the store, in the same step
        // that stores: a replayed older sequence is neither stored nor news,
        // an equal one (a republish) is held but not news, a newer one is.
        let kp = Keypair::generate();
        let key = DhtId([0x70; 64]);
        let mut store = DhtStore::new(&PeerId([0u8; 32]));
        let put = |store: &mut DhtStore, seq: u64| {
            let r = signed_record(&kp, key, RecordType::SignedContent, seq, format!("v{}", seq).into_bytes());
            store.put_record(VerifiedRecord::verify_incoming(r, &crate::identity::CertStore::new()).unwrap(), RecordSource::Peer(PeerId([7; 32])))
        };
        assert_eq!(put(&mut store, 5), PutOutcome { stored: true, news: true });
        assert_eq!(put(&mut store, 3), PutOutcome { stored: false, news: false });
        assert_eq!(put(&mut store, 5), PutOutcome { stored: true, news: false });
        assert_eq!(put(&mut store, 6), PutOutcome { stored: true, news: true });
    }

    #[test]
    fn equal_seq_copy_changes_nothing() {
        // The same signed record again (republish or replay) leaves the copy
        // held as it is; a higher sequence brings the owner's new deadline.
        let kp = Keypair::generate();
        let key = DhtId([0x72; 64]);
        let mut store = DhtStore::new(&PeerId([0u8; 32]));
        let first = signed_record_expiring(&kp, key, RecordType::SignedContent, 4, b"v4".to_vec(), expires_in(Duration::from_secs(60)));
        store.put(VerifiedRecord::verify_incoming(first.clone(), &crate::identity::CertStore::new()).unwrap());
        let outcome = store.put_record(VerifiedRecord::verify_incoming(first.clone(), &crate::identity::CertStore::new()).unwrap(), RecordSource::Local);
        assert!(outcome.stored);
        assert!(!outcome.news);
        assert_eq!(store.get(&key)[0].expires, first.expires);

        let newer = signed_record_expiring(&kp, key, RecordType::SignedContent, 5, b"v5".to_vec(), expires_in(Duration::from_secs(3600)));
        store.put(VerifiedRecord::verify_incoming(newer.clone(), &crate::identity::CertStore::new()).unwrap());
        assert_eq!(store.get(&key)[0].expires, newer.expires);
    }

    #[test]
    fn unknown_record_types_are_signature_checked() {
        let kp = Keypair::generate();
        let key = DhtId([0x73; 64]);
        let genuine = signed_record(&kp, key, RecordType::Unknown(42), 1, b"future".to_vec());
        assert!(VerifiedRecord::verify_incoming(genuine.clone(), &crate::identity::CertStore::new()).is_ok());

        // Forged sequence: the signature no longer covers it.
        let mut forged = genuine.clone();
        forged.sequence = u64::MAX;
        assert!(VerifiedRecord::verify_incoming(forged, &crate::identity::CertStore::new()).is_err());
        // Spoofed signer: the pubkey doesn't hash to it.
        let mut spoofed = genuine.clone();
        spoofed.signer = PeerId([0x99; 32]);
        assert!(VerifiedRecord::verify_incoming(spoofed, &crate::identity::CertStore::new()).is_err());
        // No signature material at all.
        let mut bare = genuine;
        bare.signer_pubkey.clear();
        bare.signature.clear();
        assert!(VerifiedRecord::verify_incoming(bare, &crate::identity::CertStore::new()).is_err());
    }

    #[test]
    fn a_record_evicted_on_arrival_is_not_stored() {
        // A key holding its owner's hello, one record per key: the hello is
        // never evicted for other records, so a newcomer is evicted at once
        // and must not count as stored (nor be persisted).
        let limits = StorageLimits {
            max_records_per_key: 1,
            ..StorageLimits::default()
        };
        let mut store = DhtStore::with_limits(&PeerId([0u8; 32]), limits);
        let owner = Keypair::generate();
        let key = identity_address_key(&owner.peer_id());
        let hello = signed_record(&owner, key, RecordType::Hello, 1, b"hello".to_vec());
        assert!(store.put(VerifiedRecord::verify_incoming(hello, &crate::identity::CertStore::new()).unwrap()));

        let other = Keypair::generate();
        let rec = signed_record(&other, key, RecordType::SignedContent, 1, b"junk".to_vec());
        let outcome = store.put_record(
            VerifiedRecord::verify_incoming(rec, &crate::identity::CertStore::new()).unwrap(),
            RecordSource::Peer(PeerId([7; 32])),
        );
        assert!(!outcome.stored);
        assert!(!outcome.news);
        assert_eq!(store.get(&key).len(), 1);
    }

    #[test]
    fn dht_store_rejects_oversized_values() {
        let peer = PeerId([9u8; 32]);
        let mut store = DhtStore::with_limits(
            &peer,
            StorageLimits {
                max_records: 8,
                max_total_bytes: 4096,
                max_records_per_key: 4,
                max_bytes_per_key: 1024,
                max_value_bytes: 16,
            },
        );
        let key = DhtId([0xAB; 64]);
        put(&mut store, DhtRecord {
            ext: Default::default(),
            key,
            record_type: RecordType::Content,
            sequence: 0,
            signer: PeerId([0u8; 32]),
            value: vec![0x55; 32],
            expires: expires_in(Duration::from_secs(60)),
            stored_at: Instant::now(),
            signer_algo: 1,
            signer_pubkey: vec![],
            signature: vec![0u8; 64],
        });

        assert!(store.get(&key).is_empty());
    }

    #[test]
    fn dht_store_enforces_global_record_limit() {
        let peer = PeerId([10u8; 32]);
        let mut store = DhtStore::with_limits(
            &peer,
            StorageLimits {
                max_records: 2,
                max_total_bytes: 4096,
                max_records_per_key: 4,
                max_bytes_per_key: 4096,
                max_value_bytes: 128,
            },
        );

        for i in 0..3u8 {
            put(&mut store, DhtRecord {
                ext: Default::default(),
                key: DhtId([i; 64]),
                record_type: RecordType::Unknown(9),
                sequence: i as u64,
                signer: PeerId([i; 32]),
                value: vec![i; 8],
                expires: expires_in(Duration::from_secs(60)),
                stored_at: Instant::now() + Duration::from_millis(i as u64),
                signer_algo: 1,
                signer_pubkey: vec![],
                signature: vec![0u8; 64],
            });
        }

        assert_eq!(store.record_count(), 2);
        assert!(store.get(&DhtId([0; 64])).is_empty());
    }

    // ── Walk routing ──

    fn neighbors(peers: &[(PeerId, bool)]) -> Vec<DhtNeighbor> {
        peers.iter().map(|(p, s)| DhtNeighbor::new(*p, *s)).collect()
    }

    fn greedy() -> WalkHeader {
        WalkHeader {
            flags: 0,
            greedy_budget: GREEDY_BUDGET,
            bloom_salt: 0,
            bloom: [0u8; 256],
            ext: Default::default(),
        }
    }

    /// Peers sorted by distance to `key`, closest first.
    fn by_distance(key: &DhtId, n: usize) -> Vec<PeerId> {
        let mut peers: Vec<PeerId> = (0..n).map(|_| Keypair::generate().peer_id()).collect();
        peers.sort_by_key(|p| dht_id_from_peer_id(p).xor_distance(key));
        peers
    }

    #[test]
    fn walk_count_grows_with_size_and_shrinks_with_degree() {
        assert_eq!(walk_count(1, 0), 2);
        assert_eq!(walk_count(30, 4), 5); // ceil(sqrt(18))
        assert!(walk_count(1000, 8) > walk_count(1000, 32));
        assert_eq!(walk_count(10_000_000, 1), MAX_WALKS);
    }

    #[test]
    fn greedy_forwards_to_strictly_closer_neighbor() {
        let key = DhtId([0x11; 64]);
        let p = by_distance(&key, 3);
        let (closest, local, far) = (p[0], p[1], p[2]);
        let step = walk_step(&local, true, &key, &greedy(), &far, &neighbors(&[(far, true), (closest, true)]), &mut rand::thread_rng());
        match step {
            WalkStep::Forward(to, h) => {
                assert_eq!(to, closest);
                assert_eq!(h.greedy_budget, GREEDY_BUDGET - 1);
                assert_eq!(h.bloom, [0u8; 256], "greedy hops never enter the bloom");
            }
            other => panic!("expected forward, got {other:?}"),
        }
    }

    #[test]
    fn storing_local_minimum_ends_the_walk() {
        let key = DhtId([0x22; 64]);
        let p = by_distance(&key, 3);
        let step = walk_step(&p[0], true, &key, &greedy(), &p[1], &neighbors(&[(p[1], true), (p[2], true)]), &mut rand::thread_rng());
        assert_eq!(step, WalkStep::End);
    }

    #[test]
    fn relay_only_minimum_hands_off_to_same_storer_from_either_side() {
        let key = DhtId([0x33; 64]);
        let p = by_distance(&key, 4);
        // p[0] is a relay-only local minimum; its neighbours p[1] (stores) and
        // p[2] (stores) and p[3] (relay-only).
        let local = p[0];
        let nbrs = neighbors(&[(p[1], true), (p[2], true), (p[3], false)]);
        for from in [p[1], p[2], p[3]] {
            let step = walk_step(&local, false, &key, &greedy(), &from, &nbrs, &mut rand::thread_rng());
            match step {
                WalkStep::Forward(to, h) => {
                    assert_eq!(to, p[1], "always the closest storing neighbour");
                    assert!(h.deliver());
                    let bloom = BloomFilter::from_bytes(h.bloom);
                    assert!(bloom.contains(h.bloom_salt, &local));
                    assert!(!bloom.contains(h.bloom_salt, &from), "only relay-only detour nodes are recorded");
                }
                other => panic!("expected deliver forward, got {other:?}"),
            }
        }
    }

    #[test]
    fn deliver_ends_at_first_storer_and_skips_visited_relays() {
        let key = DhtId([0x44; 64]);
        let p = by_distance(&key, 3);
        let mut h = greedy();
        h.flags = walk_flags::DELIVER;
        // A storing node receiving DELIVER is the end, even if not a minimum.
        assert_eq!(
            walk_step(&p[2], true, &key, &h, &p[0], &neighbors(&[(p[0], false), (p[1], true)]), &mut rand::thread_rng()),
            WalkStep::End
        );
        // A relay-only node on the detour skips relays already in the bloom.
        let mut bloom = BloomFilter::new();
        h.bloom_salt = 7;
        bloom.insert(7, &p[0]);
        h.bloom = bloom.to_bytes();
        let step = walk_step(&p[2], false, &key, &h, &p[0], &neighbors(&[(p[0], false), (p[1], false)]), &mut rand::thread_rng());
        assert!(matches!(step, WalkStep::Forward(to, _) if to == p[1]));
        // Nowhere left to go: dropped.
        bloom.insert(7, &p[1]);
        h.bloom = bloom.to_bytes();
        let step = walk_step(&p[2], false, &key, &h, &p[0], &neighbors(&[(p[0], false), (p[1], false)]), &mut rand::thread_rng());
        assert_eq!(step, WalkStep::Drop);
    }

    #[test]
    fn walking_phase_ends_with_probability_q_and_never_touches_bloom() {
        let key = DhtId([0x55; 64]);
        let p = by_distance(&key, 4);
        let nbrs = neighbors(&[(p[0], true), (p[1], true), (p[3], true)]);
        let mut rng = rand::thread_rng();
        let mut walked = 0;
        let trials = 3000;
        for _ in 0..trials {
            match walk_step(&p[2], true, &key, &WalkHeader::origin(), &p[3], &nbrs, &mut rng) {
                WalkStep::Forward(to, h) if h.walking() => {
                    walked += 1;
                    assert_ne!(to, p[3], "random phase avoids the sender when it can");
                    assert_eq!(h.bloom, [0u8; 256]);
                }
                // Ended the random phase here: greedy from p[2] goes to p[0].
                WalkStep::Forward(to, h) => {
                    assert_eq!(to, p[0]);
                    assert_eq!(h.greedy_budget, GREEDY_BUDGET - 1);
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        let frac = walked as f64 / trials as f64;
        assert!((frac - (1.0 - WALK_END_PROBABILITY)).abs() < 0.05, "continue fraction {frac}");
    }

    #[test]
    fn exhausted_budget_ends_at_storer_and_drops_at_relay() {
        let key = DhtId([0x66; 64]);
        let p = by_distance(&key, 2);
        let mut h = greedy();
        h.greedy_budget = 0;
        let nbrs = neighbors(&[(p[0], true)]);
        assert_eq!(walk_step(&p[1], true, &key, &h, &p[0], &nbrs, &mut rand::thread_rng()), WalkStep::End);
        assert_eq!(walk_step(&p[1], false, &key, &h, &p[0], &nbrs, &mut rand::thread_rng()), WalkStep::Drop);
    }

    #[test]
    fn walks_route_around_no_transit_neighbors() {
        let key = DhtId([0x77; 64]);
        let p = by_distance(&key, 4);
        let mut rng = rand::thread_rng();
        // p[0] is the closest node to the key and asked to be left out.
        let mut nbrs = neighbors(&[(p[1], true), (p[3], true)]);
        nbrs.push(DhtNeighbor::no_transit(p[0]));

        // Greedy passes it over for the closest neighbour that carries walks.
        let step = walk_step(&p[2], true, &key, &greedy(), &p[3], &nbrs, &mut rng);
        assert!(matches!(step, WalkStep::Forward(to, _) if to == p[1]), "{step:?}");
        // The random phase never picks it.
        for _ in 0..500 {
            if let WalkStep::Forward(to, _) = walk_step(&p[2], true, &key, &WalkHeader::origin(), &p[3], &nbrs, &mut rng) {
                assert_ne!(to, p[0]);
            }
        }

        // With it out of the picture p[1] is a local minimum: a storing p[1]
        // keeps the record, a relay-only p[1] detours to p[2] instead.
        let nbrs = vec![DhtNeighbor::no_transit(p[0]), DhtNeighbor::new(p[2], true)];
        assert_eq!(walk_step(&p[1], true, &key, &greedy(), &p[2], &nbrs, &mut rng), WalkStep::End);
        let step = walk_step(&p[1], false, &key, &greedy(), &p[3], &nbrs, &mut rng);
        assert!(matches!(step, WalkStep::Forward(to, ref h) if to == p[2] && h.deliver()), "{step:?}");

        // A walk such a node started is handled like any other: its only
        // neighbour stores it, and a relay-only one has nowhere to send it
        // but back, which it does not.
        let only = vec![DhtNeighbor::no_transit(p[0])];
        assert_eq!(walk_step(&p[1], true, &key, &WalkHeader::origin(), &p[0], &only, &mut rng), WalkStep::End);
        assert_eq!(walk_step(&p[1], false, &key, &greedy(), &p[0], &only, &mut rng), WalkStep::Drop);
    }

    /// Graph-level check of the walk rules: a PUT from one node and up to
    /// three rounds of GET walks from another meet (GET walks answer from any
    /// node holding the record, including the publisher itself).
    struct SimGraph {
        peers: Vec<PeerId>,
        stores: Vec<bool>,
        adj: Vec<Vec<usize>>,
    }

    impl SimGraph {
        fn new(n: usize) -> Self {
            Self {
                peers: (0..n).map(|_| Keypair::generate().peer_id()).collect(),
                stores: vec![true; n],
                adj: vec![Vec::new(); n],
            }
        }

        fn link(&mut self, a: usize, b: usize) {
            if a != b && !self.adj[a].contains(&b) {
                self.adj[a].push(b);
                self.adj[b].push(a);
            }
        }

        fn index(&self, p: &PeerId) -> usize {
            self.peers.iter().position(|q| q == p).unwrap()
        }

        /// Run one walk starting with the hop origin → first. Returns the nodes
        /// visited after the origin and the end node, if any.
        fn walk(&self, key: &DhtId, origin: usize, first: usize, rng: &mut impl Rng) -> (Vec<usize>, Option<usize>) {
            let mut header = WalkHeader::origin();
            let (mut from, mut at) = (origin, first);
            let mut visited = vec![at];
            for _ in 0..256 {
                let nbrs: Vec<DhtNeighbor> = self.adj[at]
                    .iter()
                    .map(|&i| DhtNeighbor::new(self.peers[i], self.stores[i]))
                    .collect();
                match walk_step(&self.peers[at], self.stores[at], key, &header, &self.peers[from], &nbrs, rng) {
                    WalkStep::End => return (visited, Some(at)),
                    WalkStep::Drop => return (visited, None),
                    WalkStep::Forward(next, h) => {
                        header = h;
                        from = at;
                        at = self.index(&next);
                        visited.push(at);
                    }
                }
            }
            panic!("walk did not terminate");
        }

        fn launch(&self, key: &DhtId, origin: usize, count: usize, rng: &mut impl Rng) -> Vec<(Vec<usize>, Option<usize>)> {
            use rand::seq::SliceRandom;
            let mut first = self.adj[origin].clone();
            first.shuffle(rng);
            (0..count).map(|i| self.walk(key, origin, first[i % first.len()], rng)).collect()
        }

        fn rho(&self, origin: usize) -> usize {
            walk_count(self.peers.len(), self.adj[origin].len())
        }

        /// Success rate of PUT-then-GET over `trials` random (key, publisher, reader).
        fn success_rate(&self, trials: usize, rng: &mut impl Rng) -> f64 {
            let n = self.peers.len();
            let mut ok = 0;
            for _ in 0..trials {
                let mut kb = [0u8; 64];
                rng.fill_bytes(&mut kb);
                let key = DhtId(kb);
                let publisher = rng.gen_range(0..n);
                let reader = loop {
                    let r = rng.gen_range(0..n);
                    if r != publisher {
                        break r;
                    }
                };
                let mut holders = vec![publisher];
                for (_, end) in self.launch(&key, publisher, self.rho(publisher), rng) {
                    holders.extend(end);
                }
                let found = (0..3).any(|_| {
                    self.launch(&key, reader, self.rho(reader), rng)
                        .iter()
                        .any(|(visited, _)| visited.iter().any(|v| holders.contains(v)))
                });
                if found {
                    ok += 1;
                }
            }
            ok as f64 / trials as f64
        }
    }

    #[test]
    fn walks_meet_on_random_graph_with_relay_only_nodes() {
        let mut rng = rand::thread_rng();
        let n = 200;
        let mut g = SimGraph::new(n);
        // Connected backbone plus random chords: average degree ≈ 4.
        for i in 1..n {
            let j = rng.gen_range(0..i);
            g.link(i, j);
        }
        for _ in 0..n {
            let (a, b) = (rng.gen_range(0..n), rng.gen_range(0..n));
            g.link(a, b);
        }
        for i in 0..n {
            g.stores[i] = rng.gen_bool(0.8);
        }
        let rate = g.success_rate(300, &mut rng);
        eprintln!("random graph rendezvous rate: {rate}");
        assert!(rate >= 0.9, "PUT/GET rendezvous rate {rate}");
    }

    #[test]
    fn walks_meet_across_relay_only_chains() {
        // Research-cluster shape: 8 storing machines, mostly joined through
        // chains of two relay-only boxes, a couple of direct links.
        let mut rng = rand::thread_rng();
        let machines = 8;
        let mut g = SimGraph::new(machines + 2 * 10);
        let mut next = machines;
        let chains = [(0, 1), (1, 2), (2, 3), (3, 4), (4, 5), (5, 6), (6, 7), (7, 0), (0, 4), (2, 6)];
        for (a, b) in chains {
            let (r1, r2) = (next, next + 1);
            next += 2;
            g.stores[r1] = false;
            g.stores[r2] = false;
            g.link(a, r1);
            g.link(r1, r2);
            g.link(r2, b);
        }
        g.link(1, 5);
        g.link(3, 7);
        // Only machines publish and read.
        let mut ok = 0;
        let trials = 300;
        for _ in 0..trials {
            let mut kb = [0u8; 64];
            rng.fill_bytes(&mut kb);
            let key = DhtId(kb);
            let publisher = rng.gen_range(0..machines);
            let reader = (publisher + rng.gen_range(1..machines)) % machines;
            let mut holders = vec![publisher];
            for (_, end) in g.launch(&key, publisher, g.rho(publisher), &mut rng) {
                if let Some(e) = end {
                    assert!(g.stores[e], "walks only end at storing nodes");
                    holders.push(e);
                }
            }
            if (0..3).any(|_| {
                g.launch(&key, reader, g.rho(reader), &mut rng)
                    .iter()
                    .any(|(visited, _)| visited.iter().any(|v| holders.contains(v)))
            }) {
                ok += 1;
            }
        }
        let rate = ok as f64 / trials as f64;
        eprintln!("relay-chain rendezvous rate: {rate}");
        assert!(rate >= 0.95, "PUT/GET rendezvous rate {rate}");
    }

    #[test]
    fn bloom_membership_depends_on_salt() {
        let peer = PeerId([9; 32]);
        let mut bloom = BloomFilter::new();
        bloom.insert(1, &peer);
        assert!(bloom.contains(1, &peer));
        assert!(!bloom.contains(2, &peer));
    }

    /// Content opens under every pair; the blob names its pair, and the
    /// handle rests on `H` (chk) and the blob's hash (enc_key).
    #[test]
    fn content_round_trips_under_every_pair_and_refuses_tampering() {
        use crate::suite::{CipherId, Choice, HashId};
        for &hash in HashId::ALL {
            for &cipher in CipherId::ALL {
                let suite = Choice { hash, cipher };
                let (key, blob, handle) = content_address_put_with(suite, b"some content");
                assert_eq!(&blob[..4], &suite.to_bytes());
                assert_eq!(key, content_key_of_blob(&blob));
                assert_eq!(content_address_get(&handle, &blob).unwrap(), b"some content");
                // Convergent per pair.
                assert_eq!(content_address_put_with(suite, b"some content").2, handle);
                // Any change to the blob breaks chk.
                let mut bad = blob.clone();
                *bad.last_mut().unwrap() ^= 1;
                assert!(content_address_get(&handle, &bad).is_err());
                // A blob relabelled to another pair has another chk too.
                let mut relabelled = blob.clone();
                relabelled[3] ^= 1;
                assert!(content_address_get(&handle, &relabelled).is_err());
            }
        }
        // Different pairs give different handles for the same content.
        let a = content_address_put_with(Choice { hash: HashId::Blake3, cipher: CipherId::ChaCha }, b"x").2;
        let b = content_address_put_with(Choice { hash: HashId::Shake256, cipher: CipherId::ChaCha }, b"x").2;
        assert_ne!(a, b);
    }
}

#[cfg(test)]
mod admission_regressions {
    use super::*;

    #[test]
    fn unsigned_metadata_cannot_impersonate_a_signed_content_version() {
        let kp = Keypair::generate_throwaway();
        let (signed, handle) =
            VerifiedRecord::new_signed_content(&kp, b"blob", 1, Duration::from_secs(60));
        let (content, _) = VerifiedRecord::new_content(b"blob", Duration::from_secs(60));
        assert_eq!(signed.record().key, content_key(&handle));
        for field in 0..5 {
            let mut forged = content.record().clone();
            match field {
                0 => forged.signer = kp.peer_id(),
                1 => forged.sequence = u64::MAX,
                2 => forged.signer_algo = 1,
                3 => forged.signer_pubkey.push(1),
                _ => forged.signature.push(1),
            }
            assert!(VerifiedRecord::verify_incoming(forged, &crate::identity::CertStore::new()).is_err());
        }
    }

    #[test]
    fn local_capacity_refusal_preserves_the_previous_publication() {
        let kp = Keypair::generate_throwaway();
        let mut limits = StorageLimits::default();
        limits.max_records = 1;
        let mut store = DhtStore::with_limits(&kp.peer_id(), limits);
        let (first, _) = VerifiedRecord::new_content(b"first", Duration::from_secs(60));
        let key = first.record().key;
        assert!(store.put(first));
        let (second, _) = VerifiedRecord::new_content(b"second", Duration::from_secs(60));
        assert!(!store.put(second));
        assert_eq!(store.record_count(), 1);
        assert_eq!(store.get(&key).len(), 1);
        assert_eq!(super::tests::export_records(&store).len(), 1);
    }

    #[test]
    fn oversized_local_replacement_does_not_destroy_the_previous_version() {
        let kp = Keypair::generate_throwaway();
        let key = DhtId([1; 64]);
        let record = |seq, value: &[u8]| {
            VerifiedRecord::new_signed_at_key(&kp, key, value, seq, Duration::from_secs(60))
        };
        let first = record(1, b"small");
        let mut limits = StorageLimits::default();
        limits.max_total_bytes =
            StoredRecord::new(first.record().clone(), RecordSource::Local).cost;
        let mut store = DhtStore::with_limits(&kp.peer_id(), limits);
        assert!(store.put(first));
        assert!(!store.put(record(2, &[0; 1024])));
        assert_eq!(store.get(&key)[0].sequence, 1);
    }

    #[test]
    fn publishing_a_replica_acquires_and_persists_ownership() {
        let peer = PeerId([7; 32]);
        let mut store = DhtStore::new(&peer);
        let (content, _) = VerifiedRecord::new_content(b"shared", Duration::from_secs(60));
        let deadline = content.record().expires;
        assert!(store.put_from(content.clone(), RecordSource::Peer(peer)));
        assert!(store.put(content));
        assert_eq!(store.own_records().len(), 1);
        assert_eq!(store.own_records()[0].expires, deadline);
        assert_eq!(super::tests::export_records(&store)[0].source, None);
        store.drop_replicas();
        assert_eq!(store.record_count(), 1);
    }
}
