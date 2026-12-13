//! Opaque, independently addressed label candidates. The ECC envelope is an
//! admission filter; the encrypted identity signature authenticates the data.

use rand::RngCore;
use zeroize::Zeroizing;

use crate::{
    dht::{DhtRecord, VerifiedRecord},
    identity::{CertStore, Keypair, Lookup},
    types::{DhtId, Error, PeerId, RecordType, Result},
};
use tarnet_api::bundle::{algo, Signer};
use tarnet_api::types::{ServiceId, SigningAlgo};
use tarnet_pq::{P521_PUBLIC_LEN, P521_SCALAR_LEN};

pub const LANES: u8 = 4;
/// How long a publication (a label candidate, the key descriptor) lives
/// unless its publisher chooses otherwise, in seconds
/// (`Node::set_record_ttl`).
pub const TTL: u32 = 600;
/// The shortest lifetime a publisher may choose: below this the refreshes
/// cost the network more than the freshness is worth.
pub const MIN_TTL: u32 = 60;
/// The longest lifetime a publisher may choose, and what every node clamps a
/// zone record's unsigned TTL to. A long lifetime is for publishers that
/// should rarely transmit (a phone); it is also how long a superseded label
/// can still be passed off as current.
pub const MAX_TTL: u32 = 6 * 3600;
pub const MAX_VALUE_BYTES: usize = 60 * 1024;
/// Largest value storage nodes and readers accept: above what this release
/// writes (and under the wire's u16 length), so a later release can write
/// more.
pub const READ_MAX_VALUE_BYTES: usize = 64_000;
/// The value of a direct identity's ZoneKey descriptor. A rooted identity's
/// descriptor carries its certificate instead.
pub const KEY_MARKER: &[u8] = b"tarnet tns public key v3";
/// Envelope version. From 5 the sealed blob is
/// `hash(u16) || cipher(u16) || salt(32) || aead`, naming its pair.
const VERSION: u8 = 5;
const WORK_HEADER: usize = 1 + 8;
const PAIR_LEN: usize = 4;
const SALT_LEN: usize = 32;
const MIN_BLOB: usize = PAIR_LEN + SALT_LEN + 16;
/// Associated-data prefix of the lane seal.
const SEAL_AAD: &[u8] = b"tarnet tns envelope v5";
const WORK_BASE_BITS: u32 = 14;
const INNER_DOMAIN: &[u8] = b"tarnet tns label records v5\0";
/// How far past its signed expiry a candidate is still accepted, for
/// clocks that disagree.
pub const CLOCK_SKEW: u64 = 300;

/// What a resolver needs to find and open a zone's labels: its SID and its
/// P-521 blind key (a rooted identity's certificate `blind-key`, or a
/// throwaway's own key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneKeys {
    pub sid: ServiceId,
    pub blind: [u8; P521_PUBLIC_LEN],
}

impl ZoneKeys {
    /// The zone keys of an identity this node holds.
    pub fn of(owner: &Keypair) -> Result<Self> {
        let blind = owner
            .identity
            .signing
            .blind_public()
            .ok_or_else(|| Error::Crypto("identity has no P-521 blind key and can't own a zone".into()))?;
        Ok(Self {
            sid: owner.identity.service_id(),
            blind,
        })
    }

    /// The zone keys a signer names: a rooted identity's from its
    /// certificate (which must be in `certs`), a throwaway's from its bundle.
    pub fn from_signer(certs: &CertStore, signer: &[u8]) -> Option<Self> {
        let blind = match Signer::parse(signer)? {
            Signer::Bundle(b) if b.kind == tarnet_api::bundle::Kind::Direct => b.key(algo::P521)?.to_vec(),
            Signer::Rooted(r) => match certs.lookup(&r) {
                Lookup::Found(c) if !c.retired => match &c.blind_key {
                    Some((algo::P521, k)) => k.clone(),
                    _ => return None,
                },
                _ => return None,
            },
            _ => return None,
        };
        Some(Self {
            sid: ServiceId::from_signing_pubkey(signer),
            blind: blind.try_into().ok()?,
        })
    }
}

fn factor(zone: &ZoneKeys, label: &str, lane: u8) -> Result<Zeroizing<[u8; P521_SCALAR_LEN]>> {
    if lane >= LANES || label.is_empty() || label.len() > u16::MAX as usize {
        return Err(Error::Protocol("invalid TNS label or lane".into()));
    }
    let mut b = Zeroizing::new([0u8; P521_SCALAR_LEN]);
    tarnet_api::bundle::h_into(
        "tarnet tns blinding factor v3",
        &[
            zone.sid.as_bytes(),
            &zone.blind,
            &(label.len() as u16).to_be_bytes(),
            label.as_bytes(),
            &[lane],
        ],
        &mut *b,
    );
    Ok(b)
}

/// The DHT location of a blinded key: a name storage nodes check, so `H`.
pub fn location(blinded_pk: &[u8]) -> DhtId {
    DhtId(crate::dht::h64("tarnet tns label location v4", &[blinded_pk]))
}

/// The blinded key and DHT location of one label lane.
pub fn label_key(zone: &ZoneKeys, label: &str, lane: u8) -> Result<([u8; P521_PUBLIC_LEN], DhtId)> {
    let blinded = tarnet_pq::p521_blind_public(&zone.blind, &*factor(zone, label, lane)?)
        .ok_or_else(|| Error::Crypto("invalid TNS blind key".into()))?;
    Ok((blinded, location(&blinded)))
}

/// Sign with the blinded scalar `b * x` (ECDSA P-521, hedged nonce).
fn sign_blinded(owner: &Keypair, label: &str, lane: u8, message: &[u8]) -> Result<([u8; P521_PUBLIC_LEN], Vec<u8>)> {
    let zone = ZoneKeys::of(owner)?;
    let sk = owner
        .identity
        .signing
        .blind_key()
        .and_then(|k| k.blind(&*factor(&zone, label, lane).ok()?))
        .ok_or_else(|| Error::Crypto("TNS blinding failed".into()))?;
    let mut rnd = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(&mut *rnd);
    Ok((*sk.public(), sk.sign(message, &rnd).to_vec()))
}

/// What tells one use of the sealed-blob format from another: the KDF
/// labels, the public name the key derives from (hash input parts), and the
/// associated data that precedes the pair.
pub(crate) struct SealDomain<'a> {
    pub name_kdf: &'a str,
    pub seal_kdf: &'a str,
    pub name: &'a [&'a [u8]],
    pub aad: &'a [u8],
}

impl SealDomain<'_> {
    /// The key sealing one blob under `suite`: derived from the name (anyone
    /// who knows it can read) and a fresh salt, so each seal uses its own
    /// key and the zero nonce is safe.
    fn key(&self, suite: crate::suite::Choice, salt: &[u8]) -> Zeroizing<[u8; 32]> {
        use crate::suite::HashOps as _;
        let name_key = suite.hash.kdf(self.name_kdf, self.name);
        suite.hash.kdf(self.seal_kdf, &[&*name_key, salt])
    }

    fn aad_with(&self, pair: &[u8]) -> Vec<u8> {
        [self.aad, pair].concat()
    }
}

/// Seal `plaintext` under `suite`: `hash(u16) || cipher(u16) || salt(32) || aead`.
pub(crate) fn seal(suite: crate::suite::Choice, domain: &SealDomain, plaintext: &[u8]) -> Vec<u8> {
    use crate::suite::CipherOps as _;
    let pair = suite.to_bytes();
    let mut salt = [0u8; SALT_LEN];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    let key = domain.key(suite, &salt);
    let ct = suite.cipher.seal(&key, &crate::suite::ZERO_NONCE, &domain.aad_with(&pair), plaintext);
    let mut out = Vec::with_capacity(PAIR_LEN + SALT_LEN + ct.len());
    out.extend_from_slice(&pair);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&ct);
    out
}

/// Reverse of [`seal`]; `None` for a pair our policy refuses, a short blob,
/// or a failed AEAD check.
pub(crate) fn open_sealed(domain: &SealDomain, sealed: &[u8]) -> Option<Vec<u8>> {
    use crate::suite::CipherOps as _;
    let ((hash, cipher), rest) = crate::suite::Choice::decode_raw(sealed)?;
    let suite = crate::suite::policy().accept(hash, cipher)?;
    let (salt, ct) = rest.split_at_checked(SALT_LEN)?;
    let key = domain.key(suite, salt);
    suite.cipher.open(&key, &crate::suite::ZERO_NONCE, &domain.aad_with(&sealed[..PAIR_LEN]), ct)
}

/// Run `f` with the lane seal's domain: the name is SID, label and lane,
/// and the associated data binds the lane's location.
fn with_lane_domain<T>(sid: &ServiceId, label: &str, lane: u8, q: &DhtId, f: impl FnOnce(&SealDomain) -> T) -> T {
    f(&SealDomain {
        name_kdf: "tarnet tns label encryption v3",
        seal_kdf: "tarnet tns lane seal v1",
        name: &[sid.as_bytes(), &(label.len() as u16).to_be_bytes(), label.as_bytes(), &[lane]],
        aad: &[SEAL_AAD, q.as_bytes()].concat(),
    })
}

/// Seal `plaintext` for one lane: `hash || cipher || salt || aead`.
fn seal_lane(suite: crate::suite::Choice, sid: &ServiceId, label: &str, lane: u8, q: &DhtId, plaintext: &[u8]) -> Vec<u8> {
    with_lane_domain(sid, label, lane, q, |d| seal(suite, d, plaintext))
}

/// Reverse of [`seal_lane`]; `None` for a pair our policy refuses.
fn open_lane(sid: &ServiceId, label: &str, lane: u8, q: &DhtId, sealed: &[u8]) -> Option<Vec<u8>> {
    with_lane_domain(sid, label, lane, q, |d| open_sealed(d, sealed))
}

fn inner_message(
    sid: &ServiceId,
    label: &str,
    lane: u8,
    sequence: u64,
    expires_at: u64,
    set: &[u8],
    ext: &tarnet_api::ext::Ext,
) -> Vec<u8> {
    let mut m = INNER_DOMAIN.to_vec();
    m.extend_from_slice(sid.as_bytes());
    m.extend_from_slice(&(label.len() as u16).to_be_bytes());
    m.extend_from_slice(label.as_bytes());
    m.push(lane);
    m.extend_from_slice(&sequence.to_be_bytes());
    m.extend_from_slice(&expires_at.to_be_bytes());
    m.extend_from_slice(&(set.len() as u32).to_be_bytes());
    m.extend_from_slice(set);
    ext.encode(&mut m);
    m
}

fn blob(value: &[u8]) -> Option<&[u8]> {
    (value.len() >= WORK_HEADER + MIN_BLOB && value[0] == VERSION).then(|| &value[WORK_HEADER..])
}

pub fn candidate_id(q: &DhtId, value: &[u8]) -> Option<PeerId> {
    Some(PeerId(tarnet_api::bundle::h("tarnet tns candidate identity v3", &[q.as_bytes(), blob(value)?])))
}

fn work_bits(blob_len: usize) -> u32 {
    let units = blob_len.div_ceil(4096).max(1);
    WORK_BASE_BITS + (usize::BITS - (units - 1).leading_zeros())
}

/// What the work is bound to: the location and the sealed blob.
fn work_prefix(q: &DhtId, encrypted: &[u8]) -> [u8; 32] {
    tarnet_api::bundle::h("tarnet tns candidate blob v1", &[q.as_bytes(), encrypted])
}

/// `H("tarnet tns candidate work v3", prefix || nonce)` must start with
/// `bits` zero bits. A puzzle every storage node checks alone, so `H`.
fn valid_work(prefix: &[u8; 32], nonce: u64, bits: u32) -> bool {
    let mut out = [0u8; 8];
    tarnet_api::bundle::h_into("tarnet tns candidate work v3", &[prefix, &nonce.to_be_bytes()], &mut out);
    u64::from_be_bytes(out).leading_zeros() >= bits
}

/// Storage-node admission of a TNS candidate, by envelope version. A
/// replacement blinding scheme (if P-521 falls) gets a new version here and
/// in the resolver; nodes that don't know it refuse those candidates while
/// publishers keep the old lanes too, so the change rolls out without a
/// flag day (`docs/spec/tns.md`, "Changing the blinding scheme").
pub fn verify_envelope(record: &DhtRecord) -> std::result::Result<(), &'static str> {
    match record.value.first() {
        Some(&VERSION) => verify_envelope_v5(record),
        _ => Err("TNS envelope version this release doesn't know"),
    }
}

/// Version 5: P-521 blinded keys, `H` work puzzle.
fn verify_envelope_v5(record: &DhtRecord) -> std::result::Result<(), &'static str> {
    if record.record_type != RecordType::TnsLabel
        || record.sequence != 0
        || record.signer_algo != SigningAlgo::Direct as u8
        || record.signer_pubkey.len() != P521_PUBLIC_LEN
        || record.value.len() > READ_MAX_VALUE_BYTES
    {
        return Err("noncanonical TNS candidate metadata");
    }
    if location(&record.signer_pubkey) != record.key {
        return Err("TNS candidate not at its blinded key");
    }
    if candidate_id(&record.key, &record.value) != Some(record.signer) {
        return Err("invalid TNS candidate identity");
    }
    let encrypted = blob(&record.value).ok_or("invalid TNS candidate envelope")?;
    let nonce = u64::from_be_bytes(record.value[1..9].try_into().unwrap());
    if !valid_work(
        &work_prefix(&record.key, encrypted),
        nonce,
        work_bits(encrypted.len()),
    ) {
        return Err("insufficient TNS candidate work");
    }
    let signed = crate::dht::record_signable(record.key.as_bytes(), record.record_type, 0, &record.ext, &record.value);
    if !tarnet_pq::p521_verify(&record.signer_pubkey, &signed, &record.signature) {
        return Err("invalid TNS envelope signature");
    }
    Ok(())
}

/// Seal a label's record set for one lane. The zone signs it with an
/// expiry `ttl` from now: anyone can re-publish a candidate they have
/// seen, so the expiry is what stops an old one being passed off as
/// current once its successor is out.
pub fn build(
    owner: &Keypair,
    label: &str,
    lane: u8,
    sequence: u64,
    set: &[u8],
    ttl: std::time::Duration,
) -> Result<VerifiedRecord> {
    build_expiring(owner, label, lane, sequence, crate::dht::unix_secs() + ttl.as_secs(), ttl, set)
}

fn build_expiring(
    owner: &Keypair,
    label: &str,
    lane: u8,
    sequence: u64,
    expires_at: u64,
    ttl: std::time::Duration,
    set: &[u8],
) -> Result<VerifiedRecord> {
    let sid = owner.identity.service_id();
    let pk = owner.identity.signing.signing_pubkey_bytes();
    factor(&ZoneKeys::of(owner)?, label, lane)?;
    let sig = owner
        .identity
        .sign(&inner_message(&sid, label, lane, sequence, expires_at, set, &tarnet_api::ext::Ext::new()));
    let mut plaintext = vec![VERSION, owner.identity.signing_algo() as u8];
    plaintext.extend_from_slice(&(pk.len() as u16).to_be_bytes());
    plaintext.extend_from_slice(&pk);
    plaintext.extend_from_slice(&sequence.to_be_bytes());
    plaintext.extend_from_slice(&expires_at.to_be_bytes());
    plaintext.extend_from_slice(&(set.len() as u32).to_be_bytes());
    plaintext.extend_from_slice(set);
    tarnet_api::ext::Ext::new().encode(&mut plaintext);
    plaintext.extend_from_slice(&(sig.len() as u16).to_be_bytes());
    plaintext.extend_from_slice(&sig);
    seal_candidate(owner, label, lane, &plaintext, ttl)
}

/// The pair lane `lane` is sealed under, as (hash rank, cipher rank) in
/// the publisher's lists: (0,0), (1,1), (0,2), (1,0). With two hashes and
/// three ciphers that leaves a lane for a reader that refuses any one hash
/// together with any one cipher (readers take any lane they can open).
pub(crate) fn lane_pair(policy: &crate::suite::SuitePolicy, lane: u8) -> crate::suite::Choice {
    const RANKS: [(usize, usize); 4] = [(0, 0), (1, 1), (0, 2), (1, 0)];
    let (hashes, ciphers) = (policy.hashes(), policy.ciphers());
    let (h, c) = RANKS[lane as usize % RANKS.len()];
    crate::suite::Choice {
        hash: hashes[h % hashes.len()],
        cipher: ciphers[c % ciphers.len()],
    }
}

/// The distinct pairs the lanes are sealed under: with a small policy two
/// lanes can share one.
pub(crate) fn distinct_lane_pairs(policy: &crate::suite::SuitePolicy) -> Vec<crate::suite::Choice> {
    let mut pairs = Vec::new();
    for lane in 0..LANES {
        let pair = lane_pair(policy, lane);
        if !pairs.contains(&pair) {
            pairs.push(pair);
        }
    }
    pairs
}

#[cfg(test)]
mod lane_tests {
    use super::*;
    use crate::suite::{CipherId, HashId, SuitePolicy};

    #[test]
    fn some_lane_survives_any_one_hash_and_one_cipher_refused() {
        let p = SuitePolicy::default();
        let lanes: Vec<_> = (0..4u8).map(|l| lane_pair(&p, l)).collect();
        for h in HashId::ALL {
            for c in CipherId::ALL {
                assert!(
                    lanes.iter().any(|l| l.hash != *h && l.cipher != *c),
                    "no lane left with {h:?} and {c:?} refused: {lanes:?}"
                );
            }
        }
        // Any two ciphers refused.
        for a in CipherId::ALL {
            for b in CipherId::ALL {
                assert!(lanes.iter().any(|l| l.cipher != *a && l.cipher != *b), "{a:?} + {b:?}");
            }
        }
    }
}

fn seal_candidate(
    owner: &Keypair,
    label: &str,
    lane: u8,
    plaintext: &[u8],
    ttl: std::time::Duration,
) -> Result<VerifiedRecord> {
    let sid = owner.identity.service_id();
    let (public, q) = label_key(&ZoneKeys::of(owner)?, label, lane)?;
    let encrypted = seal_lane(lane_pair(&crate::suite::policy(), lane), &sid, label, lane, &q, plaintext);
    if encrypted.len() + WORK_HEADER > MAX_VALUE_BYTES {
        return Err(Error::Protocol(
            "TNS record set exceeds the publication limit".into(),
        ));
    }
    let prefix = work_prefix(&q, &encrypted);
    let mut work = 0u64;
    while !valid_work(&prefix, work, work_bits(encrypted.len())) {
        work = work
            .checked_add(1)
            .ok_or_else(|| Error::Crypto("TNS work exhausted".into()))?;
    }
    let mut value = vec![VERSION];
    value.extend_from_slice(&work.to_be_bytes());
    value.extend_from_slice(&encrypted);
    let message = crate::dht::record_signable(q.as_bytes(), RecordType::TnsLabel, 0, &Default::default(), &value);
    let (signed_public, signature) = sign_blinded(owner, label, lane, &message)?;
    debug_assert_eq!(public, signed_public);
    let record = DhtRecord {
        ext: Default::default(),
        key: q,
        record_type: RecordType::TnsLabel,
        sequence: 0,
        signer: candidate_id(&q, &value).unwrap(),
        signer_algo: SigningAlgo::Direct as u8,
        signer_pubkey: public.to_vec(),
        value,
        expires: crate::dht::expires_in(ttl.min(std::time::Duration::from_secs(MAX_TTL as u64))),
        stored_at: std::time::Instant::now(),
        signature,
    };
    VerifiedRecord::verify_incoming(record, &CertStore::new()).map_err(|e| Error::Crypto(e.into()))
}

/// An opened label candidate.
#[derive(Debug, Clone)]
pub struct Opened {
    pub records: Vec<super::TnsRecord>,
    pub sequence: u64,
    /// When it stops being valid: the zone's signed expiry or the DHT
    /// record's, whichever is sooner.
    pub expires: std::time::Instant,
}

/// Open a label candidate: check its envelope, decrypt it, and verify the
/// zone's signature inside, including its expiry. A rooted zone's
/// certificate must be in `certs`. When the inner signature names one the
/// store doesn't hold (the owner recertified since this node last saw it),
/// says which to fetch: `Err(Some(r))`. `Err(None)` for anything else.
pub fn open_or_need(
    certs: &CertStore,
    zone: &ZoneKeys,
    label: &str,
    lane: u8,
    record: &DhtRecord,
) -> std::result::Result<Opened, Option<tarnet_api::bundle::RootedRef>> {
    let mut need = None;
    open_inner(certs, zone, label, lane, record, &mut need).ok_or(need)
}

fn open_inner(
    certs: &CertStore,
    zone: &ZoneKeys,
    label: &str,
    lane: u8,
    record: &DhtRecord,
    need: &mut Option<tarnet_api::bundle::RootedRef>,
) -> Option<Opened> {
    let sid = &zone.sid;
    let (public, q) = label_key(zone, label, lane).ok()?;
    if record.key != q || record.signer_pubkey != public || verify_envelope(record).is_err() {
        return None;
    }
    let pt = open_lane(sid, label, lane, &q, blob(&record.value)?)?;
    let mut r = crate::codec::Reader::new(&pt);
    if r.read_u8().ok()? != VERSION {
        return None;
    }
    let algo = r.read_u8().ok()?;
    let key_len = r.read_u16().ok()? as usize;
    let inner_pk = r.read_bytes(key_len).ok()?;
    let sequence = r.read_u64().ok()?;
    let expires_at = r.read_u64().ok()?;
    let set_len = r.read_u32().ok()? as usize;
    // Bound before Reader's pos+n arithmetic, including on 32-bit clients.
    if set_len > r.remaining() {
        return None;
    }
    let set = r.read_bytes(set_len).ok()?;
    let ext = r.read_ext(&[]).ok()?;
    let sig_len = r.read_u16().ok()? as usize;
    let signature = r.read_bytes(sig_len).ok()?;
    if let Some(tarnet_api::bundle::Signer::Rooted(rr)) = tarnet_api::bundle::Signer::parse(&inner_pk) {
        if rr.sid == *sid && matches!(certs.lookup(&rr), crate::identity::Lookup::Missing) {
            *need = Some(rr);
            return None;
        }
    }
    if r.remaining() != 0
        || !crate::identity::verify_signed(
            certs,
            crate::identity::SignedBy::Service(sid),
            Some(algo),
            &inner_pk,
            &inner_message(sid, label, lane, sequence, expires_at, &set, &ext),
            &signature,
        )
    {
        return None;
    }
    let now = crate::dht::unix_secs();
    if now > expires_at.saturating_add(CLOCK_SKEW) {
        return None;
    }
    let left = std::time::Duration::from_secs(expires_at.saturating_add(CLOCK_SKEW) - now);
    let signed = std::time::Instant::now().checked_add(left).unwrap_or(record.expires);
    Some(Opened {
        records: super::deserialize_record_set(&set).ok()?,
        sequence,
        expires: signed.min(record.expires),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        dht::{DhtStore, RecordSource},
        state::StorageLimits,
    };

    const DEFAULT: std::time::Duration = std::time::Duration::from_secs(TTL as u64);

    fn record(owner: &Keypair, sequence: u64) -> VerifiedRecord {
        build(
            owner,
            "ssh",
            0,
            sequence,
            &super::super::serialize_record_set(&[super::super::TnsRecord::Text(
                "secret endpoint".into(),
            )]),
            DEFAULT,
        )
        .unwrap()
    }

    /// The zone keys and a certificate store that knows the owner.
    fn zone(owner: &Keypair) -> (ZoneKeys, CertStore) {
        let certs = CertStore::new();
        if let Some(c) = owner.identity.signing.cert() {
            certs.insert(&c.bytes).unwrap();
        }
        let z = ZoneKeys::from_signer(&certs, &owner.identity.signing.signing_pubkey_bytes()).unwrap();
        assert_eq!(z, ZoneKeys::of(owner).unwrap());
        (z, certs)
    }

    #[test]
    fn both_identity_kinds_roundtrip_without_exposing_zone_key() {
        for owner in [Keypair::generate_throwaway(), Keypair::generate_light_identity()] {
            let pk = owner.identity.signing.signing_pubkey_bytes();
            let (z, certs) = zone(&owner);
            let publication = record(&owner, 17);
            let rec = publication.record();
            assert_eq!(verify_envelope(rec), Ok(()));
            assert_eq!(rec.sequence, 0);
            assert_ne!(rec.signer_pubkey[..], z.blind[..]);
            assert_ne!(rec.signer, owner.peer_id());
            assert!(!rec.value.windows(pk.len()).any(|window| window == pk));
            let got = open_or_need(&certs, &z, "ssh", 0, rec).unwrap();
            assert_eq!(got.records, vec![super::super::TnsRecord::Text("secret endpoint".into())]);
            assert_eq!(got.sequence, 17);
            assert!(got.expires <= rec.expires);
            assert!(open_or_need(&certs, &z, "www", 0, rec).is_err());
            assert!(open_or_need(&certs, &z, "ssh", 1, rec).is_err());
            let wrong = ZoneKeys {
                sid: ServiceId([3; 32]),
                ..z.clone()
            };
            assert!(open_or_need(&certs, &wrong, "ssh", 0, rec).is_err());
        }
    }

    #[test]
    fn expired_candidates_dont_open() {
        let owner = Keypair::generate_light_identity();
        let (z, certs) = zone(&owner);
        let set = super::super::serialize_record_set(&[super::super::TnsRecord::Text("old".into())]);
        let now = crate::dht::unix_secs();
        let stale = build_expiring(&owner, "ssh", 0, 1, now - CLOCK_SKEW - 1, DEFAULT, &set).unwrap();
        assert!(open_or_need(&certs, &z, "ssh", 0, stale.record()).is_err());
        // Within the clock-skew allowance it still opens, briefly.
        let skewed = build_expiring(&owner, "ssh", 0, 1, now - 10, DEFAULT, &set).unwrap();
        let got = open_or_need(&certs, &z, "ssh", 0, skewed.record()).unwrap();
        assert!(got.expires <= std::time::Instant::now() + std::time::Duration::from_secs(CLOCK_SKEW));
    }

    #[test]
    fn rooted_zone_needs_its_certificate_to_open() {
        let owner = Keypair::generate_light_identity();
        let (z, _) = zone(&owner);
        let rec = record(&owner, 1);
        assert!(open_or_need(&CertStore::new(), &z, "ssh", 0, rec.record()).is_err());
    }

    #[test]
    fn disposable_keys_cant_own_zones() {
        let owner = Keypair::generate_disposable();
        assert!(ZoneKeys::of(&owner).is_err());
        assert!(ZoneKeys::from_signer(&CertStore::new(), &owner.identity.signing.signing_pubkey_bytes()).is_none());
    }

    #[test]
    fn independent_labels_and_lanes() {
        let owner = Keypair::generate_throwaway();
        let (z, _) = zone(&owner);
        let keys: std::collections::HashSet<_> = (0..LANES)
            .flat_map(|lane| ["ssh", "www"].map(|label| label_key(&z, label, lane).unwrap().1))
            .collect();
        assert_eq!(keys.len(), LANES as usize * 2);
        let other = ZoneKeys {
            sid: ServiceId([1; 32]),
            ..z.clone()
        };
        assert_ne!(label_key(&z, "ssh", 0).unwrap(), label_key(&other, "ssh", 0).unwrap());
        assert!(label_key(&z, "", 0).is_err());
        assert!(label_key(&z, "ssh", LANES).is_err());
    }

    #[test]
    fn blinded_signatures_verify_under_the_blinded_key() {
        let owner = Keypair::generate_light_identity();
        let (pk, one) = sign_blinded(&owner, "ssh", 0, b"one").unwrap();
        let (pk1, _) = sign_blinded(&owner, "ssh", 1, b"one").unwrap();
        assert_ne!(pk, pk1);
        assert_eq!(label_key(&ZoneKeys::of(&owner).unwrap(), "ssh", 0).unwrap().0, pk);
        assert!(tarnet_pq::p521_verify(&pk, b"one", &one));
        assert!(!tarnet_pq::p521_verify(&pk1, b"one", &one));
    }

    #[test]
    fn admission_rejects_foreign_keys_versions_and_retargeting() {
        let owner = Keypair::generate_throwaway();
        let certs = CertStore::new();
        let valid = record(&owner, 1).into_inner();
        let mut bad = valid.clone();
        bad.sequence = u64::MAX;
        assert!(VerifiedRecord::verify_incoming(bad, &certs).is_err());
        let mut bad = valid.clone();
        bad.key = DhtId([7; 64]);
        assert!(VerifiedRecord::verify_incoming(bad, &certs).is_err());
        let mut bad = valid.clone();
        let attacker = Keypair::generate_throwaway();
        let ak = attacker.identity.signing.blind_key().unwrap();
        bad.signer_pubkey = ak.public().to_vec();
        bad.signature = ak
            .sign(&crate::dht::record_signable(bad.key.as_bytes(), bad.record_type, 0, &bad.ext, &bad.value), &[0; 32])
            .to_vec();
        assert!(VerifiedRecord::verify_incoming(bad, &certs).is_err());
        let mut bad = valid;
        bad.value[WORK_HEADER + 25] ^= 1;
        assert!(VerifiedRecord::verify_incoming(bad, &certs).is_err());
    }

    /// The envelope opens under every pair, and a reader refuses one its
    /// policy refuses or one relabelled to another pair.
    #[test]
    fn lane_seal_names_its_pair() {
        use crate::suite::{CipherId, Choice, HashId, SuitePolicy};
        let sid = ServiceId([9; 32]);
        let q = DhtId([3; 64]);
        for &hash in HashId::ALL {
            for &cipher in CipherId::ALL {
                let suite = Choice { hash, cipher };
                let sealed = seal_lane(suite, &sid, "www", 2, &q, b"bundle");
                assert_eq!(&sealed[..4], &suite.to_bytes());
                assert_eq!(open_lane(&sid, "www", 2, &q, &sealed).unwrap(), b"bundle");
                assert!(open_lane(&sid, "www", 3, &q, &sealed).is_none());
                assert!(open_lane(&sid, "www", 2, &DhtId([4; 64]), &sealed).is_none());
                let mut relabelled = sealed.clone();
                relabelled[1] ^= 3; // 1 <-> 2
                assert!(open_lane(&sid, "www", 2, &q, &relabelled).is_none());
            }
        }
        // Two seals of the same bundle differ (fresh salt).
        let suite = SuitePolicy::default().preferred();
        assert_ne!(seal_lane(suite, &sid, "www", 0, &q, b"x"), seal_lane(suite, &sid, "www", 0, &q, b"x"));
    }

    #[test]
    fn valid_envelope_does_not_authenticate_bad_inner_signature_or_huge_sequence() {
        let owner = Keypair::generate_light_identity();
        let pk = owner.identity.signing.signing_pubkey_bytes();
        let (z, certs) = zone(&owner);
        let valid = record(&owner, 7).into_inner();
        let pt = open_lane(&z.sid, "ssh", 0, &valid.key, blob(&valid.value).unwrap()).unwrap();
        for change in ["signature", "sequence", "expiry", "set_length"] {
            let mut tampered = pt.clone();
            if change == "signature" {
                let end = tampered.len() - 1;
                tampered[end] ^= 1;
            } else if change == "sequence" {
                tampered[4 + pk.len()..4 + pk.len() + 8].copy_from_slice(&u64::MAX.to_be_bytes());
            } else if change == "expiry" {
                // A replayer extending an old candidate's life.
                tampered[4 + pk.len() + 8..4 + pk.len() + 16].copy_from_slice(&u64::MAX.to_be_bytes());
            } else {
                tampered[4 + pk.len() + 16..4 + pk.len() + 20].copy_from_slice(&u32::MAX.to_be_bytes());
            }
            // Simulate possession of the blinded signing scalar: the
            // envelope and work pass, but reader authentication must fail.
            let candidate = seal_candidate(&owner, "ssh", 0, &tampered, DEFAULT).unwrap();
            assert!(verify_envelope(candidate.record()).is_ok());
            assert!(open_or_need(&certs, &z, "ssh", 0, candidate.record()).is_err());
        }
    }

    #[test]
    fn candidate_history_deduplication_and_local_replacement_are_bounded() {
        let owner = Keypair::generate_throwaway();
        let first = record(&owner, 1);
        let second = record(&owner, 2);
        let q = first.record().key;
        assert_ne!(first.record().signer, second.record().signer);
        let mut limits = StorageLimits::default();
        limits.max_records_per_key = 3;
        let mut store = DhtStore::with_limits(&owner.peer_id(), limits);
        let source = RecordSource::Peer(PeerId([2; 32]));
        assert!(store.put_from(first.clone(), source));
        let deadline = store.get(&q)[0].expires;
        assert!(store.put_from(first.clone(), source));
        assert_eq!(store.get(&q)[0].expires, deadline);
        assert!(store.put_from(second.clone(), source));
        assert_eq!(store.get(&q).len(), 2);
        for sequence in 3..9 {
            store.put_from(record(&owner, sequence), source);
        }
        assert_eq!(store.get(&q).len(), 3);
        assert!(store
            .get(&q)
            .iter()
            .any(|r| r.signer == first.record().signer));
        let mut local = DhtStore::with_limits(&owner.peer_id(), limits);
        assert!(local.put(first));
        assert!(local.put(second));
        assert_eq!(local.get(&q).len(), 1);
    }

    #[test]
    fn generic_signed_junk_cannot_crowd_out_opaque_candidates() {
        let owner = Keypair::generate_throwaway();
        let genuine = record(&owner, 1);
        let q = genuine.record().key;
        let mut limits = StorageLimits::default();
        limits.max_records_per_key = 2;
        let mut store = DhtStore::with_limits(&owner.peer_id(), limits);
        assert!(store.put_from(genuine.clone(), RecordSource::Peer(PeerId([1; 32]))));
        for _ in 0..8 {
            let attacker = Keypair::generate_throwaway();
            let junk = VerifiedRecord::new_signed_at_key(
                &attacker,
                q,
                b"junk",
                u64::MAX,
                std::time::Duration::from_secs(TTL as u64),
            );
            store.put_from(junk, RecordSource::Peer(PeerId([2; 32])));
        }
        assert!(store
            .get(&q)
            .iter()
            .any(|r| r.signer == genuine.record().signer));
        assert!(store.get(&q).len() <= 2);
    }

    #[test]
    fn work_is_size_weighted_and_bound_to_location_and_blob() {
        assert!(work_bits(8192) > work_bits(4096));
        let candidate = record(&Keypair::generate_throwaway(), 1).into_inner();
        let id = candidate_id(&candidate.key, &candidate.value).unwrap();
        let mut value = candidate.value.clone();
        value[1] ^= 1; // Work changes cannot create another immutable candidate.
        assert_eq!(candidate_id(&candidate.key, &value), Some(id));
        assert_ne!(candidate_id(&DhtId([4; 64]), &value), Some(id));
        value[WORK_HEADER + 1] ^= 1;
        assert_ne!(candidate_id(&candidate.key, &value), Some(id));
    }
}
