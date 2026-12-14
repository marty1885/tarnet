//! Identity v5 key bundles, signer references and signature containers (see
//! `docs/spec/identity.md`, "Identifiers" and "Signatures and trust policy").
//!
//! This module is pure parsing and hashing, so that SIDs and PeerIds can be
//! derived without the crypto crates. Everything here that feeds an address
//! is frozen: changing it is an identity reset.

use crate::types::{PeerId, ServiceId, ID_LEN};

/// Bundle format version. Part of every id's preimage.
pub const VERSION: u8 = 5;

/// Algorithm ids (`u32`). Never reused, even for a withdrawn algorithm.
pub mod algo {
    pub const MLDSA44: u32 = 0x0000_0001;
    pub const MLDSA65: u32 = 0x0000_0002;
    pub const MLDSA87: u32 = 0x0000_0003;
    pub const SLHDSA_SHAKE_128F: u32 = 0x0000_0010;
    pub const SLHDSA_SHAKE_256S: u32 = 0x0000_0011;
    pub const SLHDSA_SHA2_256S: u32 = 0x0000_0012;
    /// Falcon-512, round-3 key and signature encoding.
    pub const FALCON512: u32 = 0x0000_0020;
    /// ECDSA P-521 with SHA-512, compressed keys, `r || s`, low S.
    pub const P521: u32 = 0x0000_0030;
    /// ML-KEM-1024 + ECDH P-521, combined (see "KEM combiner").
    pub const KEM_MLKEM1024_P521: u32 = 0x0000_0100;
    /// First id reserved for experiments. Release builds refuse these.
    pub const EXPERIMENTAL: u32 = 0x8000_0000;
}

/// Public key length of every algorithm this release knows.
pub fn key_len(a: u32) -> Option<usize> {
    Some(match a {
        algo::MLDSA44 => 1312,
        algo::MLDSA65 => 1952,
        algo::MLDSA87 => 2592,
        algo::SLHDSA_SHAKE_128F => 32,
        algo::SLHDSA_SHAKE_256S | algo::SLHDSA_SHA2_256S => 64,
        algo::FALCON512 => 897,
        algo::P521 => 67,
        algo::KEM_MLKEM1024_P521 => 67 + 1568,
        _ => return None,
    })
}

/// Human-readable algorithm name, for display.
pub fn name(a: u32) -> &'static str {
    match a {
        algo::MLDSA44 => "ml-dsa-44",
        algo::MLDSA65 => "ml-dsa-65",
        algo::MLDSA87 => "ml-dsa-87",
        algo::SLHDSA_SHAKE_128F => "slh-dsa-shake-128f",
        algo::SLHDSA_SHAKE_256S => "slh-dsa-shake-256s",
        algo::SLHDSA_SHA2_256S => "slh-dsa-sha2-256s",
        algo::FALCON512 => "falcon-512",
        algo::P521 => "p-521",
        algo::KEM_MLKEM1024_P521 => "ml-kem-1024+p-521",
        _ => "unknown",
    }
}

/// The frozen hash: `SHAKE256(len(label)(u8) || label || data)`, filling `out`.
pub fn h_into(label: &str, data: &[&[u8]], out: &mut [u8]) {
    shake256_v3(label, data, out);
}

/// Derive persisted v3 secret keys from their seed. A new address/hash
/// namespace must keep this derivation for stored v3 seeds.
pub fn derive_key_material_v3(label: &str, data: &[&[u8]], out: &mut [u8]) {
    shake256_v3(label, data, out);
}

fn shake256_v3(label: &str, data: &[&[u8]], out: &mut [u8]) {
    use sha3::digest::{ExtendableOutput, Update, XofReader};
    assert!(label.len() <= 255, "hash labels are at most 255 bytes");
    let mut x = sha3::Shake256::default();
    x.update(&[label.len() as u8]);
    x.update(label.as_bytes());
    for d in data {
        x.update(d);
    }
    x.finalize_xof().read(out);
}

/// [`h_into`] with a 32-byte output.
pub fn h(label: &str, data: &[&[u8]]) -> [u8; 32] {
    let mut out = [0u8; 32];
    h_into(label, data, &mut out);
    out
}

/// A public commitment with two independently verifiable 256-bit halves.
pub fn h64(label: &str, data: &[&[u8]]) -> [u8; ID_LEN] {
    let mut sha3 = sha3::Sha3_512::default();
    let mut blake = blake512_hash::Blake512::default();
    let domain_len = [u8::try_from(label.len()).expect("hash label exceeds 255 bytes")];
    for part in [&domain_len[..], label.as_bytes()].into_iter().chain(data.iter().copied()) {
        sha3::Digest::update(&mut sha3, part);
        sha3::Digest::update(&mut blake, part);
    }
    join_digests(&sha3::Digest::finalize(sha3), &sha3::Digest::finalize(blake))
}

fn join_digests(sha3: &[u8], blake: &[u8]) -> [u8; ID_LEN] {
    let mut out = [0; ID_LEN];
    out[..32].copy_from_slice(&sha3[..32]);
    out[32..].copy_from_slice(&blake[..32]);
    out
}

/// What kind of key holder a bundle or reference names. Part of every id's
/// preimage, so kinds never collide.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Kind {
    /// A node's machine keys (PeerIds).
    Machine = 0x01,
    /// An identity that signs with the keys it commits to (throwaways,
    /// disposable record keys).
    Direct = 0x02,
    /// An identity that commits to root keys and signs with keys its
    /// certificate names (persistent identities).
    Rooted = 0x03,
}

impl Kind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::Machine),
            0x02 => Some(Self::Direct),
            0x03 => Some(Self::Rooted),
            _ => None,
        }
    }
}

const FORM_KEY: u8 = 0;
const FORM_LEAF: u8 = 1;

/// Largest key a bundle may reveal for an algorithm this release doesn't
/// know (a later release's backup). Known algorithms must match exactly.
const MAX_UNKNOWN_KEY: usize = 256 * 1024;

/// The leaf an id commits to for one key.
pub fn leaf(a: u32, pk: &[u8]) -> [u8; ID_LEN] {
    h64("tarnet key leaf v5", &[&a.to_be_bytes(), pk])
}

fn id_of(domain: &str, kind: Kind, leaves: &[[u8; ID_LEN]]) -> [u8; ID_LEN] {
    use sha3::Digest as _;
    let mut sha3 = sha3::Sha3_512::default();
    let mut blake = blake512_hash::Blake512::default();
    let domain_len = [domain.len() as u8];
    let header = [VERSION, kind as u8, leaves.len() as u8];
    for part in [&domain_len[..], domain.as_bytes(), &header] {
        sha3::Digest::update(&mut sha3, part);
        blake.update(part);
    }
    for l in leaves {
        sha3::Digest::update(&mut sha3, &l[..32]);
        blake.update(&l[32..]);
    }
    join_digests(&sha3::Digest::finalize(sha3), &blake.finalize())
}

/// The SID of a set of leaves for `kind`.
pub fn service_id_of(kind: Kind, leaves: &[[u8; ID_LEN]]) -> ServiceId {
    ServiceId(id_of("tarnet sid v5", kind, leaves))
}

/// The PeerId of a set of leaves for `kind`.
pub fn peer_id_of(kind: Kind, leaves: &[[u8; ID_LEN]]) -> PeerId {
    PeerId(id_of("tarnet peer-id v5", kind, leaves))
}

/// The SID of a rooted identity with these root keys (strictly increasing
/// algorithm order).
pub fn rooted_service_id(roots: &[(u32, &[u8])]) -> ServiceId {
    let leaves = roots.iter().map(|(a, pk)| leaf(*a, pk)).collect::<Vec<_>>();
    service_id_of(Kind::Rooted, &leaves)
}

/// One slot of a parsed bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot<'a> {
    pub algo: u32,
    /// The public key, when the bundle reveals it.
    pub key: Option<&'a [u8]>,
    pub leaf: [u8; ID_LEN],
}

/// A machine or direct bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bundle<'a> {
    pub kind: Kind,
    pub slots: Vec<Slot<'a>>,
}

/// What to put in a slot when encoding.
#[derive(Debug, Clone, Copy)]
pub enum SlotData<'a> {
    Key(&'a [u8]),
    Leaf([u8; ID_LEN]),
}

fn read_u32(b: &[u8]) -> Option<(u32, &[u8])> {
    let (head, rest) = b.split_at_checked(4)?;
    Some((u32::from_be_bytes(head.try_into().unwrap()), rest))
}

impl<'a> Bundle<'a> {
    /// Parse a machine or direct bundle. Only the canonical encoding is
    /// accepted: slots strictly increasing by algorithm, nothing trailing.
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        let (&version, rest) = bytes.split_first()?;
        if version != VERSION {
            return None;
        }
        let (&kind, rest) = rest.split_first()?;
        let kind = match Kind::from_u8(kind)? {
            Kind::Rooted => return None,
            k => k,
        };
        let (&count, mut rest) = rest.split_first()?;
        if count == 0 {
            return None;
        }
        let mut slots: Vec<Slot> = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let (a, r) = read_u32(rest)?;
            let (&form, r) = r.split_first()?;
            let (len, r) = read_u32(r)?;
            let len = len as usize;
            if r.len() < len {
                return None;
            }
            let (data, tail) = r.split_at(len);
            rest = tail;
            if slots.last().is_some_and(|s| s.algo >= a) {
                return None;
            }
            let slot = match form {
                FORM_KEY => {
                    let ok = match key_len(a) {
                        Some(n) => n == len,
                        None => len > 0 && len <= MAX_UNKNOWN_KEY,
                    };
                    if !ok {
                        return None;
                    }
                    Slot {
                        algo: a,
                        key: Some(data),
                        leaf: leaf(a, data),
                    }
                }
                FORM_LEAF if len == ID_LEN => Slot {
                    algo: a,
                    key: None,
                    leaf: data.try_into().unwrap(),
                },
                _ => return None,
            };
            slots.push(slot);
        }
        rest.is_empty().then_some(Self { kind, slots })
    }

    /// The revealed key for `algo`, if any.
    pub fn key(&self, a: u32) -> Option<&'a [u8]> {
        self.slots.iter().find(|s| s.algo == a).and_then(|s| s.key)
    }

    /// Every revealed `(algo, key)`.
    pub fn revealed(&self) -> Vec<(u32, &'a [u8])> {
        self.slots.iter().filter_map(|s| s.key.map(|k| (s.algo, k))).collect()
    }

    fn leaves(&self) -> Vec<[u8; ID_LEN]> {
        self.slots.iter().map(|s| s.leaf).collect()
    }

    pub fn service_id(&self) -> ServiceId {
        service_id_of(self.kind, &self.leaves())
    }

    pub fn peer_id(&self) -> PeerId {
        peer_id_of(self.kind, &self.leaves())
    }
}

/// Encode a canonical bundle. `slots` must be strictly increasing by
/// algorithm, and revealed keys must have their algorithm's length.
pub fn encode(kind: Kind, slots: &[(u32, SlotData)]) -> Vec<u8> {
    assert!(kind != Kind::Rooted, "rooted identities travel as references");
    assert!(!slots.is_empty() && slots.len() <= 255);
    assert!(slots.windows(2).all(|w| w[0].0 < w[1].0), "slots out of order");
    let mut out = vec![VERSION, kind as u8, slots.len() as u8];
    for (a, data) in slots {
        out.extend_from_slice(&a.to_be_bytes());
        match data {
            SlotData::Key(k) => {
                assert_eq!(Some(k.len()), key_len(*a), "wrong key length in bundle");
                out.push(FORM_KEY);
                out.extend_from_slice(&(k.len() as u32).to_be_bytes());
                out.extend_from_slice(k);
            }
            SlotData::Leaf(l) => {
                out.push(FORM_LEAF);
                out.extend_from_slice(&(ID_LEN as u32).to_be_bytes());
                out.extend_from_slice(l);
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Rooted references
// ---------------------------------------------------------------------------

/// How a rooted identity names itself on the wire: its SID and the id of the
/// certificate whose keys signed. The certificate travels separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RootedRef {
    pub sid: ServiceId,
    pub cert_id: [u8; 32],
}

/// Encoded length of a [`RootedRef`].
pub const ROOTED_REF_LEN: usize = 2 + ID_LEN + 32;

impl RootedRef {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ROOTED_REF_LEN);
        out.extend_from_slice(&[VERSION, Kind::Rooted as u8]);
        out.extend_from_slice(&self.sid.0);
        out.extend_from_slice(&self.cert_id);
        out
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != ROOTED_REF_LEN || bytes[0] != VERSION || bytes[1] != Kind::Rooted as u8 {
            return None;
        }
        Some(Self {
            sid: ServiceId(bytes[2..2 + ID_LEN].try_into().unwrap()),
            cert_id: bytes[2 + ID_LEN..].try_into().unwrap(),
        })
    }
}

/// Any signer, as it travels on the wire: a bundle or a rooted reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signer<'a> {
    Bundle(Bundle<'a>),
    Rooted(RootedRef),
}

impl<'a> Signer<'a> {
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        match bytes.get(1).copied().and_then(Kind::from_u8)? {
            Kind::Rooted => RootedRef::parse(bytes).map(Signer::Rooted),
            _ => Bundle::parse(bytes).map(Signer::Bundle),
        }
    }

    pub fn kind(&self) -> Kind {
        match self {
            Signer::Bundle(b) => b.kind,
            Signer::Rooted(_) => Kind::Rooted,
        }
    }

    /// The SID this signer claims. Bound only once a signature verifies.
    pub fn service_id(&self) -> ServiceId {
        match self {
            Signer::Bundle(b) => b.service_id(),
            Signer::Rooted(r) => r.sid,
        }
    }
}

// ---------------------------------------------------------------------------
// Signature container
// ---------------------------------------------------------------------------

/// Largest single signature entry accepted (the largest SLH-DSA sets are
/// about 50 KB).
const MAX_SIGNATURE_ENTRY: usize = 256 * 1024;

/// Encode a signature container. `parts` must be strictly increasing by
/// algorithm.
pub fn encode_signature(parts: &[(u32, &[u8])]) -> Vec<u8> {
    assert!(!parts.is_empty() && parts.len() <= 255);
    assert!(parts.windows(2).all(|w| w[0].0 < w[1].0), "signature parts out of order");
    let mut out = vec![parts.len() as u8];
    for (a, sig) in parts {
        out.extend_from_slice(&a.to_be_bytes());
        out.extend_from_slice(&(sig.len() as u32).to_be_bytes());
        out.extend_from_slice(sig);
    }
    out
}

/// Split a signature container into `(algo, bytes)` entries, strictly
/// increasing by algorithm. `None` if it isn't canonical.
pub fn parse_signature(sig: &[u8]) -> Option<Vec<(u32, &[u8])>> {
    let (&count, mut rest) = sig.split_first()?;
    if count == 0 {
        return None;
    }
    let mut parts: Vec<(u32, &[u8])> = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let (a, r) = read_u32(rest)?;
        let (len, r) = read_u32(r)?;
        let len = len as usize;
        if len > MAX_SIGNATURE_ENTRY || r.len() < len {
            return None;
        }
        if parts.last().is_some_and(|(prev, _)| *prev >= a) {
            return None;
        }
        let (data, tail) = r.split_at(len);
        parts.push((a, data));
        rest = tail;
    }
    rest.is_empty().then_some(parts)
}

/// The signature rule (spec, "Signatures and trust policy"):
///
/// 1. `R` = the keys whose algorithm is in `trusted`; it must not be empty;
/// 2. every key in `R` has an entry, and it verifies;
/// 3. an entry for a key not in `R` but in `keys` is ignored; an entry for an
///    algorithm not in `keys` refuses the signature.
///
/// `keys` has one key per algorithm. `verify(algo, key, entry)` checks one
/// entry; it is only called for trusted algorithms.
pub fn check_signature(
    keys: &[(u32, &[u8])],
    trusted: &[u32],
    sig: &[u8],
    mut verify: impl FnMut(u32, &[u8], &[u8]) -> bool,
) -> bool {
    let Some(parts) = parse_signature(sig) else {
        return false;
    };
    if parts.iter().any(|(a, _)| !keys.iter().any(|(k, _)| k == a)) {
        return false;
    }
    let mut required = keys.iter().filter(|(a, _)| trusted.contains(a)).peekable();
    if required.peek().is_none() {
        return false;
    }
    required.all(|(a, key)| match parts.iter().find(|(p, _)| p == a) {
        Some((_, entry)) => verify(*a, key, entry),
        None => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn machine() -> Vec<u8> {
        encode(
            Kind::Machine,
            &[
                (algo::MLDSA44, SlotData::Key(&[1; 1312])),
                (algo::MLDSA87, SlotData::Leaf(leaf(algo::MLDSA87, &[2; 2592]))),
                (algo::SLHDSA_SHAKE_128F, SlotData::Leaf(leaf(algo::SLHDSA_SHAKE_128F, &[3; 32]))),
            ],
        )
    }

    #[test]
    fn hash_is_shake256_with_a_length_prefixed_label() {
        use sha3::digest::{ExtendableOutput, Update, XofReader};
        let mut x = sha3::Shake256::default();
        x.update(&[3u8]);
        x.update(b"abc");
        x.update(b"data");
        let mut want = [0u8; 32];
        x.finalize_xof().read(&mut want);
        assert_eq!(h("abc", &[b"da", b"ta"]), want);
    }

    #[test]
    fn blake_branch_matches_reference_at_padding_boundaries() {
        // Sized to include the one-byte length and four-byte label.
        let data: Vec<u8> = (0..=255).collect();
        for (len, expected) in [
            (106, "928c38262999df3f61d525a13d05d569235cfe94e9070674e6c41f2811ac77ab"),
            (107, "7ee3c0eda4fded1d86d6729b09720d1c95ea02f9a99c14ceed841fccb1d7a522"),
            (123, "939082a4b61b14dd4e5d9d63a2eee4165d86bae7748ca0756fb8f8fddc9049e9"),
            (124, "4bdf9e6d12737c0239c193751d50cd478087cb32a1467561e7fe1b48d6d71f92"),
        ] {
            let digest = h64("test", &[&data[..47], &data[47..len]]);
            assert_eq!(crate::hex(&digest[32..]), expected);
        }
    }

    #[test]
    fn sid_matches_independent_hash_vectors() {
        let key_leaf = leaf(algo::P521, &[7; 67]);
        let sid = service_id_of(Kind::Direct, &[key_leaf]);
        assert_eq!(crate::hex(sid.as_bytes()), "4ac222256a1dd5e9dfc79741afd62f0e65209815bdd16aae29853f5b1d0f271f8dd36fd1d592d3536f4605533fffd1e04856fe7a2d78cd79fd4a2e8809be2547");

        let mut changed = key_leaf;
        changed[0] ^= 1;
        let other = service_id_of(Kind::Direct, &[changed]);
        assert_ne!(sid.0[..32], other.0[..32]);
        assert_eq!(sid.0[32..], other.0[32..]);

        changed = key_leaf;
        changed[32] ^= 1;
        let other = service_id_of(Kind::Direct, &[changed]);
        assert_eq!(sid.0[..32], other.0[..32]);
        assert_ne!(sid.0[32..], other.0[32..]);
    }

    #[test]
    fn roundtrip_and_ids() {
        let bytes = machine();
        let b = Bundle::parse(&bytes).unwrap();
        assert_eq!(b.kind, Kind::Machine);
        assert_eq!(b.key(algo::MLDSA44), Some(&[1u8; 1312][..]));
        assert_eq!(b.key(algo::MLDSA87), None);
        assert_eq!(b.revealed().len(), 1);
        assert_ne!(b.service_id().0, b.peer_id().0);
    }

    #[test]
    fn revealing_a_backup_keeps_the_id() {
        let revealed = encode(
            Kind::Machine,
            &[
                (algo::MLDSA44, SlotData::Leaf(leaf(algo::MLDSA44, &[1; 1312]))),
                (algo::MLDSA87, SlotData::Key(&[2; 2592])),
                (algo::SLHDSA_SHAKE_128F, SlotData::Leaf(leaf(algo::SLHDSA_SHAKE_128F, &[3; 32]))),
            ],
        );
        let before = machine();
        assert_eq!(
            Bundle::parse(&before).unwrap().peer_id(),
            Bundle::parse(&revealed).unwrap().peer_id()
        );
    }

    #[test]
    fn kinds_never_collide() {
        let l = [leaf(algo::P521, &[2; 67])];
        assert_ne!(service_id_of(Kind::Direct, &l), service_id_of(Kind::Rooted, &l));
        assert_ne!(service_id_of(Kind::Machine, &l), service_id_of(Kind::Direct, &l));
        assert_ne!(service_id_of(Kind::Machine, &l).0, peer_id_of(Kind::Machine, &l).0);
    }

    #[test]
    fn noncanonical_rejected() {
        let bytes = machine();
        let mut b = bytes.clone();
        b.push(0);
        assert!(Bundle::parse(&b).is_none(), "trailing byte");
        let mut b = bytes.clone();
        b[0] = VERSION - 1;
        assert!(Bundle::parse(&b).is_none(), "previous identity format");
        let mut b = bytes.clone();
        b[1] = Kind::Rooted as u8;
        assert!(Bundle::parse(&b).is_none(), "rooted kind as a bundle");
        assert!(Bundle::parse(&bytes[..bytes.len() - 1]).is_none());
        assert!(Bundle::parse(&[]).is_none());
        // Out of order.
        let mut b = vec![VERSION, Kind::Direct as u8, 2];
        for a in [algo::P521, algo::MLDSA44] {
            b.extend_from_slice(&a.to_be_bytes());
            b.push(FORM_LEAF);
            b.extend_from_slice(&64u32.to_be_bytes());
            b.extend_from_slice(&[0; 64]);
        }
        assert!(Bundle::parse(&b).is_none());
        // A known algorithm revealed with the wrong length.
        let mut b = vec![VERSION, Kind::Direct as u8, 1];
        b.extend_from_slice(&algo::P521.to_be_bytes());
        b.push(FORM_KEY);
        b.extend_from_slice(&66u32.to_be_bytes());
        b.extend_from_slice(&[0; 66]);
        assert!(Bundle::parse(&b).is_none());
    }

    #[test]
    fn unknown_algorithms_are_carried_not_refused() {
        // A later release's backup, revealed: parsed, so the id still
        // matches, and left to the trust policy to ignore.
        let mut b = vec![VERSION, Kind::Machine as u8, 1];
        b.extend_from_slice(&0x0000_0777u32.to_be_bytes());
        b.push(FORM_KEY);
        b.extend_from_slice(&5u32.to_be_bytes());
        b.extend_from_slice(&[9; 5]);
        let parsed = Bundle::parse(&b).unwrap();
        assert_eq!(parsed.revealed(), vec![(0x777, &[9u8; 5][..])]);
    }

    #[test]
    fn signers_parse_both_forms() {
        let r = RootedRef {
            sid: ServiceId([4; 64]),
            cert_id: [5; 32],
        };
        let enc = r.encode();
        assert_eq!(Signer::parse(&enc), Some(Signer::Rooted(r)));
        assert_eq!(Signer::parse(&enc).unwrap().service_id(), ServiceId([4; 64]));
        let m = machine();
        assert_eq!(Signer::parse(&m).unwrap().kind(), Kind::Machine);
        assert!(Signer::parse(&enc[..enc.len() - 1]).is_none());
    }

    #[test]
    fn signature_container() {
        let sig = encode_signature(&[(algo::MLDSA44, &[1; 10]), (algo::P521, &[2; 132])]);
        let parts = parse_signature(&sig).unwrap();
        assert_eq!(parts, vec![(algo::MLDSA44, &[1u8; 10][..]), (algo::P521, &[2u8; 132][..])]);
        let mut long = sig.clone();
        long.push(0);
        assert!(parse_signature(&long).is_none());
        assert!(parse_signature(&[0]).is_none(), "empty container");
        // Out of order.
        let mut bad = vec![2u8];
        for a in [algo::P521, algo::MLDSA44] {
            bad.extend_from_slice(&a.to_be_bytes());
            bad.extend_from_slice(&1u32.to_be_bytes());
            bad.push(0);
        }
        assert!(parse_signature(&bad).is_none());
    }

    /// A fake verifier: an entry is valid iff it equals the key.
    fn eq(_: u32, key: &[u8], entry: &[u8]) -> bool {
        key == entry
    }

    #[test]
    fn signature_rule() {
        let (a, b) = (algo::MLDSA87, algo::SLHDSA_SHAKE_256S);
        let keys: [(u32, &[u8]); 2] = [(a, b"ka"), (b, b"kb")];
        let both = encode_signature(&[(a, b"ka"), (b, b"kb")]);
        let only_a = encode_signature(&[(a, b"ka")]);
        let bad_b = encode_signature(&[(a, b"ka"), (b, b"xx")]);

        // Both trusted: both must sign.
        assert!(check_signature(&keys, &[a, b], &both, eq));
        assert!(!check_signature(&keys, &[a, b], &only_a, eq), "no downgrade");
        assert!(!check_signature(&keys, &[a, b], &bad_b, eq));
        // b distrusted (broken): a alone carries it, and b's entry, even a
        // bad one, is ignored.
        assert!(check_signature(&keys, &[a], &only_a, eq));
        assert!(check_signature(&keys, &[a], &bad_b, eq));
        // Nothing trusted: refused.
        assert!(!check_signature(&keys, &[], &both, eq));
        assert!(!check_signature(&keys, &[algo::MLDSA44], &both, eq));
        // An entry for an algorithm the signer has no key for: refused.
        let extra = encode_signature(&[(algo::MLDSA44, b"zz"), (a, b"ka"), (b, b"kb")]);
        assert!(!check_signature(&keys, &[a, b], &extra, eq));
    }
}
