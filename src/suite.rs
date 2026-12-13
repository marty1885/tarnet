//! Hash and cipher registries (`docs/spec/agility.md`): the implementations
//! behind [`HashId`] and [`CipherId`], and the local policy that ranks and
//! refuses them.
//!
//! Every entry is self-contained: no cipher operation touches another cipher
//! or a registry hash, so refusing any one entry never takes another down.

use chacha20poly1305::aead::{Aead, Payload};
use ctr::cipher::{
    self, BlockDecrypt, BlockEncrypt, InnerIvInit, KeyInit, KeyIvInit, StreamCipher,
};
use zeroize::Zeroizing;

pub use tarnet_api::suite::{Choice, CipherId, HashId, Offer, OfferError, MAX_OFFER};
pub use tarnet_api::types::KemAlgo;

type Aes256 = aes::Aes256;
type Serpent = serpent::Serpent;
type GcmOf<C> = aes_gcm::AesGcm<C, aes_gcm::aead::consts::U12>;

// ── Hashes ──────────────────────────────────────────────────────────────────

/// The two operations every hash entry provides.
pub trait HashOps: Copy {
    /// `hash(label, data, n)`: an unkeyed digest, or a KDF when `data` starts
    /// with a secret. Fills `out`.
    fn hash_into(self, label: &str, data: &[&[u8]], out: &mut [u8]);

    /// `mac(key, label, data, n)`: a keyed MAC. Fills `out`.
    fn mac_into(self, key: &[u8; 32], label: &str, data: &[&[u8]], out: &mut [u8]);

    /// [`hash_into`](Self::hash_into) with a 32-byte output.
    fn hash(self, label: &str, data: &[&[u8]]) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.hash_into(label, data, &mut out);
        out
    }

    /// [`hash`](Self::hash) for a secret: the result is zeroized on drop.
    fn kdf(self, label: &str, data: &[&[u8]]) -> Zeroizing<[u8; 32]> {
        let mut out = Zeroizing::new([0u8; 32]);
        self.hash_into(label, data, &mut *out);
        out
    }

    /// [`mac_into`](Self::mac_into) with a 16-byte tag.
    fn mac16(self, key: &[u8; 32], label: &str, data: &[&[u8]]) -> [u8; 16] {
        let mut out = [0u8; 16];
        self.mac_into(key, label, data, &mut out);
        out
    }
}

impl HashOps for HashId {
    fn hash_into(self, label: &str, data: &[&[u8]], out: &mut [u8]) {
        match self {
            HashId::Blake3 => {
                let mut h = blake3::Hasher::new_derive_key(label);
                for d in data {
                    h.update(d);
                }
                h.finalize_xof().fill(out);
            }
            HashId::Shake256 => tarnet_api::bundle::h_into(label, data, out),
        }
    }

    fn mac_into(self, key: &[u8; 32], label: &str, data: &[&[u8]], out: &mut [u8]) {
        match self {
            HashId::Blake3 => {
                assert!(label.len() <= 255, "labels are at most 255 bytes");
                let mut h = blake3::Hasher::new_keyed(key);
                h.update(&[label.len() as u8]);
                h.update(label.as_bytes());
                for d in data {
                    h.update(d);
                }
                h.finalize_xof().fill(out);
            }
            HashId::Shake256 => kmac256(key, label.as_bytes(), data, out),
        }
    }
}

/// NIST SP 800-185 `left_encode`.
fn left_encode(x: u64, out: &mut Vec<u8>) {
    let bytes = x.to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count().min(7);
    out.push((8 - skip) as u8);
    out.extend_from_slice(&bytes[skip..]);
}

/// NIST SP 800-185 `right_encode`.
fn right_encode(x: u64, out: &mut Vec<u8>) {
    let bytes = x.to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count().min(7);
    out.extend_from_slice(&bytes[skip..]);
    out.push((8 - skip) as u8);
}

/// KMAC256 (NIST SP 800-185): `K = key`, `X = data`, `L = 8·out.len()`,
/// `S = custom`.
fn kmac256(key: &[u8], custom: &[u8], data: &[&[u8]], out: &mut [u8]) {
    use sha3::digest::{ExtendableOutput, Update, XofReader};
    const RATE: usize = 136; // SHAKE256/cSHAKE256 rate in bytes

    let core = sha3::CShake256Core::new_with_function_name(b"KMAC", custom);
    let mut h = sha3::CShake256::from_core(core);

    // bytepad(encode_string(K), 136)
    let mut pad = Zeroizing::new(Vec::with_capacity(2 * RATE));
    left_encode(RATE as u64, &mut pad);
    left_encode(8 * key.len() as u64, &mut pad);
    pad.extend_from_slice(key);
    while pad.len() % RATE != 0 {
        pad.push(0);
    }
    h.update(&pad);
    for d in data {
        h.update(d);
    }
    let mut tail = Vec::with_capacity(9);
    right_encode(8 * out.len() as u64, &mut tail);
    h.update(&tail);
    h.finalize_xof().read(out);
}

// ── Ciphers ─────────────────────────────────────────────────────────────────

/// The operations every cipher entry provides. Keys are 32 bytes.
pub trait CipherOps: Copy {
    /// AEAD seal, 16-byte tag appended. Each `(key, nonce)` pair must be used
    /// once: callers use a single-use key with a zero nonce, or a counter
    /// nonce (`docs/spec/agility.md`, "Ciphers").
    fn seal(self, key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> Vec<u8>;

    /// AEAD open; `None` if the tag doesn't verify.
    fn open(self, key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> Option<Vec<u8>>;

    /// XOR the keystream for `(key, nonce)` into `buf`.
    fn apply_stream(self, key: &[u8; 32], nonce: &[u8; 16], buf: &mut [u8]);

    /// A keyed permutation on 128-bit blocks.
    fn prp(self, key: &[u8; 32]) -> Prp;
}

/// The zero nonce, for single-use keys.
pub const ZERO_NONCE: [u8; 12] = [0; 12];

/// The counter nonce `0⁴ || seq`.
pub fn counter_nonce(seq: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&seq.to_be_bytes());
    n
}

impl CipherOps for CipherId {
    fn seal(self, key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> Vec<u8> {
        let payload = Payload { msg: pt, aad };
        let out = match self {
            CipherId::ChaCha => chacha20poly1305::ChaCha20Poly1305::new(key.into()).encrypt(nonce.into(), payload),
            CipherId::Aes => aes_gcm::Aes256Gcm::new(key.into()).encrypt(nonce.into(), payload),
            CipherId::Serpent => serpent_gcm(key).encrypt(nonce.into(), payload),
        };
        out.expect("AEAD encryption of an in-memory buffer cannot fail")
    }

    fn open(self, key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
        let payload = Payload { msg: ct, aad };
        match self {
            CipherId::ChaCha => chacha20poly1305::ChaCha20Poly1305::new(key.into()).decrypt(nonce.into(), payload),
            CipherId::Aes => aes_gcm::Aes256Gcm::new(key.into()).decrypt(nonce.into(), payload),
            CipherId::Serpent => serpent_gcm(key).decrypt(nonce.into(), payload),
        }
        .ok()
    }

    fn apply_stream(self, key: &[u8; 32], nonce: &[u8; 16], buf: &mut [u8]) {
        match self {
            CipherId::ChaCha => {
                let mut n = [0u8; 24];
                n[..16].copy_from_slice(nonce);
                chacha20::XChaCha20::new(key.into(), &n.into()).apply_keystream(buf);
            }
            CipherId::Aes => block_ctr(Aes256::new(key.into()), nonce, buf),
            CipherId::Serpent => block_ctr(serpent_256(key), nonce, buf),
        }
    }

    fn prp(self, key: &[u8; 32]) -> Prp {
        match self {
            CipherId::ChaCha => {
                let mut round_keys = Box::new([[0u8; 32]; FEISTEL_ROUNDS]);
                for (i, k) in round_keys.iter_mut().enumerate() {
                    let mut nonce = [0u8; 16];
                    nonce[0] = i as u8;
                    CipherId::ChaCha.apply_stream(key, &nonce, k);
                }
                Prp(PrpInner::ChaCha(round_keys))
            }
            CipherId::Aes => Prp(PrpInner::Aes(Box::new(Aes256::new(key.into())))),
            CipherId::Serpent => Prp(PrpInner::Serpent(Box::new(serpent_256(key)))),
        }
    }
}

/// Serpent with a 256-bit key. The crate's fixed key size is 128 bits; its
/// variable-length constructor takes the full 32 bytes.
fn serpent_256(key: &[u8; 32]) -> Serpent {
    Serpent::new_from_slice(key).expect("Serpent accepts 32-byte keys")
}

/// GCM (SP 800-38D) over Serpent-256.
fn serpent_gcm(key: &[u8; 32]) -> GcmOf<Serpent> {
    GcmOf::<Serpent>::from(serpent_256(key))
}

/// CTR keystream whose first counter block is `E(key, nonce)`, so that
/// sequential nonces never produce overlapping keystreams.
fn block_ctr<C>(c: C, nonce: &[u8; 16], buf: &mut [u8])
where
    C: BlockEncrypt + cipher::BlockCipher + cipher::BlockSizeUser<BlockSize = cipher::consts::U16>,
{
    let mut iv = cipher::Block::<C>::clone_from_slice(nonce);
    c.encrypt_block(&mut iv);
    let core = ctr::CtrCore::<C, ctr::flavors::Ctr128BE>::inner_iv_init(c, &iv);
    cipher::StreamCipherCoreWrapper::from_core(core).apply_keystream(buf);
}

const FEISTEL_ROUNDS: usize = 8;

/// A keyed 128-bit permutation (`prp` / `prp⁻¹`), prepared once per key.
pub struct Prp(PrpInner);

enum PrpInner {
    /// Round keys of the ChaCha Feistel network.
    ChaCha(Box<[[u8; 32]; FEISTEL_ROUNDS]>),
    Aes(Box<Aes256>),
    Serpent(Box<Serpent>),
}

impl Drop for PrpInner {
    fn drop(&mut self) {
        if let PrpInner::ChaCha(keys) = self {
            zeroize::Zeroize::zeroize(&mut **keys);
        }
    }
}

/// The ChaCha Feistel round function: the first 8 bytes of the ChaCha20
/// keystream under the round key, with the half block as nonce.
fn feistel_f(round_key: &[u8; 32], half: &[u8; 8]) -> [u8; 8] {
    let mut nonce = [0u8; 12];
    nonce[..8].copy_from_slice(half);
    let mut out = [0u8; 8];
    chacha20::ChaCha20::new(round_key.into(), &nonce.into()).apply_keystream(&mut out);
    out
}

impl Prp {
    pub fn encrypt(&self, block: &mut [u8; 16]) {
        match &self.0 {
            PrpInner::ChaCha(keys) => {
                let (mut l, mut r) = split(block);
                for k in keys.iter() {
                    xor8(&mut r, &feistel_f(k, &l));
                    std::mem::swap(&mut l, &mut r);
                }
                join(block, &l, &r);
            }
            PrpInner::Aes(c) => c.encrypt_block(block.into()),
            PrpInner::Serpent(c) => c.encrypt_block(block.into()),
        }
    }

    pub fn decrypt(&self, block: &mut [u8; 16]) {
        match &self.0 {
            PrpInner::ChaCha(keys) => {
                let (mut l, mut r) = split(block);
                for k in keys.iter().rev() {
                    std::mem::swap(&mut l, &mut r);
                    xor8(&mut r, &feistel_f(k, &l));
                }
                join(block, &l, &r);
            }
            PrpInner::Aes(c) => c.decrypt_block(block.into()),
            PrpInner::Serpent(c) => c.decrypt_block(block.into()),
        }
    }
}

fn split(block: &[u8; 16]) -> ([u8; 8], [u8; 8]) {
    (block[..8].try_into().unwrap(), block[8..].try_into().unwrap())
}

fn join(block: &mut [u8; 16], l: &[u8; 8], r: &[u8; 8]) {
    block[..8].copy_from_slice(l);
    block[8..].copy_from_slice(r);
}

fn xor8(a: &mut [u8; 8], b: &[u8; 8]) {
    for (x, y) in a.iter_mut().zip(b) {
        *x ^= y;
    }
}

// ── Policy ──────────────────────────────────────────────────────────────────

/// Ranking of every hash this build trusts, best first (wire v13).
pub const DEFAULT_HASHES: &[HashId] = &[HashId::Blake3, HashId::Shake256];
/// Ranking of every cipher this build trusts, best first (wire v13).
pub const DEFAULT_CIPHERS: &[CipherId] = &[CipherId::ChaCha, CipherId::Aes, CipherId::Serpent];
/// Ranking of every KEM this build trusts, best first (wire v13).
/// HQC is accepted, not preferred: a lattice break is then a `refuse`
/// setting, not new code.
pub const DEFAULT_KEMS: &[KemAlgo] = &[KemAlgo::MlKem1024P521, KemAlgo::Hqc256P521];

/// The local policy: the entries this node trusts, best first. The first of
/// each list is preferred, the rest accepted; anything absent is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuitePolicy {
    hashes: Vec<HashId>,
    ciphers: Vec<CipherId>,
    kems: Vec<KemAlgo>,
}

impl Default for SuitePolicy {
    fn default() -> Self {
        Self {
            hashes: DEFAULT_HASHES.to_vec(),
            ciphers: DEFAULT_CIPHERS.to_vec(),
            kems: DEFAULT_KEMS.to_vec(),
        }
    }
}

impl SuitePolicy {
    /// A policy with its own ranking. Lists must be non-empty, without
    /// repeats, and at most [`MAX_OFFER`] long.
    pub fn ranked(hashes: Vec<HashId>, ciphers: Vec<CipherId>) -> Result<Self, String> {
        fn check<T: PartialEq>(list: &[T], what: &str) -> Result<(), String> {
            if list.is_empty() {
                return Err(format!("no {what} left to use"));
            }
            if list.len() > MAX_OFFER {
                return Err(format!("more than {MAX_OFFER} {what}es"));
            }
            if list.iter().enumerate().any(|(i, x)| list[..i].contains(x)) {
                return Err(format!("a {what} is listed twice"));
            }
            Ok(())
        }
        check(&hashes, "hash")?;
        check(&ciphers, "cipher")?;
        Ok(Self { hashes, ciphers, kems: DEFAULT_KEMS.to_vec() })
    }

    /// This policy with its own KEM ranking (same rules as [`Self::ranked`]).
    pub fn with_kems(mut self, kems: Vec<KemAlgo>) -> Result<Self, String> {
        if kems.is_empty() {
            return Err("no KEM left to use".into());
        }
        if kems.len() > MAX_OFFER || kems.iter().enumerate().any(|(i, x)| kems[..i].contains(x)) {
            return Err("KEM list too long or repeating".into());
        }
        self.kems = kems;
        Ok(self)
    }

    /// The default ranking with the named entries refused (`[crypto] refuse`).
    /// A name may be a hash, a cipher or a KEM. Refusing every entry of one
    /// registry is an error: the node could talk to nobody.
    pub fn refusing(names: &[String]) -> Result<Self, String> {
        let mut policy = Self::default();
        for name in names {
            if let Some(h) = HashId::from_name(name) {
                policy.hashes.retain(|x| *x != h);
            } else if let Some(c) = CipherId::from_name(name) {
                policy.ciphers.retain(|x| *x != c);
            } else if let Some(k) = KemAlgo::from_name(name) {
                policy.kems.retain(|x| *x != k);
            } else {
                // Not ours to refuse: a release that dropped it, or a newer
                // config. Refusing what isn't implemented changes nothing.
                log::warn!("crypto.refuse: {name:?} is not a hash, cipher, KEM or signature algorithm this build has; ignored");
            }
        }
        Self::ranked(policy.hashes, policy.ciphers)
            .and_then(|p| p.with_kems(policy.kems))
            .map_err(|e| format!("crypto.refuse leaves {e}"))
    }

    pub fn hashes(&self) -> &[HashId] {
        &self.hashes
    }

    pub fn ciphers(&self) -> &[CipherId] {
        &self.ciphers
    }

    pub fn kems(&self) -> &[KemAlgo] {
        &self.kems
    }

    /// The KEM this node uses when it must pick before hearing the peer
    /// (the link Hello's key share).
    pub fn preferred_kem(&self) -> KemAlgo {
        self.kems[0]
    }

    /// The first KEM in this node's ranking that `offer` lists.
    pub fn choose_kem(&self, offer: &Offer) -> Option<KemAlgo> {
        self.kems.iter().copied().find(|k| offer.has_kem(*k))
    }

    /// Check a KEM named by a peer or an object: known and not refused.
    pub fn accept_kem(&self, id: u8) -> Option<KemAlgo> {
        KemAlgo::from_u8(id).ok().filter(|k| self.kems.contains(k))
    }

    /// The preferred pair: what this node writes objects with.
    pub fn preferred(&self) -> Choice {
        Choice {
            hash: self.hashes[0],
            cipher: self.ciphers[0],
        }
    }

    /// Everything this node accepts, best first.
    pub fn offer(&self) -> Offer {
        Offer {
            hashes: self.hashes.iter().map(|h| h.as_u16()).collect(),
            ciphers: self.ciphers.iter().map(|c| c.as_u16()).collect(),
            kems: self.kems.iter().map(|k| k.as_u8()).collect(),
        }
    }

    /// The chooser's rule: for each registry, the first entry in this node's
    /// ranking that the offer lists. `None` if the offer shares no hash or no
    /// cipher with this node.
    pub fn choose(&self, offer: &Offer) -> Option<Choice> {
        Some(Choice {
            hash: self.hashes.iter().copied().find(|h| offer.has_hash(*h))?,
            cipher: self.ciphers.iter().copied().find(|c| offer.has_cipher(*c))?,
        })
    }

    /// Check a pair named by a peer or an object: known and not refused.
    pub fn accept(&self, hash: u16, cipher: u16) -> Option<Choice> {
        let hash = HashId::from_u16(hash).filter(|h| self.hashes.contains(h))?;
        let cipher = CipherId::from_u16(cipher).filter(|c| self.ciphers.contains(c))?;
        Some(Choice { hash, cipher })
    }

    /// Whether a choice an offerer received is one it may accept: within its
    /// own offer (so not refused).
    pub fn accepts(&self, choice: &Choice) -> bool {
        self.hashes.contains(&choice.hash) && self.ciphers.contains(&choice.cipher)
    }
}

static POLICY: std::sync::RwLock<Option<SuitePolicy>> = std::sync::RwLock::new(None);

/// The node's policy (`[crypto]` in the config; the default until set).
/// Process-wide: every link, circuit and object this process makes or
/// accepts follows it.
pub fn policy() -> SuitePolicy {
    POLICY.read().unwrap().clone().unwrap_or_default()
}

/// Install the node's policy. Called once at startup from the config.
pub fn set_policy(policy: SuitePolicy) {
    *POLICY.write().unwrap() = Some(policy);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn key() -> [u8; 32] {
        std::array::from_fn(|i| i as u8)
    }
    fn n12() -> [u8; 12] {
        std::array::from_fn(|i| 0xa0 + i as u8)
    }
    fn n16() -> [u8; 16] {
        std::array::from_fn(|i| 0xb0 + i as u8)
    }
    const AAD: &str = "74617266657420616164";
    const PT: &[u8] = b"The quick brown fox jumps over the lazy dog";

    // Vectors from Botan 3.14 (`botan cipher`) and OpenSSL 4.1 (`openssl mac
    // KMAC256`), independent of the crates used here.

    #[test]
    fn aead_matches_independent_implementations() {
        let cases = [
            (CipherId::ChaCha, "58c31d7f3c93abcecb2f9166938d93dbfb31ab9f291f0dd3c7f8b4c71410e37804e536e6cfb386aaa2a39294f3304368a67f38134021e5d0650d48"),
            (CipherId::Aes, "b270190d34be6bdc0945e5a1680daefe16c32130f8c22f1cef2e49f01ad95575ba136793ce582a1d3bf3635c278d33908a30c4f880292e086e4efa"),
            (CipherId::Serpent, "fa20f17a51e54f965425e182985ed4f8f16684f0669d6b6e9b443e04e83b65e8a858e1f9fd56e75d0a9dc155dddb041814e418fe80e203a78b10cc"),
        ];
        for (c, expected) in cases {
            let ct = c.seal(&key(), &n12(), &hex(AAD), PT);
            assert_eq!(ct, hex(expected), "{c}");
            assert_eq!(c.open(&key(), &n12(), &hex(AAD), &ct).as_deref(), Some(PT), "{c}");
            let mut bad = ct.clone();
            bad[0] ^= 1;
            assert_eq!(c.open(&key(), &n12(), &hex(AAD), &bad), None, "{c}");
            assert_eq!(c.open(&key(), &n12(), b"other", &ct), None, "{c}");
        }
    }

    #[test]
    fn streams_match_independent_implementations() {
        let cases = [
            (CipherId::ChaCha, "e267fc111e53e578e2796f3aea2bf960c02e08252f10d2148e73e383f901ba7d22c5bfee6fce8859a54f3c4a28b5b47ff44c32ebf51524ae6ff53fbbf83f6a9b"),
            (CipherId::Aes, "39d34cc2b29d1cedb2bab5e4176202f31aa219b02ce4c21594aeb47db3ec716a9d87dd59081c7e94b6756b94852bf62807679e665a221b62adca988629c99b53"),
            (CipherId::Serpent, "d453a9bb6957be2de720998ed14df6c617b0af975dd812ec644f63fc07d19f5b5e32a02749024b1e908030cee396550e1fab2cff47c980657294d78366de4ce1"),
        ];
        for (c, expected) in cases {
            let mut buf = [0u8; 64];
            c.apply_stream(&key(), &n16(), &mut buf);
            assert_eq!(buf.to_vec(), hex(expected), "{c}");
        }
    }

    #[test]
    fn block_permutations_match_independent_implementations() {
        for (c, expected) in [
            (CipherId::Aes, "600d07a3b9b2c4e4082153d6d1707aa6"),
            (CipherId::Serpent, "a016ad066422cf3dd0ac53e2de2b70ec"),
        ] {
            let mut b = n16();
            c.prp(&key()).encrypt(&mut b);
            assert_eq!(b.to_vec(), hex(expected), "{c}");
        }
        // NESSIE: Serpent-256, all-zero key and plaintext.
        let mut b = [0u8; 16];
        CipherId::Serpent.prp(&[0; 32]).encrypt(&mut b);
        assert_eq!(b.to_vec(), hex("49672ba898d98df95019180445491089"));
    }

    #[test]
    fn every_prp_inverts_and_is_keyed() {
        for c in CipherId::ALL {
            let p = c.prp(&key());
            let other = c.prp(&[7; 32]);
            for seed in 0u8..32 {
                let orig: [u8; 16] = std::array::from_fn(|i| seed.wrapping_mul(31).wrapping_add(i as u8));
                let mut b = orig;
                p.encrypt(&mut b);
                assert_ne!(b, orig, "{c}");
                let mut b2 = orig;
                other.encrypt(&mut b2);
                assert_ne!(b, b2, "{c}");
                p.decrypt(&mut b);
                assert_eq!(b, orig, "{c}");
            }
        }
    }

    #[test]
    fn kmac256_matches_openssl() {
        let mut out = [0u8; 32];
        kmac256(&key(), b"tarnet test label", &[b"tarnet ", b"kmac data"], &mut out);
        assert_eq!(out.to_vec(), hex("20cf87c4cff38fd2c6392d8e623828e0fd48243f953b3fa9fb24f346e1055eab"));
        // L is an input, so a shorter tag is not a prefix of the longer one.
        let tag = HashId::Shake256.mac16(&key(), "tarnet test label", &[b"tarnet kmac data"]);
        assert_eq!(tag.to_vec(), hex("1050914a15ef75010897a064669bdf40"));
    }

    #[test]
    fn hashes_match_their_definitions() {
        // BLAKE3: derive_key mode with the label as context, as v12's `kdf`.
        let secret = [9u8; 32];
        assert_eq!(
            HashId::Blake3.hash("tarnet epoch v2", &[&secret]),
            blake3::derive_key("tarnet epoch v2", &secret)
        );
        // SHAKE256 is the identity hash H.
        assert_eq!(
            HashId::Shake256.hash("tarnet test", &[b"a", b"bc"]),
            tarnet_api::bundle::h("tarnet test", &[b"abc"])
        );
        // Labels separate MACs under one key.
        for h in HashId::ALL {
            assert_ne!(h.mac16(&key(), "a", &[b"x"]), h.mac16(&key(), "b", &[b"x"]), "{h}");
            assert_ne!(h.mac16(&key(), "a", &[b"x"]), h.mac16(&[1; 32], "a", &[b"x"]), "{h}");
        }
    }

    #[test]
    fn sp800_185_encodings() {
        let mut v = Vec::new();
        left_encode(0, &mut v);
        assert_eq!(v, [1, 0]);
        v.clear();
        left_encode(136, &mut v);
        assert_eq!(v, [1, 136]);
        v.clear();
        left_encode(256, &mut v);
        assert_eq!(v, [2, 1, 0]);
        v.clear();
        right_encode(256, &mut v);
        assert_eq!(v, [1, 0, 2]);
    }

    #[test]
    fn policy_chooses_by_its_own_ranking() {
        let us = SuitePolicy::default();
        // The peer prefers SHAKE256 and Serpent; we still pick by our ranking.
        let offer = Offer { hashes: vec![2, 1], ciphers: vec![3, 1], kems: vec![4] };
        assert_eq!(
            us.choose(&offer),
            Some(Choice { hash: HashId::Blake3, cipher: CipherId::ChaCha })
        );
        // Unknown ids from a newer peer are skipped.
        let offer = Offer { hashes: vec![0x7777, 2], ciphers: vec![0x7777, 3], kems: vec![0x77, 4] };
        assert_eq!(
            us.choose(&offer),
            Some(Choice { hash: HashId::Shake256, cipher: CipherId::Serpent })
        );
        // Nothing in common.
        assert_eq!(us.choose(&Offer { hashes: vec![0x7777], ciphers: vec![1], kems: vec![4] }), None);
    }

    #[test]
    fn refusal_removes_entries_and_never_empties_a_registry() {
        let p = SuitePolicy::refusing(&["blake3".into(), "aes".into()]).unwrap();
        assert_eq!(p.hashes(), [HashId::Shake256]);
        assert_eq!(p.ciphers(), [CipherId::ChaCha, CipherId::Serpent]);
        assert_eq!(p.accept(1, 1), None);
        assert!(p.accept(2, 3).is_some());
        assert!(!p.offer().has_hash(HashId::Blake3));

        let serpent_only = SuitePolicy::refusing(&["chacha".into(), "aes".into()]).unwrap();
        assert_eq!(serpent_only.preferred().cipher, CipherId::Serpent);

        assert!(SuitePolicy::refusing(&["blake3".into(), "shake256".into()]).is_err());
        assert!(SuitePolicy::refusing(&["chacha".into(), "aes".into(), "serpent".into()]).is_err());
        // A name this build doesn't have is ignored, not an error (a release may drop one).
        assert!(SuitePolicy::refusing(&["md5".into()]).is_ok());
    }

    #[test]
    fn counter_nonce_layout() {
        assert_eq!(counter_nonce(0x0102), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2]);
    }
}

#[cfg(test)]
mod feistel_vector {
    use super::*;

    /// The ChaCha Feistel `prp` has no outside reference (it is ours,
    /// `docs/spec/agility.md`); this frozen vector catches any change to it.
    #[test]
    fn chacha_prp_frozen_vector() {
        let key: [u8; 32] = std::array::from_fn(|i| i as u8);
        let mut b: [u8; 16] = std::array::from_fn(|i| 0xb0 + i as u8);
        CipherId::ChaCha.prp(&key).encrypt(&mut b);
        let got: String = b.iter().map(|x| format!("{x:02x}")).collect();
        // Cross-checked by recomputing the network with Botan's ChaCha(20).
        assert_eq!(got, "0900c12135295ba3c6d2f2a10addc354");
    }
}
