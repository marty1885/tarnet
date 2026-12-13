//! Non-generic wrappers over the primitives tarnet signs and agrees keys with:
//! ML-KEM-1024 (FIPS 203), ML-DSA-44/65/87 (FIPS 204), SLH-DSA (FIPS 205) and
//! P-521 (ECDSA and ECDH).
//!
//! The RustCrypto implementations are generic, so their code is compiled in
//! whichever crate instantiates them. Instantiating them here, behind plain
//! functions, lets this one crate be built optimised in debug profiles too:
//! unoptimised, an SLH-DSA signature takes minutes.
//!
//! Nothing here draws randomness: callers pass random bytes in, so this crate
//! needs no RNG and its behaviour is reproducible in tests.

use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// ML-KEM-1024
// ---------------------------------------------------------------------------

pub const MLKEM1024_EK_LEN: usize = 1568;
pub const MLKEM1024_CT_LEN: usize = 1568;

/// An ML-KEM-1024 decapsulation key (FIPS 203).
#[derive(Clone)]
pub struct MlKem1024Dk(Box<ml_kem::DecapsulationKey1024>);

impl MlKem1024Dk {
    /// ML-KEM.KeyGen_internal from the 64-byte seed `d || z`.
    pub fn from_seed(seed: &[u8; 64]) -> Self {
        let seed = ml_kem::Seed::try_from(&seed[..]).expect("64-byte seed");
        Self(Box::new(ml_kem::DecapsulationKey1024::from_seed(seed)))
    }

    /// The encapsulation key, encoded (1568 bytes).
    pub fn encapsulation_key(&self) -> Vec<u8> {
        use ml_kem::KeyExport as _;
        self.0.encapsulation_key().to_bytes().to_vec()
    }

    /// Decapsulate a 1568-byte ciphertext. `None` if it has the wrong length;
    /// a well-formed but wrong ciphertext gives an unrelated secret (implicit
    /// rejection), as FIPS 203 specifies.
    pub fn decapsulate(&self, ct: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
        use ml_kem::Decapsulate as _;
        let ct = ml_kem::Ciphertext::<ml_kem::MlKem1024>::try_from(ct).ok()?;
        Some(Zeroizing::new(self.0.decapsulate(&ct).into()))
    }
}

/// Encapsulate to an encoded ML-KEM-1024 key with the 32 random bytes `m`.
/// Returns `(ciphertext, shared_secret)`, or `None` if the key fails the
/// FIPS 203 input check.
pub fn mlkem1024_encapsulate(ek: &[u8], m: &[u8; 32]) -> Option<(Vec<u8>, Zeroizing<[u8; 32]>)> {
    let ek = ml_kem::Key::<ml_kem::EncapsulationKey1024>::try_from(ek).ok()?;
    let ek = ml_kem::EncapsulationKey1024::new(&ek).ok()?;
    let (ct, ss) = ek.encapsulate_deterministic(&ml_kem::B32::from(*m));
    Some((ct.to_vec(), Zeroizing::new(ss.into())))
}

// ---------------------------------------------------------------------------
// HQC-256 (draft FIPS 207)
// ---------------------------------------------------------------------------

pub const HQC256_EK_LEN: usize = hqc_kem::hqc256::PUBLIC_KEY_SIZE;
pub const HQC256_CT_LEN: usize = hqc_kem::hqc256::CIPHERTEXT_SIZE;

/// An HQC-256 decapsulation key.
#[derive(Clone)]
pub struct Hqc256Dk(Box<hqc_kem::hqc256::DecapsulationKey>);

impl Hqc256Dk {
    /// Key generation from a 32-byte seed (expanded with SHAKE256 inside).
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(Box::new(hqc_kem::hqc256::generate_key_deterministic(seed).1))
    }

    /// The encapsulation key, encoded (7237 bytes).
    pub fn encapsulation_key(&self) -> Vec<u8> {
        self.0.encapsulation_key().as_ref().to_vec()
    }

    /// Decapsulate a 14421-byte ciphertext. `None` if it has the wrong
    /// length; a well-formed but wrong ciphertext gives an unrelated secret
    /// (implicit rejection).
    pub fn decapsulate(&self, ct: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
        let ct = hqc_kem::hqc256::Ciphertext::try_from(ct).ok()?;
        let ss = self.0.decapsulate(&ct);
        Some(Zeroizing::new(ss.as_ref().try_into().ok()?))
    }
}

/// Encapsulate to an encoded HQC-256 key with the random message `m` and
/// salt. Returns `(ciphertext, shared_secret)`, or `None` for a key of the
/// wrong length.
pub fn hqc256_encapsulate(ek: &[u8], m: &[u8; 32], salt: &[u8; 16]) -> Option<(Vec<u8>, Zeroizing<[u8; 32]>)> {
    let ek = hqc_kem::hqc256::EncapsulationKey::try_from(ek).ok()?;
    let (ct, ss) = ek.encapsulate_deterministic(m, salt).ok()?;
    Some((ct.as_ref().to_vec(), Zeroizing::new(ss.as_ref().try_into().ok()?)))
}

// ---------------------------------------------------------------------------
// ML-DSA
// ---------------------------------------------------------------------------

/// An ML-DSA parameter set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlDsa {
    L44,
    L65,
    L87,
}

impl MlDsa {
    pub const fn public_len(self) -> usize {
        match self {
            MlDsa::L44 => 1312,
            MlDsa::L65 => 1952,
            MlDsa::L87 => 2592,
        }
    }

    pub const fn signature_len(self) -> usize {
        match self {
            MlDsa::L44 => 2420,
            MlDsa::L65 => 3309,
            MlDsa::L87 => 4627,
        }
    }
}

enum MlDsaInner {
    L44(Box<ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa44>>),
    L65(Box<ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa65>>),
    L87(Box<ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa87>>),
}

/// An ML-DSA signing key, kept expanded so signing doesn't redo key
/// expansion. The expanded key zeroizes itself on drop.
pub struct MlDsaSk {
    inner: MlDsaInner,
    public: Vec<u8>,
}

/// FIPS 204 pure mode with an empty context: `M' = 0 || 0 || M`.
const PURE_EMPTY_CONTEXT: [u8; 2] = [0, 0];

impl MlDsaSk {
    /// ML-DSA.KeyGen_internal from the 32-byte seed ξ.
    pub fn from_seed(level: MlDsa, xi: &[u8; 32]) -> Self {
        let xi = ml_dsa::Seed::try_from(&xi[..]).expect("32-byte seed");
        macro_rules! make {
            ($p:ty, $v:ident) => {{
                let sk = ml_dsa::ExpandedSigningKey::<$p>::from_seed(&xi);
                let public = sk.verifying_key().encode().to_vec();
                (MlDsaInner::$v(Box::new(sk)), public)
            }};
        }
        let (inner, public) = match level {
            MlDsa::L44 => make!(ml_dsa::MlDsa44, L44),
            MlDsa::L65 => make!(ml_dsa::MlDsa65, L65),
            MlDsa::L87 => make!(ml_dsa::MlDsa87, L87),
        };
        Self { inner, public }
    }

    pub fn public(&self) -> &[u8] {
        &self.public
    }

    /// Sign `msg` (pure mode, empty context). `rnd` is FIPS 204's hedging
    /// randomness: fresh random bytes, or zeros for deterministic signing.
    pub fn sign(&self, msg: &[u8], rnd: &[u8; 32]) -> Vec<u8> {
        let rnd = ml_dsa::B32::from(*rnd);
        let parts: [&[u8]; 2] = [&PURE_EMPTY_CONTEXT, msg];
        match &self.inner {
            MlDsaInner::L44(sk) => sk.sign_internal(&parts, &rnd).encode().to_vec(),
            MlDsaInner::L65(sk) => sk.sign_internal(&parts, &rnd).encode().to_vec(),
            MlDsaInner::L87(sk) => sk.sign_internal(&parts, &rnd).encode().to_vec(),
        }
    }
}

/// Verify an ML-DSA signature (pure mode, empty context). Any malformed key
/// or signature is a failure.
pub fn mldsa_verify(level: MlDsa, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    macro_rules! check {
        ($p:ty) => {{
            let Ok(pk) = ml_dsa::EncodedVerifyingKey::<$p>::try_from(pk) else {
                return false;
            };
            let Ok(sig) = ml_dsa::EncodedSignature::<$p>::try_from(sig) else {
                return false;
            };
            let Some(sig) = ml_dsa::Signature::<$p>::decode(&sig) else {
                return false;
            };
            ml_dsa::VerifyingKey::<$p>::decode(&pk).verify_with_context(msg, &[], &sig)
        }};
    }
    match level {
        MlDsa::L44 => check!(ml_dsa::MlDsa44),
        MlDsa::L65 => check!(ml_dsa::MlDsa65),
        MlDsa::L87 => check!(ml_dsa::MlDsa87),
    }
}

// ---------------------------------------------------------------------------
// SLH-DSA
// ---------------------------------------------------------------------------

/// An SLH-DSA parameter set tarnet uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlhDsa {
    Shake128f,
    Shake256s,
    Sha2_256s,
    /// Only to recognise v2 material in tests; not trusted for anything.
    Sha2_128s,
}

impl SlhDsa {
    /// Bytes of each of SK.seed, SK.prf and PK.seed.
    pub const fn n(self) -> usize {
        match self {
            SlhDsa::Shake128f | SlhDsa::Sha2_128s => 16,
            SlhDsa::Shake256s | SlhDsa::Sha2_256s => 32,
        }
    }

    pub const fn public_len(self) -> usize {
        2 * self.n()
    }

    pub const fn signature_len(self) -> usize {
        match self {
            SlhDsa::Shake128f => 17088,
            SlhDsa::Shake256s | SlhDsa::Sha2_256s => 29792,
            SlhDsa::Sha2_128s => 7856,
        }
    }
}

enum SlhInner {
    Shake128f(Box<slh_dsa::SigningKey<slh_dsa::Shake128f>>),
    Shake256s(Box<slh_dsa::SigningKey<slh_dsa::Shake256s>>),
    Sha2_256s(Box<slh_dsa::SigningKey<slh_dsa::Sha2_256s>>),
    Sha2_128s(Box<slh_dsa::SigningKey<slh_dsa::Sha2_128s>>),
}

/// An SLH-DSA signing key.
pub struct SlhDsaSk {
    inner: SlhInner,
    public: Vec<u8>,
}

impl SlhDsaSk {
    /// FIPS 205 slh_keygen_internal from `SK.seed || SK.prf || PK.seed`
    /// (`3n` bytes). Panics on a wrong length: callers derive exactly `3n`.
    pub fn from_seeds(set: SlhDsa, seeds: &[u8]) -> Self {
        let n = set.n();
        assert_eq!(seeds.len(), 3 * n, "SLH-DSA seeds are 3n bytes");
        let (sk_seed, rest) = seeds.split_at(n);
        let (sk_prf, pk_seed) = rest.split_at(n);
        macro_rules! make {
            ($p:ty, $v:ident) => {{
                let sk = slh_dsa::SigningKey::<$p>::slh_keygen_internal(sk_seed, sk_prf, pk_seed);
                let vk: &slh_dsa::VerifyingKey<$p> = sk.as_ref();
                let public = vk.to_bytes().to_vec();
                (SlhInner::$v(Box::new(sk)), public)
            }};
        }
        let (inner, public) = match set {
            SlhDsa::Shake128f => make!(slh_dsa::Shake128f, Shake128f),
            SlhDsa::Shake256s => make!(slh_dsa::Shake256s, Shake256s),
            SlhDsa::Sha2_256s => make!(slh_dsa::Sha2_256s, Sha2_256s),
            SlhDsa::Sha2_128s => make!(slh_dsa::Sha2_128s, Sha2_128s),
        };
        Self { inner, public }
    }

    pub fn public(&self) -> &[u8] {
        &self.public
    }

    /// Sign `msg` (pure mode, empty context), deterministically: FIPS 205
    /// uses PK.seed as the randomizer when none is given.
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let parts: [&[u8]; 2] = [&PURE_EMPTY_CONTEXT, msg];
        match &self.inner {
            SlhInner::Shake128f(sk) => sk.slh_sign_internal(&parts, None).to_bytes().to_vec(),
            SlhInner::Shake256s(sk) => sk.slh_sign_internal(&parts, None).to_bytes().to_vec(),
            SlhInner::Sha2_256s(sk) => sk.slh_sign_internal(&parts, None).to_bytes().to_vec(),
            SlhInner::Sha2_128s(sk) => sk.slh_sign_internal(&parts, None).to_bytes().to_vec(),
        }
    }
}

/// Verify an SLH-DSA signature (pure mode, empty context).
pub fn slhdsa_verify(set: SlhDsa, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let parts: [&[u8]; 2] = [&PURE_EMPTY_CONTEXT, msg];
    macro_rules! check {
        ($p:ty) => {{
            let Ok(vk) = slh_dsa::VerifyingKey::<$p>::try_from(pk) else {
                return false;
            };
            let Ok(sig) = slh_dsa::Signature::<$p>::try_from(sig) else {
                return false;
            };
            vk.slh_verify_internal(&parts, &sig).is_ok()
        }};
    }
    match set {
        SlhDsa::Shake128f => check!(slh_dsa::Shake128f),
        SlhDsa::Shake256s => check!(slh_dsa::Shake256s),
        SlhDsa::Sha2_256s => check!(slh_dsa::Sha2_256s),
        SlhDsa::Sha2_128s => check!(slh_dsa::Sha2_128s),
    }
}

// ---------------------------------------------------------------------------
// P-521
// ---------------------------------------------------------------------------

/// SEC1 compressed point.
pub const P521_PUBLIC_LEN: usize = 67;
/// `r || s`, 66 bytes each.
pub const P521_SIGNATURE_LEN: usize = 132;
/// A scalar or field element.
pub const P521_SCALAR_LEN: usize = 66;

/// A P-521 private key.
#[derive(Clone)]
pub struct P521Sk {
    sk: p521::ecdsa::SigningKey,
    public: [u8; P521_PUBLIC_LEN],
}

fn compressed(vk: &p521::ecdsa::VerifyingKey) -> [u8; P521_PUBLIC_LEN] {
    vk.to_encoded_point(true).as_bytes().try_into().expect("compressed P-521 point")
}

fn verifying(sk: &p521::ecdsa::SigningKey) -> p521::ecdsa::VerifyingKey {
    p521::ecdsa::VerifyingKey::from(sk)
}

fn from_scalar(scalar: p521::NonZeroScalar) -> P521Sk {
    let sk = p521::ecdsa::SigningKey::from(ecdsa_core::SigningKey::from(scalar));
    let public = compressed(&verifying(&sk));
    P521Sk { sk, public }
}

impl P521Sk {
    /// A key from 66 bytes taken as a big-endian scalar. `None` unless it is
    /// in `[1, n)`: callers clear the top 7 bits, so a refusal happens with
    /// probability about 2^-260.
    pub fn from_bytes(bytes: &[u8; P521_SCALAR_LEN]) -> Option<Self> {
        let sk = p521::ecdsa::SigningKey::from_slice(bytes).ok()?;
        let public = compressed(&verifying(&sk));
        Some(Self { sk, public })
    }

    pub fn public(&self) -> &[u8; P521_PUBLIC_LEN] {
        &self.public
    }

    /// ECDSA with SHA-512, normalised to low S.
    ///
    /// The nonce is hedged: drawn from a CSPRNG seeded with the key, the
    /// message's hash and `rnd`. With good randomness it is random; with
    /// broken randomness (zeros, a repeat) it is still unique per key and
    /// message, as in RFC 6979. RFC 6979 itself can't be used here: the
    /// `rfc6979` crate needs the hash output to match P-521's 66-byte field.
    pub fn sign(&self, msg: &[u8], rnd: &[u8; 32]) -> [u8; P521_SIGNATURE_LEN] {
        use p521::ecdsa::signature::RandomizedSigner as _;
        use rand_core::SeedableRng as _;
        use sha2::Digest as _;
        let mut sk_bytes = self.sk.to_bytes();
        let seed = Zeroizing::new(
            sha2::Sha512::new()
                .chain_update(b"tarnet p521 nonce v1")
                .chain_update(&sk_bytes)
                .chain_update(sha2::Sha512::digest(msg))
                .chain_update(rnd)
                .finalize(),
        );
        zeroize::Zeroize::zeroize(sk_bytes.as_mut_slice());
        let mut rng = rand_chacha::ChaCha20Rng::from_seed(seed[..32].try_into().unwrap());
        let sig: p521::ecdsa::Signature = self.sk.sign_with_rng(&mut rng, msg);
        let sig = sig.normalize_s().unwrap_or(sig);
        sig.to_bytes().as_slice().try_into().expect("132-byte signature")
    }

    /// This key multiplied by the blinding factor `b` (reduced mod n). The
    /// public key of the result is [`p521_blind_public`] of ours. `None` if
    /// `b` reduces to zero.
    pub fn blind(&self, b: &[u8; P521_SCALAR_LEN]) -> Option<Self> {
        let factor = blinding_scalar(b)?;
        let mut scalar: p521::Scalar = *self.sk.as_nonzero_scalar().as_ref();
        scalar *= factor;
        let scalar = Option::<p521::NonZeroScalar>::from(p521::NonZeroScalar::new(scalar))?;
        Some(from_scalar(scalar))
    }

    /// ECDH with a SEC1-encoded public key: the shared x-coordinate. `None`
    /// if the point is invalid (off the curve, or the identity).
    pub fn ecdh(&self, remote: &[u8]) -> Option<Zeroizing<[u8; P521_SCALAR_LEN]>> {
        let remote = p521::PublicKey::from_sec1_bytes(remote).ok()?;
        let shared = p521::ecdh::diffie_hellman(self.sk.as_nonzero_scalar(), remote.as_affine());
        let mut out = Zeroizing::new([0u8; P521_SCALAR_LEN]);
        out.copy_from_slice(shared.raw_secret_bytes());
        Some(out)
    }
}

fn blinding_scalar(b: &[u8; P521_SCALAR_LEN]) -> Option<p521::Scalar> {
    use elliptic_curve::ops::Reduce;
    // Keep the low 521 bits: the value is then below 2^521 < 2n, which the
    // reduction's single conditional subtraction brings below n. (Given all
    // 528 bits it could be left at or above n.) The bias is about 2^-260.
    let mut b = *b;
    b[0] &= 0x01;
    let bytes = p521::FieldBytes::clone_from_slice(&b);
    zeroize::Zeroize::zeroize(&mut b);
    let s = <p521::Scalar as Reduce<p521::U576>>::reduce_bytes(&bytes);
    (!bool::from(elliptic_curve::Field::is_zero(&s))).then_some(s)
}

/// The public key `b · pk` matching [`P521Sk::blind`]. `None` if `pk` is not
/// a valid point or `b` reduces to zero.
pub fn p521_blind_public(pk: &[u8], b: &[u8; P521_SCALAR_LEN]) -> Option<[u8; P521_PUBLIC_LEN]> {
    let factor = blinding_scalar(b)?;
    let point = p521::PublicKey::from_sec1_bytes(pk).ok()?;
    let blinded = (point.to_projective() * factor).to_affine();
    let vk = p521::ecdsa::VerifyingKey::from_affine(blinded).ok()?;
    Some(compressed(&vk))
}

/// Verify a P-521 ECDSA signature. High-S signatures are refused, so each
/// signature has one encoding.
pub fn p521_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    use p521::ecdsa::signature::Verifier as _;
    if pk.len() != P521_PUBLIC_LEN {
        return false;
    }
    let Ok(vk) = p521::ecdsa::VerifyingKey::from_sec1_bytes(pk) else {
        return false;
    };
    let Ok(sig) = p521::ecdsa::Signature::from_slice(sig) else {
        return false;
    };
    if sig.normalize_s().is_some() {
        return false; // high S
    }
    vk.verify(msg, &sig).is_ok()
}

/// Whether bytes are a valid compressed P-521 public key.
pub fn p521_valid_public(pk: &[u8]) -> bool {
    pk.len() == P521_PUBLIC_LEN && p521::PublicKey::from_sec1_bytes(pk).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mlkem1024_roundtrip_and_sizes() {
        let dk = MlKem1024Dk::from_seed(&[7; 64]);
        let ek = dk.encapsulation_key();
        assert_eq!(ek.len(), MLKEM1024_EK_LEN);
        let (ct, ss) = mlkem1024_encapsulate(&ek, &[9; 32]).unwrap();
        assert_eq!(ct.len(), MLKEM1024_CT_LEN);
        assert_eq!(*dk.decapsulate(&ct).unwrap(), *ss);
        assert!(dk.decapsulate(&ct[1..]).is_none());
        assert!(mlkem1024_encapsulate(&ek[1..], &[9; 32]).is_none());
    }

    #[test]
    fn mldsa_sign_verify_all_levels() {
        for level in [MlDsa::L44, MlDsa::L65, MlDsa::L87] {
            let sk = MlDsaSk::from_seed(level, &[1; 32]);
            assert_eq!(sk.public().len(), level.public_len());
            assert_eq!(sk.public(), MlDsaSk::from_seed(level, &[1; 32]).public());
            let sig = sk.sign(b"msg", &[0; 32]);
            assert_eq!(sig.len(), level.signature_len());
            assert!(mldsa_verify(level, sk.public(), b"msg", &sig));
            assert!(!mldsa_verify(level, sk.public(), b"msh", &sig));
            let mut bad = sig.clone();
            bad[10] ^= 1;
            assert!(!mldsa_verify(level, sk.public(), b"msg", &bad));
            assert!(!mldsa_verify(level, &sk.public()[1..], b"msg", &sig));
        }
    }

    #[test]
    fn mldsa_matches_the_v2_public_key_derivation() {
        // v2 committed ML-DSA-44 keys through KeyGen_internal on the signing
        // key; the expanded key must give the same public key.
        let xi = ml_dsa::Seed::try_from(&[5u8; 32][..]).unwrap();
        let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&xi);
        use ml_dsa::Keypair as _;
        assert_eq!(sk.verifying_key().encode().to_vec(), MlDsaSk::from_seed(MlDsa::L44, &[5; 32]).public());
    }

    #[test]
    fn slhdsa_128f_sign_verify() {
        let set = SlhDsa::Shake128f;
        let sk = SlhDsaSk::from_seeds(set, &[3; 48]);
        assert_eq!(sk.public().len(), set.public_len());
        let sig = sk.sign(b"msg");
        assert_eq!(sig.len(), set.signature_len());
        assert!(slhdsa_verify(set, sk.public(), b"msg", &sig));
        assert!(!slhdsa_verify(set, sk.public(), b"msh", &sig));
        assert!(!slhdsa_verify(SlhDsa::Shake256s, sk.public(), b"msg", &sig));
    }

    #[test]
    fn slhdsa_256s_sign_verify() {
        for set in [SlhDsa::Shake256s, SlhDsa::Sha2_256s] {
            let sk = SlhDsaSk::from_seeds(set, &[4; 96]);
            let sig = sk.sign(b"msg");
            assert_eq!(sig.len(), set.signature_len());
            assert!(slhdsa_verify(set, sk.public(), b"msg", &sig));
            let mut bad = sig.clone();
            bad[100] ^= 1;
            assert!(!slhdsa_verify(set, sk.public(), b"msg", &bad));
        }
    }

    fn scalar(fill: u8) -> [u8; P521_SCALAR_LEN] {
        let mut b = [fill; P521_SCALAR_LEN];
        b[0] &= 0x01;
        b
    }

    #[test]
    fn p521_sign_verify_low_s() {
        let sk = P521Sk::from_bytes(&scalar(7)).unwrap();
        for i in 0..32u8 {
            let msg = [i; 10];
            let sig = sk.sign(&msg, &[i; 32]);
            assert!(p521_verify(sk.public(), &msg, &sig));
            // The high-S twin of a valid signature is refused.
            let s = p521::ecdsa::Signature::from_slice(&sig).unwrap();
            let (r, s_scalar) = s.split_scalars();
            let high = p521::ecdsa::Signature::from_scalars(r, -*s_scalar.as_ref()).unwrap();
            assert!(!p521_verify(sk.public(), &msg, &high.to_bytes()));
        }
        assert!(!p521_verify(sk.public(), b"other", &sk.sign(b"msg", &[0; 32])));
        // Broken randomness still gives a nonce unique to the message.
        assert_eq!(sk.sign(b"a", &[0; 32]), sk.sign(b"a", &[0; 32]));
        assert_ne!(sk.sign(b"a", &[0; 32])[..66], sk.sign(b"b", &[0; 32])[..66]);
        assert!(P521Sk::from_bytes(&[0; P521_SCALAR_LEN]).is_none());
        assert!(P521Sk::from_bytes(&[0xff; P521_SCALAR_LEN]).is_none());
    }

    #[test]
    fn p521_blinding_matches_public_derivation() {
        let sk = P521Sk::from_bytes(&scalar(9)).unwrap();
        let b = [0x42; P521_SCALAR_LEN];
        let blinded = sk.blind(&b).unwrap();
        assert_eq!(blinded.public(), &p521_blind_public(sk.public(), &b).unwrap());
        assert_ne!(blinded.public(), sk.public());
        let sig = blinded.sign(b"lane", &[1; 32]);
        assert!(p521_verify(blinded.public(), b"lane", &sig));
        assert!(!p521_verify(sk.public(), b"lane", &sig));
        assert!(sk.blind(&[0; P521_SCALAR_LEN]).is_none());
    }

    #[test]
    fn p521_ecdh_agrees_and_refuses_bad_points() {
        let a = P521Sk::from_bytes(&scalar(1)).unwrap();
        let b = P521Sk::from_bytes(&scalar(2)).unwrap();
        assert_eq!(*a.ecdh(b.public()).unwrap(), *b.ecdh(a.public()).unwrap());
        let mut bad = *b.public();
        bad[10] ^= 1;
        // Most flips leave the curve; either way a flipped key never agrees.
        assert!(a.ecdh(&bad).map(|s| *s != *b.ecdh(a.public()).unwrap()).unwrap_or(true));
        assert!(a.ecdh(&[0u8; 1]).is_none());
        assert!(p521_valid_public(a.public()));
        assert!(!p521_valid_public(&bad[..66]));
    }
}
