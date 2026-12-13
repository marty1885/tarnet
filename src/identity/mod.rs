//! Identity v3 (see `docs/spec/identity.md`).
//!
//! Three kinds of key holder, each a 32-byte seed:
//!
//! * **Machines** (PeerIds) sign with ML-DSA-44 and commit to ML-DSA-87 and
//!   SLH-DSA-SHAKE-128f backups.
//! * **Rooted identities** (persistent SIDs) commit to root keys and sign
//!   with the keys their certificate names. On the wire they appear as a
//!   reference (SID + certificate id); verifiers look the certificate up in
//!   their [`CertStore`].
//! * **Direct identities** (throwaways, disposable record keys) sign with the
//!   keys their bundle reveals.
//!
//! Retiring an algorithm changes [`policy`], not anyone's address.

pub mod certs;
pub mod policy;

use std::sync::Arc;

use pqcrypto_falcon::falcon512;
use pqcrypto_traits::sign::{
    DetachedSignature as _, PublicKey as SignPublicKeyTrait, SecretKey as SignSecretKeyTrait,
};
use rand::RngCore;
use zeroize::Zeroizing;

use crate::crypto::Wiping;
use crate::suite::{HashId, HashOps as _};
use crate::types::{DhtId, PeerId};
use tarnet_api::bundle::{self, algo, Bundle, Kind, RootedRef, Signer, SlotData};
use tarnet_api::cert::{self, Cert, Field};
use tarnet_api::types::ServiceId;
use tarnet_api::types::{IdentityScheme, KemAlgo, SigningAlgo};
use tarnet_pq::{MlDsa, MlDsaSk, P521Sk, SlhDsa, SlhDsaSk};

pub use certs::{check_id, CertError, CertStore, Lookup};

const MACHINE_LABEL: &str = "tarnet machine v3";
const ROOT_LABEL: &str = "tarnet root v3";
const SIGN_LABEL: &str = "tarnet sign v3";
const BLIND_LABEL: &str = "tarnet blind v3";
const KEM_LABEL: &str = "tarnet kem v3";
const KEM_HQC_LABEL: &str = "tarnet kem hqc v3";

fn random<const N: usize>() -> Zeroizing<[u8; N]> {
    let mut b = Zeroizing::new([0u8; N]);
    rand::rngs::OsRng.fill_bytes(&mut *b);
    b
}

/// A random P-521 scalar.
fn random_p521() -> P521Sk {
    loop {
        let mut b = random::<{ tarnet_pq::P521_SCALAR_LEN }>();
        b[0] &= 0x01;
        if let Some(sk) = P521Sk::from_bytes(&b) {
            return sk;
        }
    }
}

// ---------------------------------------------------------------------------
// Secret keys
// ---------------------------------------------------------------------------

/// One secret signing key.
enum SecretKey {
    MlDsa(MlDsaSk),
    SlhDsa(SlhDsaSk),
    P521(P521Sk),
    Falcon {
        sk: Wiping<falcon512::SecretKey>,
        pk: falcon512::PublicKey,
    },
}

impl SecretKey {
    /// Derive the key for algorithm `a` from `H(label, seed || a || extra)`
    /// (spec, "Key derivation"). `None` for an algorithm that can't be
    /// derived (Falcon) or a P-521 scalar out of range.
    fn derive(label: &str, seed: &[u8; 32], a: u32, extra: &[u8]) -> Option<Self> {
        let input: &[&[u8]] = &[seed, &a.to_be_bytes(), extra];
        let mldsa = |level| {
            let mut xi = Zeroizing::new([0u8; 32]);
            bundle::h_into(label, input, &mut *xi);
            Some(Self::MlDsa(MlDsaSk::from_seed(level, &xi)))
        };
        let slhdsa = |set: SlhDsa| {
            let mut seeds = Zeroizing::new(vec![0u8; 3 * set.n()]);
            bundle::h_into(label, input, &mut seeds);
            Some(Self::SlhDsa(SlhDsaSk::from_seeds(set, &seeds)))
        };
        match a {
            algo::MLDSA44 => mldsa(MlDsa::L44),
            algo::MLDSA65 => mldsa(MlDsa::L65),
            algo::MLDSA87 => mldsa(MlDsa::L87),
            algo::SLHDSA_SHAKE_128F => slhdsa(SlhDsa::Shake128f),
            algo::SLHDSA_SHAKE_256S => slhdsa(SlhDsa::Shake256s),
            algo::SLHDSA_SHA2_256S => slhdsa(SlhDsa::Sha2_256s),
            algo::P521 => derive_p521(label, input).map(Self::P521),
            _ => None,
        }
    }

    fn falcon_generate() -> Self {
        let (pk, sk) = falcon512::keypair();
        Self::Falcon {
            sk: Wiping::new(sk),
            pk,
        }
    }

    fn public(&self) -> Vec<u8> {
        match self {
            Self::MlDsa(k) => k.public().to_vec(),
            Self::SlhDsa(k) => k.public().to_vec(),
            Self::P521(k) => k.public().to_vec(),
            Self::Falcon { pk, .. } => pk.as_bytes().to_vec(),
        }
    }

    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        match self {
            Self::MlDsa(k) => k.sign(msg, &random::<32>()),
            Self::SlhDsa(k) => k.sign(msg),
            Self::P521(k) => k.sign(msg, &random::<32>()).to_vec(),
            Self::Falcon { sk, .. } => falcon512::detached_sign(msg, sk).as_bytes().to_vec(),
        }
    }
}

fn derive_p521(label: &str, input: &[&[u8]]) -> Option<P521Sk> {
    let mut b = Zeroizing::new([0u8; tarnet_pq::P521_SCALAR_LEN]);
    bundle::h_into(label, input, &mut *b);
    b[0] &= 0x01;
    P521Sk::from_bytes(&b)
}

fn derive_or_err(label: &str, seed: &[u8; 32], a: u32, extra: &[u8]) -> Result<SecretKey, &'static str> {
    SecretKey::derive(label, seed, a, extra).ok_or("key derivation failed")
}

/// Keys that sign together: a signature has one entry per key.
#[derive(Clone)]
struct KeySet(Vec<(u32, Arc<SecretKey>)>);

impl KeySet {
    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let sigs: Vec<(u32, Vec<u8>)> = self.0.iter().map(|(a, k)| (*a, k.sign(msg))).collect();
        let parts: Vec<(u32, &[u8])> = sigs.iter().map(|(a, s)| (*a, &s[..])).collect();
        bundle::encode_signature(&parts)
    }

    fn publics(&self) -> Vec<(u32, Vec<u8>)> {
        self.0.iter().map(|(a, k)| (*a, k.public())).collect()
    }
}

/// Check an algorithm list: non-empty, every entry in `allowed`, no
/// duplicates. Returns it sorted.
///
/// `allowed = None` skips the trust check: used when loading stored keys, so a
/// release that stops trusting an algorithm still loads the identity (and can
/// recertify it onto trusted ones). Trust is enforced when signing and
/// verifying, and when creating or recertifying.
/// The `REVOKES_BELOW` field, when there is a revocation to carry.
fn revokes_below_field(below: u64) -> Option<Field> {
    (below > 0).then(|| Field {
        ty: cert::field::REVOKES_BELOW,
        flags: 0,
        value: below.to_be_bytes().to_vec(),
    })
}

fn algo_list(list: &[u32], allowed: Option<&[u32]>, what: &'static str) -> Result<Vec<u32>, &'static str> {
    let mut v = list.to_vec();
    v.sort_unstable();
    v.dedup();
    if v.is_empty() || v.len() != list.len() || !allowed.map_or(true, |al| v.iter().all(|a| al.contains(a))) {
        return Err(what);
    }
    Ok(v)
}

// ---------------------------------------------------------------------------
// SigningKeypair
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum Role {
    Machine {
        /// Leaves of the committed backups (ML-DSA-87, SLH-DSA-SHAKE-128f).
        backups: [[u8; 32]; 2],
    },
    Direct,
    Rooted {
        cert: Arc<Cert>,
        /// Generation of the signing and blind keys.
        generation: u32,
        blind: Option<Arc<P521Sk>>,
    },
}

/// The signing half of a key holder: the keys it signs with, and the bytes
/// that name it on the wire (a bundle, or a rooted reference).
#[derive(Clone)]
pub struct SigningKeypair {
    role: Role,
    keys: KeySet,
    signer: Vec<u8>,
}

impl SigningKeypair {
    fn machine(seed: &[u8; 32], backups: Option<[[u8; 32]; 2]>) -> Result<Self, &'static str> {
        Self::machine_using(seed, backups, &policy::machine())
    }

    /// [`machine`](Self::machine) signing with the first of `prefer` it has.
    fn machine_using(seed: &[u8; 32], backups: Option<[[u8; 32]; 2]>, prefer: &[u32]) -> Result<Self, &'static str> {
        let sk = derive_or_err(MACHINE_LABEL, seed, algo::MLDSA44, &[])?;
        let backups = match backups {
            Some(b) => b,
            None => {
                let mut leaves = [[0u8; 32]; 2];
                for (leaf, a) in leaves.iter_mut().zip([algo::MLDSA87, algo::SLHDSA_SHAKE_128F]) {
                    *leaf = bundle::leaf(a, &derive_or_err(MACHINE_LABEL, seed, a, &[])?.public());
                }
                leaves
            }
        };
        let pk = sk.public();
        // The machine signs with the first of its three keys this node
        // doesn't refuse, and reveals only that one; the others stay leaves,
        // so the PeerId is the same whichever it uses (spec, "Machines").
        let slots = [algo::MLDSA44, algo::MLDSA87, algo::SLHDSA_SHAKE_128F];
        let using = prefer
            .iter()
            .copied()
            .find(|a| slots.contains(a))
            .ok_or("every machine signature algorithm is refused")?;
        let (signing_key, used_pk) = if using == algo::MLDSA44 {
            (sk, pk.clone())
        } else {
            let k = derive_or_err(MACHINE_LABEL, seed, using, &[])?;
            let i = if using == algo::MLDSA87 { 0 } else { 1 };
            let kpk = k.public();
            if bundle::leaf(using, &kpk) != backups[i] {
                return Err("machine backup key no longer derives to its committed leaf");
            }
            (k, kpk)
        };
        let leaves = [bundle::leaf(algo::MLDSA44, &pk), backups[0], backups[1]];
        let slot_data: Vec<(u32, SlotData)> = slots
            .iter()
            .zip(leaves)
            .map(|(a, leaf)| (*a, if *a == using { SlotData::Key(&used_pk) } else { SlotData::Leaf(leaf) }))
            .collect();
        let signer = bundle::encode(Kind::Machine, &slot_data);
        Ok(Self {
            role: Role::Machine { backups },
            keys: KeySet(vec![(using, Arc::new(signing_key))]),
            signer,
        })
    }

    fn direct(seed: &[u8; 32], algos: &[u32], allowed: Option<&[u32]>) -> Result<Self, &'static str> {
        let algos = algo_list(algos, allowed, "untrusted direct identity algorithm")?;
        let mut keys = Vec::new();
        for a in algos {
            keys.push((a, Arc::new(derive_or_err(ROOT_LABEL, seed, a, &[])?)));
        }
        let keys = KeySet(keys);
        let publics = keys.publics();
        let slots: Vec<(u32, SlotData)> = publics.iter().map(|(a, k)| (*a, SlotData::Key(k))).collect();
        let signer = bundle::encode(Kind::Direct, &slots);
        Ok(Self {
            role: Role::Direct,
            keys,
            signer,
        })
    }

    /// Everyday keys of a rooted identity, generation `g`. Falcon keys can't
    /// be derived: `falcon` supplies one (generated or stored).
    fn rooted_keys(
        seed: &[u8; 32],
        signing: &[u32],
        g: u32,
        falcon: Option<Arc<SecretKey>>,
        allowed: Option<&[u32]>,
    ) -> Result<(KeySet, Arc<P521Sk>), &'static str> {
        let algos = algo_list(signing, allowed, "untrusted identity signing algorithm")?;
        let mut keys = Vec::new();
        for a in algos {
            let k = if a == algo::FALCON512 {
                falcon.clone().unwrap_or_else(|| Arc::new(SecretKey::falcon_generate()))
            } else {
                Arc::new(derive_or_err(SIGN_LABEL, seed, a, &g.to_be_bytes())?)
            };
            keys.push((a, k));
        }
        let blind = derive_p521(BLIND_LABEL, &[seed, &algo::P521.to_be_bytes(), &g.to_be_bytes()])
            .ok_or("key derivation failed")?;
        Ok((KeySet(keys), Arc::new(blind)))
    }

    /// Create a rooted identity's certificate and keys. Signs with every
    /// root: slow with SLH-DSA roots (about a second).
    fn rooted_new(seed: &[u8; 32], roots: &[u32], signing: &[u32], seq: u64, g: u32) -> Result<Self, &'static str> {
        let roots = algo_list(roots, Some(&policy::roots()), "untrusted root algorithm")?;
        let mut root_keys = Vec::new();
        for a in roots {
            root_keys.push((a, Arc::new(derive_or_err(ROOT_LABEL, seed, a, &[])?)));
        }
        Self::certify(seed, &KeySet(root_keys), signing, seq, g, None, &[], 0)
    }

    fn certify(
        seed: &[u8; 32],
        roots: &KeySet,
        signing: &[u32],
        seq: u64,
        g: u32,
        falcon: Option<Arc<SecretKey>>,
        carry: &[Field],
        revokes_below: u64,
    ) -> Result<Self, &'static str> {
        let (keys, blind) = Self::rooted_keys(seed, signing, g, falcon, Some(&policy::signing()))?;
        let mut fields: Vec<Field> = keys
            .publics()
            .iter()
            .map(|(a, pk)| Field::key(cert::field::SIGN_KEY, *a, pk))
            .collect();
        fields.push(Field::key(cert::field::BLIND_KEY, algo::P521, blind.public()));
        fields.extend(carry.iter().cloned());
        fields.extend(revokes_below_field(revokes_below));
        let root_publics = roots.publics();
        let root_refs: Vec<(u32, &[u8])> = root_publics.iter().map(|(a, k)| (*a, &k[..])).collect();
        let mut bytes = cert::encode_body(seq, &root_refs, fields);
        bytes.extend(roots.sign(&cert::signed_message(&bytes)));
        let c = Cert::parse(&bytes).map_err(|_| "built an invalid certificate")?;
        Ok(Self::rooted_from(Arc::new(c), keys, blind, g))
    }

    fn rooted_from(cert: Arc<Cert>, keys: KeySet, blind: Arc<P521Sk>, generation: u32) -> Self {
        let signer = RootedRef {
            sid: cert.sid,
            cert_id: cert.id(),
        }
        .encode();
        Self {
            role: Role::Rooted {
                cert,
                generation,
                blind: Some(blind),
            },
            keys,
            signer,
        }
    }

    /// Sign: one entry per key this holder signs with.
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.keys.sign(msg)
    }

    /// What names this signer on the wire: its bundle, or for a rooted
    /// identity its reference (SID + certificate id).
    pub fn signing_pubkey_bytes(&self) -> Vec<u8> {
        self.signer.clone()
    }

    /// The signer kind (the byte sent next to [`signing_pubkey_bytes`]).
    pub fn algo(&self) -> SigningAlgo {
        match self.role {
            Role::Machine { .. } => SigningAlgo::Machine,
            Role::Direct => SigningAlgo::Direct,
            Role::Rooted { .. } => SigningAlgo::Rooted,
        }
    }

    /// A rooted identity's certificate.
    pub fn cert(&self) -> Option<&Arc<Cert>> {
        match &self.role {
            Role::Rooted { cert, .. } => Some(cert),
            _ => None,
        }
    }

    /// The TNS blinding key: a rooted identity's certificate blind key, or a
    /// throwaway's P-521 key.
    pub fn blind_key(&self) -> Option<&P521Sk> {
        match &self.role {
            Role::Rooted { blind, .. } => blind.as_deref(),
            Role::Direct => self.keys.0.iter().find_map(|(a, k)| match (&**k, *a) {
                (SecretKey::P521(sk), algo::P521) => Some(sk),
                _ => None,
            }),
            Role::Machine { .. } => None,
        }
    }

    /// The public half of [`blind_key`](Self::blind_key).
    pub fn blind_public(&self) -> Option<[u8; tarnet_pq::P521_PUBLIC_LEN]> {
        self.blind_key().map(|k| *k.public())
    }

    fn falcon(&self) -> Option<&Arc<SecretKey>> {
        self.keys.0.iter().find(|(a, _)| *a == algo::FALCON512).map(|(_, k)| k)
    }

    /// The id this signer is known by: a machine's PeerId bytes, an
    /// identity's SID bytes.
    fn signer_id(&self) -> [u8; 32] {
        signer_id(&self.signer).expect("own signer is canonical")
    }
}

// ---------------------------------------------------------------------------
// KemKeypair: ML-KEM-1024 (FIPS 203) + ECDH P-521
// ---------------------------------------------------------------------------

/// A hybrid KEM key pair: a post-quantum KEM and ECDH P-521, combined
/// (`docs/spec/agility.md`, "KEMs"). Ephemeral keys are random under any KEM;
/// an identity's static key is ML-KEM-1024 + P-521, derived from its seed
/// and generation.
#[derive(Clone)]
pub struct KemKeypair {
    p521: P521Sk,
    pq: PqDk,
    pubkey: Vec<u8>,
}

#[derive(Clone)]
enum PqDk {
    MlKem1024(tarnet_pq::MlKem1024Dk),
    Hqc256(tarnet_pq::Hqc256Dk),
}

const P521_PK: usize = tarnet_pq::P521_PUBLIC_LEN;
/// ML-KEM-1024 + P-521: `p521_pk(67) || mlkem_ek(1568)`.
pub const KEM_PUBKEY_LEN: usize = P521_PK + tarnet_pq::MLKEM1024_EK_LEN;
/// ML-KEM-1024 + P-521: `p521_eph_pk(67) || mlkem_ct(1568)`.
pub const KEM_CIPHERTEXT_LEN: usize = P521_PK + tarnet_pq::MLKEM1024_CT_LEN;
/// The largest public key or ciphertext of any KEM this build ships
/// (HQC-256 + P-521's ciphertext). Receive buffers size from this.
pub const MAX_KEM_WIRE_LEN: usize = P521_PK + tarnet_pq::HQC256_CT_LEN;

/// `(public key, ciphertext)` lengths of a KEM, P-521 half included.
pub fn kem_lens(algo: KemAlgo) -> (usize, usize) {
    match algo {
        KemAlgo::MlKem1024P521 => (KEM_PUBKEY_LEN, KEM_CIPHERTEXT_LEN),
        KemAlgo::Hqc256P521 => (P521_PK + tarnet_pq::HQC256_EK_LEN, P521_PK + tarnet_pq::HQC256_CT_LEN),
    }
}

impl KemKeypair {
    fn from_parts(p521: P521Sk, pq: PqDk) -> Self {
        let pq_pk = match &pq {
            PqDk::MlKem1024(dk) => dk.encapsulation_key(),
            PqDk::Hqc256(dk) => dk.encapsulation_key(),
        };
        let mut pubkey = Vec::with_capacity(P521_PK + pq_pk.len());
        pubkey.extend_from_slice(p521.public());
        pubkey.extend_from_slice(&pq_pk);
        Self { p521, pq, pubkey }
    }

    /// A fresh ephemeral key pair (handshakes, rekeys, circuits).
    pub fn generate_ephemeral(algo: KemAlgo) -> Self {
        let pq = match algo {
            KemAlgo::MlKem1024P521 => PqDk::MlKem1024(tarnet_pq::MlKem1024Dk::from_seed(&random::<64>())),
            KemAlgo::Hqc256P521 => PqDk::Hqc256(tarnet_pq::Hqc256Dk::from_seed(&random::<32>())),
        };
        Self::from_parts(random_p521(), pq)
    }

    /// A static KEM key, generation `g`, derived from a seed.
    fn derive_static(seed: &[u8; 32], g: u32) -> Self {
        let mut out = Zeroizing::new([0u8; 64 + tarnet_pq::P521_SCALAR_LEN]);
        bundle::h_into(KEM_LABEL, &[seed, &g.to_be_bytes()], &mut *out);
        let mut scalar = Zeroizing::new([0u8; tarnet_pq::P521_SCALAR_LEN]);
        scalar.copy_from_slice(&out[64..]);
        scalar[0] &= 0x01;
        // Out of range with probability about 2^-260.
        let p521 = P521Sk::from_bytes(&scalar).expect("derived P-521 scalar in range");
        Self::from_parts(p521, PqDk::MlKem1024(tarnet_pq::MlKem1024Dk::from_seed(out[..64].try_into().unwrap())))
    }

    /// A static HQC key, generation `g`, derived from a seed under its own
    /// label, so a service can publish intro records under both KEMs.
    fn derive_static_hqc(seed: &[u8; 32], g: u32) -> Self {
        let mut out = Zeroizing::new([0u8; 32 + tarnet_pq::P521_SCALAR_LEN]);
        bundle::h_into(KEM_HQC_LABEL, &[seed, &g.to_be_bytes()], &mut *out);
        let mut scalar = Zeroizing::new([0u8; tarnet_pq::P521_SCALAR_LEN]);
        scalar.copy_from_slice(&out[32..]);
        scalar[0] &= 0x01;
        let p521 = P521Sk::from_bytes(&scalar).expect("derived P-521 scalar in range");
        Self::from_parts(p521, PqDk::Hqc256(tarnet_pq::Hqc256Dk::from_seed(out[..32].try_into().unwrap())))
    }

    /// KEM public key bytes: `p521_pk(67) || pq_ek`.
    pub fn kem_pubkey_bytes(&self) -> Vec<u8> {
        self.pubkey.clone()
    }

    /// The combiner runs under the hash of the context the KEM serves (the
    /// link's, the circuit hop's, ...; `docs/spec/agility.md`), so the KEM id
    /// names the keys alone and no registry hash is fixed into it.
    ///
    /// X-Wing structure for ML-KEM: its secret already binds its ciphertext.
    /// HQC's secret is bound to its ciphertext here as well, so the result
    /// doesn't rest on that property of a younger scheme. The ECDH half is
    /// bound to its ciphertext and the recipient key in both.
    fn combine(algo: KemAlgo, hash: HashId, ss_q: &[u8], ct_q: &[u8], ss_p: &[u8], ct_p: &[u8], pk_p: &[u8]) -> [u8; 32] {
        match algo {
            KemAlgo::MlKem1024P521 => *hash.kdf("tarnet kem v4", &[ss_q, ss_p, ct_p, pk_p]),
            KemAlgo::Hqc256P521 => *hash.kdf("tarnet kem hqc256 p521 v1", &[ss_q, ct_q, ss_p, ct_p, pk_p]),
        }
    }

    /// Encapsulate to a hybrid public key under `algo`. Returns
    /// `(shared_secret, ciphertext)`, the ciphertext being
    /// `p521_eph_pk(67) || pq_ct`.
    pub fn encapsulate_to(remote_pk: &[u8], algo: KemAlgo, hash: HashId) -> Result<([u8; 32], Vec<u8>), &'static str> {
        if remote_pk.len() != kem_lens(algo).0 {
            return Err("invalid hybrid KEM public key length");
        }
        let (pk_p, pk_q) = remote_pk.split_at(P521_PK);
        let eph = random_p521();
        let ss_p = eph.ecdh(pk_p).ok_or("invalid P-521 KEM public key")?;
        let (ct_q, ss_q) = match algo {
            KemAlgo::MlKem1024P521 => {
                tarnet_pq::mlkem1024_encapsulate(pk_q, &random::<32>()).ok_or("invalid ML-KEM public key")?
            }
            KemAlgo::Hqc256P521 => {
                tarnet_pq::hqc256_encapsulate(pk_q, &random::<32>(), &random::<16>()).ok_or("invalid HQC public key")?
            }
        };
        let ct_p = eph.public();
        let ss = Self::combine(algo, hash, &*ss_q, &ct_q, &*ss_p, ct_p, pk_p);
        let mut ct = Vec::with_capacity(P521_PK + ct_q.len());
        ct.extend_from_slice(ct_p);
        ct.extend_from_slice(&ct_q);
        Ok((ss, ct))
    }

    /// Decapsulate a ciphertext from [`encapsulate_to`](Self::encapsulate_to).
    pub fn decapsulate(&self, ciphertext: &[u8], hash: HashId) -> Result<[u8; 32], &'static str> {
        let algo = self.algo();
        if ciphertext.len() != kem_lens(algo).1 {
            return Err("invalid hybrid KEM ciphertext length");
        }
        let (ct_p, ct_q) = ciphertext.split_at(P521_PK);
        let ss_p = self.p521.ecdh(ct_p).ok_or("invalid P-521 KEM ciphertext")?;
        let ss_q = match &self.pq {
            PqDk::MlKem1024(dk) => dk.decapsulate(ct_q),
            PqDk::Hqc256(dk) => dk.decapsulate(ct_q),
        }
        .ok_or("invalid post-quantum KEM ciphertext length")?;
        Ok(Self::combine(algo, hash, &*ss_q, ct_q, &*ss_p, ct_p, self.p521.public()))
    }

    pub fn algo(&self) -> KemAlgo {
        match self.pq {
            PqDk::MlKem1024(_) => KemAlgo::MlKem1024P521,
            PqDk::Hqc256(_) => KemAlgo::Hqc256P521,
        }
    }
}

// ---------------------------------------------------------------------------
// IdentityKeypair = seed → signing + static KEM
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct IdentityKeypair {
    seed: Zeroizing<[u8; 32]>,
    kem_generation: u32,
    pub signing: SigningKeypair,
    pub kem: KemKeypair,
    /// The HQC static key, derived on first use (HQC key generation is too
    /// slow to repeat for every INTRODUCE). Shared by clones of one key.
    hqc: Arc<std::sync::OnceLock<KemKeypair>>,
}

/// Persisted format version.
const STORED_VERSION: u8 = 3;

impl IdentityKeypair {
    fn from_signing(seed: Zeroizing<[u8; 32]>, signing: SigningKeypair) -> Self {
        let kem = KemKeypair::derive_static(&seed, 0);
        Self {
            seed,
            kem_generation: 0,
            signing,
            kem,
            hqc: Default::default(),
        }
    }

    /// A new machine key (a node's PeerId).
    pub fn generate_machine() -> Self {
        let seed = random::<32>();
        let signing = SigningKeypair::machine(&seed, None).expect("machine keys derive from any seed");
        Self::from_signing(seed, signing)
    }

    /// A new direct identity with these algorithms (trusted for direct use).
    pub fn generate_direct(algos: &[u32]) -> Result<Self, &'static str> {
        let seed = random::<32>();
        let signing = SigningKeypair::direct(&seed, algos, Some(&policy::direct()))?;
        Ok(Self::from_signing(seed, signing))
    }

    /// A new rooted identity: `roots` (trusted for roots) sign its
    /// certificate, which names one everyday key per `signing` algorithm.
    pub fn generate_rooted(roots: &[u32], signing: &[u32]) -> Result<Self, &'static str> {
        let seed = random::<32>();
        let s = SigningKeypair::rooted_new(&seed, roots, signing, 0, 0)?;
        Ok(Self::from_signing(seed, s))
    }

    /// Generate a new identity with the given scheme.
    pub fn generate(scheme: IdentityScheme) -> Self {
        match scheme {
            IdentityScheme::Throwaway => Self::generate_direct(&[algo::P521]),
            IdentityScheme::Rooted => match policy::defaults() {
                Some(d) => Self::generate_rooted(d.roots(), d.signing()),
                None => Err("every default identity algorithm is refused; set identity defaults"),
            },
        }
        .expect("default algorithms are trusted")
    }

    /// Generate a persistent identity with the default roots and key.
    pub fn generate_default() -> Self {
        Self::generate(IdentityScheme::DEFAULT)
    }

    /// Generate a throwaway (one P-521 key, no certificate).
    pub fn generate_throwaway() -> Self {
        Self::generate(IdentityScheme::Throwaway)
    }

    /// A new certificate for this rooted identity with the next sequence:
    /// everyday keys for `signing`, generation `generation`. Re-derives the
    /// roots, and refuses if they no longer match the certificate (a library
    /// changed a frozen derivation).
    pub fn recertify(&self, signing: &[u32], generation: u32) -> Result<Self, &'static str> {
        let seq = self.signing.cert().ok_or("not a rooted identity")?.seq
            .checked_add(1).ok_or("certificate sequence exhausted")?;
        self.recertify_at(seq, signing, generation)
    }

    /// [`recertify`](Self::recertify) with an explicit sequence.
    pub fn recertify_at(&self, seq: u64, signing: &[u32], generation: u32) -> Result<Self, &'static str> {
        self.recertify_inner(seq, signing, generation, false)
    }

    /// [`recertify`](Self::recertify) after a compromise: the new
    /// certificate revokes every older one, so signatures under them stop
    /// verifying even where replaced certificates are otherwise accepted
    /// (stored application signatures). A routine rotation or algorithm
    /// migration uses `recertify`, and its old signatures stand.
    pub fn recertify_revoking(&self, signing: &[u32], generation: u32) -> Result<Self, &'static str> {
        let seq = self.signing.cert().ok_or("not a rooted identity")?.seq
            .checked_add(1).ok_or("certificate sequence exhausted")?;
        self.recertify_inner(seq, signing, generation, true)
    }

    fn recertify_inner(&self, seq: u64, signing: &[u32], generation: u32, revoke: bool) -> Result<Self, &'static str> {
        let c = self.signing.cert().ok_or("not a rooted identity")?;
        if c.retired {
            return Err("identity is retired");
        }
        let roots = self.certificate_roots(c)?;
        let falcon = if generation == self.generation() { self.signing.falcon().cloned() } else { None };
        // A revocation stays in every later certificate, so a node that
        // missed the revoking one still learns it.
        let revokes_below = if revoke { seq } else { c.revokes_below };
        let signing =
            SigningKeypair::certify(&self.seed, &roots, signing, seq, generation, falcon, &c.carried, revokes_below)?;
        Ok(Self {
            seed: self.seed.clone(),
            kem_generation: self.kem_generation,
            signing,
            kem: self.kem.clone(),
            hqc: self.hqc.clone(),
        })
    }

    /// Sign a retirement certificate pointing to a replacement rooted identity.
    /// The caller publishes this descriptor only after the successor is ready.
    pub fn certify_successor(&self, successor: &Self) -> Result<Self, &'static str> {
        let old = self.signing.cert().ok_or("not a rooted identity")?;
        let new = successor.signing.cert().ok_or("successor is not a rooted identity")?;
        if old.sid == new.sid || new.retired {
            return Err("successor must be a different, active rooted identity");
        }
        if old.retired {
            return if old.successor == Some(new.sid) {
                Ok(self.clone())
            } else {
                Err("identity is already retired")
            };
        }
        let seq = old.seq.checked_add(1).ok_or("certificate sequence exhausted")?;
        let roots = self.certificate_roots(old)?;
        let mut fields: Vec<_> = old
            .sign_keys
            .iter()
            .map(|(algo, key)| Field::key(cert::field::SIGN_KEY, *algo, key))
            .collect();
        if let Some((algo, key)) = &old.blind_key {
            fields.push(Field::key(cert::field::BLIND_KEY, *algo, key));
        }
        fields.extend(old.carried.iter().cloned());
        fields.extend(revokes_below_field(old.revokes_below));
        fields.push(Field {
            ty: cert::field::RETIRED,
            flags: cert::FLAG_CRITICAL,
            value: Vec::new(),
        });
        fields.push(Field {
            ty: cert::field::SUCCESSOR,
            flags: 0,
            value: new.sid.0.to_vec(),
        });
        let mut bytes = cert::encode_body(seq, &old.root_refs(), fields);
        bytes.extend(roots.sign(&cert::signed_message(&bytes)));
        let certificate = Arc::new(Cert::parse(&bytes).map_err(|_| "built an invalid certificate")?);
        let blind = self.signing.blind_key().ok_or("missing zone blinding key")?;
        let mut retired = self.clone();
        retired.signing = SigningKeypair::rooted_from(
            certificate,
            self.signing.keys.clone(),
            Arc::new(blind.clone()),
            self.generation(),
        );
        Ok(retired)
    }

    fn certificate_roots(&self, c: &Cert) -> Result<KeySet, &'static str> {
        let mut root_keys = Vec::new();
        for (a, pk) in &c.roots {
            let k = derive_or_err(ROOT_LABEL, &self.seed, *a, &[])?;
            if k.public() != *pk {
                return Err("root keys no longer derive to this identity's roots");
            }
            root_keys.push((*a, Arc::new(k)));
        }
        Ok(KeySet(root_keys))
    }

    /// The everyday keys' generation (rooted identities; 0 otherwise).
    pub fn generation(&self) -> u32 {
        match &self.signing.role {
            Role::Rooted { generation, .. } => *generation,
            _ => 0,
        }
    }

    /// A machine's PeerId. For identities, the id they sign DHT records
    /// under (their SID's bytes).
    pub fn peer_id(&self) -> PeerId {
        PeerId(self.signing.signer_id())
    }

    /// An identity's SID. A machine has none; its PeerId-shaped hash under
    /// the SID domain is returned, which no signature check accepts.
    pub fn service_id(&self) -> ServiceId {
        match Signer::parse(&self.signing.signer).expect("own signer is canonical") {
            Signer::Bundle(b) => b.service_id(),
            Signer::Rooted(r) => r.sid,
        }
    }

    pub fn dht_id(&self) -> DhtId {
        dht_id_from_peer_id(&self.peer_id())
    }

    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.signing.sign(msg)
    }

    /// The static KEM key's generation (rotations bump it).
    pub fn kem_generation(&self) -> u32 {
        self.kem_generation
    }

    /// This identity's static key under `algo`, current generation. The
    /// ML-KEM key is [`kem`](Self::kem); the others are derived on demand.
    pub fn static_kem(&self, algo: KemAlgo) -> KemKeypair {
        match algo {
            KemAlgo::MlKem1024P521 => self.kem.clone(),
            KemAlgo::Hqc256P521 => self
                .hqc
                .get_or_init(|| KemKeypair::derive_static_hqc(&self.seed, self.kem_generation))
                .clone(),
        }
    }

    /// Serialize for persistence:
    ///
    /// ```text
    /// version(3) || kind(u8) || seed(32) || kem_generation(u32) || id(32) || body
    ///   machine: mldsa87_leaf(32) || slhdsa_shake_128f_leaf(32)
    ///   direct:  count(u8) || algo(u32)*
    ///   rooted:  generation(u32) || falcon_sk_len(u32) || falcon_sk || cert_len(u32) || cert
    /// ```
    ///
    /// `id` is the signer id (PeerId or SID). Loading re-derives every key
    /// and refuses the identity if anything no longer matches (a library
    /// changed a derivation), instead of silently becoming someone else.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = vec![STORED_VERSION, self.signing.algo() as u8];
        buf.extend_from_slice(&*self.seed);
        buf.extend_from_slice(&self.kem_generation.to_be_bytes());
        buf.extend_from_slice(&self.signing.signer_id());
        match &self.signing.role {
            Role::Machine { backups } => {
                buf.extend_from_slice(&backups[0]);
                buf.extend_from_slice(&backups[1]);
            }
            Role::Direct => {
                buf.push(self.signing.keys.0.len() as u8);
                for (a, _) in &self.signing.keys.0 {
                    buf.extend_from_slice(&a.to_be_bytes());
                }
            }
            Role::Rooted { cert, generation, .. } => {
                buf.extend_from_slice(&generation.to_be_bytes());
                match self.signing.falcon().map(|k| &**k) {
                    Some(SecretKey::Falcon { sk, .. }) => {
                        buf.extend_from_slice(&(sk.as_bytes().len() as u32).to_be_bytes());
                        buf.extend_from_slice(sk.as_bytes());
                    }
                    _ => buf.extend_from_slice(&0u32.to_be_bytes()),
                }
                buf.extend_from_slice(&(cert.bytes.len() as u32).to_be_bytes());
                buf.extend_from_slice(&cert.bytes);
            }
        }
        buf
    }

    /// Deserialize from [`to_bytes`](Self::to_bytes). Any mismatch is an
    /// error: there is no fallback to a weaker or different identity.
    pub fn from_bytes(data: &[u8]) -> Result<Self, &'static str> {
        let mut r = crate::codec::Reader::new(data);
        let bad = |_| "identity key material truncated";
        if r.read_u8().map_err(bad)? != STORED_VERSION {
            return Err("identity key material is in a stored format this release doesn't read");
        }
        let kind = SigningAlgo::from_u8(r.read_u8().map_err(bad)?)?;
        let seed = Zeroizing::new(r.read_array::<32>().map_err(bad)?);
        let kem_generation = r.read_u32().map_err(bad)?;
        let id = r.read_array::<32>().map_err(bad)?;
        let signing = match kind {
            SigningAlgo::Machine => {
                let backups = [r.read_array::<32>().map_err(bad)?, r.read_array::<32>().map_err(bad)?];
                SigningKeypair::machine(&seed, Some(backups))?
            }
            SigningAlgo::Direct => {
                let n = r.read_u8().map_err(bad)?;
                let mut algos = Vec::new();
                for _ in 0..n {
                    algos.push(r.read_u32().map_err(bad)?);
                }
                SigningKeypair::direct(&seed, &algos, None)?
            }
            SigningAlgo::Rooted => {
                let generation = r.read_u32().map_err(bad)?;
                let falcon_len = r.read_u32().map_err(bad)? as usize;
                let falcon_sk = Zeroizing::new(r.read_bytes(falcon_len).map_err(bad)?);
                let cert_len = r.read_u32().map_err(bad)? as usize;
                let cert = Cert::parse(&r.read_bytes(cert_len).map_err(bad)?)?;
                // Our own file: the roots must derive from the seed (parse
                // already tied them to the SID). Not checked against today's
                // trust policy, so a distrusted root algorithm doesn't lock the
                // owner out of recertifying.
                for (a, pk) in &cert.roots {
                    if derive_or_err(ROOT_LABEL, &seed, *a, &[])?.public() != *pk {
                        return Err("stored certificate roots don't derive from the seed");
                    }
                }
                let root_algos: Vec<u32> = cert.roots.iter().map(|(a, _)| *a).collect();
                if !policy::check(&cert.root_refs(), &root_algos, &cert.signed_message(), cert.signatures()) {
                    return Err("stored certificate not signed by its roots");
                }
                let falcon = if falcon_len == 0 {
                    None
                } else {
                    let sk = falcon512::SecretKey::from_bytes(&falcon_sk).map_err(|_| "invalid Falcon secret key")?;
                    let pk = cert
                        .sign_keys
                        .iter()
                        .find(|(a, _)| *a == algo::FALCON512)
                        .ok_or("stored Falcon key not in the certificate")?;
                    let pk = falcon512::PublicKey::from_bytes(&pk.1).map_err(|_| "invalid Falcon public key")?;
                    Some(Arc::new(SecretKey::Falcon {
                        sk: Wiping::new(sk),
                        pk,
                    }))
                };
                let algos: Vec<u32> = cert.sign_keys.iter().map(|(a, _)| *a).collect();
                let (keys, blind) = SigningKeypair::rooted_keys(&seed, &algos, generation, falcon, None)?;
                // A certificate without a P-521 blind key (a later release
                // may move TNS to another scheme) still loads; it just has
                // no P-521 blinding.
                let blind_ok = match &cert.blind_key {
                    Some((_, k)) => k[..] == blind.public()[..],
                    None => true,
                };
                if keys.publics() != cert.sign_keys || !blind_ok {
                    return Err("identity keys no longer derive to the stored certificate");
                }
                let has_blind = cert.blind_key.is_some();
                let mut signing = SigningKeypair::rooted_from(Arc::new(cert), keys, blind, generation);
                if !has_blind {
                    if let Role::Rooted { blind, .. } = &mut signing.role {
                        *blind = None;
                    }
                }
                signing
            }
        };
        r.finish().map_err(|_| "trailing bytes after identity key material")?;
        if signing.signer_id() != id {
            return Err("identity keys no longer derive to the stored identity");
        }
        let kem = KemKeypair::derive_static(&seed, kem_generation);
        Ok(Self {
            seed,
            kem_generation,
            signing,
            kem,
            hqc: Default::default(),
        })
    }

    pub fn signing_algo(&self) -> SigningAlgo {
        self.signing.algo()
    }

    /// The KEMs this identity can be reached under: every one this node
    /// accepts, best first (static keys for each derive from the seed).
    pub fn kem_algos(&self) -> Vec<KemAlgo> {
        crate::suite::policy().kems().to_vec()
    }

    /// The identity scheme (machines report [`IdentityScheme::Rooted`]'s
    /// counterpart for their class; they aren't created from a scheme).
    pub fn scheme(&self) -> IdentityScheme {
        match self.signing_algo() {
            SigningAlgo::Direct => IdentityScheme::Throwaway,
            SigningAlgo::Rooted | SigningAlgo::Machine => IdentityScheme::Rooted,
        }
    }
}

// ---------------------------------------------------------------------------
// Keypair wrapper
// ---------------------------------------------------------------------------

/// A node's or identity's key pair. Wraps [`IdentityKeypair`]. Cloning is
/// cheap (no key derivation).
#[derive(Clone)]
pub struct Keypair {
    pub identity: IdentityKeypair,
}

impl Keypair {
    /// A new machine key: what a node is (its PeerId).
    pub fn generate() -> Self {
        Self {
            identity: IdentityKeypair::generate_machine(),
        }
    }

    /// A new persistent identity with the default roots (SLH-DSA-SHAKE-256s
    /// + ML-DSA-87) and everyday key (ML-DSA-65). Takes about a second.
    pub fn generate_identity() -> Self {
        Self {
            identity: IdentityKeypair::generate_default(),
        }
    }

    /// A rooted identity with a single ML-DSA-87 root: valid under the
    /// policy and created in milliseconds, but it doesn't survive a lattice
    /// break. For tests and short-lived identities.
    pub fn generate_light_identity() -> Self {
        Self {
            // One fast root: ML-DSA-87 unless refused, else the first root
            // still trusted.
            identity: {
                let roots = policy::roots();
                let root = if roots.contains(&algo::MLDSA87) { algo::MLDSA87 } else { roots[0] };
                let signing = policy::defaults().map(|d| d.signing().to_vec()).unwrap_or_else(policy::signing);
                IdentityKeypair::generate_rooted(&[root], &signing).expect("a trusted root and key")
            },
        }
    }

    /// A disposable record key (outer signer of TNS-style records): one
    /// ML-DSA-44 key, no backups, which a key used once never needs.
    pub fn generate_disposable() -> Self {
        Self {
            // The first post-quantum direct algorithm not refused.
            identity: IdentityKeypair::generate_direct(&[policy::direct()
                .into_iter()
                .find(|a| *a != algo::P521)
                .unwrap_or(algo::MLDSA44)])
            .expect("a post-quantum direct algorithm is trusted"),
        }
    }

    /// A throwaway identity: one P-521 key, classical authentication.
    pub fn generate_throwaway() -> Self {
        Self {
            identity: IdentityKeypair::generate_throwaway(),
        }
    }

    pub fn generate_with_scheme(scheme: IdentityScheme) -> Self {
        Self {
            identity: IdentityKeypair::generate(scheme),
        }
    }

    pub fn to_full_bytes(&self) -> Vec<u8> {
        self.identity.to_bytes()
    }

    pub fn from_full_bytes(data: &[u8]) -> Result<Self, &'static str> {
        Ok(Self {
            identity: IdentityKeypair::from_bytes(data)?,
        })
    }

    pub fn peer_id(&self) -> PeerId {
        self.identity.peer_id()
    }

    pub fn dht_id(&self) -> DhtId {
        self.identity.dht_id()
    }

    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.identity.sign(msg)
    }

    pub fn scheme(&self) -> IdentityScheme {
        self.identity.scheme()
    }
}

// ---------------------------------------------------------------------------
// Free functions
// ---------------------------------------------------------------------------

/// PeerId of a machine bundle. Bytes that aren't one get a hash under a
/// separate domain that matches no peer.
pub fn peer_id_from_signing_pubkey(signing_pubkey: &[u8]) -> PeerId {
    match Bundle::parse(signing_pubkey) {
        Some(b) if b.kind == Kind::Machine => b.peer_id(),
        _ => PeerId(bundle::h("tarnet invalid signer v3", &[signing_pubkey])),
    }
}

/// The id a signer is known by: a machine's PeerId, an identity's SID.
pub fn signer_id(signer: &[u8]) -> Option<[u8; 32]> {
    Some(match Signer::parse(signer)? {
        Signer::Bundle(b) if b.kind == Kind::Machine => b.peer_id().0,
        s => s.service_id().0,
    })
}

/// A peer's DHT id: `H("tarnet dht id v1", peer, 64)`, a name every node
/// computes alone (`docs/spec/agility.md`, "The two roles").
pub fn dht_id_from_peer_id(peer_id: &PeerId) -> DhtId {
    DhtId(crate::dht::h64("tarnet dht id v1", &[peer_id.as_bytes()]))
}

/// The kind of a signer, if its bytes are canonical.
pub fn signing_algo_of(signer: &[u8]) -> Option<SigningAlgo> {
    Signer::parse(signer).map(|s| SigningAlgo::from_kind(s.kind()))
}

/// Whether signer bytes are a machine bundle. Nodes (PeerIds) must be.
pub fn is_machine(signer: &[u8]) -> bool {
    signing_algo_of(signer) == Some(SigningAlgo::Machine)
}

/// Who a signature must come from. Every signature check binds the signer
/// to an identity first: there is no way to check a signature against a key
/// alone, so no object can forget the binding.
#[derive(Debug, Clone, Copy)]
pub enum SignedBy<'a> {
    /// A machine with this PeerId.
    Peer(&'a PeerId),
    /// A direct or rooted identity with this SID.
    Service(&'a ServiceId),
    /// Any kind, known by this signer id (DHT records: PeerId or SID).
    Signer(&'a [u8; 32]),
    /// A machine bound to an identity already (a link's authenticated peer
    /// key).
    BoundKey,
    /// Any machine: the caller derives the peer from it afterwards (a
    /// handshake learning who the peer is).
    AnyPeer,
    /// Any direct or rooted identity: the caller derives the SID afterwards.
    AnyIdentity,
}

/// The outcome of a signature check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Valid,
    Invalid,
    /// A rooted signer whose certificate this node doesn't have: fetch it
    /// (the identity's ZoneKey record) and check again.
    NeedCert(RootedRef),
}

/// The one signature check: parse the signer, bind it as `signed_by` says,
/// check the sender's kind byte when one is sent, find the keys (a rooted
/// signer's from its certificate), and verify under the trust policy.
pub fn check_signed(
    certs: &CertStore,
    signed_by: SignedBy,
    kind: Option<u8>,
    signer: &[u8],
    msg: &[u8],
    sig: &[u8],
) -> Verdict {
    check_signed_inner(certs, signed_by, kind, signer, msg, sig, false)
}

/// [`check_signed`] for a signature checked after the fact (a stored
/// application signature): a rooted signer's certificate may be one a newer
/// certificate replaced, unless the identity revoked it (`revokes-below`).
/// A retired certificate still signs nothing.
pub fn check_signed_historic(
    certs: &CertStore,
    signed_by: SignedBy,
    signer: &[u8],
    msg: &[u8],
    sig: &[u8],
) -> Verdict {
    check_signed_inner(certs, signed_by, None, signer, msg, sig, true)
}

fn check_signed_inner(
    certs: &CertStore,
    signed_by: SignedBy,
    kind: Option<u8>,
    signer: &[u8],
    msg: &[u8],
    sig: &[u8],
    historic: bool,
) -> Verdict {
    let Some(s) = Signer::parse(signer) else {
        return Verdict::Invalid;
    };
    let k = s.kind();
    let bound = match signed_by {
        SignedBy::Peer(p) => matches!(&s, Signer::Bundle(b) if b.kind == Kind::Machine && b.peer_id() == *p),
        SignedBy::Service(sid) => k != Kind::Machine && s.service_id() == *sid,
        SignedBy::Signer(id) => signer_id(signer).as_ref() == Some(id),
        SignedBy::BoundKey | SignedBy::AnyPeer => k == Kind::Machine,
        SignedBy::AnyIdentity => k != Kind::Machine,
    };
    if !bound {
        return Verdict::Invalid;
    }
    if let Some(byte) = kind {
        if SigningAlgo::from_u8(byte) != Ok(SigningAlgo::from_kind(k)) {
            return Verdict::Invalid;
        }
    }
    let ok = match &s {
        Signer::Bundle(b) => certs.check_signature(&b.revealed(), &policy::trusted(b.kind), msg, sig),
        Signer::Rooted(r) => match if historic { certs.lookup_historic(r) } else { certs.lookup(r) } {
            Lookup::Found(c) if c.retired => false,
            Lookup::Found(c) => certs.check_signature(&c.sign_key_refs(), &policy::signing(), msg, sig),
            Lookup::Missing if certs.is_superseded(r) && !historic => false,
            Lookup::Missing => return Verdict::NeedCert(*r),
        },
    };
    if ok {
        Verdict::Valid
    } else {
        Verdict::Invalid
    }
}

/// [`check_signed`] as a `Result`: a missing certificate is
/// [`Error::NeedCert`](crate::types::Error::NeedCert), so an async caller can
/// fetch it and check again; `invalid` describes any other failure.
pub fn require_signed(
    certs: &CertStore,
    signed_by: SignedBy,
    kind: Option<u8>,
    signer: &[u8],
    msg: &[u8],
    sig: &[u8],
    invalid: &str,
) -> crate::types::Result<()> {
    match check_signed(certs, signed_by, kind, signer, msg, sig) {
        Verdict::Valid => Ok(()),
        Verdict::Invalid => Err(crate::types::Error::Crypto(invalid.into())),
        Verdict::NeedCert(r) => Err(crate::types::Error::NeedCert(r)),
    }
}

/// [`check_signed`], with a missing certificate counted as a failure.
pub fn verify_signed(certs: &CertStore, signed_by: SignedBy, kind: Option<u8>, signer: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    check_signed(certs, signed_by, kind, signer, msg, sig) == Verdict::Valid
}

/// A peer's (machine's) signature, with the sender's kind byte. Machines
/// never need certificates.
pub fn verify_with_pubkey(algo: SigningAlgo, pubkey: &[u8], peer_id: &PeerId, msg: &[u8], sig: &[u8]) -> bool {
    verify_peer(SignedBy::Peer(peer_id), Some(algo as u8), pubkey, msg, sig)
}

/// [`verify_signed`] for machine signers (`Peer`, `BoundKey`, `AnyPeer`),
/// which never need a certificate store.
pub fn verify_peer(signed_by: SignedBy, kind: Option<u8>, pubkey: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    debug_assert!(matches!(signed_by, SignedBy::Peer(_) | SignedBy::BoundKey | SignedBy::AnyPeer));
    verify_signed(&CertStore::default(), signed_by, kind, pubkey, msg, sig)
}

// ---------------------------------------------------------------------------
// TLV helpers for wire format
// ---------------------------------------------------------------------------

/// Write a TLV field: `algo(u8) || len(u16 BE) || data`.
pub fn write_tlv(buf: &mut Vec<u8>, algo: u8, data: &[u8]) {
    buf.push(algo);
    buf.extend_from_slice(&(data.len() as u16).to_be_bytes());
    buf.extend_from_slice(data);
}

/// Read a TLV field. Returns `(algo, data)`.
pub fn read_tlv(data: &[u8], offset: &mut usize) -> Result<(u8, Vec<u8>), &'static str> {
    if *offset + 3 > data.len() {
        return Err("TLV too short");
    }
    let algo = data[*offset];
    let len = u16::from_be_bytes([data[*offset + 1], data[*offset + 2]]) as usize;
    *offset += 3;
    if *offset + len > data.len() {
        return Err("TLV data truncated");
    }
    let val = data[*offset..*offset + len].to_vec();
    *offset += len;
    Ok((algo, val))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(kp: &Keypair, certs: &CertStore, msg: &[u8], sig: &[u8]) -> Verdict {
        check_signed(
            certs,
            SignedBy::Signer(&kp.peer_id().0),
            Some(kp.identity.signing_algo() as u8),
            &kp.identity.signing.signing_pubkey_bytes(),
            msg,
            sig,
        )
    }

    #[test]
    fn machine_sign_verify() {
        let kp = Keypair::generate();
        assert!(is_machine(&kp.identity.signing.signing_pubkey_bytes()));
        let sig = kp.sign(b"m");
        let pk = kp.identity.signing.signing_pubkey_bytes();
        assert!(verify_with_pubkey(SigningAlgo::Machine, &pk, &kp.peer_id(), b"m", &sig));
        assert!(!verify_with_pubkey(SigningAlgo::Machine, &pk, &kp.peer_id(), b"x", &sig));
        assert!(!verify_with_pubkey(SigningAlgo::Direct, &pk, &kp.peer_id(), b"m", &sig), "kind byte");
        let other = Keypair::generate();
        assert!(!verify_with_pubkey(SigningAlgo::Machine, &pk, &other.peer_id(), b"m", &sig), "binding");
        // A machine bundle is about 1.4 KB.
        assert!(pk.len() < 1500);
    }

    #[test]
    fn direct_sign_verify() {
        for kp in [Keypair::generate_throwaway(), Keypair::generate_disposable()] {
            let sig = kp.sign(b"m");
            assert_eq!(check(&kp, &CertStore::new(), b"m", &sig), Verdict::Valid);
            assert_eq!(check(&kp, &CertStore::new(), b"x", &sig), Verdict::Invalid);
            let sid = kp.identity.service_id();
            let pk = kp.identity.signing.signing_pubkey_bytes();
            assert!(verify_signed(&CertStore::new(), SignedBy::Service(&sid), None, &pk, b"m", &sig));
            assert!(!verify_peer(SignedBy::AnyPeer, None, &pk, b"m", &sig), "not a machine");
        }
        assert_eq!(Keypair::generate_throwaway().sign(b"m").len(), 1 + 8 + 132);
    }

    #[test]
    fn rooted_needs_its_certificate() {
        let kp = Keypair::generate_light_identity();
        let sig = kp.sign(b"m");
        let certs = CertStore::new();
        let r = RootedRef::parse(&kp.identity.signing.signing_pubkey_bytes()).unwrap();
        assert_eq!(check(&kp, &certs, b"m", &sig), Verdict::NeedCert(r));
        certs.insert(&kp.identity.signing.cert().unwrap().bytes).unwrap();
        assert_eq!(check(&kp, &certs, b"m", &sig), Verdict::Valid);
        assert_eq!(check(&kp, &certs, b"x", &sig), Verdict::Invalid);
        let sid = kp.identity.service_id();
        assert_eq!(r.sid, sid);
        // A machine can't pass as the identity, nor the identity as a peer.
        assert!(!verify_signed(&certs, SignedBy::AnyPeer, None, &r.encode(), b"m", &sig));
    }

    #[test]
    fn superseded_certificates_stop_verifying() {
        let kp = Keypair::generate_light_identity();
        let old_sig = kp.sign(b"m");
        let certs = CertStore::new();
        certs.insert(&kp.identity.signing.cert().unwrap().bytes).unwrap();
        let next = kp.identity.recertify(policy::DEFAULT_SIGNING, 1).unwrap();
        certs.insert(&next.signing.cert().unwrap().bytes).unwrap();
        assert_eq!(check(&kp, &certs, b"m", &old_sig), Verdict::Invalid);
        let new_sig = next.sign(b"m");
        let sid = next.service_id();
        assert!(verify_signed(&certs, SignedBy::Service(&sid), None, &next.signing.signing_pubkey_bytes(), b"m", &new_sig));
        assert_eq!(sid, kp.identity.service_id(), "recertifying keeps the SID");
    }

    #[test]
    fn rooted_with_several_signing_keys_needs_all() {
        let id = IdentityKeypair::generate_rooted(&[algo::MLDSA87], &[algo::MLDSA65, algo::FALCON512]).unwrap();
        let certs = CertStore::new();
        certs.insert(&id.signing.cert().unwrap().bytes).unwrap();
        let signer = id.signing.signing_pubkey_bytes();
        let sid = id.service_id();
        let sig = id.sign(b"m");
        assert!(verify_signed(&certs, SignedBy::Service(&sid), None, &signer, b"m", &sig));
        // Drop the Falcon entry: refused (no downgrade).
        let parts = bundle::parse_signature(&sig).unwrap();
        let only = bundle::encode_signature(&parts[..1]);
        assert!(!verify_signed(&certs, SignedBy::Service(&sid), None, &signer, b"m", &only));
        // Round-trips through storage with the Falcon key.
        let back = IdentityKeypair::from_bytes(&id.to_bytes()).unwrap();
        assert_eq!(back.service_id(), sid);
        assert!(verify_signed(&certs, SignedBy::Service(&sid), None, &signer, b"m", &back.sign(b"m")));
    }

    #[test]
    fn reissue_keeps_fields_this_release_doesnt_know() {
        let seed = [5u8; 32];
        let roots: Vec<_> = policy::DEFAULT_ROOTS
            .iter()
            .map(|a| (*a, Arc::new(derive_or_err(ROOT_LABEL, &seed, *a, &[]).unwrap())))
            .collect();
        let future = vec![
            Field { ty: 0x0999, flags: 0x10, value: vec![1, 2, 3] },
            Field::key(cert::field::BLIND_KEY, 0x7f00_0001, &[7; 40]),
        ];
        let s = SigningKeypair::certify(&seed, &KeySet(roots), policy::DEFAULT_SIGNING, 0, 0, None, &future, 0).unwrap();
        let id = IdentityKeypair::from_signing(Zeroizing::new(seed), s);
        let mut carried = id.signing.cert().unwrap().carried.clone();
        carried.sort_by(|a, b| (a.ty, &a.value).cmp(&(b.ty, &b.value)));
        let mut want = future.clone();
        want.sort_by(|a, b| (a.ty, &a.value).cmp(&(b.ty, &b.value)));
        assert_eq!(carried, want);
        // Key rotation and retirement both copy them.
        let rotated = id.recertify(policy::DEFAULT_SIGNING, 1).unwrap();
        assert_eq!(rotated.signing.cert().unwrap().carried.len(), 2);
        let next = IdentityKeypair::generate_rooted(policy::DEFAULT_ROOTS, policy::DEFAULT_SIGNING).unwrap();
        let retired = rotated.certify_successor(&next).unwrap();
        assert_eq!(retired.signing.cert().unwrap().carried.len(), 2);
        // And the stored form loads.
        assert!(IdentityKeypair::from_bytes(&rotated.to_bytes()).is_ok());
    }

    #[test]
    fn stored_rooted_identity_requires_a_valid_certificate() {
        let identity = Keypair::generate_light_identity().identity;
        let mut bytes = identity.to_bytes();
        assert!(IdentityKeypair::from_bytes(&bytes).is_ok());
        *bytes.last_mut().unwrap() ^= 1;
        assert!(IdentityKeypair::from_bytes(&bytes).is_err());
    }

    #[test]
    fn a_remembered_signature_does_not_outlive_its_certificate() {
        // The signature cache answers only "does this signature verify under
        // these keys"; whether the certificate naming the keys is still
        // current is looked up on every check.
        let kp = Keypair::generate_light_identity();
        let certs = CertStore::new();
        certs.insert(&kp.identity.signing.cert().unwrap().bytes).unwrap();
        let signer = kp.identity.signing.signing_pubkey_bytes();
        let msg = b"record";
        let sig = kp.identity.sign(msg);
        let check = || check_signed(&certs, SignedBy::AnyIdentity, None, &signer, msg, &sig);
        assert!(matches!(check(), Verdict::Valid));
        assert!(matches!(check(), Verdict::Valid));
        // A newer certificate supersedes the one that named the signing key.
        let newer = kp.identity.recertify(policy::DEFAULT_SIGNING, 1).unwrap();
        certs.insert(&newer.signing.cert().unwrap().bytes).unwrap();
        assert!(matches!(check(), Verdict::Invalid));
    }

    /// Every trusted root at once (the obvious hedge) makes a certificate
    /// too large for one DHT record: the descriptor points to chunks.
    #[test]
    fn zone_descriptor_points_to_chunks_when_the_certificate_is_large() {
        use crate::dht::{content_address_get, CertPointer, Rejected, VerifiedRecord};
        let big = Keypair { identity: IdentityKeypair::generate_rooted(policy::ROOTS, policy::DEFAULT_SIGNING).unwrap() };
        let cert = big.identity.signing.cert().unwrap().bytes.clone();
        assert!(cert.len() > 60 * 1024, "{} bytes", cert.len());
        let ttl = std::time::Duration::from_secs(60);
        let records = VerifiedRecord::new_zone_key(&big, 1, ttl);
        assert!(records.len() >= 3, "descriptor and at least two chunks");
        let descriptor = records[0].record().clone();
        assert!(descriptor.value.len() < 1024);
        let pointer = CertPointer::parse(&descriptor.value).unwrap().unwrap();
        // The chunks put back together are the certificate.
        let joined: Vec<u8> = pointer
            .chunks
            .iter()
            .zip(&records[1..])
            .flat_map(|(h, r)| content_address_get(h, &r.record().value).unwrap())
            .collect();
        assert_eq!(joined, cert);

        // A storage node without the certificate asks the sender for it,
        // then accepts the descriptor.
        let node = crate::node::Node::new(Keypair::generate());
        let certs = node.certs();
        assert!(matches!(VerifiedRecord::verify_incoming(descriptor.clone(), certs), Err(_)));
        let crate::dht::Rejected::NeedCert(_) = crate::dht::verify_incoming_record(
            &descriptor.key.0,
            descriptor.record_type,
            descriptor.sequence,
            &descriptor.ext,
            &descriptor.value,
            &descriptor.signer,
            descriptor.signer_algo,
            &descriptor.signer_pubkey,
            &descriptor.signature,
            certs,
        )
        .unwrap_err() else {
            panic!("expected NeedCert")
        };
        certs.insert(&joined).unwrap();
        assert!(VerifiedRecord::verify_incoming(descriptor.clone(), certs).is_ok());
        // A pointer to another certificate is refused.
        let mut other = pointer.clone();
        other.cert_id[0] ^= 1;
        assert!(matches!(
            crate::dht::verify_incoming_record(
                &descriptor.key.0, descriptor.record_type, descriptor.sequence, &descriptor.ext, &other.to_bytes(),
                &descriptor.signer, descriptor.signer_algo, &descriptor.signer_pubkey, &descriptor.signature, certs,
            ),
            Err(Rejected::Invalid(_))
        ));
        // A small certificate stays inline.
        let light = Keypair::generate_light_identity();
        let inline = VerifiedRecord::new_zone_key(&light, 1, ttl);
        assert_eq!(inline.len(), 1);
        assert!(CertPointer::parse(&inline[0].record().value).is_none());
    }

    #[tokio::test]
    async fn zone_descriptor_delivers_root_signed_successor() {
        use crate::dht::{DhtStore, RecordSource, VerifiedRecord};

        let owner = Keypair::generate_light_identity();
        let successor = Keypair::generate_light_identity();
        assert!(owner.identity.certify_successor(&owner.identity).is_err());
        let retired = Keypair { identity: owner.identity.certify_successor(&successor.identity).unwrap() };
        assert_eq!(retired.identity.service_id(), owner.identity.service_id());
        assert!(retired.identity.recertify(policy::DEFAULT_SIGNING, 1).is_err());
        let repeated = retired.identity.certify_successor(&successor.identity).unwrap();
        assert_eq!(repeated.signing.cert().unwrap().id(), retired.identity.signing.cert().unwrap().id());

        let ttl = std::time::Duration::from_secs(60);
        let before = VerifiedRecord::new_zone_key(&owner, 100, ttl).remove(0);
        let after = VerifiedRecord::new_zone_key(&retired, 1, ttl).remove(0);
        let key = before.record().key;
        let node = crate::node::Node::new(Keypair::generate());
        let verifier = node.certs();
        let mut store = DhtStore::new(&owner.peer_id());
        let before = VerifiedRecord::verify_incoming(before.into_inner(), verifier).unwrap();
        assert!(store.put_from(before, RecordSource::Local));
        let after = VerifiedRecord::verify_incoming(after.into_inner(), verifier).unwrap();
        assert!(store.put_from(after, RecordSource::Local));
        assert_eq!(store.get(&key)[0].sequence, 1);
        let sid = owner.identity.service_id();
        let current = verifier.current(&sid).unwrap();
        assert!(current.retired);
        assert_eq!(current.successor, Some(successor.identity.service_id()));
        assert_eq!(
            node.identity_successor(&sid, std::time::Instant::now()).await,
            Some(successor.identity.service_id()),
        );
        let signer = retired.identity.signing.signing_pubkey_bytes();
        assert!(!verify_signed(
            verifier, SignedBy::Service(&sid), None, &signer, b"record", &retired.identity.sign(b"record"),
        ));
    }

    #[test]
    fn untrusted_algorithms_are_refused_at_creation() {
        assert!(IdentityKeypair::generate_rooted(&[algo::MLDSA44], policy::DEFAULT_SIGNING).is_err());
        assert!(IdentityKeypair::generate_rooted(&[algo::MLDSA87], &[algo::P521]).is_err());
        assert!(IdentityKeypair::generate_direct(&[algo::FALCON512]).is_err());
        assert!(IdentityKeypair::generate_rooted(&[], policy::DEFAULT_SIGNING).is_err());
    }

    #[test]
    fn kem_roundtrip() {
        for &algo in KemAlgo::ALL {
            let kp = KemKeypair::generate_ephemeral(algo);
            assert_eq!(kp.algo(), algo);
            let (pk_len, ct_len) = kem_lens(algo);
            assert_eq!(kp.kem_pubkey_bytes().len(), pk_len);
            assert!(ct_len <= MAX_KEM_WIRE_LEN && pk_len <= MAX_KEM_WIRE_LEN);
            let h = HashId::Blake3;
            let (ss, ct) = KemKeypair::encapsulate_to(&kp.kem_pubkey_bytes(), algo, h).unwrap();
            assert_eq!(ct.len(), ct_len, "{algo}");
            assert_eq!(kp.decapsulate(&ct, h).unwrap(), ss, "{algo}");
            assert_ne!(kp.decapsulate(&ct, HashId::Shake256).unwrap(), ss);
            // The P-521 half is bound: a different (valid) ephemeral key
            // changes the secret.
            let mut ct2 = ct.clone();
            ct2[..P521_PK].copy_from_slice(random_p521().public());
            assert_ne!(kp.decapsulate(&ct2, h).ok(), Some(ss));
            // So is the post-quantum half: a flipped bit gives another secret
            // (implicit rejection), never the same one.
            let mut ct3 = ct.clone();
            *ct3.last_mut().unwrap() ^= 1;
            assert_ne!(kp.decapsulate(&ct3, h).ok(), Some(ss), "{algo}");
            assert!(kp.decapsulate(&ct[1..], h).is_err());
        }
        // A key under one KEM is no key under the other.
        let ml = KemKeypair::generate_ephemeral(KemAlgo::MlKem1024P521);
        assert!(KemKeypair::encapsulate_to(&ml.kem_pubkey_bytes(), KemAlgo::Hqc256P521, HashId::Blake3).is_err());
    }

    #[test]
    fn storage_roundtrip_every_kind() {
        for kp in [
            Keypair::generate(),
            Keypair::generate_throwaway(),
            Keypair::generate_disposable(),
            Keypair::generate_light_identity(),
        ] {
            let bytes = kp.to_full_bytes();
            let back = Keypair::from_full_bytes(&bytes).unwrap();
            assert_eq!(back.peer_id(), kp.peer_id());
            assert_eq!(back.identity.service_id(), kp.identity.service_id());
            assert_eq!(
                back.identity.signing.signing_pubkey_bytes(),
                kp.identity.signing.signing_pubkey_bytes()
            );
            assert_eq!(back.identity.kem.kem_pubkey_bytes(), kp.identity.kem.kem_pubkey_bytes());
        }
    }

    #[test]
    fn corrupt_storage_is_refused() {
        let kp = Keypair::generate();
        let mut bytes = kp.to_full_bytes();
        bytes[5] ^= 1; // seed
        assert!(Keypair::from_full_bytes(&bytes).is_err());
        let mut bytes = kp.to_full_bytes();
        bytes[0] = 2;
        assert!(Keypair::from_full_bytes(&bytes).is_err(), "v2 refused");
        let mut bytes = kp.to_full_bytes();
        bytes.push(0);
        assert!(Keypair::from_full_bytes(&bytes).is_err());
    }

    #[test]
    fn a_machine_can_move_to_a_backup_key_without_a_new_peer_id() {
        let seed = [5u8; 32];
        let main = SigningKeypair::machine(&seed, None).unwrap();
        let certs = CertStore::new();
        let peer = |s: &SigningKeypair| match Signer::parse(&s.signer).unwrap() {
            Signer::Bundle(b) => b.peer_id(),
            _ => unreachable!(),
        };
        for backup in [algo::MLDSA87, algo::SLHDSA_SHAKE_128F] {
            let moved = SigningKeypair::machine_using(&seed, None, &[backup]).unwrap();
            assert_eq!(peer(&moved), peer(&main));
            let sig = moved.sign(b"m");
            // Nodes on today's trust lists accept it as is.
            assert!(verify_signed(&certs, SignedBy::Peer(&peer(&main)), None, &moved.signer, b"m", &sig));
        }
    }

    #[test]
    fn machine_derivation_is_frozen() {
        // Any change here changes every PeerId: an identity reset.
        let seed = Zeroizing::new([7u8; 32]);
        let s = SigningKeypair::machine(&seed, None).unwrap();
        let id = IdentityKeypair::from_signing(seed, s);
        assert_eq!(
            hex(&id.peer_id().0),
            hex(&IdentityKeypair::from_bytes(&id.to_bytes()).unwrap().peer_id().0)
        );
        assert_eq!(
            hex(&id.peer_id().0),
            "4728b8cb883b05bab8ef2017400aef426148cb303177636d52d969055fa66427",
            "machine key derivation changed: every PeerId would change"
        );
    }

    /// Every seed-derived key, pinned. A library bump (pqcrypto, hqc-kem,
    /// slh-dsa, p521) that changed a seed-to-key mapping would change SIDs,
    /// or silently change keys peers hold, and lock owners out of their
    /// certificates. Any failure here is an identity reset: don't update
    /// the values, fix the derivation.
    #[test]
    fn identity_derivations_are_frozen() {
        let digest = |b: &[u8]| hex(&tarnet_api::bundle::h("tarnet test kat", &[b]));
        let seed = [9u8; 32];
        let rooted = SigningKeypair::rooted_new(&seed, policy::DEFAULT_ROOTS, policy::DEFAULT_SIGNING, 0, 0).unwrap();
        let cert = rooted.cert().unwrap().clone();
        let sign: Vec<u8> = cert.sign_keys.iter().flat_map(|(a, k)| a.to_be_bytes().into_iter().chain(k.iter().copied())).collect();
        let direct = SigningKeypair::direct(&seed, &[algo::P521], None).unwrap();
        let got = [
            hex(&cert.sid.0),
            digest(&sign),
            digest(&cert.blind_key.as_ref().unwrap().1),
            hex(&direct.signer_id()),
            digest(&KemKeypair::derive_static(&seed, 0).kem_pubkey_bytes()),
            digest(&KemKeypair::derive_static_hqc(&seed, 0).kem_pubkey_bytes()),
        ];
        let want = [
            "8b3b3a79273ba3850aee21359d2eb5cef9115dd3a5bd0fd22e8c2fbcd6ac3fa1", // rooted SID
            "31a42972c3e46a00b22714a1e24e51f3f9e7e077cbd3e6264fa028235ef09c09", // everyday keys
            "e9e1dfd72b05bc6fb1a5efb78b7282e268a669b449c151a916ae78a35641a818", // P-521 blind key
            "2ea7523c3113430cc9dc94c37d22fced26aca9854dad0bb8bd8e532016ffb43c", // direct P-521 SID
            "51dcbb0b26601e806581a3f60ea61ca587e2c832c8eaed33d43188ef2ffd7915", // static ML-KEM
            "8111944384ab3712194b82d677abf242f27a89ba1e1d8347ccb03489e5f51e2c", // static HQC
        ];
        assert_eq!(got.map(|s| s.to_string()), want.map(String::from), "a frozen derivation changed");
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn static_kem_rotates_with_generation() {
        let seed = [3u8; 32];
        let a = KemKeypair::derive_static(&seed, 0);
        let b = KemKeypair::derive_static(&seed, 1);
        assert_ne!(a.kem_pubkey_bytes(), b.kem_pubkey_bytes());
        assert_eq!(a.kem_pubkey_bytes(), KemKeypair::derive_static(&seed, 0).kem_pubkey_bytes());
    }

    #[test]
    fn tlv_roundtrip() {
        let mut buf = Vec::new();
        write_tlv(&mut buf, 7, b"abc");
        let mut off = 0;
        assert_eq!(read_tlv(&buf, &mut off).unwrap(), (7, b"abc".to_vec()));
        assert_eq!(off, buf.len());
    }
}
