//! The hybrid KEMs (`docs/spec/agility.md`, "KEMs"): a post-quantum KEM and
//! ECDH P-521, combined under the hash of the context they serve.

use rand::RngCore;
use tarnet_api::types::KemAlgo;
use tarnet_pq::P521Sk;
use zeroize::Zeroizing;

use crate::suite::{HashId, HashOps as _};

/// `N` bytes from the OS random source.
pub fn random<const N: usize>() -> Zeroizing<[u8; N]> {
    let mut b = Zeroizing::new([0u8; N]);
    rand::rngs::OsRng.fill_bytes(&mut *b);
    b
}

/// A random P-521 scalar.
pub fn random_p521() -> P521Sk {
    loop {
        let mut b = random::<{ tarnet_pq::P521_SCALAR_LEN }>();
        b[0] &= 0x01;
        if let Some(sk) = P521Sk::from_bytes(&b) {
            return sk;
        }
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

    /// An ML-KEM-1024 + P-521 key pair from its seeds (`d || z`, 64 bytes,
    /// and a P-521 scalar). For keys derived from a secret, such as an
    /// identity's static key. `None` if the scalar is out of range.
    pub fn mlkem1024_from_seeds(mlkem_seed: &[u8; 64], p521_scalar: &[u8; tarnet_pq::P521_SCALAR_LEN]) -> Option<Self> {
        let p521 = P521Sk::from_bytes(p521_scalar)?;
        Some(Self::from_parts(p521, PqDk::MlKem1024(tarnet_pq::MlKem1024Dk::from_seed(mlkem_seed))))
    }

    /// An HQC-256 + P-521 key pair from its seeds (see
    /// [`mlkem1024_from_seeds`](Self::mlkem1024_from_seeds)).
    pub fn hqc256_from_seeds(hqc_seed: &[u8; 32], p521_scalar: &[u8; tarnet_pq::P521_SCALAR_LEN]) -> Option<Self> {
        let p521 = P521Sk::from_bytes(p521_scalar)?;
        Some(Self::from_parts(p521, PqDk::Hqc256(tarnet_pq::Hqc256Dk::from_seed(hqc_seed))))
    }

    /// A fresh ephemeral key pair (handshakes, rekeys, circuits).
    pub fn generate_ephemeral(algo: KemAlgo) -> Self {
        let pq = match algo {
            KemAlgo::MlKem1024P521 => PqDk::MlKem1024(tarnet_pq::MlKem1024Dk::from_seed(&random::<64>())),
            KemAlgo::Hqc256P521 => PqDk::Hqc256(tarnet_pq::Hqc256Dk::from_seed(&random::<32>())),
        };
        Self::from_parts(random_p521(), pq)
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


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kem_roundtrip() {
        for &algo in KemAlgo::ALL {
            let kp = KemKeypair::generate_ephemeral(algo);
            assert_eq!(kp.algo(), algo);
            let (pk_len, ct_len) = kem_lens(algo);
            assert_eq!(kp.kem_pubkey_bytes().len(), pk_len);
            let h = HashId::Blake2b256;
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
        assert!(KemKeypair::encapsulate_to(&ml.kem_pubkey_bytes(), KemAlgo::Hqc256P521, HashId::Blake2b256).is_err());
    }
}
