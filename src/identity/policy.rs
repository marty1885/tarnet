//! The local trust policy (spec, "Signatures and trust policy"). Not frozen:
//! a release that distrusts a broken family edits these lists, and addresses
//! don't change.

use pqcrypto_falcon::falcon512;
use pqcrypto_traits::sign::{DetachedSignature as _, PublicKey as _};
use tarnet_api::bundle::{algo::*, Kind};
use tarnet_pq::{MlDsa, SlhDsa};

/// Algorithms trusted for certificate roots.
pub const ROOTS: &[u32] = &[MLDSA87, SLHDSA_SHAKE_256S, SLHDSA_SHA2_256S];
/// Algorithms trusted for a rooted identity's everyday signatures.
pub const SIGNING: &[u32] = &[MLDSA65, MLDSA87, FALCON512];
/// Algorithms trusted for machine signatures.
pub const MACHINE: &[u32] = &[MLDSA44, MLDSA87, SLHDSA_SHAKE_128F];
/// Algorithms trusted for direct identities (throwaways, disposable keys).
pub const DIRECT: &[u32] = &[P521, MLDSA44];
/// Algorithms trusted for TNS blinding.
pub const BLIND: &[u32] = &[P521];

/// Roots a new identity commits to unless it picks its own. Two families,
/// so a break of either leaves the identity standing.
pub const DEFAULT_ROOTS: &[u32] = &[MLDSA87, SLHDSA_SHAKE_256S];
/// The everyday key a new identity signs with unless it picks its own.
pub const DEFAULT_SIGNING: &[u32] = &[MLDSA65];

/// Algorithms used when minting rooted identities. Verification uses the
/// independent trust lists above, so a rollout can accept both suites.
#[derive(Debug)]
pub struct RootedDefaults {
    roots: Vec<u32>,
    signing: Vec<u32>,
}

impl Default for RootedDefaults {
    fn default() -> Self {
        Self {
            roots: DEFAULT_ROOTS.to_vec(),
            signing: DEFAULT_SIGNING.to_vec(),
        }
    }
}

impl RootedDefaults {
    pub fn from_names(roots: Option<&[String]>, signing: Option<&[String]>) -> Result<Self, String> {
        fn parse(
            names: Option<&[String]>,
            field: &str,
            trusted: &[u32],
            defaults: &[u32],
        ) -> Result<Vec<u32>, String> {
            let Some(names) = names else {
                return Ok(defaults.to_vec());
            };
            if names.is_empty() {
                return Err(format!("{field} cannot be empty"));
            }
            let mut algorithms = Vec::new();
            for name in names {
                let algo = trusted
                    .iter()
                    .copied()
                    .find(|a| tarnet_api::bundle::name(*a) == name)
                    .ok_or_else(|| format!("{field}: unsupported algorithm {name:?}"))?;
                if algorithms.contains(&algo) {
                    return Err(format!("{field}: duplicate algorithm {name:?}"));
                }
                algorithms.push(algo);
            }
            Ok(algorithms)
        }
        Ok(Self {
            roots: parse(roots, "identity.default_roots", ROOTS, DEFAULT_ROOTS)?,
            signing: parse(signing, "identity.default_signing", SIGNING, DEFAULT_SIGNING)?,
        })
    }

    pub fn roots(&self) -> &[u32] {
        &self.roots
    }

    pub fn signing(&self) -> &[u32] {
        &self.signing
    }
}

/// The trusted set for a signer of `kind`.
pub fn trusted(kind: Kind) -> &'static [u32] {
    match kind {
        Kind::Machine => MACHINE,
        Kind::Direct => DIRECT,
        Kind::Rooted => SIGNING,
    }
}

/// Verify one signature entry. Algorithms this release can't verify fail.
pub fn verify(a: u32, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    match a {
        MLDSA44 => tarnet_pq::mldsa_verify(MlDsa::L44, pk, msg, sig),
        MLDSA65 => tarnet_pq::mldsa_verify(MlDsa::L65, pk, msg, sig),
        MLDSA87 => tarnet_pq::mldsa_verify(MlDsa::L87, pk, msg, sig),
        SLHDSA_SHAKE_128F => tarnet_pq::slhdsa_verify(SlhDsa::Shake128f, pk, msg, sig),
        SLHDSA_SHAKE_256S => tarnet_pq::slhdsa_verify(SlhDsa::Shake256s, pk, msg, sig),
        SLHDSA_SHA2_256S => tarnet_pq::slhdsa_verify(SlhDsa::Sha2_256s, pk, msg, sig),
        FALCON512 => {
            let (Ok(pk), Ok(sig)) = (
                falcon512::PublicKey::from_bytes(pk),
                falcon512::DetachedSignature::from_bytes(sig),
            ) else {
                return false;
            };
            falcon512::verify_detached_signature(&sig, msg, &pk).is_ok()
        }
        P521 => tarnet_pq::p521_verify(pk, msg, sig),
        _ => false,
    }
}

/// Check a signature container against `keys` under the trusted set
/// `trusted` (the spec's rule; see [`tarnet_api::bundle::check_signature`]).
pub fn check(keys: &[(u32, &[u8])], trusted: &[u32], msg: &[u8], sig: &[u8]) -> bool {
    tarnet_api::bundle::check_signature(keys, trusted, sig, |a, pk, entry| verify(a, pk, msg, entry))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_trusted() {
        assert!(DEFAULT_ROOTS.iter().all(|a| ROOTS.contains(a)));
        assert!(DEFAULT_SIGNING.iter().all(|a| SIGNING.contains(a)));
        assert!(MACHINE.contains(&MLDSA44));
    }

    #[test]
    fn experimental_ids_are_never_trusted() {
        for list in [ROOTS, SIGNING, MACHINE, DIRECT, BLIND] {
            assert!(list.iter().all(|a| *a < EXPERIMENTAL));
        }
    }
}
