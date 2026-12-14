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
/// SLH-DSA is trusted though nothing signs with it by default: after a
/// lattice break an identity recertifies onto it, and nodes already
/// deployed must accept that without a release.
pub const SIGNING: &[u32] = &[MLDSA65, MLDSA87, FALCON512, SLHDSA_SHAKE_128F];
/// Algorithms trusted for machine signatures, in the order a machine
/// prefers to sign with them (it signs with the first one not refused).
pub const MACHINE: &[u32] = &[MLDSA44, MLDSA87, SLHDSA_SHAKE_128F];
/// Algorithms trusted for direct identities (throwaways, disposable keys).
/// SLH-DSA for the same reason as in [`SIGNING`].
pub const DIRECT: &[u32] = &[P521, MLDSA44, SLHDSA_SHAKE_128F];
/// Algorithms trusted for TNS blinding.
pub const BLIND: &[u32] = &[P521];

/// Roots a new identity commits to unless it picks its own. Two families,
/// so a break of either leaves the identity standing.
pub const DEFAULT_ROOTS: &[u32] = &[MLDSA87, SLHDSA_SHAKE_256S];
/// The everyday key a new identity signs with unless it picks its own.
pub const DEFAULT_SIGNING: &[u32] = &[MLDSA65];

/// Algorithms used when minting rooted identities. Verification uses the
/// independent trust lists above, so a rollout can accept both suites.
#[derive(Debug, Clone)]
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
                    .find(|a| norm_name(tarnet_api::bundle::name(*a)) == norm_name(name))
                    .ok_or_else(|| format!("{field}: unsupported algorithm {name:?}"))?;
                if algorithms.contains(&algo) {
                    return Err(format!("{field}: duplicate algorithm {name:?}"));
                }
                algorithms.push(algo);
            }
            Ok(algorithms)
        }
        let d = Self {
            roots: parse(roots, "identity.default_roots", &self::roots(), &filtered(DEFAULT_ROOTS))?,
            signing: parse(signing, "identity.default_signing", &self::signing(), &filtered(DEFAULT_SIGNING))?,
        };
        // A refusal that removes the release's everyday default (the likely
        // emergency) moves new identities to the next trusted algorithm
        // rather than stopping the node: "add it to refuse" must be enough.
        let mut d = d;
        if signing.is_none() && d.signing.is_empty() {
            if let Some(next) = self::signing().first().copied() {
                log::warn!(
                    "crypto.refuse removes the default everyday key; new identities sign with {}",
                    tarnet_api::bundle::name(next)
                );
                d.signing = vec![next];
            }
        }
        if d.roots.is_empty() {
            return Err("crypto.refuse removes every default root; set identity.default_roots".into());
        }
        if roots.is_none() && d.roots.len() < DEFAULT_ROOTS.len() {
            log::warn!(
                "crypto.refuse leaves new identities fewer roots ({:?}); set identity.default_roots to keep two families",
                d.roots.iter().map(|a| tarnet_api::bundle::name(*a)).collect::<Vec<_>>()
            );
        }
        if d.signing.is_empty() {
            return Err("crypto.refuse removes every default everyday algorithm; set identity.default_signing".into());
        }
        Ok(d)
    }

    pub fn roots(&self) -> &[u32] {
        &self.roots
    }

    pub fn signing(&self) -> &[u32] {
        &self.signing
    }
}

/// Algorithm names compare without case, `-`, `_`, `+` or spaces, so
/// `"SLH-DSA-SHAKE-128F"` and `"slh_dsa_shake_128f"` are one name.
fn norm_name(s: &str) -> String {
    s.chars().filter(|c| !matches!(c, '-' | '_' | '+' | ' ')).flat_map(char::to_lowercase).collect()
}

static DEFAULTS: std::sync::OnceLock<RootedDefaults> = std::sync::OnceLock::new();

/// Record the node's validated creation defaults (startup, after
/// [`set_refused`]). Later calls are ignored.
pub fn set_defaults(d: RootedDefaults) {
    let _ = DEFAULTS.set(d);
}

/// The creation defaults: those set at startup, else the release's
/// filtered by the refuse list. `None` only if nothing was set and the
/// refuse list removed every release default (the daemon refuses to start
/// in that case, so only embedders without `set_defaults` see it).
pub fn defaults() -> Option<RootedDefaults> {
    DEFAULTS.get().cloned().or_else(|| RootedDefaults::from_names(None, None).ok())
}

/// Signature algorithms this node refuses (`[crypto] refuse`), on top of
/// the release's lists. Set once at startup.
static REFUSED: std::sync::RwLock<Vec<u32>> = std::sync::RwLock::new(Vec::new());

/// Refuse the named signature algorithms. Names that aren't signature
/// algorithms are returned untouched (for the hash/cipher/KEM registries).
/// A name this release doesn't know at all is skipped with a warning by
/// the caller: refusing what a build doesn't implement changes nothing, and
/// a release that drops an algorithm must not stop nodes whose config still
/// refuses it.
/// Refusing every root, everyday or machine algorithm is an error: nothing
/// could then be verified.
pub fn set_refused(names: &[String]) -> Result<Vec<String>, String> {
    use tarnet_api::suite::{CipherId, HashId};
    use tarnet_api::types::KemAlgo;
    // Spelling is matched loosely (case, and `-`, `_`, `+` ignored), so
    // "ML-KEM-1024+P-521" and "mlkem1024_p521" name the same thing. A name
    // matching nothing is an error if it looks like a family this build
    // has (most likely a typo in an emergency refusal), and only a warning
    // otherwise (an algorithm a release dropped).
    let norm = norm_name;
    let sigs = [ROOTS, SIGNING, MACHINE, DIRECT].concat();
    let mut suite_names: Vec<(String, &'static str)> = Vec::new();
    for h in HashId::ALL {
        suite_names.push((norm(h.name()), h.name()));
    }
    for c in CipherId::ALL {
        suite_names.push((norm(c.name()), c.name()));
    }
    for k in KemAlgo::ALL {
        suite_names.push((norm(k.name()), k.name()));
    }
    suite_names.push((norm(tarnet_api::bundle::name(tarnet_api::bundle::algo::KEM_MLKEM1024_P521)), KemAlgo::MlKem1024P521.name()));
    const FAMILIES: &[&str] = &["mldsa", "slhdsa", "falcon", "p521", "mlkem", "hqc", "blake", "shake", "sha", "chacha", "aes", "serpent"];
    let mut refused = Vec::new();
    let mut rest = Vec::new();
    for name in names {
        let n = norm(name);
        if let Some(a) = sigs.iter().copied().find(|a| norm(tarnet_api::bundle::name(*a)) == n) {
            refused.push(a);
        } else if let Some((_, canonical)) = suite_names.iter().find(|(k, _)| *k == n) {
            rest.push(canonical.to_string());
        } else if FAMILIES.iter().any(|f| n.contains(f)) {
            return Err(format!(
                "crypto.refuse: {name:?} is not a name this build knows (a typo?); known: {}",
                sigs.iter()
                    .map(|a| tarnet_api::bundle::name(*a).to_string())
                    .chain(suite_names.iter().map(|(_, c)| c.to_string()))
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        } else {
            log::warn!("crypto.refuse: {name:?} is not an algorithm this build has; ignored");
        }
    }
    for (what, list) in [("root", ROOTS), ("everyday signing", SIGNING), ("machine", MACHINE)] {
        if list.iter().all(|a| refused.contains(a)) {
            return Err(format!("crypto.refuse leaves no {what} signature algorithm"));
        }
    }
    // Disposable record keys need a post-quantum direct algorithm.
    if DIRECT.iter().all(|a| *a == P521 || refused.contains(a)) {
        return Err("crypto.refuse leaves no post-quantum direct signature algorithm".into());
    }
    if refused.contains(&MACHINE[0]) {
        log::warn!(
            "crypto.refuse: {} is refused; this machine signs with its backup key, and nodes still signing \
             with {} can't authenticate to this one",
            tarnet_api::bundle::name(MACHINE[0]),
            tarnet_api::bundle::name(MACHINE[0])
        );
    }
    *REFUSED.write().unwrap() = refused;
    Ok(rest)
}

fn filtered(list: &[u32]) -> Vec<u32> {
    let refused = REFUSED.read().unwrap();
    list.iter().copied().filter(|a| !refused.contains(a)).collect()
}

/// [`ROOTS`] less what this node refuses.
pub fn roots() -> Vec<u32> {
    filtered(ROOTS)
}

/// [`SIGNING`] less what this node refuses.
pub fn signing() -> Vec<u32> {
    filtered(SIGNING)
}

/// [`MACHINE`] less what this node refuses, in signing preference order.
pub fn machine() -> Vec<u32> {
    filtered(MACHINE)
}

/// [`DIRECT`] less what this node refuses.
pub fn direct() -> Vec<u32> {
    filtered(DIRECT)
}

/// The trusted set for a signer of `kind`, less what this node refuses.
pub fn trusted(kind: Kind) -> Vec<u32> {
    match kind {
        Kind::Machine => machine(),
        Kind::Direct => direct(),
        Kind::Rooted => signing(),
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
    fn refuse_names_match_loosely_and_typos_are_errors() {
        // Only the parsing; the list this sets is restored right after.
        let rest = set_refused(&["ML-KEM-1024+P-521".into(), "Hqc256-P521".into(), "BLAKE2b-256".into()]).unwrap();
        assert_eq!(rest, vec!["mlkem1024_p521", "hqc256_p521", "blake2b-256"]);
        assert!(set_refused(&["ml-dsa-66".into()]).is_err());
        assert!(set_refused(&["aes-128".into()]).is_err());
        assert!(set_refused(&["rot13".into()]).unwrap().is_empty());
        set_refused(&[]).unwrap();
    }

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
