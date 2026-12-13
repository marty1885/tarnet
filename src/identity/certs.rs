//! The certificate store: the verified key-set certificates a node knows,
//! and the sequence floor of every rooted identity it has seen (spec,
//! "Certificates").
//!
//! Each node has its own store, so a node never trusts a certificate it was
//! not itself given. Clones share the store.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use tarnet_api::bundle::RootedRef;
use tarnet_api::cert::{self, Cert};
use tarnet_api::types::ServiceId;

use super::policy;

/// Bytes of cached certificates before the least recently used are dropped.
/// Pinned certificates (the node's own identities) don't count.
const MAX_CACHED_BYTES: usize = 32 * 1024 * 1024;
/// Sequence floors kept. A floor outlives its certificate: it is what stops
/// an older certificate from being accepted again.
const MAX_FLOORS: usize = 100_000;
/// Ids of replaced certificates remembered, so a reference to one is known
/// to be superseded without fetching it.
const MAX_SUPERSEDED: usize = 100_000;
/// Identities this store hasn't seen before that it accepts in a burst,
/// and per second after it. Floors are evicted least recently used, so
/// making a node forget an identity's floor means pushing more new
/// identities than it has floors; at this rate that takes most of an hour
/// of sustained effort, and any use of the identity meanwhile saves it.
const NEW_IDENTITY_BURST: f64 = 2000.0;
const NEW_IDENTITY_PER_SEC: f64 = 20.0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertError {
    /// Not a well-formed certificate.
    Malformed(&'static str),
    /// The roots' signatures don't verify under the trust policy.
    BadSignature,
    /// Below the identity's sequence floor.
    Stale,
    /// A different certificate with the floor's sequence: the identity
    /// signed two certificates with one sequence, or someone is lying.
    Conflict,
    /// Too many identities new to this store lately; try again later.
    Busy,
}

impl std::fmt::Display for CertError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(why) => write!(f, "malformed certificate: {why}"),
            Self::BadSignature => write!(f, "certificate not signed by its roots"),
            Self::Stale => write!(f, "certificate older than one already seen"),
            Self::Conflict => write!(f, "two certificates with one sequence"),
            Self::Busy => write!(f, "too many new identities; try later"),
        }
    }
}

impl std::error::Error for CertError {}

/// Verify a parsed certificate's root signatures under the trust policy.
pub fn verify_roots(c: &Cert) -> bool {
    policy::check(&c.root_refs(), policy::ROOTS, &c.signed_message(), c.signatures())
}

struct Entry {
    cert: Arc<Cert>,
    used: u64,
    pinned: bool,
}

#[derive(Default)]
struct Inner {
    /// The floor certificate of each SID, when cached.
    certs: HashMap<ServiceId, Entry>,
    /// The highest certificate accepted per SID.
    floors: HashMap<ServiceId, Floor>,
    /// Ids of certificates a newer one replaced, and their SID.
    superseded: HashMap<[u8; 32], ServiceId>,
    bytes: usize,
    tick: u64,
    /// Budget for identities without a floor here; `None` until first use.
    new_ids: Option<(f64, std::time::Instant)>,
}

struct Floor {
    seq: u64,
    id: [u8; 32],
    used: u64,
}

impl Inner {
    /// Whether a certificate for `sid` may be accepted now: always for an
    /// identity with a floor here or a pinned one, otherwise if the
    /// new-identity budget allows. `take` spends from it.
    fn admit(&mut self, sid: &ServiceId, pin: bool, take: bool) -> bool {
        if pin || self.floors.contains_key(sid) {
            return true;
        }
        let now = std::time::Instant::now();
        let (tokens, at) = self.new_ids.get_or_insert((NEW_IDENTITY_BURST, now));
        *tokens = (*tokens + now.saturating_duration_since(*at).as_secs_f64() * NEW_IDENTITY_PER_SEC)
            .min(NEW_IDENTITY_BURST);
        *at = now;
        if *tokens < 1.0 {
            return false;
        }
        if take {
            *tokens -= 1.0;
        }
        true
    }

    fn touch(&mut self) -> u64 {
        self.tick += 1;
        self.tick
    }

    fn evict(&mut self) {
        while self.bytes > MAX_CACHED_BYTES {
            let Some(victim) = self
                .certs
                .iter()
                .filter(|(_, e)| !e.pinned)
                .min_by_key(|(_, e)| e.used)
                .map(|(sid, _)| *sid)
            else {
                break;
            };
            if let Some(e) = self.certs.remove(&victim) {
                self.bytes -= e.cert.bytes.len();
            }
        }
        if self.floors.len() > MAX_FLOORS {
            // Drop the least recently used half of the floors, never those
            // of pinned identities. Dropping a floor reopens rollback for
            // that identity, so the ones this node uses go last: an attacker
            // must push more fresh identities than the node has seen since
            // it last used one to make it forget that one's floor.
            let mut order: Vec<(u64, ServiceId)> = self
                .floors
                .iter()
                .filter(|(sid, _)| !self.certs.get(sid).is_some_and(|e| e.pinned))
                .map(|(sid, f)| (f.used, *sid))
                .collect();
            let n = self.floors.len() - MAX_FLOORS / 2;
            if n < order.len() {
                order.select_nth_unstable_by_key(n, |(used, _)| *used);
                order.truncate(n);
            }
            for (_, sid) in order {
                self.floors.remove(&sid);
                if let Some(e) = self.certs.remove(&sid) {
                    self.bytes -= e.cert.bytes.len();
                }
            }
            let floors = &self.floors;
            self.superseded.retain(|_, sid| floors.contains_key(sid));
        }
        if self.superseded.len() > MAX_SUPERSEDED {
            // Forgetting one only costs a fetch that comes back stale.
            let drop: Vec<[u8; 32]> = self.superseded.keys().take(MAX_SUPERSEDED / 2).copied().collect();
            for id in drop {
                self.superseded.remove(&id);
            }
        }
    }

    fn check_floor(&self, sid: &ServiceId, seq: u64, id: &[u8; 32]) -> Result<(), CertError> {
        match self.floors.get(sid) {
            Some(f) if f.seq > seq => Err(CertError::Stale),
            Some(f) if f.seq == seq && f.id != *id => Err(CertError::Conflict),
            _ => Ok(()),
        }
    }
}

/// What a lookup by reference found.
#[derive(Debug, Clone)]
pub enum Lookup {
    /// The referenced certificate is the identity's current one.
    Found(Arc<Cert>),
    /// Not known: fetch the identity's certificate and try again.
    Missing,
}

#[derive(Clone, Default)]
pub struct CertStore {
    inner: Arc<Mutex<Inner>>,
    /// Signature checks that passed (see [`CertStore::check_signature`]).
    passed: Arc<Mutex<PassedChecks>>,
}

/// Checks remembered as passed. Each is a 32-byte digest, so the memory is
/// small; the cap bounds it anyway.
const MAX_PASSED_CHECKS: usize = 16_384;

/// Digests of pure checks that passed, oldest forgotten first. Only passes
/// are kept: a failure costs its sender the full check every time.
#[derive(Default)]
struct PassedChecks {
    set: std::collections::HashSet<[u8; 32]>,
    order: std::collections::VecDeque<[u8; 32]>,
}

impl PassedChecks {
    fn insert(&mut self, id: [u8; 32]) {
        if !self.set.insert(id) {
            return;
        }
        self.order.push_back(id);
        while self.order.len() > MAX_PASSED_CHECKS {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
    }
}

/// Digest naming one check: a domain, then each part length-prefixed so
/// distinct inputs can't run together.
pub fn check_id(domain: &str, parts: &[&[u8]]) -> [u8; 32] {
    let lens: Vec<[u8; 8]> = parts.iter().map(|p| (p.len() as u64).to_be_bytes()).collect();
    let mut data: Vec<&[u8]> = Vec::with_capacity(2 * parts.len());
    for (len, part) in lens.iter().zip(parts) {
        data.push(len);
        data.push(part);
    }
    tarnet_api::bundle::h(domain, &data)
}

impl CertStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// [`policy::check`], remembering signatures that passed. The result
    /// is a pure function of the inputs, so a copy of a record already
    /// checked (the walks of one PUT ending at one node, a watched PUT
    /// passing through, a republish) costs a hash instead of a
    /// post-quantum verification. Which keys may sign (a certificate being
    /// current, not retired) is decided by the caller on every call.
    pub fn check_signature(&self, keys: &[(u32, &[u8])], trusted: &[u32], msg: &[u8], sig: &[u8]) -> bool {
        let trusted_bytes: Vec<u8> = trusted.iter().flat_map(|a| a.to_be_bytes()).collect();
        let mut key_bytes = Vec::new();
        for (a, pk) in keys {
            key_bytes.extend_from_slice(&a.to_be_bytes());
            key_bytes.extend_from_slice(&(pk.len() as u64).to_be_bytes());
            key_bytes.extend_from_slice(pk);
        }
        let id = check_id("tarnet signature check v1", &[&trusted_bytes, &key_bytes, msg, sig]);
        self.remembered(id, || policy::check(keys, trusted, msg, sig))
    }

    /// Run the pure check `check` named by `id` (see [`check_id`]), unless
    /// it passed before.
    pub fn remembered(&self, id: [u8; 32], check: impl FnOnce() -> bool) -> bool {
        if self.passed.lock().unwrap().set.contains(&id) {
            return true;
        }
        let ok = check();
        if ok {
            self.passed.lock().unwrap().insert(id);
        }
        ok
    }

    /// Accept a certificate: parse it, check it against the sequence floor,
    /// verify its roots, and make it the identity's current one. Accepting
    /// the current certificate again is cheap (no signature check).
    pub fn insert(&self, bytes: &[u8]) -> Result<Arc<Cert>, CertError> {
        self.insert_inner(bytes, false)
    }

    /// [`insert`](Self::insert), and never evict it (the node's own
    /// identities).
    pub fn insert_pinned(&self, bytes: &[u8]) -> Result<Arc<Cert>, CertError> {
        self.insert_inner(bytes, true)
    }

    /// Drop the local copy when the identity is removed, retaining the
    /// public verification floor in case its certificate is learned again.
    pub(crate) fn remove_pinned(&self, sid: &ServiceId) {
        let mut g = self.inner.lock().unwrap();
        if g.certs.get(sid).is_some_and(|entry| entry.pinned) {
            g.certs.remove(sid);
        }
    }

    fn insert_inner(&self, bytes: &[u8], pin: bool) -> Result<Arc<Cert>, CertError> {
        let id = cert::cert_id(bytes);
        if let Some(sid) = bytes.get(1..33) {
            let sid = ServiceId(sid.try_into().unwrap());
            let mut g = self.inner.lock().unwrap();
            let tick = g.touch();
            if let Some(e) = g.certs.get_mut(&sid) {
                if e.cert.id() == id {
                    e.used = tick;
                    let newly_pinned = pin && !e.pinned;
                    e.pinned |= pin;
                    let c = e.cert.clone();
                    if newly_pinned {
                        g.bytes -= c.bytes.len();
                    }
                    if let Some(f) = g.floors.get_mut(&sid) {
                        f.used = tick;
                    }
                    return Ok(c);
                }
            }
        }
        let c = Cert::parse(bytes).map_err(CertError::Malformed)?;
        // Refuse what the floor already rules out before paying for the
        // signature check.
        {
            let mut g = self.inner.lock().unwrap();
            g.check_floor(&c.sid, c.seq, &id)?;
            if !g.admit(&c.sid, pin, false) {
                return Err(CertError::Busy);
            }
        }
        if !verify_roots(&c) {
            return Err(CertError::BadSignature);
        }
        let c = Arc::new(c);
        let mut g = self.inner.lock().unwrap();
        // Checked again: another insert may have raised the floor meanwhile.
        // Only a verified certificate spends the new-identity budget, so
        // forged ones can't exhaust it.
        g.check_floor(&c.sid, c.seq, &id)?;
        if !g.admit(&c.sid, pin, true) {
            return Err(CertError::Busy);
        }
        let used = g.touch();
        if let Some(old) = g.floors.insert(c.sid, Floor { seq: c.seq, id, used }) {
            if old.id != id {
                g.superseded.insert(old.id, c.sid);
            }
        }
        let pinned = pin || g.certs.get(&c.sid).is_some_and(|e| e.pinned);
        if let Some(old) = g.certs.insert(c.sid, Entry { cert: c.clone(), used, pinned }) {
            if !old.pinned {
                g.bytes -= old.cert.bytes.len();
            }
        }
        if !pinned {
            g.bytes += c.bytes.len();
        }
        g.evict();
        Ok(c)
    }

    /// The certificate a rooted reference names, if it is the identity's
    /// current one.
    pub fn lookup(&self, r: &RootedRef) -> Lookup {
        let mut g = self.inner.lock().unwrap();
        let tick = g.touch();
        let found = match g.certs.get_mut(&r.sid) {
            Some(e) if e.cert.id() == r.cert_id => {
                e.used = tick;
                Lookup::Found(e.cert.clone())
            }
            _ => Lookup::Missing,
        };
        if let Some(f) = g.floors.get_mut(&r.sid) {
            f.used = tick;
        }
        found
    }

    /// An identity's current certificate, if cached.
    pub fn current(&self, sid: &ServiceId) -> Option<Arc<Cert>> {
        self.inner.lock().unwrap().certs.get(sid).map(|e| e.cert.clone())
    }

    /// Whether a reference names a certificate a newer one replaced
    /// (fetching it again can't help). A reference to a certificate this
    /// store hasn't seen is not superseded: it may be the newer one.
    pub fn is_superseded(&self, r: &RootedRef) -> bool {
        self.inner.lock().unwrap().superseded.get(&r.cert_id) == Some(&r.sid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Keypair;
    use tarnet_api::bundle::algo;

    fn light() -> Keypair {
        Keypair::generate_light_identity()
    }

    #[test]
    fn signature_checks_that_passed_are_remembered_and_failures_are_not() {
        let kp = Keypair::generate();
        let store = CertStore::new();
        let msg = b"record";
        let sig = kp.sign(msg);
        let pk = kp.identity.signing.signing_pubkey_bytes();
        let tarnet_api::bundle::Signer::Bundle(b) = tarnet_api::bundle::Signer::parse(&pk).unwrap() else {
            panic!("machine keys are a bundle");
        };
        let keys = b.revealed();
        let trusted = policy::trusted(b.kind);
        assert!(store.check_signature(&keys, trusted, msg, &sig));
        assert!(store.check_signature(&keys, trusted, msg, &sig));
        assert_eq!(store.passed.lock().unwrap().set.len(), 1);
        // Another message under the same signature is its own check, and
        // fails every time.
        assert!(!store.check_signature(&keys, trusted, b"other", &sig));
        assert!(!store.check_signature(&keys, trusted, b"other", &sig));
        assert_eq!(store.passed.lock().unwrap().set.len(), 1);
        // A key set the policy doesn't trust is a different check.
        assert!(!store.check_signature(&keys, &[], msg, &sig));
    }

    #[test]
    fn the_passed_checks_memo_is_bounded() {
        let mut passed = PassedChecks::default();
        for i in 0..(MAX_PASSED_CHECKS as u32 + 10) {
            passed.insert(check_id("test", &[&i.to_be_bytes()]));
        }
        assert_eq!(passed.set.len(), MAX_PASSED_CHECKS);
        assert_eq!(passed.order.len(), MAX_PASSED_CHECKS);
        assert!(!passed.set.contains(&check_id("test", &[&0u32.to_be_bytes()])));
    }

    #[test]
    fn insert_lookup_and_floor() {
        let kp = light();
        let c1 = kp.identity.signing.cert().unwrap().bytes.clone();
        let store = CertStore::new();
        let r = RootedRef::parse(&kp.identity.signing.signing_pubkey_bytes()).unwrap();
        assert!(matches!(store.lookup(&r), Lookup::Missing));
        store.insert(&c1).unwrap();
        assert!(matches!(store.lookup(&r), Lookup::Found(_)));

        // A newer certificate replaces it; the old one is then stale.
        let kp2 = kp.identity.recertify(&[algo::MLDSA87], 1).unwrap();
        let c2 = kp2.signing.cert().unwrap().bytes.clone();
        store.insert(&c2).unwrap();
        assert!(matches!(store.lookup(&r), Lookup::Missing));
        assert!(store.is_superseded(&r));
        assert_eq!(store.insert(&c1).unwrap_err(), CertError::Stale);
    }

    #[test]
    fn pinning_moves_a_certificate_out_of_the_cache_budget() {
        let kp = light();
        let cert = kp.identity.signing.cert().unwrap();
        let store = CertStore::new();
        store.insert(&cert.bytes).unwrap();
        assert_eq!(store.inner.lock().unwrap().bytes, cert.bytes.len());
        store.insert_pinned(&cert.bytes).unwrap();
        assert_eq!(store.inner.lock().unwrap().bytes, 0);
        store.remove_pinned(&cert.sid);
        assert!(store.current(&cert.sid).is_none());
        assert!(store.inner.lock().unwrap().floors.contains_key(&cert.sid));
    }

    #[test]
    fn a_newer_certificate_is_not_superseded() {
        let kp = light();
        let store = CertStore::new();
        store.insert(&kp.identity.signing.cert().unwrap().bytes).unwrap();
        // The identity rotates; this store hasn't seen the new certificate.
        let kp2 = kp.identity.recertify(&[algo::MLDSA87], 1).unwrap();
        let r2 = RootedRef::parse(&kp2.signing.signing_pubkey_bytes()).unwrap();
        assert!(matches!(store.lookup(&r2), Lookup::Missing));
        assert!(!store.is_superseded(&r2), "a newer certificate must be fetched, not refused");
        store.insert(&kp2.signing.cert().unwrap().bytes).unwrap();
        assert!(matches!(store.lookup(&r2), Lookup::Found(_)));
    }

    #[test]
    fn same_sequence_different_certificate_is_a_conflict() {
        let kp = light();
        let store = CertStore::new();
        store.insert(&kp.identity.signing.cert().unwrap().bytes).unwrap();
        // Same seq (0), different everyday key.
        let other = kp.identity.recertify_at(0, &[algo::MLDSA87], 5).unwrap();
        assert_eq!(
            store.insert(&other.signing.cert().unwrap().bytes).unwrap_err(),
            CertError::Conflict
        );
    }

    #[test]
    fn forged_certificates_are_refused() {
        let kp = light();
        let mut bytes = kp.identity.signing.cert().unwrap().bytes.clone();
        let id = cert::cert_id(&bytes);
        let n = bytes.len();
        bytes[n - 1] ^= 1;
        // The id covers the body, not the signatures.
        assert_eq!(cert::cert_id(&bytes), id);
        assert_ne!(cert::cert_id(&bytes[..n / 2]), id);
        assert_eq!(CertStore::new().insert(&bytes).unwrap_err(), CertError::BadSignature);
    }
}
