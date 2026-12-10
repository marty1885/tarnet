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
}

impl std::fmt::Display for CertError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(why) => write!(f, "malformed certificate: {why}"),
            Self::BadSignature => write!(f, "certificate not signed by its roots"),
            Self::Stale => write!(f, "certificate older than one already seen"),
            Self::Conflict => write!(f, "two certificates with one sequence"),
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
    /// `(seq, cert_id)` of the highest certificate accepted per SID.
    floors: HashMap<ServiceId, (u64, [u8; 32])>,
    bytes: usize,
    tick: u64,
}

impl Inner {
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
            // Drop floors of identities whose certificate isn't cached, an
            // arbitrary half of them. Rare, and only reopens rollback for
            // identities this node no longer follows.
            let drop: Vec<ServiceId> = self
                .floors
                .keys()
                .filter(|sid| !self.certs.contains_key(sid))
                .take(self.floors.len() / 2)
                .copied()
                .collect();
            for sid in drop {
                self.floors.remove(&sid);
            }
        }
    }

    fn check_floor(&self, sid: &ServiceId, seq: u64, id: &[u8; 32]) -> Result<(), CertError> {
        match self.floors.get(sid) {
            Some((floor, _)) if *floor > seq => Err(CertError::Stale),
            Some((floor, fid)) if *floor == seq && fid != id => Err(CertError::Conflict),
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
}

impl CertStore {
    pub fn new() -> Self {
        Self::default()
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

    fn insert_inner(&self, bytes: &[u8], pin: bool) -> Result<Arc<Cert>, CertError> {
        let id = cert::cert_id(bytes);
        if let Some(sid) = bytes.get(1..33) {
            let sid = ServiceId(sid.try_into().unwrap());
            let mut g = self.inner.lock().unwrap();
            let tick = g.touch();
            if let Some(e) = g.certs.get_mut(&sid) {
                if e.cert.id() == id {
                    e.used = tick;
                    e.pinned |= pin;
                    return Ok(e.cert.clone());
                }
            }
        }
        let c = Cert::parse(bytes).map_err(CertError::Malformed)?;
        // Refuse what the floor already rules out before paying for the
        // signature check.
        self.inner.lock().unwrap().check_floor(&c.sid, c.seq, &id)?;
        if !verify_roots(&c) {
            return Err(CertError::BadSignature);
        }
        let c = Arc::new(c);
        let mut g = self.inner.lock().unwrap();
        // Checked again: another insert may have raised the floor meanwhile.
        g.check_floor(&c.sid, c.seq, &id)?;
        g.floors.insert(c.sid, (c.seq, id));
        let used = g.touch();
        let pinned = pin || g.certs.get(&c.sid).is_some_and(|e| e.pinned);
        if let Some(old) = g.certs.insert(c.sid, Entry { cert: c.clone(), used, pinned }) {
            g.bytes -= old.cert.bytes.len();
        }
        g.bytes += c.bytes.len();
        g.evict();
        Ok(c)
    }

    /// The certificate a rooted reference names, if it is the identity's
    /// current one.
    pub fn lookup(&self, r: &RootedRef) -> Lookup {
        let mut g = self.inner.lock().unwrap();
        let tick = g.touch();
        match g.certs.get_mut(&r.sid) {
            Some(e) if e.cert.id() == r.cert_id => {
                e.used = tick;
                Lookup::Found(e.cert.clone())
            }
            _ => Lookup::Missing,
        }
    }

    /// An identity's current certificate, if cached.
    pub fn current(&self, sid: &ServiceId) -> Option<Arc<Cert>> {
        self.inner.lock().unwrap().certs.get(sid).map(|e| e.cert.clone())
    }

    /// Whether a reference names a certificate below its identity's floor
    /// (fetching it again can't help).
    pub fn is_superseded(&self, r: &RootedRef) -> bool {
        let g = self.inner.lock().unwrap();
        g.floors.get(&r.sid).is_some_and(|(_, id)| *id != r.cert_id) && g.certs.contains_key(&r.sid)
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
        let n = bytes.len();
        bytes[n - 1] ^= 1;
        assert_eq!(CertStore::new().insert(&bytes).unwrap_err(), CertError::BadSignature);
    }
}
