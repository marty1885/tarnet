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
/// Bytes of replaced certificates kept for checking stored application
/// signatures (see [`CertStore::lookup_historic`]).
const MAX_HISTORIC_BYTES: usize = 8 * 1024 * 1024;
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
    /// Revoked by a newer certificate of the identity (`revokes-below`).
    Revoked,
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
            Self::Revoked => write!(f, "certificate revoked by a newer one"),
            Self::Conflict => write!(f, "two certificates with one sequence"),
            Self::Busy => write!(f, "too many new identities; try later"),
        }
    }
}

impl std::error::Error for CertError {}

/// Verify a parsed certificate's root signatures under the trust policy.
pub fn verify_roots(c: &Cert) -> bool {
    policy::check(&c.root_refs(), &policy::roots(), &c.signed_message(), c.signatures())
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
    /// Replaced certificates kept by id, least recently used dropped first.
    historic: HashMap<[u8; 32], Entry>,
    historic_bytes: usize,
    bytes: usize,
    tick: u64,
    /// Budget for identities without a floor here; `None` until first use.
    new_ids: Option<(f64, std::time::Instant)>,
    /// Identities whose floor changed since [`CertStore::take_changed_floors`]
    /// last ran. Tracked only once [`CertStore::seed_floors`] says floors
    /// are persisted.
    changed: std::collections::HashSet<ServiceId>,
    persisting: bool,
    /// Every identity pinned here this run, kept after it is removed: the
    /// node's own identities never reach the floor table.
    own: std::collections::HashSet<ServiceId>,
}

/// A sequence floor as it is persisted: an identity, its highest accepted
/// certificate (sequence and id), and the highest `revokes-below` seen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorRow {
    pub sid: ServiceId,
    pub seq: u64,
    pub cert_id: [u8; 32],
    pub revoked_below: u64,
}

struct Floor {
    seq: u64,
    id: [u8; 32],
    used: u64,
    /// The highest `revokes-below` any accepted certificate carried.
    revoked_below: u64,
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

    fn mark_changed(&mut self, sid: &ServiceId) {
        if self.persisting && !self.own.contains(sid) {
            self.changed.insert(*sid);
        }
    }

    fn touch(&mut self) -> u64 {
        self.tick += 1;
        self.tick
    }

    /// Keep a replaced certificate for stored-signature checks, unless its
    /// identity revoked it.
    fn keep_historic(&mut self, cert: Arc<Cert>) {
        if self.floors.get(&cert.sid).is_some_and(|f| cert.seq < f.revoked_below) {
            return;
        }
        let used = self.touch();
        let id = cert.id();
        let len = cert.bytes.len();
        if self.historic.insert(id, Entry { cert, used, pinned: false }).is_none() {
            self.historic_bytes += len;
        }
        while self.historic_bytes > MAX_HISTORIC_BYTES {
            let Some(victim) = self.historic.iter().min_by_key(|(_, e)| e.used).map(|(id, _)| *id) else {
                break;
            };
            if let Some(e) = self.historic.remove(&victim) {
                self.historic_bytes -= e.cert.bytes.len();
            }
        }
    }

    /// Raise an identity's revocation floor and drop what it revokes.
    fn revoke_below(&mut self, sid: &ServiceId, below: u64) {
        let Some(f) = self.floors.get_mut(sid) else { return };
        if below <= f.revoked_below {
            return;
        }
        f.revoked_below = below;
        self.mark_changed(sid);
        let gone: Vec<[u8; 32]> = self
            .historic
            .iter()
            .filter(|(_, e)| e.cert.sid == *sid && e.cert.seq < below)
            .map(|(id, _)| *id)
            .collect();
        for id in gone {
            if let Some(e) = self.historic.remove(&id) {
                self.historic_bytes -= e.cert.bytes.len();
            }
        }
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
        g.changed.remove(sid);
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
                    if pin {
                        g.own.insert(sid);
                        g.changed.remove(&sid);
                    }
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
        if pin {
            g.own.insert(c.sid);
            g.changed.remove(&c.sid);
        }
        // Checked again: another insert may have raised the floor meanwhile.
        // Only a verified certificate spends the new-identity budget, so
        // forged ones can't exhaust it.
        g.check_floor(&c.sid, c.seq, &id)?;
        if !g.admit(&c.sid, pin, true) {
            return Err(CertError::Busy);
        }
        let used = g.touch();
        let revoked_below = g.floors.get(&c.sid).map_or(0, |f| f.revoked_below);
        if let Some(old) = g.floors.insert(c.sid, Floor { seq: c.seq, id, used, revoked_below }) {
            if old.id != id {
                g.superseded.insert(old.id, c.sid);
                g.mark_changed(&c.sid);
            }
        } else {
            g.mark_changed(&c.sid);
        }
        g.revoke_below(&c.sid, c.revokes_below);
        let pinned = pin || g.certs.get(&c.sid).is_some_and(|e| e.pinned);
        if let Some(old) = g.certs.insert(c.sid, Entry { cert: c.clone(), used, pinned }) {
            if !old.pinned {
                g.bytes -= old.cert.bytes.len();
            }
            if old.cert.id() != id {
                g.keep_historic(old.cert);
            }
        }
        if !pinned {
            g.bytes += c.bytes.len();
        }
        g.evict();
        Ok(c)
    }

    /// Floors that changed since the last call, for persisting. A floor
    /// evicted meanwhile is skipped; the persisted copy keeps it. The
    /// node's own identities (pinned) are skipped too: their identity rows
    /// already carry their certificates, and a throwaway's SID must never
    /// reach the disk.
    pub fn take_changed_floors(&self) -> Vec<FloorRow> {
        let mut g = self.inner.lock().unwrap();
        let changed = std::mem::take(&mut g.changed);
        changed
            .into_iter()
            .filter(|sid| !g.own.contains(sid) && !g.certs.get(sid).is_some_and(|e| e.pinned))
            .filter_map(|sid| {
                g.floors.get(&sid).map(|f| FloorRow { sid, seq: f.seq, cert_id: f.id, revoked_below: f.revoked_below })
            })
            .collect()
    }

    /// Put back floors a failed save took, so the next save retries them.
    pub fn requeue_floors(&self, rows: &[FloorRow]) {
        let mut g = self.inner.lock().unwrap();
        for r in rows {
            g.mark_changed(&r.sid);
        }
    }

    /// Restore persisted floors at startup. Calling it (even with no rows)
    /// also starts tracking changes for [`CertStore::take_changed_floors`]. A floor only rises: one this
    /// store already has at a higher sequence (or revocation) keeps that.
    /// Floors restored this way are the first evicted if the store fills.
    pub fn seed_floors(&self, rows: impl IntoIterator<Item = FloorRow>) {
        let mut g = self.inner.lock().unwrap();
        g.persisting = true;
        for r in rows {
            if g.floors.len() >= MAX_FLOORS {
                break;
            }
            match g.floors.get_mut(&r.sid) {
                Some(f) => {
                    if r.seq > f.seq {
                        f.seq = r.seq;
                        f.id = r.cert_id;
                    }
                    f.revoked_below = f.revoked_below.max(r.revoked_below);
                }
                None => {
                    g.floors.insert(r.sid, Floor { seq: r.seq, id: r.cert_id, used: 0, revoked_below: r.revoked_below });
                }
            }
        }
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

    /// Whether the store holds the certificate a reference names as the
    /// identity's current one.
    pub fn holds(&self, r: &RootedRef) -> bool {
        matches!(self.lookup(r), Lookup::Found(_))
    }

    /// Accept a certificate that may be older than the identity's current
    /// one, for checking stored application signatures. A certificate at
    /// or above the floor is inserted as usual. One below it is kept
    /// beside the current one if its roots signed it and no certificate
    /// this store accepted revokes it; the floor doesn't move. An identity
    /// this store has no floor for is inserted as usual too.
    pub fn insert_historic(&self, bytes: &[u8]) -> Result<Arc<Cert>, CertError> {
        let id = cert::cert_id(bytes);
        {
            let g = self.inner.lock().unwrap();
            if let Some(e) = g.historic.get(&id) {
                return Ok(e.cert.clone());
            }
            let seq = cert::sequence_of(bytes);
            let sid = bytes.get(1..33).map(|s| ServiceId(s.try_into().unwrap()));
            let below = match (sid, seq) {
                (Some(sid), Some(seq)) => g.floors.get(&sid).filter(|f| seq < f.seq).map(|f| (seq, f.revoked_below)),
                _ => None,
            };
            match below {
                None => {
                    drop(g);
                    return self.insert(bytes);
                }
                Some((seq, revoked_below)) if seq < revoked_below => return Err(CertError::Revoked),
                Some(_) => {}
            }
        }
        let c = Cert::parse(bytes).map_err(CertError::Malformed)?;
        if !verify_roots(&c) {
            return Err(CertError::BadSignature);
        }
        let c = Arc::new(c);
        let mut g = self.inner.lock().unwrap();
        if g.floors.get(&c.sid).is_some_and(|f| c.seq < f.revoked_below) {
            return Err(CertError::Revoked);
        }
        g.keep_historic(c.clone());
        Ok(c)
    }

    /// The certificate a rooted reference names, current or replaced, for
    /// checking a stored application signature: a replaced one counts
    /// unless its identity revoked it. Network messages use
    /// [`lookup`](Self::lookup), which takes only the current one.
    pub fn lookup_historic(&self, r: &RootedRef) -> Lookup {
        if let found @ Lookup::Found(_) = self.lookup(r) {
            return found;
        }
        let mut g = self.inner.lock().unwrap();
        let tick = g.touch();
        let revoked_below = g.floors.get(&r.sid).map_or(0, |f| f.revoked_below);
        match g.historic.get_mut(&r.cert_id) {
            Some(e) if e.cert.sid == r.sid && e.cert.seq >= revoked_below => {
                e.used = tick;
                Lookup::Found(e.cert.clone())
            }
            _ => Lookup::Missing,
        }
    }

    /// [`holds`](Self::holds), counting a replaced certificate too (see
    /// [`lookup_historic`](Self::lookup_historic)).
    pub fn holds_historic(&self, r: &RootedRef) -> bool {
        matches!(self.lookup_historic(r), Lookup::Found(_))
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
        assert!(store.check_signature(&keys, &trusted, msg, &sig));
        assert!(store.check_signature(&keys, &trusted, msg, &sig));
        assert_eq!(store.passed.lock().unwrap().set.len(), 1);
        // Another message under the same signature is its own check, and
        // fails every time.
        assert!(!store.check_signature(&keys, &trusted, b"other", &sig));
        assert!(!store.check_signature(&keys, &trusted, b"other", &sig));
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
    fn replaced_certificates_check_stored_signatures_until_revoked() {
        let kp = light();
        let c1 = kp.identity.signing.cert().unwrap().bytes.clone();
        let r1 = RootedRef::parse(&kp.identity.signing.signing_pubkey_bytes()).unwrap();
        let msg = b"stored message";
        let sig = kp.sign(msg);
        let signer = kp.identity.signing.signing_pubkey_bytes();
        let sid = kp.identity.service_id();
        let by = crate::identity::SignedBy::Service(&sid);
        let historic = |store: &CertStore| {
            crate::identity::check_signed_historic(store, by, &signer, msg, &sig) == crate::identity::Verdict::Valid
        };

        // A routine renewal: the replaced certificate is kept and still
        // checks stored signatures, but not live ones.
        let store = CertStore::new();
        store.insert(&c1).unwrap();
        let kp2 = kp.identity.recertify(&[algo::MLDSA87], 1).unwrap();
        let c2 = kp2.signing.cert().unwrap().bytes.clone();
        store.insert(&c2).unwrap();
        assert!(matches!(store.lookup(&r1), Lookup::Missing));
        assert!(store.holds_historic(&r1));
        assert!(historic(&store));
        assert!(!crate::identity::verify_signed(&store, by, None, &signer, msg, &sig));

        // A store that only saw the new one accepts the old one when given it.
        let late = CertStore::new();
        late.insert(&c2).unwrap();
        assert!(!historic(&late));
        late.insert_historic(&c1).unwrap();
        assert!(historic(&late));
        assert!(matches!(late.lookup(&r1), Lookup::Missing));

        // A revoking renewal drops it everywhere, and it can't come back.
        let kp3 = kp2.recertify_revoking(&[algo::MLDSA87], 2).unwrap();
        let c3 = kp3.signing.cert().unwrap();
        assert_eq!(c3.revokes_below, c3.seq);
        store.insert(&c3.bytes).unwrap();
        assert!(!historic(&store));
        assert_eq!(store.insert_historic(&c1).unwrap_err(), CertError::Revoked);
        assert_eq!(store.insert_historic(&c2).unwrap_err(), CertError::Revoked);

        // The revocation rides along in every later certificate.
        let kp4 = kp3.recertify(&[algo::MLDSA87], 3).unwrap();
        assert_eq!(kp4.signing.cert().unwrap().revokes_below, c3.seq);
        let fresh = CertStore::new();
        fresh.insert(&kp4.signing.cert().unwrap().bytes).unwrap();
        assert_eq!(fresh.insert_historic(&c1).unwrap_err(), CertError::Revoked);
    }

    #[test]
    fn floors_and_revocations_survive_a_restart() {
        let kp = light();
        let c1 = kp.identity.signing.cert().unwrap().bytes.clone();
        let kp2 = kp.identity.recertify(&[algo::MLDSA87], 1).unwrap();
        let c2 = kp2.signing.cert().unwrap().bytes.clone();
        let kp3 = kp2.recertify_revoking(&[algo::MLDSA87], 2).unwrap();
        let c3 = kp3.signing.cert().unwrap().bytes.clone();
        let path = std::env::temp_dir().join(format!("tarnet-floors-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let db = crate::state::StateDb::open(&path).unwrap();

        let store = CertStore::new();
        store.seed_floors(Vec::new());
        store.insert(&c2).unwrap();
        db.save_cert_floors(&store.take_changed_floors()).unwrap();
        assert!(store.take_changed_floors().is_empty(), "taking clears the changes");
        let restarted = CertStore::new();
        restarted.seed_floors(db.cert_floors().unwrap());
        assert_eq!(restarted.insert(&c1).unwrap_err(), CertError::Stale, "the replaced one isn't current again");
        restarted.insert(&c2).unwrap();

        // The revocation persists too.
        store.insert(&c3).unwrap();
        db.save_cert_floors(&store.take_changed_floors()).unwrap();
        let restarted = CertStore::new();
        restarted.seed_floors(db.cert_floors().unwrap());
        assert_eq!(restarted.insert_historic(&c2).unwrap_err(), CertError::Revoked);
        assert_eq!(restarted.insert(&c2).unwrap_err(), CertError::Stale);

        // A floor never goes down, in the store or on disk.
        restarted.seed_floors([FloorRow { sid: kp.identity.service_id(), seq: 0, cert_id: [0; 32], revoked_below: 0 }]);
        assert_eq!(restarted.insert(&c2).unwrap_err(), CertError::Stale);
        let low = CertStore::new();
        low.seed_floors(Vec::new());
        low.insert(&c1).unwrap();
        db.save_cert_floors(&low.take_changed_floors()).unwrap();
        let row = db.cert_floors().unwrap().pop().unwrap();
        assert_eq!((row.seq, row.revoked_below), (kp3.signing.cert().unwrap().seq, kp3.signing.cert().unwrap().seq));

        // The node's own identities never reach the disk this way.
        let own = CertStore::new();
        own.seed_floors(Vec::new());
        own.insert_pinned(&c1).unwrap();
        assert!(own.take_changed_floors().is_empty());
        // Not after the identity is deleted either, even if its floor moves.
        own.remove_pinned(&kp.identity.service_id());
        own.insert(&c2).unwrap();
        assert!(own.take_changed_floors().is_empty(), "a deleted own identity stays off the disk");
        // Without persistence nothing is tracked.
        let off = CertStore::new();
        off.insert(&c1).unwrap();
        assert!(off.take_changed_floors().is_empty());
        // A failed save is retried.
        let retry = CertStore::new();
        retry.seed_floors(Vec::new());
        retry.insert(&c1).unwrap();
        let rows = retry.take_changed_floors();
        retry.requeue_floors(&rows);
        assert_eq!(retry.take_changed_floors(), rows);
        drop(db);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn insert_lookup_and_floor() {
        let kp = light();
        let c1 = kp.identity.signing.cert().unwrap().bytes.clone();
        let store = CertStore::new();
        let r = RootedRef::parse(&kp.identity.signing.signing_pubkey_bytes()).unwrap();
        assert!(matches!(store.lookup(&r), Lookup::Missing));
        store.insert(&c1).unwrap();
        assert!(store.holds(&r));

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
        assert!(store.holds(&r2));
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
