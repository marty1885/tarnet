//! Relay sampling: Metropolis–Hastings walks for uniformly random relays,
//! and the pool of sampled relays that circuit waypoints, intro points and
//! rendezvous points are picked from once the routing table holds only the
//! local area.

use super::*;
use crate::wire::{Sample, SampleResultMsg, SampleWalkMsg, SAMPLE_PATH_MAX};

/// Sampled relays kept ready.
const POOL_SIZE: usize = 32;
/// A sample is replaced after about this long (jittered per sample).
const SAMPLE_LIFETIME: Duration = Duration::from_secs(600);
/// How often the pool is topped up.
const POOL_REFRESH: Duration = Duration::from_secs(20);
/// Walks started at once when topping up.
const POOL_WALKS_AT_ONCE: usize = 8;
/// How long the walker waits for a result, and relays remember a walk.
const WALK_TIMEOUT: Duration = Duration::from_secs(20);
/// Walks a relay remembers at once.
const MAX_FORWARDED_WALKS: usize = 4096;
/// Rounds of walks a request for relays may wait for.
const ON_DEMAND_ROUNDS: usize = 3;
/// Most steps a walk may ask for.
const MAX_STEPS: u8 = 64;

/// Relays kept in the failure cooldown at once.
const COOLDOWN_MAX_ENTRIES: usize = 32;
/// First cooldown after a failure; it doubles for each repeat.
const COOLDOWN_BASE: Duration = Duration::from_secs(300);
const COOLDOWN_MAX: Duration = Duration::from_secs(1800);
/// At most this many relays newly cooled per window.
const BLAME_MAX: usize = 4;
const BLAME_WINDOW: Duration = Duration::from_secs(600);
/// A failure counts only if some build or probe succeeded this recently.
/// If nothing does, our own uplink is the likelier culprit, and blaming the
/// relays would fill the list with honest ones.
const SUCCESS_WINDOW: Duration = Duration::from_secs(60);
/// Candidates whose age is capped at this weigh the same.
const STABILITY_CAP: Duration = Duration::from_secs(24 * 3600);
/// Weight floor, so a newcomer is still picked, just less often.
const STABILITY_FLOOR: Duration = Duration::from_secs(60);
/// Most relays whose first-seen time is tracked.
const MAX_TRACKED_AGES: usize = 8192;

/// Whose relay picks these are. Only a Public identity may be steered by
/// what we remember about relays: weighting by age or skipping the ones that
/// failed would let an adversary shape the picks of a Hidden identity, and
/// uniform sampling is its defence against Sybils.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RelayPicks {
    /// Uniformly at random.
    Uniform,
    /// Skipping relays in cooldown and favouring long-lived ones.
    Stable,
}

struct Cooldown {
    until: Instant,
    /// Failures in a row (cleared by a success, or by being forgotten).
    strikes: u32,
}

/// Relays that recently failed us, and when we last saw something work.
/// Bounded, and short-lived, so it can't be used to herd every circuit onto
/// an attacker's relays.
#[derive(Default)]
pub(super) struct RelayCooldown {
    entries: HashMap<PeerId, Cooldown>,
    last_success: Option<Instant>,
    /// When relays were newly put on the list, within `BLAME_WINDOW`.
    blamed: Vec<Instant>,
}

impl RelayCooldown {
    /// Something built or answered through `peer`: it is fine, and so is
    /// our uplink.
    pub(super) fn success(&mut self, peer: &PeerId, now: Instant) {
        self.last_success = Some(now);
        self.entries.remove(peer);
    }

    /// A build, reattach or probe failed at `peer`. Ignored unless something
    /// else worked lately. Returns whether it was recorded.
    pub(super) fn failure(&mut self, peer: &PeerId, now: Instant) -> bool {
        if !self.last_success.is_some_and(|at| now.saturating_duration_since(at) <= SUCCESS_WINDOW) {
            return false;
        }
        match self.entries.get_mut(peer) {
            // Still cooling down: another circuit's late failure report.
            Some(c) if now < c.until => return true,
            Some(c) => {
                // Strikes are forgotten a while after the cooldown ends.
                c.strikes = if now >= c.until + COOLDOWN_MAX { 1 } else { c.strikes.saturating_add(1) };
                c.until = now + Self::duration(c.strikes);
                return true;
            }
            None => {}
        }
        // A relay on a path can make the next one look dead. Few new
        // entries per window, so it can't empty the candidate list fast.
        self.blamed.retain(|at| now.saturating_duration_since(*at) < BLAME_WINDOW);
        if self.blamed.len() >= BLAME_MAX {
            return false;
        }
        self.blamed.push(now);
        if self.entries.len() >= COOLDOWN_MAX_ENTRIES {
            self.entries
                .retain(|_, c| now < c.until + COOLDOWN_MAX);
        }
        if self.entries.len() >= COOLDOWN_MAX_ENTRIES {
            // Full of live entries: the one that ends soonest goes.
            let soonest = self.entries.iter().min_by_key(|(_, c)| c.until).map(|(p, _)| *p);
            if let Some(p) = soonest {
                self.entries.remove(&p);
            }
        }
        self.entries.insert(*peer, Cooldown { until: now + Self::duration(1), strikes: 1 });
        true
    }

    /// `5 min · 2^(strikes-1)`, at most 30 min.
    fn duration(strikes: u32) -> Duration {
        COOLDOWN_BASE
            .saturating_mul(1u32 << strikes.saturating_sub(1).min(8))
            .min(COOLDOWN_MAX)
    }

    pub(super) fn is_cooling(&self, peer: &PeerId, now: Instant) -> bool {
        self.entries.get(peer).is_some_and(|c| now < c.until)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// When each relay was first seen continuously in the routing table or the
/// sample pool.
#[derive(Default)]
pub(super) struct RelayAges {
    first_seen: HashMap<PeerId, Instant>,
}

impl RelayAges {
    /// `present` is everything in the table and pool now: those not in it
    /// lose their history (the "continuously" in continuous).
    pub(super) fn observe(&mut self, present: &HashSet<PeerId>, now: Instant) {
        self.first_seen.retain(|p, _| present.contains(p));
        for p in present {
            if self.first_seen.len() >= MAX_TRACKED_AGES {
                break;
            }
            self.first_seen.entry(*p).or_insert(now);
        }
    }

    /// Pick weight: seconds present, between a minute and 24 h.
    pub(super) fn weight(&self, peer: &PeerId, now: Instant) -> f64 {
        let age = self
            .first_seen
            .get(peer)
            .map_or(Duration::ZERO, |at| now.saturating_duration_since(*at));
        age.clamp(STABILITY_FLOOR, STABILITY_CAP).as_secs_f64()
    }
}

#[derive(Default)]
pub(super) struct RelayMemory {
    pub cooldown: RelayCooldown,
    pub ages: RelayAges,
}

/// Choose up to `n` of `candidates`. `Uniform` shuffles. `Stable` leaves out
/// relays in cooldown, unless that would drop more than half the candidates,
/// and picks the rest weighted by age; it falls back on cooling relays only
/// to reach `n`, since a short path is worse than a doubtful relay.
fn choose_relays(
    mut candidates: Vec<PeerId>,
    n: usize,
    policy: RelayPicks,
    memory: &RelayMemory,
    now: Instant,
) -> Vec<PeerId> {
    use rand::seq::SliceRandom;
    let mut rng = rand::thread_rng();
    if policy == RelayPicks::Uniform {
        candidates.shuffle(&mut rng);
        candidates.truncate(n);
        return candidates;
    }
    let total = candidates.len();
    let (cooling, mut fit): (Vec<PeerId>, Vec<PeerId>) = candidates
        .into_iter()
        .partition(|p| memory.cooldown.is_cooling(p, now));
    // Cooling relays are left out only while they are few: an attacker who
    // makes honest relays look dead mustn't narrow the choice much.
    if cooling.len() * 4 > total {
        fit.extend(cooling);
        return weighted(fit, n, memory, now);
    }
    let mut picks = weighted(fit, n, memory, now);
    if picks.len() < n {
        picks.extend(weighted(cooling, n - picks.len(), memory, now));
    }
    picks
}

fn weighted(candidates: Vec<PeerId>, n: usize, memory: &RelayMemory, now: Instant) -> Vec<PeerId> {
    use rand::seq::SliceRandom;
    candidates
        .choose_multiple_weighted(&mut rand::thread_rng(), n.min(candidates.len()), |p| {
            memory.ages.weight(p, now)
        })
        .map(|it| it.copied().collect())
        .unwrap_or_default()
}

/// A relay found by a walk, with hints that reach it.
#[derive(Clone)]
pub(super) struct SampledRelay {
    pub peer: PeerId,
    /// Forwarding hints toward `peer`, nearest it last.
    pub hints: Vec<PeerId>,
    expires: Instant,
}

/// A walk we passed on.
struct Forwarded {
    /// Who sent it to us, and the token they used.
    prev: PeerId,
    prev_token: [u8; 32],
    /// Who we sent it to: only they may answer.
    next: PeerId,
}

/// Our own walk in flight.
struct Waiter {
    first_hop: PeerId,
    tx: oneshot::Sender<Option<Sample>>,
}

pub(super) struct SampleState {
    forwarded: Mutex<crate::bounded::BoundedMap<[u8; 32], Forwarded>>,
    waiters: Mutex<HashMap<[u8; 32], Waiter>>,
    pool: Mutex<Vec<SampledRelay>>,
    /// Failure cooldown and relay ages, for Public picks.
    memory: std::sync::Mutex<RelayMemory>,
}

impl SampleState {
    pub(super) fn new() -> Self {
        Self {
            forwarded: Mutex::new(crate::bounded::BoundedMap::new(MAX_FORWARDED_WALKS, WALK_TIMEOUT)),
            waiters: Mutex::new(HashMap::new()),
            pool: Mutex::new(Vec::new()),
            memory: std::sync::Mutex::new(RelayMemory::default()),
        }
    }
}

/// Steps for a network of about `n` nodes: `min(64, 2·ceil(log2 n) + 4)`.
fn walk_steps(n: usize) -> u8 {
    let log2 = usize::BITS - n.max(2).saturating_sub(1).leading_zeros();
    (2 * log2 as usize + 4).min(MAX_STEPS as usize) as u8
}

impl Node {
    /// Run Metropolis–Hastings steps here: pick a neighbour uniformly and
    /// move with probability `min(1, d_i / d_j)`, else stay; either way one
    /// step is used. Returns where the walk goes next and the steps left,
    /// or `None` if it ends here.
    async fn walk_from_here(&self, mut steps: u8) -> Option<(PeerId, u8)> {
        use rand::seq::SliceRandom;
        use rand::Rng;
        let linked = self.connected_peers().await;
        let rt = self.routing_table.lock().await;
        let neighbours: Vec<(PeerId, usize)> = linked
            .into_iter()
            .filter_map(|p| rt.neighbour_degree(&p).map(|d| (p, d as usize)))
            .collect();
        drop(rt);
        let d_i = neighbours.len();
        let mut rng = rand::thread_rng();
        while steps > 0 && d_i > 0 {
            steps -= 1;
            let &(j, d_j) = neighbours.choose(&mut rng).expect("non-empty");
            // A neighbour that hasn't told us its degree counts as ours.
            let d_j = if d_j == 0 { d_i } else { d_j };
            if d_i >= d_j || rng.gen_bool(d_i as f64 / d_j as f64) {
                return Some((j, steps));
            }
        }
        None
    }

    pub(super) async fn handle_sample_walk(&self, from: PeerId, payload: &[u8]) -> Result<()> {
        let msg = SampleWalkMsg::from_bytes(payload)?;
        let Some((next, steps)) = self.walk_from_here(msg.steps.min(MAX_STEPS)).await else {
            // The walk ends here, so this node consumes the extensions.
            if msg.ext.unknown_critical(&[]).is_some() {
                return Ok(());
            }
            // A client-only node is no relay.
            let sample = if self.is_client_only() {
                None
            } else {
                Some(Sample {
                    peer: self.peer_id(),
                    path: Vec::new(),
                    address: self.own_address().await,
                })
            };
            let result = SampleResultMsg {
                ext: Default::default(),
                token: msg.token,
                sample,
            };
            return self
                .send_to_peer_deferred(&from, &result.to_wire().encode())
                .await;
        };
        // A fresh token per hop, so nodes on the walk can't match theirs.
        let token: [u8; 32] = rand::random();
        let forwarded = Forwarded {
            prev: from,
            prev_token: msg.token,
            next,
        };
        if self.sampling.forwarded.lock().await.try_insert(token, forwarded).is_err() {
            return Ok(());
        }
        let walk = SampleWalkMsg { token, steps, ext: msg.ext };
        self.send_to_peer_deferred(&next, &walk.to_wire().encode())
            .await
    }

    pub(super) async fn handle_sample_result(&self, from: PeerId, payload: &[u8]) -> Result<()> {
        let msg = SampleResultMsg::from_bytes(payload)?;
        {
            let mut waiters = self.sampling.waiters.lock().await;
            if waiters.get(&msg.token).is_some_and(|w| w.first_hop == from) {
                // Ours: relays passed extensions they didn't recognise; we
                // refuse an unknown critical one (a bad answer, not ours to
                // guess at).
                if msg.ext.unknown_critical(&[]).is_some() {
                    return Ok(());
                }
                let w = waiters.remove(&msg.token).expect("checked");
                let _ = w.tx.send(msg.sample);
                return Ok(());
            }
        }
        let fwd = {
            let mut forwarded = self.sampling.forwarded.lock().await;
            match forwarded.get(&msg.token) {
                Some(f) if f.next == from => match forwarded.remove(&msg.token) {
                    Some(f) => f,
                    None => return Ok(()),
                },
                _ => return Ok(()),
            }
        };
        let me = self.peer_id();
        let sample = msg.sample.map(|mut s| {
            // Erase loops as the result goes back, and keep only the nodes
            // nearest the sample: those say nothing about where the walk began.
            if s.peer == me {
                s.path.clear();
            } else if let Some(i) = s.path.iter().position(|p| *p == me) {
                s.path.truncate(i + 1);
            } else if s.path.len() < SAMPLE_PATH_MAX {
                s.path.push(me);
            }
            s
        });
        let result = SampleResultMsg {
            ext: msg.ext,
            token: fwd.prev_token,
            sample,
        };
        self.send_to_peer_deferred(&fwd.prev, &result.to_wire().encode())
            .await
    }

    /// Walk for one random relay. `None` if the walk ended at us, found
    /// nothing, or timed out.
    pub(super) async fn sample_relay(&self) -> Option<SampledRelay> {
        let n_est = self.routing_table.lock().await.network_size_estimate();
        let (first_hop, steps) = self.walk_from_here(walk_steps(n_est)).await?;
        let token: [u8; 32] = rand::random();
        let (tx, rx) = oneshot::channel();
        self.sampling
            .waiters
            .lock()
            .await
            .insert(token, Waiter { first_hop, tx });
        let walk = SampleWalkMsg { token, steps, ext: Default::default() };
        if self
            .send_to_peer_deferred(&first_hop, &walk.to_wire().encode())
            .await
            .is_err()
        {
            self.sampling.waiters.lock().await.remove(&token);
            return None;
        }
        let result = tokio::time::timeout(WALK_TIMEOUT, rx).await;
        self.sampling.waiters.lock().await.remove(&token);
        let Sample {
            peer,
            mut path,
            address,
        } = result.ok()?.ok()??;
        let me = self.peer_id();
        if peer == me {
            return None;
        }
        // Its address reaches it from anywhere; the walk's path only
        // from near where the walk ended.
        if let Some(rec) = address.and_then(|r| crate::directory::VerifiedAddress::verify_for(r, &peer)) {
            self.cache_address(rec).await;
        }
        // Drop our own neighbourhood from the hints: they are sent to
        // waypoints and services, which must not learn where we are.
        let linked: HashSet<PeerId> = self.connected_peers().await.into_iter().collect();
        if let Some(i) = path.iter().position(|p| *p == me || linked.contains(p)) {
            path.truncate(i);
        }
        path.reverse();
        Some(SampledRelay {
            peer,
            hints: path,
            expires: Instant::now() + crate::types::jittered(SAMPLE_LIFETIME),
        })
    }

    /// Run up to `n` walks at once and add what they find to the pool.
    async fn fill_pool(&self, n: usize) {
        let walks = (0..n).map(|_| self.sample_relay());
        let found = futures_util::future::join_all(walks).await;
        let mut pool = self.sampling.pool.lock().await;
        for s in found.into_iter().flatten() {
            if let Some(p) = pool.iter_mut().find(|p| p.peer == s.peer) {
                *p = s;
            } else if pool.len() < POOL_SIZE {
                pool.push(s);
            }
        }
    }

    /// Keep the relay pool full while the routing table is not a complete
    /// view of the network.
    pub(super) fn spawn_sampling_task(&self, node: Arc<Node>) {
        tokio::spawn(async move {
            let mut interval = jittered_interval(POOL_REFRESH);
            loop {
                interval.tick().await;
                node.observe_relay_ages().await;
                if node.routing_table.lock().await.is_complete() {
                    continue;
                }
                let missing = {
                    let mut pool = node.sampling.pool.lock().await;
                    let now = Instant::now();
                    pool.retain(|s| s.expires > now);
                    POOL_SIZE.saturating_sub(pool.len())
                };
                if missing > 0 {
                    node.fill_pool(missing.min(POOL_WALKS_AT_ONCE)).await;
                }
            }
        });
    }

    /// Up to `n` distinct relays, never us or anything in `exclude`. While
    /// the routing table holds every destination it hears of, they come from
    /// the table; otherwise from sampled relays, since the table would only
    /// offer the local area. `picks` says whether they are uniformly random
    /// (always, for Hidden identities) or steered by cooldown and age.
    pub(super) async fn pick_relays(&self, n: usize, exclude: &[PeerId], picks: RelayPicks) -> Vec<PeerId> {
        let me = self.peer_id();
        let complete = self.routing_table.lock().await.is_complete();
        if picks == RelayPicks::Stable {
            self.observe_relay_ages().await;
        }
        let choose = |candidates: Vec<PeerId>| {
            let memory = self.sampling.memory.lock().unwrap();
            choose_relays(candidates, n, picks, &memory, Instant::now())
        };
        if complete {
            let mut candidates: Vec<PeerId> = self
                .routing_table
                .lock()
                .await
                .all_destinations()
                .map(|(p, _)| *p)
                .chain(self.connected_peers().await)
                .filter(|p| *p != me && !exclude.contains(p))
                .collect();
            candidates.sort_unstable();
            candidates.dedup();
            return choose(candidates);
        }
        let pooled = || async {
            let now = Instant::now();
            let candidates: Vec<PeerId> = self
                .sampling
                .pool
                .lock()
                .await
                .iter()
                .filter(|s| s.expires > now && s.peer != me && !exclude.contains(&s.peer))
                .map(|s| s.peer)
                .collect();
            choose(candidates)
        };
        // Not enough yet (just started, or many excluded): walk now. A walk
        // may end at us or at an excluded node, so allow a few rounds.
        let mut picks = pooled().await;
        for _ in 0..ON_DEMAND_ROUNDS {
            if picks.len() >= n {
                break;
            }
            self.fill_pool((n - picks.len() + 2).min(POOL_WALKS_AT_ONCE))
                .await;
            picks = pooled().await;
        }
        picks
    }

    /// Refresh how long each relay has been continuously known.
    async fn observe_relay_ages(&self) {
        let mut present: HashSet<PeerId> = self
            .routing_table
            .lock()
            .await
            .all_destinations()
            .map(|(p, _)| *p)
            .collect();
        present.extend(self.connected_peers().await);
        present.extend(self.sampling.pool.lock().await.iter().map(|s| s.peer));
        self.sampling.memory.lock().unwrap().ages.observe(&present, Instant::now());
    }

    /// A build, reattach or probe through `peer` failed and the relay before
    /// it still answered. Skips it as a waypoint for Public picks for a
    /// while, but only if something else worked in the last minute (see
    /// [`RelayCooldown`]). Not for forwarders, nor for failures of a whole
    /// circuit.
    #[allow(dead_code)] // called by circuit repair
    pub(crate) fn record_relay_failure(&self, peer: &PeerId) {
        self.sampling.memory.lock().unwrap().cooldown.failure(peer, Instant::now());
    }

    /// A build or probe through `peer` worked: it leaves the cooldown, and
    /// failures count again for the next minute.
    #[allow(dead_code)] // called by circuit repair
    pub(crate) fn record_relay_success(&self, peer: &PeerId) {
        self.sampling.memory.lock().unwrap().cooldown.success(peer, Instant::now());
    }

    /// Hints toward a relay we may not have a route to: from its address
    /// if we hold one we can use, else the walk that sampled it, else its
    /// address looked up in the directory.
    pub(super) async fn relay_hints(&self, peer: &PeerId) -> Vec<PeerId> {
        if *peer == self.peer_id()
            || self.links.lock().await.contains_key(peer)
            || self.routing_table.lock().await.lookup(peer).is_some()
        {
            return Vec::new();
        }
        let hints = self.cached_hints(peer).await;
        if !hints.is_empty() {
            return hints;
        }
        let walked = self
            .sampling
            .pool
            .lock()
            .await
            .iter()
            .find(|s| s.peer == *peer)
            .map(|s| s.hints.clone())
            .unwrap_or_default();
        if !walked.is_empty() {
            return walked;
        }
        self.address_hints(peer).await
    }

    /// Sample one relay now, bypassing the pool (testing).
    #[doc(hidden)]
    pub async fn sample_relay_for_test(&self) -> Option<(PeerId, Vec<PeerId>)> {
        self.sample_relay().await.map(|s| (s.peer, s.hints))
    }

    /// Shrink the routing table's budget, so it stops being a complete view
    /// (testing).
    #[doc(hidden)]
    pub async fn set_route_budget(&self, budget: usize) {
        let _ = self.routing_table.lock().await.set_budget(budget);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walk_steps_grow_with_log_n() {
        assert_eq!(walk_steps(1), 6);
        assert_eq!(walk_steps(2), 6);
        assert_eq!(walk_steps(3), 8);
        assert_eq!(walk_steps(1024), 24);
        assert_eq!(walk_steps(1025), 26);
        assert_eq!(walk_steps(usize::MAX), MAX_STEPS);
    }

    fn pid(b: u8) -> PeerId {
        PeerId([b; 32])
    }

    #[test]
    fn failures_are_ignored_unless_something_succeeded_lately() {
        let t0 = Instant::now();
        let mut c = RelayCooldown::default();
        assert!(!c.failure(&pid(1), t0), "no success yet: our own uplink may be down");
        c.success(&pid(9), t0);
        assert!(c.failure(&pid(1), t0 + Duration::from_secs(30)));
        assert!(c.is_cooling(&pid(1), t0 + Duration::from_secs(31)));
        // The window is a minute.
        assert!(!c.failure(&pid(2), t0 + Duration::from_secs(61)));
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn cooldown_is_five_minutes_doubling_to_thirty() {
        let mut t = Instant::now();
        let mut c = RelayCooldown::default();
        let mut cooled = Vec::new();
        for _ in 0..6 {
            c.success(&pid(9), t);
            assert!(c.failure(&pid(1), t));
            let end = c.entries[&pid(1)].until;
            cooled.push(end - t);
            t = end;
        }
        let min = |m: u64| Duration::from_secs(m * 60);
        assert_eq!(cooled, [min(5), min(10), min(20), min(30), min(30), min(30)]);
        assert!(c.is_cooling(&pid(1), t - Duration::from_secs(1)));
        assert!(!c.is_cooling(&pid(1), t));
    }

    #[test]
    fn a_failure_during_cooldown_does_not_escalate_and_a_success_clears() {
        let t0 = Instant::now();
        let mut c = RelayCooldown::default();
        c.success(&pid(9), t0);
        c.failure(&pid(1), t0);
        let until = c.entries[&pid(1)].until;
        c.failure(&pid(1), t0 + Duration::from_secs(10));
        assert_eq!((c.entries[&pid(1)].until, c.entries[&pid(1)].strikes), (until, 1));
        c.success(&pid(1), t0 + Duration::from_secs(20));
        assert!(!c.is_cooling(&pid(1), t0 + Duration::from_secs(21)));
    }

    #[test]
    fn the_cooldown_list_is_bounded_and_drops_what_ends_soonest() {
        let t0 = Instant::now();
        let mut c = RelayCooldown::default();
        for i in 0..40u8 {
            let t = t0 + Duration::from_secs(i as u64);
            c.success(&pid(200), t);
            c.blamed.clear();
            c.failure(&pid(i), t);
            assert!(c.len() <= COOLDOWN_MAX_ENTRIES);
        }
        assert_eq!(c.len(), COOLDOWN_MAX_ENTRIES);
        let now = t0 + Duration::from_secs(40);
        assert!(!c.is_cooling(&pid(0), now), "the oldest was evicted");
        assert!(c.is_cooling(&pid(39), now));
    }

    #[test]
    fn expired_entries_are_forgotten_before_live_ones_are_evicted() {
        let t0 = Instant::now();
        let mut c = RelayCooldown::default();
        c.success(&pid(200), t0);
        for i in 0..COOLDOWN_MAX_ENTRIES as u8 {
            c.blamed.clear();
            c.failure(&pid(i), t0);
        }
        // An hour on, they have all ended and are forgotten: room for a new one.
        let later = t0 + Duration::from_secs(3600);
        c.success(&pid(200), later);
        c.failure(&pid(100), later);
        assert_eq!(c.len(), 1);
    }

    fn memory(cooling: &[u8], now: Instant) -> RelayMemory {
        let mut m = RelayMemory::default();
        m.cooldown.success(&pid(200), now);
        for &p in cooling {
            m.cooldown.blamed.clear();
            m.cooldown.failure(&pid(p), now);
        }
        m
    }

    #[test]
    fn few_relays_are_newly_blamed_per_window() {
        let t0 = Instant::now();
        let mut c = RelayCooldown::default();
        c.success(&pid(200), t0);
        for i in 0..10u8 {
            c.failure(&pid(i), t0);
        }
        assert_eq!(c.len(), BLAME_MAX);
        // A window later there is room again.
        let later = t0 + BLAME_WINDOW;
        c.success(&pid(200), later);
        assert!(c.failure(&pid(50), later));
    }

    #[test]
    fn strikes_are_forgotten_long_after_a_cooldown_ends() {
        let t0 = Instant::now();
        let mut c = RelayCooldown::default();
        c.success(&pid(200), t0);
        c.failure(&pid(1), t0);
        let t1 = t0 + COOLDOWN_BASE;
        c.success(&pid(200), t1);
        c.failure(&pid(1), t1);
        assert_eq!(c.entries[&pid(1)].strikes, 2);
        // Long after that cooldown ended: back to one strike.
        let t2 = c.entries[&pid(1)].until + COOLDOWN_MAX;
        c.success(&pid(200), t2);
        c.failure(&pid(1), t2);
        assert_eq!(c.entries[&pid(1)].strikes, 1);
        assert_eq!(c.entries[&pid(1)].until, t2 + COOLDOWN_BASE);
    }

    #[test]
    fn stable_picks_skip_cooling_relays_but_uniform_picks_never_do() {
        let now = Instant::now();
        let candidates: Vec<PeerId> = (1..=10).map(pid).collect();
        let m = memory(&[1, 2], now);
        for _ in 0..200 {
            let picks = choose_relays(candidates.clone(), 3, RelayPicks::Stable, &m, now);
            assert_eq!(picks.len(), 3);
            assert!(picks.iter().all(|p| *p != pid(1) && *p != pid(2)));
        }
        let mut seen = HashSet::new();
        for _ in 0..500 {
            seen.extend(choose_relays(candidates.clone(), 3, RelayPicks::Uniform, &m, now));
        }
        assert!(seen.contains(&pid(1)) && seen.contains(&pid(2)), "Hidden picks must ignore the cooldown");
    }

    #[test]
    fn the_cooldown_is_ignored_when_it_would_exclude_more_than_a_quarter() {
        let now = Instant::now();
        let candidates: Vec<PeerId> = (1..=12).map(pid).collect();
        // Exactly a quarter: still obeyed.
        let m = memory(&[1, 2, 3], now);
        for _ in 0..100 {
            let picks = choose_relays(candidates.clone(), 5, RelayPicks::Stable, &m, now);
            assert!(picks.iter().all(|p| p.0[0] > 3));
        }
        // More than a quarter: ignored entirely.
        let m = memory(&[1, 2, 3, 4], now);
        let mut seen = HashSet::new();
        for _ in 0..300 {
            seen.extend(choose_relays(candidates.clone(), 3, RelayPicks::Stable, &m, now));
        }
        assert!(seen.contains(&pid(1)));
    }

    #[test]
    fn cooling_relays_fill_a_short_pick_only_as_a_last_resort() {
        let now = Instant::now();
        let candidates: Vec<PeerId> = (1..=4).map(pid).collect();
        let m = memory(&[1], now);
        let picks = choose_relays(candidates.clone(), 4, RelayPicks::Stable, &m, now);
        assert_eq!(picks.len(), 4);
        assert_eq!(picks[3], pid(1), "the cooling relay comes last");
    }

    #[test]
    fn age_weights_run_from_a_floor_to_a_cap_and_reset_when_a_relay_leaves() {
        let t0 = Instant::now();
        let mut ages = RelayAges::default();
        let both: HashSet<PeerId> = [pid(1), pid(2)].into();
        ages.observe(&both, t0);
        let h = |n: u64| Duration::from_secs(n * 3600);
        assert_eq!(ages.weight(&pid(1), t0), 60.0, "a newcomer keeps a floor");
        assert_eq!(ages.weight(&pid(1), t0 + Duration::from_secs(600)), 600.0);
        assert_eq!(ages.weight(&pid(1), t0 + h(100)), 24.0 * 3600.0, "capped at a day");
        assert_eq!(ages.weight(&pid(7), t0 + h(100)), 60.0, "unknown counts as new");
        // 2 drops out for a moment and comes back: its history is gone.
        ages.observe(&[pid(1)].into(), t0 + h(1));
        ages.observe(&both, t0 + h(2));
        assert_eq!(ages.weight(&pid(1), t0 + h(2)), 2.0 * 3600.0);
        assert_eq!(ages.weight(&pid(2), t0 + h(2)), 60.0);
    }

    #[test]
    fn stable_picks_favour_old_relays_but_still_pick_newcomers() {
        let t0 = Instant::now();
        let mut m = RelayMemory::default();
        m.ages.observe(&(1..=5).map(pid).collect(), t0);
        let now = t0 + Duration::from_secs(24 * 3600);
        m.ages.observe(&(1..=10).map(pid).collect(), now);
        let candidates: Vec<PeerId> = (1..=10).map(pid).collect();
        let (mut old, mut new) = (0, 0);
        for _ in 0..2000 {
            let p = choose_relays(candidates.clone(), 1, RelayPicks::Stable, &m, now)[0];
            if p.0[0] <= 5 { old += 1 } else { new += 1 }
        }
        // Weights are 86400 against 60 each: newcomers are rare but possible.
        assert!(old > 1900, "old {old} new {new}");
        let mut seen_new = false;
        for _ in 0..200_000 {
            if choose_relays(candidates.clone(), 1, RelayPicks::Stable, &m, now)[0].0[0] > 5 {
                seen_new = true;
                break;
            }
        }
        assert!(seen_new, "newcomers must remain pickable");
        // Uniform ignores age.
        let mut new = 0;
        for _ in 0..2000 {
            if choose_relays(candidates.clone(), 1, RelayPicks::Uniform, &m, now)[0].0[0] > 5 { new += 1 }
        }
        assert!(new > 800, "uniform picked {new} newcomers of 2000");
    }
}
