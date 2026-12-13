use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::link::PeerLink;
use crate::types::{LinkId, PeerId};

/// State of a link within the transport manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinkState {
    Active,
    Standby,
}

/// A link to a peer.
struct ScoredLink {
    link: Arc<PeerLink>,
    state: LinkState,
    /// Last time we received any message on this link.
    last_recv: Instant,
    /// Whether this side initiated the connection (outbound).
    is_outbound: bool,
    /// When this link was created (for age-based eviction scoring).
    created_at: Instant,
    /// The task reading this link: stopped when the link leaves the table,
    /// so a removed link delivers nothing more and its transport closes.
    recv_task: Option<tokio::task::AbortHandle>,
    /// When the next heartbeat / cover-traffic packet should fire on this
    /// link. Drawn from a Poisson process so an observer can't distinguish
    /// heartbeats from real traffic by timing alone.
    next_heartbeat_at: Instant,
    /// When a heartbeat last asked the peer for a reply.
    last_ping_at: Option<Instant>,
    /// When the active-link silence probe for the current wait went out.
    silence_probe_at: Option<Instant>,
}

/// What an active link that has heard nothing should do now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Silence {
    /// Within the bound, or its probe is still in time.
    Wait,
    /// Silent for the bound with frames outstanding: ask for a reply now.
    Probe,
    /// The probe went unanswered for a further bound: dead.
    Dead,
}

/// `start` is the later of when we began waiting and when we last heard
/// anything. A probe from before `start` belongs to an earlier wait.
fn silence_state(start: Instant, probe_at: Option<Instant>, bound: Duration, now: Instant) -> Silence {
    match probe_at.filter(|p| *p >= start) {
        Some(p) if now.saturating_duration_since(p) >= bound => Silence::Dead,
        Some(_) => Silence::Wait,
        None if now.saturating_duration_since(start) >= bound => Silence::Probe,
        None => Silence::Wait,
    }
}

/// When [`silence_state`] next changes.
fn silence_deadline(start: Instant, probe_at: Option<Instant>, bound: Duration) -> Instant {
    probe_at.filter(|p| *p >= start).unwrap_or(start) + bound
}

/// What a due heartbeat should be. Every frame on a fast link is a full
/// padded one, so a heartbeat that travels alone, and the reply it asks for,
/// each cost one: most heartbeats do neither.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Heartbeat {
    /// A ping sent and answered at once: the link has gone quiet and is being
    /// probed, or it is a slow link (whose small frames a ping does not waste).
    Ping,
    /// A ping that leaves with the link's next frame and is answered at
    /// once: the round-trip sample is due a refresh.
    LazyPing,
    /// A keepalive that asks for nothing and leaves with the link's next
    /// frame. On a link carrying anything else it costs no frame at all.
    Idle,
}

/// A fast link that is not quiet asks for a reply only this often, to keep
/// its round-trip sample from going stale (`link::RTT_STALE_AFTER`).
pub const PING_INTERVAL: Duration = Duration::from_secs(120);

impl ScoredLink {
    fn priority(&self) -> (bool, bool) {
        (self.link.awaiting_peer(), self.link.is_slow())
    }
}

/// Heartbeat scheduling parameters. Mean interval ~60s, clamped to
/// [HEARTBEAT_MIN, HEARTBEAT_MAX] so a draw is always in a sane range.
///
/// This is well below `node::KEEPALIVE_DEAD_TIMEOUT` so a healthy link sees
/// ~3 heartbeats per dead-timeout window — enough that the probability of
/// 3 consecutive losses on a genuinely live link is small.
pub const HEARTBEAT_MEAN: Duration = Duration::from_secs(60);
pub const HEARTBEAT_MIN: Duration = Duration::from_secs(20);
pub const HEARTBEAT_MAX: Duration = Duration::from_secs(120);

/// A link that has received nothing for this long is probed: its heartbeats
/// come every [PROBE_MIN, PROBE_MAX] instead of on the slow Poisson schedule,
/// so lost heartbeats (or lost replies) can't add up to a false link death.
/// Probing starts well before `node::KEEPALIVE_DEAD_TIMEOUT`.
pub const PROBE_AFTER: Duration = Duration::from_secs(60);
pub const PROBE_MIN: Duration = Duration::from_secs(3);
pub const PROBE_MAX: Duration = Duration::from_secs(6);

fn next_probe_delay() -> Duration {
    use rand::Rng;
    rand::thread_rng().gen_range(PROBE_MIN..=PROBE_MAX)
}

/// Draw the next heartbeat delay from an exponential distribution clamped to
/// [HEARTBEAT_MIN, HEARTBEAT_MAX].
fn next_heartbeat_delay() -> Duration {
    use rand::Rng;
    // Inverse-CDF: -mean * ln(1 - U) for U in (0, 1).
    let u: f64 = rand::thread_rng().gen_range(0.0_f64..1.0_f64);
    // Guard against u=0 (would yield ln(1)=0, fine) and u→1 (ln(0)=-inf).
    let u = u.min(0.999_999);
    let secs = -(HEARTBEAT_MEAN.as_secs_f64()) * (1.0 - u).ln();
    let d = Duration::from_secs_f64(secs);
    if d < HEARTBEAT_MIN {
        HEARTBEAT_MIN
    } else if d > HEARTBEAT_MAX {
        HEARTBEAT_MAX
    } else {
        d
    }
}

/// Manages multiple links to a single peer with failover.
///
/// Tracks all links, picks the best one as active, and promotes the next-best
/// when the active link dies. Links are ranked by confirmation state and
/// bandwidth class; among equals the current active link stays.
struct PeerTransport {
    links: BTreeMap<LinkId, ScoredLink>,
    active: Option<LinkId>,
}

impl Drop for ScoredLink {
    fn drop(&mut self) {
        if let Some(task) = &self.recv_task {
            task.abort();
        }
    }
}

impl PeerTransport {
    fn new() -> Self {
        Self {
            links: BTreeMap::new(),
            active: None,
        }
    }

    /// Insert a new link under `id`. Returns whether the active link changed.
    fn add_link(&mut self, id: LinkId, link: Arc<PeerLink>) -> bool {

        let is_outbound = link.is_initiator();
        self.links.insert(
            id,
            ScoredLink {
                link,
                state: LinkState::Standby,
                last_recv: Instant::now(),
                is_outbound,
                created_at: Instant::now(),
                next_heartbeat_at: Instant::now() + next_heartbeat_delay(),
                last_ping_at: None,
                silence_probe_at: None,
                recv_task: None,
            },
        );

        self.recompute_active()
    }

    /// Remove a link by id. If it was active, promotes the next-best.
    fn remove_link(&mut self, id: LinkId) {
        self.links.remove(&id);
        if self.active == Some(id) {
            self.active = None;
            self.recompute_active();
        }
    }

    /// Get the currently active (best) link for sending.
    fn active_link(&self) -> Option<&Arc<PeerLink>> {
        self.active
            .and_then(|id| self.links.get(&id))
            .map(|sl| &sl.link)
    }

    /// Mark a specific link as having received a message.
    fn touch_recv(&mut self, id: LinkId) {
        let Some(link) = self.links.get_mut(&id) else {
            return;
        };
        link.last_recv = Instant::now();
        // A newly confirmed standby can now outrank the active link.
        let priority = link.priority();
        if self.active.and_then(|active| self.links.get(&active))
            .is_some_and(|active| priority < active.priority())
        {
            self.recompute_active();
        }
    }

    /// Links the peer never confirmed within `timeout` of the handshake.
    fn unconfirmed_links(&self, timeout: Duration) -> Vec<LinkId> {
        self.links
            .iter()
            .filter(|(_, sl)| sl.created_at.elapsed() >= timeout && sl.link.awaiting_peer()
                && sl.link.receive_activity().map_or(true, |at| at.elapsed() >= timeout))
            .map(|(&id, _)| id)
            .collect()
    }

    /// Return link IDs that haven't received any message within `timeout`.
    fn dead_links(&self, timeout: Duration) -> Vec<LinkId> {
        let now = Instant::now();
        self.links
            .iter()
            .filter(|(_, sl)| now.saturating_duration_since(sl.link.receive_activity().unwrap_or(sl.last_recv).max(sl.last_recv)) >= timeout)
            .map(|(&id, _)| id)
            .collect()
    }

    /// The later of when a link began waiting for an answer and when it last
    /// heard anything; `None` if it is waiting for nothing. Links the peer
    /// hasn't confirmed have their own timeout.
    fn silence_start(sl: &ScoredLink) -> Option<Instant> {
        if sl.link.awaiting_peer() {
            return None;
        }
        let waiting = sl.link.awaiting_since()?;
        let received = sl.link.receive_activity().unwrap_or(sl.last_recv).max(sl.last_recv);
        Some(waiting.max(received))
    }

    /// Active-link silence: links with frames outstanding that heard nothing
    /// for their bound get a probe; those that ignored it for a further
    /// bound are dead. Idle links are left to the long dead timeout.
    fn silence_check(&mut self, now: Instant) -> (Vec<(LinkId, Arc<PeerLink>)>, Vec<LinkId>) {
        let (mut probes, mut dead) = (Vec::new(), Vec::new());
        for (&id, sl) in self.links.iter_mut() {
            let Some(start) = Self::silence_start(sl) else {
                sl.silence_probe_at = None;
                continue;
            };
            match silence_state(start, sl.silence_probe_at, sl.link.silence_bound(), now) {
                Silence::Wait => {}
                Silence::Probe => {
                    sl.silence_probe_at = Some(now);
                    probes.push((id, sl.link.clone()));
                }
                Silence::Dead => dead.push(id),
            }
        }
        (probes, dead)
    }

    /// Return links whose next heartbeat is due, bumping their schedule to a
    /// fresh draw from the Poisson process. Drains all currently-due links in
    /// one shot; callers should send a heartbeat on each.
    fn heartbeat_due(&mut self) -> Vec<(LinkId, Arc<PeerLink>, Heartbeat)> {
        let now = Instant::now();
        let mut out = Vec::new();
        for (&id, sl) in self.links.iter_mut() {
            let received = sl.link.receive_activity().unwrap_or(sl.last_recv).max(sl.last_recv);
            let quiet = now.saturating_duration_since(received) >= PROBE_AFTER;
            if quiet {
                // Pull a far-off heartbeat in to probing cadence.
                sl.next_heartbeat_at = sl.next_heartbeat_at.min(now + PROBE_MAX);
            }
            if sl.next_heartbeat_at <= now {
                sl.next_heartbeat_at = now
                    + if quiet {
                        next_probe_delay()
                    } else {
                        next_heartbeat_delay()
                    };
                let kind = if quiet || sl.link.is_slow() {
                    Heartbeat::Ping
                } else if sl.last_ping_at.map_or(true, |at| now.saturating_duration_since(at) >= PING_INTERVAL) {
                    Heartbeat::LazyPing
                } else {
                    Heartbeat::Idle
                };
                if kind != Heartbeat::Idle {
                    sl.last_ping_at = Some(now);
                }
                out.push((id, sl.link.clone(), kind));
            }
        }
        out
    }

    /// True when no links remain (triggers full peer removal).
    fn is_empty(&self) -> bool {
        self.links.is_empty()
    }

    /// Recompute which link should be active. Returns true if active changed.
    fn recompute_active(&mut self) -> bool {
        if self.links.is_empty() {
            let changed = self.active.is_some();
            self.active = None;
            return changed;
        }

        // Prefer confirmed links, then prefer the bandwidth class used by routing.
        // A tie keeps the current link, so equal links don't flap.
        let (&best_id, best) = self.links.iter()
            .min_by_key(|(_, link)| link.priority())
            .unwrap();
        let old_active = self.active;
        if let Some(current) = old_active.and_then(|id| self.links.get(&id)) {
            if best.priority() == current.priority() {
                return false;
            }
        }
        self.active = Some(best_id);

        // Update states
        for (&id, sl) in self.links.iter_mut() {
            sl.state = if Some(id) == self.active {
                LinkState::Active
            } else {
                LinkState::Standby
            };
        }

        self.active != old_active
    }
}

// ── Status snapshot types ──

/// Per-link status snapshot for display.
#[derive(Debug, Clone)]
pub struct LinkInfo {
    pub link_id: LinkId,
    pub state: &'static str,     // "active" | "standby"
    pub direction: &'static str, // "outbound" | "inbound"
    /// Observed response time, including peer batching/delay; zero if unknown/stale.
    pub rtt_us: u64,
    pub loss_rate: u8,
    pub age_secs: u64,
    pub idle_secs: u64,
    pub transport: &'static str,
}

/// Per-peer status snapshot with all its links.
#[derive(Debug, Clone)]
pub struct PeerInfo {
    pub peer_id: PeerId,
    pub links: Vec<LinkInfo>,
}

// ── LinkTable: drop-in replacement for HashMap<PeerId, Arc<PeerLink>> ──

/// Multi-link-per-peer table that presents the same API shape as the old
/// `HashMap<PeerId, Arc<PeerLink>>`. Callers get/iterate the *best* link
/// per peer transparently. Only `insert` and `remove_link` differ.
pub struct LinkTable {
    maintenance_changed: Arc<tokio::sync::Notify>,
    /// When the maintenance timer next fires (see `arm_maintenance`).
    maintenance_armed: Arc<std::sync::atomic::AtomicU64>,
    routing_changed: Arc<tokio::sync::Notify>,
    peers: HashMap<PeerId, PeerTransport>,
    /// Link ids are never reused, whatever peer they belong to: an event
    /// naming a link that is gone can't be mistaken for a newer link.
    next_id: LinkId,
}

/// What [`LinkTable::remove_link`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Removed {
    /// No such link (already removed): nothing changed.
    Unknown,
    /// The link is gone; the peer has others.
    Link,
    /// The link was the peer's last.
    Peer,
}

impl LinkTable {
    pub fn new() -> Self {
        Self {
            maintenance_changed: Arc::new(tokio::sync::Notify::new()),
            maintenance_armed: Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX)),
            routing_changed: Arc::new(tokio::sync::Notify::new()),
            peers: HashMap::new(),
            next_id: 0,
        }
    }

    /// Add a link to a peer. Returns (LinkId, is_first_link_for_peer).
    pub fn insert(&mut self, peer: PeerId, link: Arc<PeerLink>) -> (LinkId, bool) {
        let link_id = self.next_id;
        self.next_id += 1;
        link.set_maintenance_wake(crate::link::MaintenanceWake {
            notify: self.maintenance_changed.clone(),
            armed_ms: self.maintenance_armed.clone(),
        });
        let pt = self.peers.entry(peer).or_insert_with(PeerTransport::new);
        let is_first = pt.is_empty();
        pt.add_link(link_id, link);
        self.maintenance_changed.notify_one();
        self.routing_changed.notify_one();
        (link_id, is_first)
    }

    /// Tie the task reading a link to the link's place in the table.
    pub fn set_recv_task(&mut self, peer: &PeerId, link_id: LinkId, task: tokio::task::AbortHandle) {
        match self.peers.get_mut(peer).and_then(|pt| pt.links.get_mut(&link_id)) {
            Some(sl) => sl.recv_task = Some(task),
            None => task.abort(),
        }
    }

    /// Remove a specific link (stopping its reader).
    pub fn remove_link(&mut self, peer: &PeerId, link_id: LinkId) -> Removed {
        let Some(pt) = self.peers.get_mut(peer) else {
            return Removed::Unknown;
        };
        if !pt.links.contains_key(&link_id) {
            return Removed::Unknown;
        }
        pt.remove_link(link_id);
        self.maintenance_changed.notify_one();
        self.routing_changed.notify_one();
        if pt.is_empty() {
            self.peers.remove(peer);
            return Removed::Peer;
        }
        Removed::Link
    }

    /// The ids of every link to `peer`.
    pub fn link_ids(&self, peer: &PeerId) -> Vec<LinkId> {
        self.peers
            .get(peer)
            .map(|pt| pt.links.keys().copied().collect())
            .unwrap_or_default()
    }

    /// Get the best link to a peer (same signature as HashMap::get).
    pub fn get(&self, peer: &PeerId) -> Option<&Arc<PeerLink>> {
        self.peers.get(peer).and_then(|pt| pt.active_link())
    }

    /// Get a specific link to a peer by id. Needed when a reply must go out on
    /// the exact link a message arrived on (e.g. a rekey), not merely the
    /// currently-active one.
    pub fn get_link(&self, peer: &PeerId, link_id: LinkId) -> Option<Arc<PeerLink>> {
        self.peers
            .get(peer)
            .and_then(|pt| pt.links.get(&link_id))
            .map(|sl| sl.link.clone())
    }

    /// Whether any link to `peer` is slowly receiving a large message.
    pub fn receiving_slowly(&self, peer: &PeerId, min_age: std::time::Duration, window: std::time::Duration) -> bool {
        self.peers
            .get(peer)
            .is_some_and(|pt| pt.links.values().any(|sl| sl.link.receiving_slowly(min_age, window)))
    }

    /// Every link across all peers (not just the active one per peer).
    pub fn all_links(&self) -> Vec<Arc<PeerLink>> {
        self.peers
            .values()
            .flat_map(|pt| pt.links.values().map(|sl| sl.link.clone()))
            .collect()
    }

    /// Iterate (peer_id, best_link) for all connected peers.
    /// Same shape as HashMap::iter() — callers don't change.
    pub fn iter(&self) -> impl Iterator<Item = (&PeerId, &Arc<PeerLink>)> {
        self.peers
            .iter()
            .filter_map(|(pid, pt)| pt.active_link().map(|link| (pid, link)))
    }

    /// True when no peers are connected at all.
    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }

    /// Check if we have any link to a peer.
    pub fn contains_key(&self, peer: &PeerId) -> bool {
        self.peers
            .get(peer)
            .map(|pt| !pt.is_empty())
            .unwrap_or(false)
    }

    /// Check whether a particular connection is still registered for this peer.
    pub(crate) fn contains_link(&self, peer: &PeerId, link: &std::sync::Weak<PeerLink>) -> bool {
        self.peers.get(peer).is_some_and(|transport| {
            transport
                .links
                .values()
                .any(|entry| std::ptr::eq(Arc::as_ptr(&entry.link), link.as_ptr()))
        })
    }

    /// Get all connected peer IDs.
    pub fn keys(&self) -> impl Iterator<Item = &PeerId> {
        self.peers.keys()
    }

    /// Record that we received a message on a specific link. False if the
    /// link is no longer in the table (its message is stale).
    pub fn touch_recv(&mut self, peer: &PeerId, link_id: LinkId) -> bool {
        match self.peers.get_mut(peer) {
            Some(pt) if pt.links.contains_key(&link_id) => {
                let active = pt.active;
                pt.touch_recv(link_id);
                if pt.active != active { self.routing_changed.notify_one(); }
                true
            }
            _ => false,
        }
    }

    /// Return all (peer, link_id) pairs that haven't received anything within `timeout`.
    pub fn dead_links(&self, timeout: Duration) -> Vec<(PeerId, LinkId)> {
        let mut result = Vec::new();
        for (&peer, pt) in &self.peers {
            for id in pt.dead_links(timeout) {
                result.push((peer, id));
            }
        }
        result
    }

    /// Links whose handshake the peer never confirmed within `timeout`: the
    /// peer gave up on them, so they only black-hole traffic.
    pub fn unconfirmed_links(&self, timeout: Duration) -> Vec<(PeerId, LinkId)> {
        let mut result = Vec::new();
        for (&peer, pt) in &self.peers {
            for id in pt.unconfirmed_links(timeout) {
                result.push((peer, id));
            }
        }
        result
    }

    /// Drain all links whose next heartbeat is due. Each returned link gets
    /// its next-fire time rescheduled to a fresh exponential draw.
    /// Active-link silence: `(probes to send now, links to declare dead)`.
    pub fn silence_check(&mut self) -> (Vec<(PeerId, LinkId, Arc<PeerLink>)>, Vec<(PeerId, LinkId)>) {
        let now = Instant::now();
        let (mut probes, mut dead) = (Vec::new(), Vec::new());
        for (&peer, pt) in self.peers.iter_mut() {
            let (p, d) = pt.silence_check(now);
            probes.extend(p.into_iter().map(|(id, link)| (peer, id, link)));
            dead.extend(d.into_iter().map(|id| (peer, id)));
        }
        (probes, dead)
    }

    /// Record when the maintenance timer will next fire, so links with a
    /// deadline sooner than that can wake it.
    pub(crate) fn arm_maintenance(&self, at: Option<Instant>) {
        let ms = at.map_or(u64::MAX, crate::link::wake_ms);
        self.maintenance_armed.store(ms, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn heartbeat_due(&mut self) -> Vec<(PeerId, LinkId, Arc<PeerLink>, Heartbeat)> {
        let mut result = Vec::new();
        for (&peer, pt) in self.peers.iter_mut() {
            for (id, link, kind) in pt.heartbeat_due() {
                result.push((peer, id, link, kind));
            }
        }
        result
    }

    pub(crate) fn maintenance_notify(&self) -> Arc<tokio::sync::Notify> {
        self.maintenance_changed.clone()
    }

    #[cfg(test)]
    pub(crate) fn reschedule_heartbeat_for_test(&mut self, peer: &PeerId, id: LinkId, at: Instant) {
        self.peers.get_mut(peer).unwrap().links.get_mut(&id).unwrap().next_heartbeat_at = at;
        self.maintenance_changed.notify_one();
    }

    pub(crate) fn routing_notify(&self) -> Arc<tokio::sync::Notify> {
        self.routing_changed.clone()
    }

    /// Earliest heartbeat, quiet-to-probing transition, or liveness expiry.
    /// Activity only postpones these deadlines, so traffic need not wake the
    /// scheduler: it can recompute when its previously scheduled timer fires.
    pub(crate) fn next_maintenance_at(
        &self,
        dead_timeout: Duration,
        unconfirmed_timeout: Duration,
        reported: &HashSet<(PeerId, LinkId)>,
    ) -> Option<Instant> {
        let now = Instant::now();
        self.peers.iter().flat_map(|(peer, pt)| {
            pt.links.iter().filter_map(|(id, sl)| {
                if reported.contains(&(*peer, *id)) { return None; }
                let activity = sl.link.receive_activity();
                let received = activity.unwrap_or(sl.last_recv).max(sl.last_recv);
                let mut at = sl.next_heartbeat_at.min(received + dead_timeout);
                if let Some(start) = PeerTransport::silence_start(sl) {
                    at = at.min(silence_deadline(start, sl.silence_probe_at, sl.link.silence_bound()));
                }
                let probe_at = received + PROBE_AFTER;
                if probe_at > now { at = at.min(probe_at); }
                if sl.link.awaiting_peer() {
                    let expires = (sl.created_at + unconfirmed_timeout)
                        .max(activity.map_or(sl.created_at, |at| at) + unconfirmed_timeout);
                    at = at.min(expires);
                }
                Some(at)
            })
        }).min()
    }

    /// Count total inbound (responder) links across all peers.
    pub fn inbound_count(&self) -> usize {
        self.peers
            .values()
            .flat_map(|pt| pt.links.values())
            .filter(|sl| !sl.is_outbound)
            .count()
    }

    /// Snapshot all peers with their link details for status display.
    pub fn peer_info_snapshot(&self) -> Vec<PeerInfo> {
        self.peers
            .iter()
            .map(|(&peer_id, pt)| {
                let links = pt
                    .links
                    .iter()
                    .map(|(&lid, sl)| LinkInfo {
                        link_id: lid,
                        state: match sl.state {
                            LinkState::Active => "active",
                            LinkState::Standby => "standby",
                        },
                        direction: if sl.is_outbound {
                            "outbound"
                        } else {
                            "inbound"
                        },
                        rtt_us: sl.link.observed_rtt_us(),
                        loss_rate: 0,
                        age_secs: sl.created_at.elapsed().as_secs(),
                        idle_secs: sl.last_recv.elapsed().as_secs(),
                        transport: sl.link.transport_name(),
                    })
                    .collect();
                PeerInfo { peer_id, links }
            })
            .collect()
    }

    /// Count total outbound (initiator) links across all peers.
    pub fn outbound_count(&self) -> usize {
        self.peers
            .values()
            .flat_map(|pt| pt.links.values())
            .filter(|sl| sl.is_outbound)
            .count()
    }

    /// Pick the best eviction candidate among links matching `outbound`.
    ///
    /// Eviction score = `circuit_count_for_peer + age_bucket`. Lower score = more evictable.
    /// Returns None if there is no link on that side.
    ///
    /// `circuit_counts`: number of circuit table entries involving each peer (from CircuitTable).
    pub fn pick_eviction_candidate(
        &self,
        outbound: bool,
        circuit_counts: &HashMap<PeerId, usize>,
    ) -> Option<(PeerId, LinkId)> {
        let mut best: Option<(PeerId, LinkId, u64)> = None;

        for (&peer, pt) in &self.peers {
            let peer_circuits = circuit_counts.get(&peer).copied().unwrap_or(0) as u64;

            for (&link_id, sl) in &pt.links {
                if sl.is_outbound != outbound {
                    continue;
                }

                let age_secs = sl.created_at.elapsed().as_secs();
                let age_bucket = match age_secs {
                    0..60 => 0u64,
                    60..600 => 1,
                    600..3600 => 2,
                    _ => 3,
                };

                let score = peer_circuits + age_bucket;

                if best.is_none() || score < best.unwrap().2 {
                    best = Some((peer, link_id, score));
                }
            }
        }

        best.map(|(peer, link_id, _)| (peer, link_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Keypair;
    use crate::transport::Transport;
    use async_trait::async_trait;
    use tokio::sync::Mutex as TokioMutex;

    /// In-memory bidirectional transport for testing PeerLink handshakes.
    struct MemTransport {
        bandwidth: Option<u64>,
        tx: tokio::sync::mpsc::Sender<Vec<u8>>,
        rx: TokioMutex<tokio::sync::mpsc::Receiver<Vec<u8>>>,
    }

    fn mem_transport_pair() -> (MemTransport, MemTransport) {
        let (tx_a, rx_a) = tokio::sync::mpsc::channel(64);
        let (tx_b, rx_b) = tokio::sync::mpsc::channel(64);
        (
            MemTransport {
                bandwidth: None,
                tx: tx_a,
                rx: TokioMutex::new(rx_b),
            },
            MemTransport {
                bandwidth: None,
                tx: tx_b,
                rx: TokioMutex::new(rx_a),
            },
        )
    }

    #[async_trait]
    impl Transport for MemTransport {
        async fn send(&self, data: &[u8]) -> crate::types::Result<()> {
            self.tx
                .send(data.to_vec())
                .await
                .map_err(|_| crate::types::Error::Io(std::io::Error::other("send failed")))
        }
        async fn recv(&self, buf: &mut [u8]) -> crate::types::Result<usize> {
            let data = self
                .rx
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| crate::types::Error::Io(std::io::Error::other("recv failed")))?;
            let len = data.len().min(buf.len());
            buf[..len].copy_from_slice(&data[..len]);
            Ok(len)
        }
        fn mtu(&self) -> usize {
            65536
        }
        fn is_reliable(&self) -> bool {
            true
        }
        fn name(&self) -> &'static str {
            "mem"
        }
        fn bandwidth_hint(&self) -> Option<u64> {
            self.bandwidth
        }
    }

    /// Create a pair of linked PeerLinks via in-memory transport for testing.
    async fn make_test_link_pair() -> (Arc<PeerLink>, Arc<PeerLink>) {
        make_test_link_pair_with_bandwidth(None).await
    }

    async fn make_test_link_pair_with_bandwidth(bandwidth: Option<u64>) -> (Arc<PeerLink>, Arc<PeerLink>) {
        let id_a = Keypair::generate();
        let id_b = Keypair::generate();

        let (mut a_transport, mut b_transport) = mem_transport_pair();
        a_transport.bandwidth = bandwidth;
        b_transport.bandwidth = bandwidth;

        let (link_a, link_b) = tokio::join!(
            PeerLink::initiator(Box::new(a_transport), &id_a, None),
            PeerLink::responder(Box::new(b_transport), &id_b),
        );

        (Arc::new(link_a.unwrap()), Arc::new(link_b.unwrap()))
    }

    #[test]
    fn silence_probes_after_the_bound_and_kills_after_a_second_one() {
        let t0 = Instant::now();
        let bound = Duration::from_secs(15);
        let at = |s| t0 + Duration::from_secs(s);
        assert_eq!(silence_state(t0, None, bound, at(14)), Silence::Wait);
        assert_eq!(silence_state(t0, None, bound, at(15)), Silence::Probe);
        assert_eq!(silence_deadline(t0, None, bound), at(15));
        // The probe gets its own bound.
        assert_eq!(silence_state(t0, Some(at(15)), bound, at(29)), Silence::Wait);
        assert_eq!(silence_state(t0, Some(at(15)), bound, at(30)), Silence::Dead);
        assert_eq!(silence_deadline(t0, Some(at(15)), bound), at(30));
        // A probe from before a newer wait started doesn't count for it.
        assert_eq!(silence_state(at(20), Some(at(15)), bound, at(36)), Silence::Probe);
        assert_eq!(silence_deadline(at(20), Some(at(15)), bound), at(35));
    }

    #[tokio::test]
    async fn an_idle_link_is_never_silent_and_a_waiting_one_is_probed_then_dropped() {
        let (a, b) = make_test_link_pair().await;
        let mut pt = PeerTransport::new();
        pt.add_link(1, a.clone());
        let now = Instant::now();
        let later = now + Duration::from_secs(3600);
        // Nothing outstanding: no matter how long it stays quiet.
        let (p, d) = pt.silence_check(later);
        assert!(p.is_empty() && d.is_empty());

        let msg = crate::wire::WireMessage::new(crate::wire::MessageType::Data, vec![1; 32]).encode();
        a.send_message(&msg).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), b.recv_message()).await.unwrap().unwrap();
        let sent_at = a.awaiting_since().expect("data sent, nothing back");
        // Memory links are wire links: 2 s floor.
        assert_eq!(a.silence_bound(), Duration::from_secs(2));
        let (probes, dead) = pt.silence_check(sent_at + Duration::from_secs(1));
        assert!(probes.is_empty() && dead.is_empty());
        let probe_time = sent_at + Duration::from_secs(3);
        let (probes, dead) = pt.silence_check(probe_time);
        assert_eq!((probes.len(), dead.len()), (1, 0));
        // Probed once, not again within its bound.
        let (probes, dead) = pt.silence_check(probe_time + Duration::from_secs(1));
        assert!(probes.is_empty() && dead.is_empty());
        let (probes, dead) = pt.silence_check(probe_time + Duration::from_secs(3));
        assert!(probes.is_empty());
        assert_eq!(dead, vec![1]);

        // Hearing anything resets the wait: the next one probes afresh.
        b.send_message(&msg).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), a.recv_message()).await.unwrap().unwrap();
        assert!(a.awaiting_since().is_none());
        let (p, d) = pt.silence_check(later);
        assert!(p.is_empty() && d.is_empty());
        assert!(pt.links[&1].silence_probe_at.is_none());
    }

    #[tokio::test]
    async fn maintenance_deadlines_cover_probe_transition_and_reported_links() {
        let mut table = LinkTable::new();
        let mut reported = HashSet::new();
        let dead = Duration::from_secs(180);
        let unconfirmed = Duration::from_secs(3600);
        assert!(table.next_maintenance_at(dead, unconfirmed, &reported).is_none());
        let (link, _remote) = make_test_link_pair().await;
        let peer = link.remote_peer();
        let (id, _) = table.insert(peer, link);
        let now = Instant::now();
        let sl = table.peers.get_mut(&peer).unwrap().links.get_mut(&id).unwrap();
        sl.last_recv = now;
        sl.next_heartbeat_at = now + HEARTBEAT_MAX;
        assert_eq!(table.next_maintenance_at(dead, unconfirmed, &reported), Some(now + PROBE_AFTER));
        table.peers.get_mut(&peer).unwrap().links.get_mut(&id).unwrap().last_recv = now - PROBE_AFTER;
        table.heartbeat_due();
        let next = table.next_maintenance_at(dead, unconfirmed, &reported).unwrap();
        assert!(next > now);
        assert!(next <= Instant::now() + PROBE_MAX);
        reported.insert((peer, id));
        assert!(table.next_maintenance_at(dead, unconfirmed, &reported).is_none());
    }

    /// Drive a full in-band rekey end-to-end over a real link pair and confirm
    /// traffic keeps flowing both ways under the rotated keys. Mirrors what the
    /// node receive loop does: shuttle the Rekey frames to `handle_rekey_msg`.
    #[tokio::test]
    async fn in_band_rekey_end_to_end() {
        use crate::wire::{KeepaliveMsg, MessageType, RekeyMsg, WireMessage};

        let (a, b) = make_test_link_pair().await; // a = initiator, b = responder

        // a initiates: sends its ephemeral KEM pubkey as a Rekey frame.
        a.rekey_initiate().await.unwrap();

        // b receives the request and answers with the ciphertext.
        let req = b.recv_message().await.unwrap();
        let req = WireMessage::decode(&req).unwrap();
        assert_eq!(req.msg_type, MessageType::Rekey);
        b.handle_rekey_msg(&RekeyMsg::from_bytes(&req.payload).unwrap())
            .await
            .unwrap();

        // a receives the response and completes the rekey.
        let resp = a.recv_message().await.unwrap();
        let resp = WireMessage::decode(&resp).unwrap();
        assert_eq!(resp.msg_type, MessageType::Rekey);
        a.handle_rekey_msg(&RekeyMsg::from_bytes(&resp.payload).unwrap())
            .await
            .unwrap();

        // Post-rekey: a→b and b→a both decrypt under the new keys. (Frames are
        // padded before encryption, so decode rather than compare raw bytes.)
        let frame = KeepaliveMsg {
            ping_id: None,
            probe_nonce: None,
            padding: Vec::new(),
        }
        .to_wire()
        .encode();
        a.send_message(&frame).await.unwrap();
        let got = WireMessage::decode(&b.recv_message().await.unwrap()).unwrap();
        assert_eq!(got.msg_type, MessageType::Keepalive);
        b.send_message(&frame).await.unwrap();
        let got = WireMessage::decode(&a.recv_message().await.unwrap()).unwrap();
        assert_eq!(got.msg_type, MessageType::Keepalive);
    }

    /// A rekey whose request and reply are each lost once still completes,
    /// and the link carries traffic both ways throughout.
    #[tokio::test]
    async fn rekey_survives_lost_request_and_reply() {
        use crate::wire::{KeepaliveMsg, MessageType, RekeyMsg, WireMessage};

        let (a, b) = make_test_link_pair().await; // a = initiator
        let frame = KeepaliveMsg {
            ping_id: None,
            probe_nonce: None,
            padding: Vec::new(),
        }
        .to_wire()
        .encode();
        async fn recv_type(l: &PeerLink) -> WireMessage {
            WireMessage::decode(&l.recv_message().await.unwrap()).unwrap()
        }

        // Request lost.
        a.rekey_initiate().await.unwrap();
        assert_eq!(recv_type(&b).await.msg_type, MessageType::Rekey);
        // Too early to retry: no new request goes out.
        a.rekey_initiate().await.unwrap();
        a.send_message(&frame).await.unwrap();
        assert_eq!(recv_type(&b).await.msg_type, MessageType::Keepalive);

        // Retry after the interval: the identical request; b answers, but the
        // reply is lost.
        tokio::time::sleep(crate::link::REKEY_RETRY_INTERVAL).await;
        a.rekey_initiate().await.unwrap();
        let req = recv_type(&b).await;
        let req = RekeyMsg::from_bytes(&req.payload).unwrap();
        b.handle_rekey_msg(&req).await.unwrap();
        assert_eq!(recv_type(&a).await.msg_type, MessageType::Rekey);

        // b is still sending under the old key, so a hears it fine.
        b.send_message(&frame).await.unwrap();
        assert_eq!(recv_type(&a).await.msg_type, MessageType::Keepalive);
        a.send_message(&frame).await.unwrap();
        assert_eq!(recv_type(&b).await.msg_type, MessageType::Keepalive);

        // Next retry: b resends the same reply, a installs.
        tokio::time::sleep(crate::link::REKEY_RETRY_INTERVAL).await;
        a.rekey_initiate().await.unwrap();
        b.handle_rekey_msg(&RekeyMsg::from_bytes(&recv_type(&b).await.payload).unwrap())
            .await
            .unwrap();
        let resp = recv_type(&a).await;
        a.handle_rekey_msg(&RekeyMsg::from_bytes(&resp.payload).unwrap())
            .await
            .unwrap();
        assert_eq!(a.key_epoch().await, 1);
        assert!(!a.needs_rekey().await);

        // A duplicate reply is ignored.
        a.handle_rekey_msg(&RekeyMsg::from_bytes(&resp.payload).unwrap())
            .await
            .unwrap();

        // a's first new-key frame switches b over; both directions work.
        a.send_message(&frame).await.unwrap();
        assert_eq!(recv_type(&b).await.msg_type, MessageType::Keepalive);
        assert_eq!(b.key_epoch().await, 1);
        b.send_message(&frame).await.unwrap();
        assert_eq!(recv_type(&a).await.msg_type, MessageType::Keepalive);

        // A late copy of the request is ignored, not re-answered.
        b.handle_rekey_msg(&req).await.unwrap();
        assert_eq!(b.key_epoch().await, 1);
    }

    #[tokio::test]
    async fn local_download_pause_does_not_reap_a_live_or_unconfirmed_link() {
        use crate::{bandwidth::BandwidthLimiter, stats::StatsRegistry, transport::metered::MeteredTransport};
        use crate::wire::KeepaliveMsg;
        let (a, b) = mem_transport_pair();
        let budget = Arc::new(BandwidthLimiter::new(0, 0));
        let b = MeteredTransport::wrap(Box::new(b), budget.clone(), Arc::new(StatsRegistry::new()));
        let ka = Keypair::generate();
        let kb = Keypair::generate();
        let (a, b) = tokio::join!(PeerLink::initiator(Box::new(a), &ka, None), PeerLink::responder(b, &kb));
        let a = a.unwrap();
        let b = Arc::new(b.unwrap());
        let mut pt = PeerTransport::new();
        pt.add_link(0, b.clone());
        let timeout = Duration::from_millis(2);
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert_eq!(pt.dead_links(timeout), vec![0]);
        budget.set_rates(0, 1);
        budget.acquire_download(1).await;
        let msg = KeepaliveMsg {
            ping_id: None,
            probe_nonce: None,
            padding: vec![0; 8],
        }
        .to_wire()
        .encode();
        a.send_message(&msg).await.unwrap();
        {
            let receive = b.recv_message();
            tokio::pin!(receive);
            tokio::select! {
                _ = &mut receive => panic!("download did not throttle"),
                _ = tokio::time::sleep(Duration::from_millis(10)) => {}
            }
            assert!(pt.dead_links(timeout).is_empty());
            assert!(pt.unconfirmed_links(timeout).is_empty());
        }
        // Cancelling a local wait resumes the clock from the authenticated
        // frame, rather than from the earlier period of silence.
        assert!(pt.dead_links(timeout).is_empty());
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert_eq!(pt.dead_links(timeout), vec![0]);
    }

    // ── PeerTransport unit tests ──

    /// A responder link the initiator never confirmed must not stay the way
    /// we reach the peer once a working link exists, and gets reaped.
    #[tokio::test]
    async fn unconfirmed_link_yields_and_is_reaped() {
        let (_, half_open) = make_test_link_pair().await;
        let (_, second) = make_test_link_pair().await;
        half_open.set_awaiting_peer(true);
        second.set_awaiting_peer(true);

        let mut pt = PeerTransport::new();
        let id0 = 0;
        pt.add_link(id0, half_open.clone());
        let id1 = 1;
        pt.add_link(id1, second.clone());
        assert_eq!(pt.active, Some(id0));

        // The redialled link hears from the peer: it takes over at once.
        second.set_awaiting_peer(false);
        pt.touch_recv(id1);
        assert_eq!(pt.active, Some(id1));

        // A confirmed link is preferred from the start over an unconfirmed one.
        let mut pt2 = PeerTransport::new();
        pt2.add_link(0, half_open.clone());
        assert!(pt2.add_link(1, second.clone()));
        assert_eq!(pt2.active, Some(1));

        assert_eq!(pt.unconfirmed_links(Duration::ZERO), vec![id0]);
        assert!(pt.unconfirmed_links(Duration::from_secs(3600)).is_empty());
    }

    #[tokio::test]
    async fn quiet_link_is_probed_quickly() {
        let (link, _) = make_test_link_pair().await;
        let mut pt = PeerTransport::new();
        let id = 0;
        pt.add_link(id, link);
        let now = Instant::now();

        // A link that just heard from its peer keeps its slow schedule.
        pt.links.get_mut(&id).unwrap().next_heartbeat_at = now + HEARTBEAT_MAX;
        assert!(pt.heartbeat_due().is_empty());
        assert!(pt.links[&id].next_heartbeat_at > now + PROBE_MAX);

        // Quiet past PROBE_AFTER: the next heartbeat is pulled in...
        let Some(quiet_since) = now.checked_sub(PROBE_AFTER + Duration::from_secs(1)) else {
            return; // monotonic clock too young to back-date
        };
        pt.links.get_mut(&id).unwrap().last_recv = quiet_since;
        assert!(pt.heartbeat_due().is_empty());
        assert!(pt.links[&id].next_heartbeat_at <= Instant::now() + PROBE_MAX);

        // ...and once due, the following one is a probe interval away too.
        pt.links.get_mut(&id).unwrap().next_heartbeat_at = Instant::now();
        assert_eq!(pt.heartbeat_due().len(), 1);
        assert!(pt.links[&id].next_heartbeat_at <= Instant::now() + PROBE_MAX);
    }

    /// A fast link asks for a reply on its first heartbeat and then once per
    /// `PING_INTERVAL`; the heartbeats in between ask for nothing. A quiet
    /// link is pinged at once every time.
    #[tokio::test]
    async fn heartbeats_ask_for_a_reply_only_when_one_is_needed() {
        let (link, _) = make_test_link_pair().await;
        let mut pt = PeerTransport::new();
        let id = 0;
        pt.add_link(id, link);
        let next = |pt: &mut PeerTransport| {
            pt.links.get_mut(&id).unwrap().next_heartbeat_at = Instant::now();
            let due = pt.heartbeat_due();
            assert_eq!(due.len(), 1);
            due[0].2
        };

        assert_eq!(next(&mut pt), Heartbeat::LazyPing, "the first heartbeat measures");
        assert_eq!(next(&mut pt), Heartbeat::Idle);
        assert_eq!(next(&mut pt), Heartbeat::Idle);

        let Some(long_ago) = Instant::now().checked_sub(PING_INTERVAL + Duration::from_secs(1)) else {
            return; // monotonic clock too young to back-date
        };
        pt.links.get_mut(&id).unwrap().last_ping_at = Some(long_ago);
        assert_eq!(next(&mut pt), Heartbeat::LazyPing, "the sample is due a refresh");
        assert_eq!(next(&mut pt), Heartbeat::Idle);

        // Nothing received for a while: probe, and keep probing.
        pt.links.get_mut(&id).unwrap().last_recv = long_ago;
        assert_eq!(next(&mut pt), Heartbeat::Ping);
        assert_eq!(next(&mut pt), Heartbeat::Ping);
    }

    #[tokio::test]
    async fn add_two_links_first_is_active() {
        let (link_a, _) = make_test_link_pair().await;
        let (link_b, _) = make_test_link_pair().await;

        let mut pt = PeerTransport::new();
        assert!(pt.add_link(0, link_a.clone())); // first link becomes active
        assert!(!pt.add_link(1, link_b.clone())); // equal priority, no promotion

        // Active should still be the first link
        assert!(Arc::ptr_eq(pt.active_link().unwrap(), &link_a));
    }

    #[tokio::test]
    async fn confirmed_fast_link_promotes_and_keeps_slow_fallback() {
        let (slow, _) = make_test_link_pair_with_bandwidth(Some(512)).await;
        let (_, fast) = make_test_link_pair().await;
        fast.set_awaiting_peer(true);

        let mut peer = PeerTransport::new();
        peer.add_link(0, slow.clone());
        assert!(!peer.add_link(1, fast.clone()));
        assert_eq!(peer.active, Some(0));

        fast.set_awaiting_peer(false);
        peer.touch_recv(1);
        assert_eq!(peer.active, Some(1));

        peer.remove_link(1);
        assert!(Arc::ptr_eq(peer.active_link().unwrap(), &slow));
    }

    #[tokio::test]
    async fn remove_active_promotes_standby() {
        let (link_a, _) = make_test_link_pair().await;
        let (link_b, _) = make_test_link_pair().await;

        let mut pt = PeerTransport::new();
        let id0 = 0;
        pt.add_link(id0, link_a);
        let _id1 = 1;
        pt.add_link(_id1, link_b.clone());

        pt.remove_link(id0);

        // link_b should now be active
        assert!(Arc::ptr_eq(pt.active_link().unwrap(), &link_b));
    }

    #[tokio::test]
    async fn equal_priority_keeps_the_current_link() {
        let (link_a, _) = make_test_link_pair().await;
        let (link_b, _) = make_test_link_pair().await;

        let mut pt = PeerTransport::new();
        pt.add_link(0, link_a.clone());
        pt.add_link(1, link_b);

        for _ in 0..20 {
            pt.touch_recv(1);
            assert!(!pt.recompute_active());
        }
        assert!(Arc::ptr_eq(pt.active_link().unwrap(), &link_a));
    }

    #[tokio::test]
    async fn better_priority_triggers_promotion() {
        let (slow, _) = make_test_link_pair_with_bandwidth(Some(512)).await;
        let (link_b, _) = make_test_link_pair().await;

        let mut pt = PeerTransport::new();
        pt.add_link(0, slow);
        // The fast link outranks the slow active one at once.
        assert!(pt.add_link(1, link_b.clone()));

        assert!(Arc::ptr_eq(pt.active_link().unwrap(), &link_b));
    }

    #[tokio::test]
    async fn remove_all_links_is_empty() {
        let (link_a, _) = make_test_link_pair().await;
        let (link_b, _) = make_test_link_pair().await;

        let mut pt = PeerTransport::new();
        let id0 = 0;
        pt.add_link(id0, link_a);
        let id1 = 1;
        pt.add_link(id1, link_b);

        assert!(!pt.is_empty());
        pt.remove_link(id0);
        assert!(!pt.is_empty());
        pt.remove_link(id1);
        assert!(pt.is_empty());
        assert!(pt.active_link().is_none());
    }

    // ── LinkTable unit tests ──

    #[tokio::test]
    async fn link_table_insert_and_get() {
        let (link_a, _) = make_test_link_pair().await;
        let peer = link_a.remote_peer();

        let mut table = LinkTable::new();
        let (_, is_first) = table.insert(peer, link_a.clone());
        assert!(is_first);
        assert!(Arc::ptr_eq(table.get(&peer).unwrap(), &link_a));
    }

    #[tokio::test]
    async fn link_table_second_link_not_first() {
        let (link_a, _) = make_test_link_pair().await;
        let (link_b, _) = make_test_link_pair().await;
        let peer = link_a.remote_peer();

        let mut table = LinkTable::new();
        let (_, is_first) = table.insert(peer, link_a);
        assert!(is_first);
        let (_, is_first) = table.insert(peer, link_b);
        assert!(!is_first);
        assert_eq!(table.peers[&peer].links.len(), 2);
    }

    #[tokio::test]
    async fn link_table_remove_link_failover() {
        let (link_a, _) = make_test_link_pair().await;
        let (link_b, _) = make_test_link_pair().await;
        let peer = link_a.remote_peer();

        let mut table = LinkTable::new();
        let outbound = Arc::downgrade(&link_a);
        let (id_a, _) = table.insert(peer, link_a);
        let (_id_b, _) = table.insert(peer, link_b.clone());

        assert!(table.contains_link(&peer, &outbound));
        // Remove first link — second should take over
        assert_eq!(table.remove_link(&peer, id_a), Removed::Link);
        assert!(!table.contains_link(&peer, &outbound));
        assert!(table.get(&peer).is_some());
        assert!(Arc::ptr_eq(table.get(&peer).unwrap(), &link_b));
    }

    #[tokio::test]
    async fn link_table_remove_all_links() {
        let (link_a, _) = make_test_link_pair().await;
        let peer = link_a.remote_peer();

        let mut table = LinkTable::new();
        let (id_a, _) = table.insert(peer, link_a);

        assert_eq!(table.remove_link(&peer, id_a), Removed::Peer);
        assert_eq!(table.remove_link(&peer, id_a), Removed::Unknown);
        assert!(table.get(&peer).is_none());
        assert!(!table.contains_key(&peer));
    }

    #[tokio::test]
    async fn link_table_iter_returns_best_links() {
        let (link_a, _) = make_test_link_pair().await;
        let (link_b, _) = make_test_link_pair().await;
        let peer = link_a.remote_peer();

        let mut table = LinkTable::new();
        table.insert(peer, link_a.clone());
        table.insert(peer, link_b);

        let entries: Vec<_> = table.iter().collect();
        assert_eq!(entries.len(), 1); // one peer, one best link
        assert!(Arc::ptr_eq(entries[0].1, &link_a)); // first-added wins at equal priority
    }
}
