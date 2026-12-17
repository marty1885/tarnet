//! Circuit-based forwarding: replaces origin/destination headers with opaque circuit IDs.
//!
//! A circuit is a path through the network where each relay only knows
//! the previous hop and next hop. Relays see `circuit_id || blob` — nothing else.
//!
//! Circuit setup is telescoping: the initiator extends the circuit one hop at a time,
//! encrypting each setup message to the target hop's public key.

use std::collections::HashMap;
use std::time::{Duration, Instant};


use zeroize::Zeroizing;

use crate::suite::{CipherOps as _, Choice, HashId, HashOps as _, SuitePolicy, ZERO_NONCE};
use tarnet_api::ext::Ext;
use crate::types::{Error, PeerId, Result};

pub use crate::onion::{
    cell_trailer, seal_outward, CryptoOp, HopCrypto, HopKey, LayerKeys, OnionLayers, Peeled,
    ReplayWindow, CELL_BODY_SIZE, CELL_CRYPTO_VERSION, CELL_SIZE,
};

/// Header: command(1) + stream_id(2) + length(2).
const CELL_HEADER_SIZE: usize = 5;
/// Maximum payload bytes in a single relay cell.
pub const CELL_PAYLOAD_MAX: usize = CELL_BODY_SIZE - CELL_HEADER_SIZE;
/// Set in a relay cell's length field when more cells of the same relay
/// message follow.
const LENGTH_MORE: u16 = 0x8000;
/// The length itself: 9 bits (a cell payload is at most 475 bytes). Bits 9-14
/// are flags for later releases; a node ignores the ones it doesn't know, so
/// a per-cell flag can be added without a break. Senders set them to 0.
const LENGTH_MASK: u16 = 0x01FF;
/// Largest relay message carried across several cells: the wire's message
/// limit. Post-quantum fallbacks need more than 16 KiB (an HQC hop's
/// EXTENDED is ~18 KB, SLH-DSA signatures 17-30 KB); bigger objects go on a
/// stream. Reassembly memory stays bounded by
/// [`MAX_PARTIAL_RELAY_MESSAGES`] per circuit.
pub const RELAY_MESSAGE_MAX: usize = crate::wire::MAX_PAYLOAD;
/// Payload bytes of the first cell of a multi-cell message (after
/// total_len(u32) and msg_id).
const FIRST_PIECE_MAX: usize = CELL_PAYLOAD_MAX - 4 - 4;
/// Payload bytes of a continuation cell (after its index(u16) and msg_id).
const CONTINUE_PIECE_MAX: usize = CELL_PAYLOAD_MAX - 2 - 4;
/// Most pieces a message may have: the repair bitmap's size. The format
/// (u32 length, u16 index) allows more; this bounds today's messages.
const PIECE_SET_BITS: usize = 1024;
/// Pieces in the largest relay message; a [`RelayCellCommand::Repair`]
/// bitmap has a bit for each.
const MAX_PIECES: usize = 1 + (RELAY_MESSAGE_MAX - FIRST_PIECE_MAX).div_ceil(CONTINUE_PIECE_MAX);
const _: () = assert!(MAX_PIECES <= PIECE_SET_BITS);

/// Which pieces of a message a receiver holds: bit `i` (byte `i / 8`, most
/// significant bit first) for piece `i`. 1024 bits.
pub type PieceSet = [u8; PIECE_SET_BITS / 8];

fn piece_set_has(set: &PieceSet, i: usize) -> bool {
    i < PIECE_SET_BITS && set[i / 8] & (0x80 >> (i % 8)) != 0
}

fn piece_set_add(set: &mut PieceSet, i: usize) {
    if i < PIECE_SET_BITS {
        set[i / 8] |= 0x80 >> (i % 8);
    }
}

/// A circuit ID: 4-byte identifier, unique per-link.
pub type CircuitId = u32;

/// Direction-aware circuit table key: (circuit_id, from_peer).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CircuitKey {
    pub circuit_id: CircuitId,
    pub from_peer: PeerId,
}

/// What a relay does with a circuit cell.
#[derive(Debug, Clone)]
pub enum CircuitAction {
    /// Forward to the next hop with a rewritten circuit_id.
    Forward {
        next_hop: PeerId,
        next_circuit_id: CircuitId,
        /// Onion layer crypto for this forwarding direction (None for legacy/tests).
        crypto: Option<HopCrypto>,
    },
    /// This is the circuit endpoint — deliver to the local node.
    Endpoint {
        /// The PeerId of the circuit originator (as known to us).
        /// For a multi-hop circuit, this is the previous hop, not the true origin.
        origin_hop: PeerId,
        /// Onion layer crypto for inbound cells.
        crypto: Option<HopCrypto>,
        /// Multi-cell relay messages from the originator being reassembled.
        assembler: RelayAssembler,
    },
}

/// Circuit forwarding table.
///
/// Maps (incoming_circuit_id, from_peer) → action.
/// Relays use this for blind forwarding. Endpoints use it to identify incoming circuits.
pub struct CircuitTable {
    /// Forwarding entries: key → action.
    entries: HashMap<CircuitKey, CircuitAction>,
    /// When each entry last carried a cell (or was installed).
    last_used: HashMap<CircuitKey, Instant>,
    /// Multi-cell messages we sent back toward each entry's originator (as
    /// its endpoint, or as the hop answering an EXTEND), for repair. Goes
    /// with the entry.
    sent: HashMap<CircuitKey, SentRelay<()>>,
    /// A reattached layer stays under the key it was created with
    /// (`docs/spec/multipath.md`, "Ids at reattached nodes"). Live leg →
    /// that key.
    alias: HashMap<CircuitKey, CircuitKey>,
    /// Kept key → live upstream leg, where the two differ.
    live: HashMap<CircuitKey, CircuitKey>,
    /// Layers whose upstream leg is gone, waiting for a reattach: since
    /// when, and the neighbour that leg went through (for the per-neighbour
    /// cap).
    detached: HashMap<CircuitKey, (Instant, PeerId)>,
    /// Layers we are the end of, by kept key.
    attach: HashMap<CircuitKey, AttachState>,
    /// Reattach names in use → (kept key, the epoch each names).
    attach_names: HashMap<[u8; 16], (CircuitKey, u32)>,
}

/// What the end of a layer keeps to accept a reattach.
#[derive(Debug, Clone)]
pub struct AttachState {
    pub suite: Choice,
    /// Kept from setup; names attempts.
    pub id_key: [u8; 32],
    /// Reattaches accepted under the current name: the name in use is
    /// `attach_id(epoch)`. The previous name stays accepted too, for an
    /// initiator whose last acknowledgement was lost.
    pub epoch: u32,
    /// Highest attempt counter accepted (0: none yet); older ones are
    /// replays.
    pub last_seq: u32,
    /// How long the layer waits for a reattach once detached.
    pub hold: Duration,
    /// Our downstream leg died while we were detached: the `LegLost` goes
    /// out once the initiator reattaches.
    pub owes_leg_lost: bool,
}

/// What a lost link did to the table ([`CircuitTable::remove_peer`]).
#[derive(Debug, Default)]
pub struct PeerLoss {
    /// Removed entries, as `(circuit_id, from_peer)`.
    pub removed: Vec<(u32, PeerId)>,
    /// Layers whose upstream leg went through the peer, now detached.
    pub detached: Vec<CircuitKey>,
    /// Waypoint layers whose downstream leg went through the peer; they are
    /// the circuit's end again and owe the initiator a `LegLost`.
    pub downstream_lost: Vec<CircuitKey>,
}

/// A layer entry: the upstream-keyed entry of a layer we hold (an endpoint,
/// or a waypoint's peeling entry). Its loss upstream detaches the layer.
pub fn holds_layer(action: &CircuitAction) -> bool {
    match action {
        CircuitAction::Endpoint { crypto, .. } => crypto.is_some(),
        CircuitAction::Forward { crypto: Some(c), .. } => c.op == CryptoOp::Decrypt,
        CircuitAction::Forward { crypto: None, .. } => false,
    }
}

impl CircuitTable {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
            last_used: HashMap::new(),
            sent: HashMap::new(),
            alias: HashMap::new(),
            live: HashMap::new(),
            detached: HashMap::new(),
            attach: HashMap::new(),
            attach_names: HashMap::new(),
        }
    }

    /// The key a cell or DESTROY arriving on leg `key` belongs to: the kept
    /// key of a reattached layer, else `key` itself.
    pub fn resolve(&self, key: &CircuitKey) -> CircuitKey {
        self.alias.get(key).copied().unwrap_or(*key)
    }

    /// The leg cells toward the upstream side of kept key `key` go out on;
    /// `None` while the layer is detached.
    pub fn live_leg(&self, key: &CircuitKey) -> Option<CircuitKey> {
        if self.detached.contains_key(key) {
            return None;
        }
        Some(self.live.get(key).copied().unwrap_or(*key))
    }

    /// Whether leg `key` is taken on its link, as an entry or as the live
    /// leg of a reattached layer.
    pub fn leg_taken(&self, key: &CircuitKey) -> bool {
        self.entries.contains_key(key) || self.alias.contains_key(key)
    }

    /// Start accepting reattaches of the layer under `key`.
    pub fn register_layer(&mut self, key: CircuitKey, suite: Choice, id_key: [u8; 32], hold: Duration) {
        self.forget_attach(&key);
        self.attach_names.insert(attach_id(suite, &id_key, 0), (key, 0));
        self.attach.insert(key, AttachState { suite, id_key, epoch: 0, last_seq: 0, hold, owes_leg_lost: false });
    }

    /// The layer and epoch a reattach name stands for.
    pub fn find_attach(&self, name: &[u8; 16]) -> Option<(CircuitKey, u32)> {
        self.attach_names.get(name).copied()
    }

    pub fn attach_state(&self, key: &CircuitKey) -> Option<&AttachState> {
        self.attach.get(key)
    }

    /// The attach keys a reattach of `key`'s layer may be tagged with: the
    /// current keys', and staged ones from a rekey the initiator finished
    /// before any cell under them reached us.
    pub fn attach_keys(&self, key: &CircuitKey) -> Vec<[u8; 32]> {
        let crypto = match self.entries.get(key) {
            Some(CircuitAction::Endpoint { crypto: Some(c), .. }) => c,
            Some(CircuitAction::Forward { crypto: Some(c), .. }) if c.op == CryptoOp::Decrypt => c,
            _ => return Vec::new(),
        };
        crypto.attach_keys()
    }

    /// Accept reattach attempt `seq`, made under the name of `epoch`, of
    /// `key`'s layer onto leg `leg`. Returns the leg it replaces, if one was
    /// still live, so the caller can tear it down. `None` if the attempt is
    /// a replay (its counter isn't above every accepted one).
    pub fn accept_reattach(&mut self, key: CircuitKey, epoch: u32, seq: u32, leg: CircuitKey) -> Option<Option<CircuitKey>> {
        let state = self.attach.get_mut(&key)?;
        if seq <= state.last_seq {
            return None;
        }
        state.last_seq = seq;
        // A reattach under the current name moves to the next. One under
        // the previous name comes from an initiator that missed our last
        // acknowledgement; it moves to the current name on this one.
        if epoch == state.epoch {
            state.epoch += 1;
            let (suite, id_key, now) = (state.suite, state.id_key, state.epoch);
            self.attach_names.retain(|_, (k, _)| *k != key);
            self.attach_names.insert(attach_id(suite, &id_key, now), (key, now));
            self.attach_names.insert(attach_id(suite, &id_key, now - 1), (key, now - 1));
        }
        let old = self.live_leg(&key).filter(|old| *old != leg);
        if let Some(prev) = self.live.remove(&key) {
            self.alias.remove(&prev);
        }
        self.detached.remove(&key);
        if leg != key {
            self.alias.insert(leg, key);
            self.live.insert(key, leg);
        }
        self.last_used.insert(key, Instant::now());
        Some(old)
    }

    /// Detach `key`'s layer: its upstream leg is gone.
    pub fn detach(&mut self, key: CircuitKey) {
        let leg = self.live_leg(&key).unwrap_or(key);
        if let Some(prev) = self.live.remove(&key) {
            self.alias.remove(&prev);
        }
        self.detached.entry(key).or_insert((Instant::now(), leg.from_peer));
    }

    pub fn is_detached(&self, key: &CircuitKey) -> bool {
        self.detached.contains_key(key)
    }

    /// Detached layers to free: those past their hold time, then the oldest
    /// beyond `max_total` or beyond `max_per_peer` per neighbour.
    pub fn detached_to_free(&self, now: Instant, default_hold: Duration, max_total: usize, max_per_peer: usize) -> Vec<CircuitKey> {
        let mut free: Vec<CircuitKey> = Vec::new();
        let mut kept: Vec<(Instant, PeerId, CircuitKey)> = Vec::new();
        for (key, (since, peer)) in &self.detached {
            let hold = self.attach.get(key).map_or(default_hold, |a| a.hold);
            if now.duration_since(*since) >= hold {
                free.push(*key);
            } else {
                kept.push((*since, *peer, *key));
            }
        }
        // Per neighbour, newest first: its oldest are over its cap.
        kept.sort_by(|a, b| b.0.cmp(&a.0));
        let mut by_peer: HashMap<PeerId, Vec<(Instant, CircuitKey)>> = HashMap::new();
        for (since, peer, key) in kept {
            let list = by_peer.entry(peer).or_default();
            if list.len() < max_per_peer {
                list.push((since, key));
            } else {
                free.push(key);
            }
        }
        // Over the total: the neighbour holding the most gives up its oldest,
        // so one neighbour filling the table can't evict everyone else's.
        let mut total: usize = by_peer.values().map(Vec::len).sum();
        while total > max_total {
            let Some(list) = by_peer.values_mut().max_by_key(|l| l.len()) else { break };
            if let Some((_, key)) = list.pop() {
                free.push(key);
            }
            total -= 1;
        }
        free
    }

    /// Make the waypoint layer under `key` the circuit's end again, as
    /// TRUNCATE does: its downstream leg is gone. Returns that leg.
    pub fn make_end(&mut self, key: &CircuitKey) -> Option<CircuitKey> {
        let Some(CircuitAction::Forward { next_hop, next_circuit_id, crypto: Some(crypto) }) = self.entries.get(key) else {
            return None;
        };
        if crypto.op != CryptoOp::Decrypt || crypto.splice.is_some() {
            return None;
        }
        let leg = CircuitKey { circuit_id: *next_circuit_id, from_peer: *next_hop };
        let crypto = crypto.clone();
        self.entries.insert(
            *key,
            CircuitAction::Endpoint {
                assembler: Default::default(),
                origin_hop: key.from_peer,
                crypto: Some(crypto),
            },
        );
        self.entries.remove(&leg);
        self.last_used.remove(&leg);
        self.sent.remove(&leg);
        Some(leg)
    }

    /// Drop the alias of a live leg that no longer carries anything (an
    /// initiator's old first leg).
    pub fn forget_leg(&mut self, leg: &CircuitKey) {
        self.alias.remove(leg);
    }

    /// Record that our own circuit `kept` (map key, first hop) now sends
    /// and receives on `leg`.
    pub fn alias_leg(&mut self, leg: CircuitKey, kept: CircuitKey) {
        self.alias.insert(leg, kept);
    }

    fn forget_attach(&mut self, key: &CircuitKey) {
        if self.attach.remove(key).is_some() {
            self.attach_names.retain(|_, (k, _)| k != key);
        }
    }

    /// Drop every reattach record of kept key `key`.
    fn forget_kept(&mut self, key: &CircuitKey) {
        if let Some(leg) = self.live.remove(key) {
            self.alias.remove(&leg);
        }
        self.detached.remove(key);
        self.forget_attach(key);
    }

    /// The repair cache of messages sent back on entry `key`, if it exists.
    pub fn sent_mut(&mut self, key: &CircuitKey) -> Option<&mut SentRelay<()>> {
        if !self.entries.contains_key(key) {
            return None;
        }
        Some(self.sent.entry(*key).or_default())
    }

    /// Allocate a random circuit ID for a link where we know whether we initiated it.
    ///
    /// Link initiators get odd IDs, responders get even.  Since the remote
    /// peer uses the opposite parity on the same link, the circuit_table
    /// entry it creates (keyed by the remote's chosen circuit_id) can never
    /// collide with our outbound_circuits entry for the same peer.
    ///
    /// IDs are chosen randomly to avoid leaking circuit count or timing
    /// information to peers.
    pub fn alloc_id(
        &self,
        we_initiated_link: bool,
        is_taken: impl Fn(CircuitId) -> bool,
    ) -> CircuitId {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        loop {
            let raw: u32 = rng.gen();
            let id = if we_initiated_link { raw | 1 } else { raw & !1 };
            if id != 0
                && !self.entries.keys().any(|key| key.circuit_id == id)
                && !self.alias.keys().any(|key| key.circuit_id == id)
                && !is_taken(id)
            {
                return id;
            }
        }
    }

    /// Install a forwarding entry.
    pub fn insert(&mut self, key: CircuitKey, action: CircuitAction) {
        self.entries.insert(key, action);
        self.last_used.insert(key, Instant::now());
    }

    /// Look up what to do with an incoming circuit cell.
    pub fn lookup(&self, key: &CircuitKey) -> Option<&CircuitAction> {
        self.entries.get(key)
    }

    /// Mutable lookup — needed for updating nonce counters during onion processing.
    /// Counts as use of the entry for idle expiry.
    pub fn lookup_mut(&mut self, key: &CircuitKey) -> Option<&mut CircuitAction> {
        let action = self.entries.get_mut(key)?;
        self.last_used.insert(*key, Instant::now());
        Some(action)
    }

    /// Remove a circuit entry (teardown).
    pub fn remove(&mut self, key: &CircuitKey) -> Option<CircuitAction> {
        self.last_used.remove(key);
        self.sent.remove(key);
        self.forget_kept(key);
        self.entries.remove(key)
    }

    pub fn prune_repair_caches(&mut self, now: Instant) {
        self.sent.retain(|_, sent| {
            sent.prune(now);
            !sent.is_empty()
        });
        for action in self.entries.values_mut() {
            if let CircuitAction::Endpoint { assembler, .. } = action {
                assembler.prune_completed(now);
            }
        }
    }

    /// Entries that carried no cell for `max_idle`, counting a forwarding
    /// entry as used while its reverse entry is.
    pub fn idle_entries(&self, max_idle: Duration) -> Vec<CircuitKey> {
        let now = Instant::now();
        let idle = |k: &CircuitKey| {
            self.last_used
                .get(k)
                .map_or(true, |t| now.duration_since(*t) >= max_idle)
        };
        self.entries
            .iter()
            .filter(|(k, action)| {
                // A detached layer waits out its hold time instead, and so
                // does the downstream entry paired with it.
                idle(k)
                    && !self.detached.contains_key(*k)
                    && match action {
                        CircuitAction::Forward {
                            next_hop,
                            next_circuit_id,
                            ..
                        } => {
                            let next = CircuitKey { circuit_id: *next_circuit_id, from_peer: *next_hop };
                            idle(&next) && !self.detached.contains_key(&next)
                        }
                        CircuitAction::Endpoint { .. } => true,
                    }
            })
            .map(|(k, _)| *k)
            .collect()
    }

    /// The link to `peer` went down. Keyless entries through it are
    /// removed, as before. A layer whose upstream leg went through it is
    /// detached instead, and a waypoint whose downstream leg did becomes the
    /// circuit's end again (`docs/spec/multipath.md`).
    pub fn remove_peer(&mut self, peer: &PeerId) -> PeerLoss {
        let mut loss = PeerLoss::default();
        let keys: Vec<CircuitKey> = self.entries.keys().copied().collect();
        for key in keys {
            let Some(action) = self.entries.get(&key) else { continue };
            if self.reattachable(&key) {
                if self.live_leg(&key).is_some_and(|leg| leg.from_peer == *peer) {
                    self.detach(key);
                    loss.detached.push(key);
                    continue;
                }
                // A rendezvous splice points at the other circuit's kept
                // key; that circuit's own entry deals with its loss.
                let downstream_lost = matches!(action, CircuitAction::Forward { next_hop, crypto: Some(c), .. }
                    if next_hop == peer && c.splice.is_none());
                if downstream_lost {
                    if let Some(leg) = self.make_end(&key) {
                        loss.removed.push((leg.circuit_id, leg.from_peer));
                    }
                    loss.downstream_lost.push(key);
                }
                continue;
            }
            let goes_through = key.from_peer == *peer
                || match action {
                    // A waypoint's backward entry points at its layer's kept
                    // key, which isn't necessarily the live leg: a layer
                    // that can be reattached decides what its loss means.
                    CircuitAction::Forward { next_hop, next_circuit_id, .. } => {
                        next_hop == peer
                            && !self.reattachable(&CircuitKey { circuit_id: *next_circuit_id, from_peer: *next_hop })
                    }
                    CircuitAction::Endpoint { .. } => false,
                };
            if goes_through {
                self.entries.remove(&key);
                self.last_used.remove(&key);
                self.sent.remove(&key);
                self.forget_kept(&key);
                loss.removed.push((key.circuit_id, key.from_peer));
            }
        }
        // Live legs of reattached layers through the peer are gone too.
        self.alias.retain(|leg, _| leg.from_peer != *peer);
        loss
    }

    /// Whether `key` is a layer we hold that a reattach can save: it
    /// holds a layer and was granted a hold time.
    /// The held layer an entry belongs to: itself, or for the downstream
    /// entry paired with a waypoint layer, that layer.
    /// A `LegLost` for `key`'s initiator: true if it can go now; if the
    /// layer is detached it is remembered for the reattach instead.
    pub fn leg_lost_now(&mut self, key: &CircuitKey) -> bool {
        if !self.detached.contains_key(key) {
            return true;
        }
        if let Some(a) = self.attach.get_mut(key) {
            a.owes_leg_lost = true;
        }
        false
    }

    /// Whether a reattached layer owes its initiator a `LegLost`; clears it.
    pub fn take_owed_leg_lost(&mut self, key: &CircuitKey) -> bool {
        self.attach.get_mut(key).is_some_and(|a| std::mem::take(&mut a.owes_leg_lost))
    }

    pub fn layer_of(&self, key: &CircuitKey) -> Option<CircuitKey> {
        if self.reattachable(key) {
            return Some(*key);
        }
        match self.entries.get(key) {
            Some(CircuitAction::Forward { next_hop, next_circuit_id, crypto: Some(c) }) if c.op == CryptoOp::Encrypt => {
                let up = CircuitKey { circuit_id: *next_circuit_id, from_peer: *next_hop };
                self.reattachable(&up).then_some(up)
            }
            _ => None,
        }
    }

    pub fn reattachable(&self, key: &CircuitKey) -> bool {
        self.attach.contains_key(key) && self.entries.get(key).is_some_and(holds_layer)
    }

    /// Keyless forwarding entries: (inbound key, next hop, next circuit id).
    pub fn keyless_legs(&self) -> Vec<(CircuitKey, PeerId, u32)> {
        self.entries
            .iter()
            .filter_map(|(k, a)| match a {
                CircuitAction::Forward { next_hop, next_circuit_id, crypto: None } => {
                    Some((*k, *next_hop, *next_circuit_id))
                }
                _ => None,
            })
            .collect()
    }

    /// Number of active circuit entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Count forwarding entries (we're a relay, not the endpoint).
    pub fn forward_count(&self) -> usize {
        self.entries
            .values()
            .filter(|a| matches!(a, CircuitAction::Forward { .. }))
            .count()
    }

    /// Count endpoint entries (circuit terminates at this node).
    pub fn endpoint_count(&self) -> usize {
        self.entries
            .values()
            .filter(|a| matches!(a, CircuitAction::Endpoint { .. }))
            .count()
    }

    /// Count circuit entries involving each peer (as from_peer or next_hop).
    /// Used by link eviction to score how many circuits depend on each neighbor.
    pub fn circuits_per_peer(&self) -> HashMap<PeerId, usize> {
        let mut counts = HashMap::new();
        for (key, action) in &self.entries {
            *counts.entry(key.from_peer).or_insert(0) += 1;
            if let CircuitAction::Forward { next_hop, .. } = action {
                *counts.entry(*next_hop).or_insert(0) += 1;
            }
        }
        counts
    }

    /// Count circuit entries involving a single peer (as from_peer or next_hop).
    /// O(entries) but avoids allocating a HashMap — use on the hot message path.
    pub fn circuits_for_peer(&self, peer: &PeerId) -> usize {
        let mut count = 0;
        for (key, action) in &self.entries {
            // A reattached layer belongs to the neighbour its live leg is on.
            let upstream = self.live.get(key).map_or(key.from_peer, |l| l.from_peer);
            if upstream == *peer {
                count += 1;
            }
            if let CircuitAction::Forward { next_hop, .. } = action {
                if next_hop == peer {
                    count += 1;
                }
            }
        }
        count
    }
}

// ---------------------------------------------------------------------------
// Relay cell inner format
// ---------------------------------------------------------------------------

/// Commands carried inside relay cells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RelayCellCommand {
    Data = 0x01,
    // 0x02 is reserved and must never be reassigned.
    StreamBegin = 0x03,
    StreamEnd = 0x04,
    Extend = 0x05,
    Extended = 0x06,
    Introduce = 0x07,
    IntroduceAck = 0x08,
    RendezvousEstablish = 0x09,
    RendezvousJoin = 0x0A,
    RendezvousJoined = 0x0B,
    IntroRegister = 0x0C,
    IntroRegistered = 0x0D,
    StreamConnected = 0x0E,
    StreamRefused = 0x0F,
    /// Circuit keepalive: sent end-to-end, echoed back by endpoint.
    Padding = 0x10,
    StreamAck = 0x11,
    RendezvousReady = 0x12,
    /// Continuation of a relay message too large for one cell.
    Continue = 0x13,
    /// Ask the addressed hop to drop whatever it started downstream and
    /// become the circuit's endpoint again.
    Truncate = 0x14,
    /// Reply to `Truncate`.
    Truncated = 0x15,
    /// End-to-end rekey of the innermost layer: the initiator's KEM key.
    LayerRekey = 0x16,
    /// Reply to `LayerRekey`: the KEM ciphertext.
    LayerRekeyed = 0x17,
    /// A stream ACK and a DATA packet in one cell:
    /// `ack_len(u16) || StreamAck || DATA`.
    StreamDataAck = 0x18,
    /// A circuit end missing the other end's certificate asks for a slice of
    /// it: `sid(64) || cert_id(32) || offset(u32)`.
    CertRequest = 0x19,
    /// Reply to `CertRequest`:
    /// `sid(64) || cert_id(32) || total(u32) || offset(u32) || data`.
    CertData = 0x1A,
    /// The receiver of an incomplete multi-cell message names the pieces it
    /// has, and the sender resends the rest:
    /// `stream_id(u16) || msg_id(4) || have(128)`, bit `i` of `have` set for
    /// piece `i` held (0 = the first piece).
    Repair = 0x1B,
    /// Waypoint to initiator, empty: this waypoint's downstream leg died and
    /// it is the circuit's end again (`docs/spec/multipath.md`).
    LegLost = 0x1C,
    /// Initiator to any hop, empty: deliberate teardown. The hop frees its
    /// state at once instead of holding it detached.
    Close = 0x1D,
}

impl RelayCellCommand {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0x01 => Ok(Self::Data),
            0x03 => Ok(Self::StreamBegin),
            0x04 => Ok(Self::StreamEnd),
            0x05 => Ok(Self::Extend),
            0x06 => Ok(Self::Extended),
            0x07 => Ok(Self::Introduce),
            0x08 => Ok(Self::IntroduceAck),
            0x09 => Ok(Self::RendezvousEstablish),
            0x0A => Ok(Self::RendezvousJoin),
            0x0B => Ok(Self::RendezvousJoined),
            0x0C => Ok(Self::IntroRegister),
            0x0D => Ok(Self::IntroRegistered),
            0x0E => Ok(Self::StreamConnected),
            0x0F => Ok(Self::StreamRefused),
            0x10 => Ok(Self::Padding),
            0x11 => Ok(Self::StreamAck),
            0x12 => Ok(Self::RendezvousReady),
            0x13 => Ok(Self::Continue),
            0x14 => Ok(Self::Truncate),
            0x15 => Ok(Self::Truncated),
            0x16 => Ok(Self::LayerRekey),
            0x17 => Ok(Self::LayerRekeyed),
            0x18 => Ok(Self::StreamDataAck),
            0x19 => Ok(Self::CertRequest),
            0x1A => Ok(Self::CertData),
            0x1B => Ok(Self::Repair),
            0x1C => Ok(Self::LegLost),
            0x1D => Ok(Self::Close),
            _ => Err(Error::Wire(format!("unknown relay cell command: {:#x}", v))),
        }
    }
}

/// Parsed relay cell (after onion decryption at the endpoint).
///
/// Wire format (always CELL_SIZE bytes total):
///   command(1) || stream_id(2) || length(2) || payload(length) || padding
/// (integrity is the end layer's AEAD tag, outside this body).
#[derive(Debug, Clone)]
pub struct RelayCell {
    pub command: RelayCellCommand,
    pub stream_id: u16,
    pub data: Vec<u8>,
}

/// Serialize relay cell fields into a fixed-size cell body. Integrity comes
/// from the cell's end-to-end tag, added when the body is sealed.
pub fn write_cell_body(
    command: RelayCellCommand,
    stream_id: u16,
    data: &[u8],
) -> [u8; CELL_BODY_SIZE] {
    write_piece_body(command, stream_id, false, data)
}

fn write_piece_body(
    command: RelayCellCommand,
    stream_id: u16,
    more: bool,
    data: &[u8],
) -> [u8; CELL_BODY_SIZE] {
    assert!(
        data.len() <= CELL_PAYLOAD_MAX,
        "relay cell data ({} bytes) exceeds CELL_PAYLOAD_MAX ({} bytes) — caller must chunk",
        data.len(),
        CELL_PAYLOAD_MAX,
    );
    let mut cell = [0u8; CELL_BODY_SIZE];
    let len = data.len();
    let length_field = len as u16 | if more { LENGTH_MORE } else { 0 };
    cell[0] = command as u8;
    cell[1..3].copy_from_slice(&stream_id.to_be_bytes());
    cell[3..5].copy_from_slice(&length_field.to_be_bytes());
    cell[CELL_HEADER_SIZE..CELL_HEADER_SIZE + len].copy_from_slice(data);
    cell
}

/// One cell's worth of a relay message.
///
/// A message that fits one cell is a single piece with `more == false`. A
/// larger one is split: the first piece carries the real command, `more`,
/// and `total_len(u32) || msg_id(4) || bytes`; each following piece is a
/// `Continue` with `index(u16) || msg_id(4) || bytes`, `more` set on all but
/// the last. Every piece has its own end-to-end tag, so pieces can be lost
/// but not forged. `msg_id` is a hash of the message, so a retransmission
/// has the same id and its pieces fill the gaps a lossy path left.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayPiece {
    pub command: RelayCellCommand,
    pub stream_id: u16,
    pub more: bool,
    pub data: Vec<u8>,
}

impl RelayPiece {
    pub fn to_cell(&self) -> [u8; CELL_BODY_SIZE] {
        write_piece_body(self.command, self.stream_id, self.more, &self.data)
    }

    /// Parse an opened cell body (its tag already checked).
    pub fn from_cell(cell: &[u8; CELL_BODY_SIZE]) -> Result<Self> {
        let command = RelayCellCommand::from_u8(cell[0])?;
        let stream_id = u16::from_be_bytes([cell[1], cell[2]]);
        let length_field = u16::from_be_bytes([cell[3], cell[4]]);
        let more = length_field & LENGTH_MORE != 0;
        let length = (length_field & LENGTH_MASK) as usize;

        if length > CELL_PAYLOAD_MAX {
            return Err(Error::Wire("relay cell length exceeds max".into()));
        }

        let payload = &cell[CELL_HEADER_SIZE..CELL_HEADER_SIZE + length];

        Ok(Self {
            command,
            stream_id,
            more,
            data: payload.to_vec(),
        })
    }
}

impl RelayCell {
    /// Serialize into a fixed-size cell body, ready for sealing. Panics if the
    /// data doesn't fit one cell; use [`RelayCell::pieces`] for messages that
    /// may not.
    pub fn to_cell(&self) -> [u8; CELL_BODY_SIZE] {
        write_cell_body(self.command, self.stream_id, &self.data)
    }

    /// Parse an opened single-cell message.
    /// A piece of a multi-cell message is an error here; receivers that may
    /// get one feed [`RelayPiece`]s to a [`RelayAssembler`].
    #[cfg(test)]
    pub fn from_cell(cell: &[u8; CELL_BODY_SIZE]) -> Result<Self> {
        let piece = RelayPiece::from_cell(cell)?;
        if piece.more || piece.command == RelayCellCommand::Continue {
            return Err(Error::Wire("relay cell is part of a multi-cell message".into()));
        }
        Ok(Self {
            command: piece.command,
            stream_id: piece.stream_id,
            data: piece.data,
        })
    }

    /// Split into the cells that carry this message.
    pub fn pieces(&self) -> Result<Vec<RelayPiece>> {
        if self.data.len() <= CELL_PAYLOAD_MAX {
            return Ok(vec![RelayPiece {
                command: self.command,
                stream_id: self.stream_id,
                more: false,
                data: self.data.clone(),
            }]);
        }
        if self.data.len() > RELAY_MESSAGE_MAX {
            return Err(Error::Wire(format!(
                "relay message {} bytes exceeds {}",
                self.data.len(),
                RELAY_MESSAGE_MAX
            )));
        }
        let id = message_id(self.command, self.stream_id, &self.data);
        let (first, rest) = self.data.split_at(FIRST_PIECE_MAX);
        let mut first_data = Vec::with_capacity(CELL_PAYLOAD_MAX);
        first_data.extend_from_slice(&(self.data.len() as u32).to_be_bytes());
        first_data.extend_from_slice(&id);
        first_data.extend_from_slice(first);
        let mut pieces = vec![RelayPiece {
            command: self.command,
            stream_id: self.stream_id,
            more: true,
            data: first_data,
        }];
        let chunks: Vec<&[u8]> = rest.chunks(CONTINUE_PIECE_MAX).collect();
        let last = chunks.len() - 1;
        for (i, chunk) in chunks.into_iter().enumerate() {
            let mut data = Vec::with_capacity(6 + chunk.len());
            data.extend_from_slice(&((i + 1) as u16).to_be_bytes());
            data.extend_from_slice(&id);
            data.extend_from_slice(chunk);
            pieces.push(RelayPiece {
                command: RelayCellCommand::Continue,
                stream_id: self.stream_id,
                more: i != last,
                data,
            });
        }
        Ok(pieces)
    }
}

/// A multi-cell message's id: a hash of what it carries. Retransmissions
/// of one message share it; the receiver checks it on completion.
fn message_id(command: RelayCellCommand, stream_id: u16, data: &[u8]) -> [u8; 4] {
    // Both ends compute it alone, inside the end layer's integrity: `H`.
    let mut id = [0u8; 4];
    tarnet_api::bundle::h_into("tarnet relay message id v2", &[&[command as u8], &stream_id.to_be_bytes(), data], &mut id);
    id
}

#[derive(Clone)]
struct PartialRelayMessage {
    /// From the first piece, once it arrived.
    head: Option<(RelayCellCommand, usize, Vec<u8>)>,
    /// Continuation pieces by index (1-based).
    rest: std::collections::BTreeMap<u16, Vec<u8>>,
    /// Index of the piece flagged last, once it arrived.
    last: Option<u16>,
    /// When a piece last arrived.
    last_piece: Instant,
    /// Longest observed gap between pieces of this message.
    piece_gap: Duration,
    /// When a repair was last asked for.
    asked: Option<Instant>,
    /// Repairs asked for so far.
    repairs: u8,
}

impl PartialRelayMessage {
    fn new(now: Instant) -> Self {
        Self {
            head: None,
            rest: Default::default(),
            last: None,
            last_piece: now,
            piece_gap: Duration::ZERO,
            asked: None,
            repairs: 0,
        }
    }

    /// Bit `i` set for each piece `i` held.
    fn have(&self) -> PieceSet {
        let mut have = [0u8; PIECE_SET_BITS / 8];
        if self.head.is_some() {
            piece_set_add(&mut have, 0);
        }
        for i in self.rest.keys() {
            piece_set_add(&mut have, *i as usize);
        }
        have
    }

    fn bytes_held(&self) -> usize {
        self.head.as_ref().map_or(0, |(_, _, b)| b.len()) + self.rest.values().map(Vec::len).sum::<usize>()
    }

    /// The message, once every piece is here.
    fn complete(&self) -> Option<(RelayCellCommand, Vec<u8>)> {
        let (command, total, first) = self.head.as_ref()?;
        let last = if *total <= first.len() {
            0
        } else {
            (total - first.len()).div_ceil(CONTINUE_PIECE_MAX) as u16
        };
        if last > 0 && self.last != Some(last) {
            return None;
        }
        if (1..=last).any(|i| !self.rest.contains_key(&i)) {
            return None;
        }
        let mut buf = first.clone();
        for i in 1..=last {
            buf.extend_from_slice(&self.rest[&i]);
        }
        (buf.len() == *total).then_some((*command, buf))
    }
}

/// Reassembles multi-cell relay messages for one circuit direction.
///
/// Pieces may be lost, and single-cell messages may arrive between the
/// pieces of a larger one. Pieces are kept by message id, so a sender's
/// retransmission fills the gaps of an earlier attempt instead of having to
/// arrive whole: on a 50% lossy path a four-cell message would otherwise get
/// through one try in sixteen.
///
/// One watcher per assembler checks when its partials need repair.
#[derive(Default, Clone)]
pub struct RelayAssembler {
    partials: HashMap<RelaySlot, PartialRelayMessage>,
    /// Insertion order of `partials`, oldest first, for eviction.
    order: std::collections::VecDeque<RelaySlot>,
    watcher: Option<std::sync::Arc<()>>,
    /// Recently completed messages, oldest first. A retransmission of one
    /// means the sender didn't hear the answer: the message is delivered
    /// again (its handler answers again) on the first piece that arrives,
    /// while its content is kept; after that it is assembled afresh. Stray
    /// late pieces of one are the first to go when room is needed.
    done: std::collections::VecDeque<DoneRelayMessage>,
}

/// A multi-cell message's stream id and message id.
pub type RelaySlot = (u16, [u8; 4]);

#[derive(Clone)]
struct DoneRelayMessage {
    slot: RelaySlot,
    /// Kept for redelivery while young and within [`DONE_RELAY_BYTES`].
    message: Option<RelayCell>,
    completed: Instant,
    last_piece: Instant,
    redelivery_gap: Duration,
}

/// Messages in reassembly at once, per circuit direction. The oldest goes
/// when a new one starts.
const MAX_PARTIAL_RELAY_MESSAGES: usize = 4;
/// Completed message ids remembered per circuit direction.
const DONE_RELAY_MESSAGES: usize = 8;
/// Bytes of completed messages kept for redelivery, per circuit direction.
const DONE_RELAY_BYTES: usize = 32 * 1024;
/// How long a completed message is kept for redelivery.
const DONE_RELAY_TTL: Duration = Duration::from_secs(30);
/// A retransmission's pieces arrive together: one redelivery per burst.
const REDELIVER_GAP: Duration = Duration::from_millis(500);
const MAX_REDELIVER_GAP: Duration = Duration::from_secs(4);
/// Repairs asked for one message before leaving it to the sender's retry.
pub const MAX_RELAY_REPAIRS: u8 = 6;

/// What to do next about a partial message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepairStep {
    /// Completed or dropped: stop watching.
    Gone,
    /// Pieces may still be on their way: look again then.
    Wait(Instant),
    /// Send this [`RelayCellCommand::Repair`] payload.
    Ask(Vec<u8>),
}

/// A `Repair` payload: `stream_id(u16) || msg_id(4) || have(128)`.
pub fn repair_payload(slot: RelaySlot, have: PieceSet) -> Vec<u8> {
    let mut p = Vec::with_capacity(6 + have.len());
    p.extend_from_slice(&slot.0.to_be_bytes());
    p.extend_from_slice(&slot.1);
    p.extend_from_slice(&have);
    p
}

/// Parse a `Repair` payload.
pub fn parse_repair(data: &[u8]) -> Option<(RelaySlot, PieceSet)> {
    // Bytes after the piece set are ignored, so a later release can append
    // (a larger set, say) without old ends dropping the repair.
    const END: usize = 6 + PIECE_SET_BITS / 8;
    if data.len() < END {
        return None;
    }
    let stream_id = u16::from_be_bytes([data[0], data[1]]);
    let id = <[u8; 4]>::try_from(&data[2..6]).unwrap();
    let have = <PieceSet>::try_from(&data[6..END]).unwrap();
    Some(((stream_id, id), have))
}

impl std::fmt::Debug for RelayAssembler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RelayAssembler({} partial)", self.partials.len())
    }
}

impl RelayAssembler {
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.partials.is_empty()
    }

    pub fn prune_completed(&mut self, now: Instant) {
        for done in &mut self.done {
            if now.saturating_duration_since(done.completed) >= DONE_RELAY_TTL {
                done.message = None;
            }
        }
    }

    /// Start a watcher if there is repair work and nobody is watching yet.
    pub fn start_watching(&mut self) -> Option<std::sync::Arc<()>> {
        if self.watcher.is_some() || !self.partials.values().any(|p| p.repairs < MAX_RELAY_REPAIRS) {
            return None;
        }
        let watcher = std::sync::Arc::new(());
        self.watcher = Some(watcher.clone());
        Some(watcher)
    }

    /// Ask for a due repair, or sleep until the next one is due.
    pub fn repair(&mut self, watcher: &std::sync::Arc<()>, now: Instant, gap: Duration, retry: Duration) -> RepairStep {
        if !self.watcher.as_ref().is_some_and(|active| std::sync::Arc::ptr_eq(active, watcher)) {
            return RepairStep::Gone;
        }
        let next = self.partials.iter_mut()
            .filter(|(_, p)| p.repairs < MAX_RELAY_REPAIRS)
            .map(|(slot, p)| {
                let due = (p.last_piece + gap).max(p.asked.map_or(now, |at| at + retry));
                (due, slot, p)
            })
            .min_by_key(|(due, _, _)| *due);
        let Some((due, slot, p)) = next else {
            self.watcher = None;
            return RepairStep::Gone;
        };
        if now < due {
            return RepairStep::Wait(due);
        }
        p.repairs += 1;
        p.asked = Some(now);
        RepairStep::Ask(repair_payload(*slot, p.have()))
    }

    /// Add a piece. Returns a complete message when this piece finishes one
    /// (or is a whole single-cell message), or redelivers a recently
    /// completed one whose retransmission this piece starts.
    pub fn push(&mut self, piece: RelayPiece) -> Option<RelayCell> {
        self.push_at(piece, Instant::now())
    }

    fn push_at(&mut self, piece: RelayPiece, now: Instant) -> Option<RelayCell> {
        let RelayPiece {
            command,
            stream_id,
            more,
            data,
        } = piece;
        if command != RelayCellCommand::Continue && !more {
            return Some(RelayCell {
                command,
                stream_id,
                data,
            });
        }
        let (head, index, id, bytes) = if command != RelayCellCommand::Continue {
            if data.len() != 8 + FIRST_PIECE_MAX {
                return None;
            }
            let total = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
            if total > RELAY_MESSAGE_MAX || total <= CELL_PAYLOAD_MAX {
                return None;
            }
            (Some((command, total)), 0u16, <[u8; 4]>::try_from(&data[4..8]).unwrap(), &data[8..])
        } else {
            if data.len() <= 6 {
                return None;
            }
            let index = u16::from_be_bytes([data[0], data[1]]);
            if index == 0
                || index as usize >= MAX_PIECES
                || (more && (data.len() != 6 + CONTINUE_PIECE_MAX || index as usize == MAX_PIECES - 1))
            {
                return None;
            }
            (None, index, <[u8; 4]>::try_from(&data[2..6]).unwrap(), &data[6..])
        };
        let slot = (stream_id, id);
        if !self.partials.contains_key(&slot) {
            if let Some(d) = self.done.iter_mut().find(|d| d.slot == slot) {
                if let Some(message) = &d.message {
                    if now.saturating_duration_since(d.completed) < DONE_RELAY_TTL {
                        let start = if index == 0 {
                            if head != Some((message.command, message.data.len())) {
                                return None;
                            }
                            0
                        } else {
                            FIRST_PIECE_MAX + (index as usize - 1) * CONTINUE_PIECE_MAX
                        };
                        let end = start + bytes.len();
                        if message.data.get(start..end) != Some(bytes)
                            || more != (end < message.data.len())
                        {
                            return None;
                        }
                        let quiet = now.saturating_duration_since(d.last_piece);
                        d.last_piece = now;
                        // Measure from the previous piece, including pieces
                        // suppressed within the same retransmission burst.
                        return (quiet >= d.redelivery_gap).then(|| message.clone());
                    }
                    d.message = None;
                }
            }
            if self.partials.len() >= MAX_PARTIAL_RELAY_MESSAGES {
                let victim = self
                    .order
                    .iter()
                    .position(|s| self.done.iter().any(|d| d.slot == *s))
                    .unwrap_or(0);
                if let Some(evicted) = self.order.remove(victim) {
                    self.partials.remove(&evicted);
                }
            }
            self.partials.insert(slot, PartialRelayMessage::new(now));
            self.order.push_back(slot);
        }
        let partial = self.partials.get_mut(&slot).expect("inserted above");
        if (index == 0 && partial.head.is_some()) || partial.rest.contains_key(&index) {
            return None;
        }
        if partial.bytes_held() + bytes.len() > RELAY_MESSAGE_MAX {
            return None;
        }
        partial.piece_gap = partial.piece_gap.max(now.saturating_duration_since(partial.last_piece));
        partial.last_piece = now;
        match head {
            Some((command, total)) => partial.head = Some((command, total, bytes.to_vec())),
            None => {
                partial.rest.insert(index, bytes.to_vec());
                if !more {
                    partial.last = Some(index);
                }
            }
        }
        let (command, buf) = partial.complete()?;
        let redelivery_gap = partial.piece_gap.saturating_mul(2)
            .clamp(REDELIVER_GAP, MAX_REDELIVER_GAP);
        self.partials.remove(&slot);
        self.order.retain(|s| *s != slot);
        if message_id(command, stream_id, &buf) != id {
            return None;
        }
        let message = RelayCell {
            command,
            stream_id,
            data: buf,
        };
        self.done.retain(|d| d.slot != slot);
        if self.done.len() >= DONE_RELAY_MESSAGES {
            self.done.pop_front();
        }
        self.done.push_back(DoneRelayMessage {
            slot,
            message: Some(message.clone()),
            completed: now,
            last_piece: now,
            redelivery_gap,
        });
        // Keep the newest contents within the byte budget.
        let mut kept = 0;
        for d in self.done.iter_mut().rev() {
            let n = d.message.as_ref().map_or(0, |m| m.data.len());
            if kept + n > DONE_RELAY_BYTES {
                d.message = None;
            } else {
                kept += n;
            }
        }
        Some(message)
    }
}

/// Multi-cell messages recently sent in one circuit direction, so a
/// [`RelayCellCommand::Repair`] can be answered with only the missing
/// pieces. `T` says where they went (a hop index for an initiator).
#[derive(Debug, Clone)]
pub struct SentRelay<T> {
    sent: std::collections::VecDeque<SentRelayMessage<T>>,
}

#[derive(Debug, Clone)]
struct SentRelayMessage<T> {
    slot: RelaySlot,
    to: T,
    pieces: Vec<RelayPiece>,
    at: Instant,
    repairs_answered: usize,
}

impl<T> Default for SentRelay<T> {
    fn default() -> Self {
        Self { sent: Default::default() }
    }
}

/// Multi-cell messages kept per circuit direction for repair.
const SENT_RELAY_MESSAGES: usize = 4;
/// How long a sent message can be repaired.
pub const SENT_RELAY_TTL: Duration = Duration::from_secs(30);
/// Repairs answered per message: a receiver can't make us resend forever.
const MAX_REPAIRS_ANSWERED: usize = 2 * MAX_RELAY_REPAIRS as usize;

impl<T: PartialEq + Copy> SentRelay<T> {
    pub fn is_empty(&self) -> bool {
        self.sent.is_empty()
    }

    pub fn prune(&mut self, now: Instant) {
        self.sent.retain(|m| now.saturating_duration_since(m.at) < SENT_RELAY_TTL);
    }

    /// Remember `pieces` (one message) if it took more than one cell.
    pub fn record(&mut self, to: T, pieces: &[RelayPiece], now: Instant) {
        let Some(slot) = pieces_slot(pieces) else { return };
        self.sent
            .retain(|m| !(m.slot == slot && m.to == to) && now.saturating_duration_since(m.at) < SENT_RELAY_TTL);
        if self.sent.len() >= SENT_RELAY_MESSAGES {
            self.sent.pop_front();
        }
        self.sent.push_back(SentRelayMessage {
            slot,
            to,
            pieces: pieces.to_vec(),
            at: now,
            repairs_answered: 0,
        });
    }

    /// The pieces of message `slot` sent to `to` that `have` lacks.
    pub fn missing(&mut self, to: T, slot: RelaySlot, have: PieceSet, now: Instant) -> Vec<RelayPiece> {
        let Some(m) = self.sent.iter_mut().find(|m| {
            m.slot == slot && m.to == to && now.saturating_duration_since(m.at) < SENT_RELAY_TTL
        }) else {
            return Vec::new();
        };
        if m.repairs_answered >= MAX_REPAIRS_ANSWERED {
            return Vec::new();
        }
        m.repairs_answered += 1;
        m.pieces
            .iter()
            .enumerate()
            .filter(|(n, _)| !piece_set_has(&have, *n))
            .map(|(_, p)| p.clone())
            .collect()
    }
}

/// The slot of a multi-cell message's pieces; `None` for a single cell.
fn pieces_slot(pieces: &[RelayPiece]) -> Option<RelaySlot> {
    let first = pieces.first()?;
    if pieces.len() < 2 || first.data.len() < 8 {
        return None;
    }
    Some((first.stream_id, first.data[4..8].try_into().unwrap()))
}

/// State of a circuit being built or in use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CircuitState {
    /// Building: extending toward waypoints via DV routing.
    Extending,
    /// Ready for use.
    Ready,
}

/// A circuit we initiated (outbound).
#[derive(Debug)]
pub struct OutboundCircuit {
    /// Circuit ID on our link to the first hop.
    pub first_hop_circuit_id: CircuitId,
    /// First hop PeerId (our direct neighbor).
    pub first_hop: PeerId,
    /// Onion layers, outermost first.
    pub layers: OnionLayers,
    /// Hash of each waypoint's CREATE handshake, in layer order.
    pub transcripts: Vec<[u8; 32]>,
    /// Current state of the circuit.
    pub state: CircuitState,
    /// Waypoints this circuit routes through (the originator's view, not actual hops).
    pub waypoints: Vec<PeerId>,
    /// Last time we received any relay cell on this circuit.
    pub last_activity: Instant,
    /// When the circuit was set up.
    pub created_at: Instant,
    /// Multi-cell messages arriving from the circuit's hops.
    pub assembler: RelayAssembler,
    /// Messages from inner hops (a repair's EXTENDED, say) reassemble
    /// apart from the last hop's: each hop numbers its own.
    pub inner_assemblers: HashMap<usize, RelayAssembler>,
    /// Multi-cell messages sent to the circuit's hops, by hop index, for
    /// repair.
    pub sent: SentRelay<usize>,
    /// The service has accepted the client proof on this rendezvous.
    pub client_ready_verified: bool,
    /// End-to-end rekeys of the innermost layer.
    pub rekey: LayerRekeyState,
    /// The leg we send on, once a repair moved it off
    /// `(first_hop, first_hop_circuit_id)`. Those two stay the circuit's
    /// name: the map key, stream keys and the like.
    pub live: Option<(PeerId, CircuitId)>,
    /// Per layer, in layer order: what a reattach of it needs.
    pub attach: Vec<AttachSlot>,
    /// The smallest hold time any layer granted: how long a repair may
    /// keep trying. `None` if a layer granted none.
    pub hold: Option<Duration>,
    /// Set while the circuit is broken and a repair runs.
    pub broken: Option<Instant>,
    /// When recent repairs succeeded, for the per-circuit cap.
    pub repairs: std::collections::VecDeque<Instant>,
    /// Waypoints replaced so far.
    pub replacements: u8,
    /// Hints each waypoint was reached with, in waypoint order, for
    /// reaching it again.
    pub hints: Vec<Vec<PeerId>>,
    /// A waypoint that is the circuit's end for now: its downstream leg
    /// died (`LegLost`) or we truncated there, and a reattach behind it is
    /// pending.
    pub ends_at: Option<usize>,
    /// Built for a Hidden identity: waypoint replacements are limited and
    /// drawn uniformly.
    pub hidden: bool,
}

/// Where an initiator knows its circuit broke.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Break {
    /// Segment `i`: the routed path into layer `i` (0 = from us to the
    /// first waypoint).
    Segment(usize),
    /// Unknown: traffic stalled. Probe each hop to find out.
    Stalled,
}

/// What the initiator keeps per layer to reattach it.
#[derive(Debug, Clone)]
pub struct AttachSlot {
    pub suite: Choice,
    /// From the layer's setup keys ([`crate::onion::LayerKeys::attach_id_key`]).
    pub id_key: [u8; 32],
    /// Reattaches of this layer acknowledged so far: attempts use
    /// `attach_id(epoch)`.
    pub epoch: u32,
    /// Last attempt counter used; every attempt takes a new one.
    pub seq: u32,
}

impl AttachSlot {
    pub fn of(hop: &HopKey) -> Self {
        Self { suite: hop.suite(), id_key: hop.forward.attach_id_key(), epoch: 0, seq: 0 }
    }
}

impl OutboundCircuit {
    pub fn new(
        first_hop: PeerId,
        first_hop_circuit_id: CircuitId,
        layers: OnionLayers,
        waypoints: Vec<PeerId>,
        state: CircuitState,
    ) -> Self {
        Self {
            first_hop_circuit_id,
            first_hop,
            layers,
            transcripts: Vec::new(),
            state,
            waypoints,
            last_activity: Instant::now(),
            created_at: Instant::now(),
            assembler: Default::default(),
            inner_assemblers: HashMap::new(),
            sent: Default::default(),
            client_ready_verified: false,
            rekey: LayerRekeyState::default(),
            live: None,
            attach: Vec::new(),
            hold: None,
            broken: None,
            repairs: Default::default(),
            replacements: 0,
            hints: Vec::new(),
            ends_at: None,
            hidden: false,
        }
    }

    /// The leg cells go out on: `(neighbour, circuit id on that link)`.
    pub fn leg(&self) -> (PeerId, CircuitId) {
        self.live.unwrap_or((self.first_hop, self.first_hop_circuit_id))
    }

    /// Whether a break can be repaired: the circuit is built, every layer
    /// can be reattached, and every layer granted a hold time.
    pub fn repairable(&self) -> bool {
        self.state == CircuitState::Ready
            && !self.layers.hops.is_empty()
            && self.attach.len() == self.layers.len()
            && self.hold.is_some_and(|h| !h.is_zero())
    }

    /// The secret the next end-to-end rekey chains from: the last rekey's,
    /// or the innermost layer's setup seed.
    pub fn rekey_chain(&self) -> Option<[u8; 32]> {
        self.rekey.chain.or_else(|| self.layers.last_rekey_seed())
    }

    fn last(&self) -> usize {
        self.layers.len() - 1
    }

    /// Send a single-cell relay message to the circuit's last hop. Returns
    /// (first_hop, circuit_id, encrypted_cell).
    pub fn send_relay_cell(
        &mut self,
        relay_cell: &RelayCell,
    ) -> (PeerId, CircuitId, [u8; CELL_SIZE]) {
        let last = self.last();
        let cell = self.layers.seal_to(last, &relay_cell.to_cell());
        let (hop, id) = self.leg();
        (hop, id, cell)
    }

    /// Answer a repair only from the hop the cached message was sent to.
    pub fn repair_cells(&mut self, origin: usize, data: &[u8]) -> (PeerId, CircuitId, Vec<[u8; CELL_SIZE]>) {
        let cells = parse_repair(data)
            .map(|(slot, have)| self.sent.missing(origin, slot, have, Instant::now()))
            .unwrap_or_default()
            .iter()
            .map(|piece| self.layers.seal_to(origin, &piece.to_cell()))
            .collect();
        let (hop, id) = self.leg();
        (hop, id, cells)
    }

    /// Send a relay message of any size to the circuit's last hop, as one
    /// cell or several. Returns (first_hop, circuit_id, encrypted cells in
    /// sending order).
    pub fn send_relay_message(
        &mut self,
        relay_cell: &RelayCell,
    ) -> Result<(PeerId, CircuitId, Vec<[u8; CELL_SIZE]>)> {
        let last = self.last();
        let pieces = relay_cell.pieces()?;
        self.sent.record(last, &pieces, Instant::now());
        let cells = pieces
            .iter()
            .map(|piece| self.layers.seal_to(last, &piece.to_cell()))
            .collect();
        let (hop, id) = self.leg();
        Ok((hop, id, cells))
    }

    /// Receive a message from the last hop, or a single-cell repair from
    /// the hop that received a message before an inner layer was installed.
    pub fn recv_relay_message(&mut self, cell: &[u8; CELL_SIZE]) -> Result<(usize, Option<RelayCell>)> {
        let (origin, body) = self.layers.open(cell)
            .ok_or_else(|| Error::Crypto("backward cell failed to open or was replayed".into()))?;
        let piece = RelayPiece::from_cell(&body)?;
        // Inner hops answer only for themselves: repairs of what we sent
        // them, and the commands of a circuit repair (an EXTEND or TRUNCATE
        // we sent an inner waypoint, a probe, a lost downstream leg).
        if origin == self.last() {
            return Ok((origin, self.assembler.push(piece)));
        }
        // Inner hops reassemble apart (an EXTENDED carries a signed CREATED
        // reply, several cells long), and only these commands are taken
        // from them once whole.
        let assembler = self.inner_assemblers.entry(origin).or_default();
        match assembler.push(piece) {
            None => Ok((origin, None)),
            Some(rc)
                if matches!(
                    rc.command,
                    RelayCellCommand::Repair
                        | RelayCellCommand::Extended
                        | RelayCellCommand::Truncated
                        | RelayCellCommand::Padding
                        | RelayCellCommand::LegLost
                ) =>
            {
                Ok((origin, Some(rc)))
            }
            Some(_) => Err(Error::Protocol("relay cell from an unexpected hop".into())),
        }
    }
}

// ---------------------------------------------------------------------------
// EXTEND / EXTENDED payload helpers
// ---------------------------------------------------------------------------

/// A request to create a circuit hop at `destination`: the payload of a
/// routed CREATE, and of EXTEND.
///
/// `destination(64) || hint_count(u8) || hint_count × peer(64) ||
/// body_len(u32) || body || route_ext`, where body is `version(u8) || hash(u16) ||
/// cipher(u16) || flags(u8) || kem_algo(u8) || pk_len(u32) || eph_pk ||
/// auth_offer || requested_hold(u32) || ext`.
///
/// Relays read only the destination, hints and `route_ext` ([`CreateRoute`])
/// and pass the bytes on unchanged; only the destination parses the body.
/// `route_ext` is for relays (a proof-of-work token for admission, say):
/// every relay acts on it, so an unknown critical entry is refused at each. A later
/// cell-crypto version, flag or critical extension therefore crosses relays
/// that don't know it.
///
/// `hash` and `cipher` are the initiator's pick for the layer
/// (`docs/spec/agility.md`); the destination answers DESTROY if it refuses
/// them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateRequest {
    pub hash: u16,
    pub cipher: u16,
    pub kem_algo: u8,
    pub eph_pk: Vec<u8>,
    pub auth_algorithms: Vec<u32>,
    pub requested_hold: u32,
    pub destination: PeerId,
    pub hints: Vec<PeerId>,
    /// Bits 4–7 may be set by a later release; carried into the transcript.
    pub flags: u8,
    pub ext: Ext,
    /// Extensions for relays; in the transcript.
    pub route_ext: Ext,
}

/// The part of a CREATE or EXTEND that relays read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateRoute {
    pub destination: PeerId,
    pub hints: Vec<PeerId>,
    /// The destination-only body, as received. Also the loop-detection key.
    pub body: Vec<u8>,
    pub route_ext: Ext,
}

impl CreateRoute {
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        let mut r = crate::codec::Reader::new(data);
        let destination = PeerId(r.read_array::<64>()?);
        let hints = r.read_peers(crate::wire::READ_PEERS_MAX, "CREATE hints")?;
        let len = r.read_len()?;
        let body = r.read_bytes(len)?;
        let route_ext = r.read_ext(&[])?;
        r.finish()?;
        Ok(Self { destination, hints, body, route_ext })
    }
}

/// CREATE flags: bits 0–3 must be 0 until defined, 4–7 are ignored when
/// unknown (`docs/spec/routing.md`, "Encoding rules").
const FLAGS_MUST_KNOW: u8 = 0x0F;

impl CreateRequest {
    pub fn new(suite: Choice, kem_algo: u8, eph_pk: Vec<u8>, destination: PeerId, hints: Vec<PeerId>) -> Self {
        Self {
            hash: suite.hash.as_u16(),
            cipher: suite.cipher.as_u16(),
            kem_algo,
            eph_pk,
            auth_algorithms: crate::identity::policy::machine(),
            requested_hold: 0,
            destination,
            hints,
            flags: 0,
            ext: Ext::new(),
            route_ext: Ext::new(),
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut body = Vec::new();
        body.push(CELL_CRYPTO_VERSION);
        body.extend_from_slice(&self.hash.to_be_bytes());
        body.extend_from_slice(&self.cipher.to_be_bytes());
        body.push(self.flags);
        body.push(self.kem_algo);
        crate::codec::write_len(&mut body, self.eph_pk.len());
        body.extend_from_slice(&self.eph_pk);
        crate::codec::write_auth_offer(&mut body, &self.auth_algorithms);
        body.extend_from_slice(&self.requested_hold.to_be_bytes());
        self.ext.encode(&mut body);
        let mut buf = Vec::with_capacity(body.len() + 64 + 64 * self.hints.len());
        buf.extend_from_slice(self.destination.as_bytes());
        crate::codec::write_peers(&mut buf, &self.hints);
        crate::codec::write_len(&mut buf, body.len());
        buf.extend_from_slice(&body);
        self.route_ext.encode(&mut buf);
        buf
    }

    /// Parse a CREATE at its destination: the route, then the body.
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        let route = CreateRoute::from_bytes(data)?;
        Self::from_route(&route)
    }

    pub fn from_route(route: &CreateRoute) -> Result<Self> {
        let mut r = crate::codec::Reader::new(&route.body);
        let version = r.read_u8()?;
        if version != CELL_CRYPTO_VERSION {
            return Err(Error::Wire(format!("unsupported cell crypto version {}", version)));
        }
        let (hash, cipher) = (r.read_u16()?, r.read_u16()?);
        let flags = r.read_u8()?;
        if flags & FLAGS_MUST_KNOW != 0 {
            return Err(Error::Wire(format!("unknown CREATE flags {:#x}", flags)));
        }
        let kem_algo = r.read_u8()?;
        let pk_len = r.read_len()?;
        let eph_pk = r.read_bytes(pk_len)?;
        let auth_algorithms = r.read_auth_offer()?;
        let requested_hold = r.read_u32()?;
        let ext = r.read_ext(&[])?;
        r.finish()?;
        Ok(Self {
            hash,
            cipher,
            kem_algo,
            eph_pk,
            auth_algorithms,
            requested_hold,
            destination: route.destination,
            hints: route.hints.clone(),
            flags,
            ext,
            route_ext: route.route_ext.clone(),
        })
    }

    /// The pair the initiator picked, if `policy` accepts it.
    pub fn suite(&self, policy: &SuitePolicy) -> Option<Choice> {
        policy.accept(self.hash, self.cipher)
    }

    /// The handshake's raw bytes: what CREATED signs and what the
    /// transcript hash is taken over. The pair and both extension blocks are
    /// in it, so a relay that rewrites any of them is caught.
    pub fn raw_transcript(&self, reply: &CreatedReply) -> Vec<u8> {
        let ext = self.ext.to_bytes();
        let reply_ext = reply.ext.to_bytes();
        let route_ext = self.route_ext.to_bytes();
        let mut raw = Vec::with_capacity(
            16 + 64 + 20 + self.eph_pk.len() + reply.kem_ct.len() + ext.len() + reply_ext.len() + route_ext.len(),
        );
        raw.push(CELL_CRYPTO_VERSION);
        raw.extend_from_slice(&self.hash.to_be_bytes());
        raw.extend_from_slice(&self.cipher.to_be_bytes());
        raw.push(self.flags);
        raw.push(self.kem_algo);
        raw.extend_from_slice(self.destination.as_bytes());
        crate::codec::write_auth_offer(&mut raw, &self.auth_algorithms);
        raw.extend_from_slice(&reply.auth_algorithm.to_be_bytes());
        raw.extend_from_slice(&self.requested_hold.to_be_bytes());
        raw.extend_from_slice(&reply.granted_hold.to_be_bytes());
        for field in [&self.eph_pk[..], &reply.kem_ct, &ext, &reply_ext, &route_ext] {
            raw.extend_from_slice(&(field.len() as u32).to_be_bytes());
            raw.extend_from_slice(field);
        }
        raw
    }
}

/// What the destination signs in CREATED: the raw transcript itself.
pub fn created_signed_message(raw: &[u8]) -> Vec<u8> {
    let mut msg = b"tarnet circuit created v2".to_vec();
    msg.extend_from_slice(raw);
    msg
}

/// The destination's answer to a CREATE: the payload of CREATED, and of
/// EXTENDED (an empty EXTENDED means the step failed).
///
/// `kem_ct_len(u32) || kem_ct || signing_pk_len(u32) || signing_pk ||
/// sig_len(u32) || sig || auth_algorithm(u32) || granted_hold(u32) || ext`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedReply {
    pub kem_ct: Vec<u8>,
    pub signing_pk: Vec<u8>,
    pub sig: Vec<u8>,
    pub auth_algorithm: u32,
    pub granted_hold: u32,
    pub ext: Ext,
}

impl CreatedReply {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        for field in [&self.kem_ct, &self.signing_pk, &self.sig] {
            crate::codec::write_len(&mut buf, field.len());
            buf.extend_from_slice(field);
        }
        buf.extend_from_slice(&self.auth_algorithm.to_be_bytes());
        buf.extend_from_slice(&self.granted_hold.to_be_bytes());
        self.ext.encode(&mut buf);
        buf
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        let mut r = crate::codec::Reader::new(data);
        let mut fields = Vec::with_capacity(3);
        for _ in 0..3 {
            let len = r.read_len()?;
            fields.push(r.read_bytes(len)?);
        }
        let auth_algorithm = r.read_u32()?;
        let granted_hold = r.read_u32()?;
        let ext = r.read_ext(&[])?;
        r.finish()?;
        let sig = fields.pop().unwrap();
        let signing_pk = fields.pop().unwrap();
        let kem_ct = fields.pop().unwrap();
        Ok(Self {
            kem_ct,
            signing_pk,
            sig,
            auth_algorithm,
            granted_hold,
            ext,
        })
    }

    /// Check that `request.destination` itself answered: its signing key
    /// hashes to the destination and signed this handshake's raw bytes.
    /// Returns the transcript hash for key derivation.
    pub fn verify(&self, request: &CreateRequest) -> Result<[u8; 32]> {
        let raw = request.raw_transcript(self);
        let uses_offered_key = request.auth_algorithms.contains(&self.auth_algorithm)
            && tarnet_api::bundle::Bundle::parse(&self.signing_pk)
                .is_some_and(|b| b.key(self.auth_algorithm).is_some());
        if !uses_offered_key || self.granted_hold > request.requested_hold {
            return Err(Error::Crypto("CREATED chose invalid authentication or hold time".into()));
        }
        if !crate::identity::verify_peer(
            crate::identity::SignedBy::Peer(&request.destination),
            None,
            &self.signing_pk,
            &created_signed_message(&raw),
            &self.sig,
        ) {
            return Err(Error::Crypto("CREATED not signed by the destination".into()));
        }
        let hash = HashId::from_u16(request.hash)
            .ok_or_else(|| Error::Crypto("unknown CREATE hash".into()))?;
        Ok(hash.hash(CREATE_TRANSCRIPT, &[&raw]))
    }
}

/// Label of the CREATE transcript hash.
pub const CREATE_TRANSCRIPT: &str = "tarnet circuit create transcript v2";

// ---------------------------------------------------------------------------
// Reattach (`docs/spec/multipath.md`)
// ---------------------------------------------------------------------------

/// First byte of a CREATE body that reattaches an existing layer instead of
/// creating one. Cell-crypto versions stay below it.
pub const REATTACH_TAG: u8 = 0x80;

/// The name reattaches of a layer use after `epoch` successful ones, from
/// the key it keeps from setup ([`crate::onion::LayerKeys::attach_id_key`]).
/// A fresh name per repair, so relays on two repair paths can't tell they
/// serve one circuit. It changes per success rather than per attempt:
/// attempts that never arrive must not use up names the end knows.
pub fn attach_id(suite: Choice, id_key: &[u8; 32], epoch: u32) -> [u8; 16] {
    let full = suite.hash.kdf("tarnet reattach name v1", &[id_key, &epoch.to_be_bytes()]);
    let mut id = [0u8; 16];
    id.copy_from_slice(&full[..16]);
    id
}

/// The AEAD tag over `aad` under `key` for direction `what`, attempt `seq`:
/// a tag only someone holding the layer's current keys can make, resting on
/// the cipher alone.
fn attach_tag(suite: Choice, key: &[u8; 32], what: &str, seq: u32, aad: &[u8]) -> [u8; 16] {
    let k = suite.hash.kdf(&format!("tarnet reattach {what} v1"), &[key]);
    let sealed = suite.cipher.seal(&k, &crate::suite::counter_nonce(seq as u64), aad, &[]);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&sealed[..16]);
    tag
}

/// A reattach CREATE body:
/// `0x80 || attach_id(16) || seq(u32) || flags(u8) || ext || tag(16)`, the tag
/// over every byte before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReattachRequest {
    pub attach_id: [u8; 16],
    pub seq: u32,
    pub flags: u8,
    pub ext: Ext,
}

impl ReattachRequest {
    /// The body, tagged under the layer's current attach key.
    pub fn to_body(&self, suite: Choice, attach_key: &[u8; 32]) -> Vec<u8> {
        let mut body = vec![REATTACH_TAG];
        body.extend_from_slice(&self.attach_id);
        body.extend_from_slice(&self.seq.to_be_bytes());
        body.push(self.flags);
        self.ext.encode(&mut body);
        let tag = attach_tag(suite, attach_key, "request", self.seq, &body);
        body.extend_from_slice(&tag);
        body
    }

    /// Parse a body without checking its tag (the end looks the layer up by
    /// `attach_id` first, then checks with [`Self::verify`]).
    pub fn parse(body: &[u8]) -> Result<Self> {
        if body.len() < 1 + 16 + 4 + 1 + 16 || body[0] != REATTACH_TAG {
            return Err(Error::Wire("not a reattach body".into()));
        }
        let mut r = crate::codec::Reader::new(&body[1..body.len() - 16]);
        let attach_id = r.read_array::<16>()?;
        let seq = r.read_u32()?;
        let flags = r.read_u8()?;
        // Bits 0-3 change what the waypoint does with the leg (bit 0 is
        // the planned standby leg): a waypoint that doesn't know one must
        // refuse rather than treat the leg as a plain reattach. Bits 4-7
        // are advisory.
        if flags & FLAGS_MUST_KNOW != 0 {
            return Err(Error::Wire(format!("unknown reattach flags {:#x}", flags)));
        }
        let ext = r.read_ext(&[])?;
        r.finish()?;
        Ok(Self { attach_id, seq, flags, ext })
    }

    /// Whether `body`'s tag was made with `attach_key`.
    pub fn verify(body: &[u8], suite: Choice, attach_key: &[u8; 32], seq: u32) -> bool {
        if body.len() < 16 {
            return false;
        }
        let (signed, tag) = body.split_at(body.len() - 16);
        let want = attach_tag(suite, attach_key, "request", seq, signed);
        bool::from(subtle::ConstantTimeEq::ct_eq(&want[..], tag))
    }

    /// The whole CREATE payload carrying this body toward `destination`.
    pub fn route(body: Vec<u8>, destination: PeerId, hints: &[PeerId]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(body.len() + 64 + 64 * hints.len());
        buf.extend_from_slice(destination.as_bytes());
        crate::codec::write_peers(&mut buf, hints);
        crate::codec::write_len(&mut buf, body.len());
        buf.extend_from_slice(&body);
        Ext::new().encode(&mut buf);
        buf
    }
}

/// The end's answer to a reattach, the payload of CREATED (or EXTENDED):
/// `ack_tag(16) || ext`.
pub fn reattach_reply(suite: Choice, attach_key: &[u8; 32], req: &ReattachRequest, ext: &Ext) -> Vec<u8> {
    let mut out = attach_tag(suite, attach_key, "ack", req.seq, &req.attach_id).to_vec();
    ext.encode(&mut out);
    out
}

/// Check a reattach reply; returns its extensions.
pub fn verify_reattach_reply(
    suite: Choice,
    attach_key: &[u8; 32],
    attach_id: &[u8; 16],
    seq: u32,
    reply: &[u8],
) -> Result<Ext> {
    if reply.len() < 16 {
        return Err(Error::Wire("reattach reply too short".into()));
    }
    let want = attach_tag(suite, attach_key, "ack", seq, attach_id);
    if !bool::from(subtle::ConstantTimeEq::ct_eq(&want[..], &reply[..16])) {
        return Err(Error::Crypto("reattach reply not from the layer's end".into()));
    }
    let mut r = crate::codec::Reader::new(&reply[16..]);
    let ext = r.read_ext(&[])?;
    r.finish()?;
    Ok(ext)
}

// ---------------------------------------------------------------------------
// STREAM_BEGIN / STREAM_END payload helpers
// ---------------------------------------------------------------------------

/// Build a STREAM_BEGIN relay cell payload. Format:
/// `service_id(64) || mode(1) || port_len(u16) || port || auth_len(u32) ||
/// client_auth || ext`.
pub fn build_stream_begin_payload(
    service_id: &tarnet_api::types::ServiceId,
    mode: tarnet_api::service::PortMode,
    port: &str,
    client_auth: &[u8],
) -> Vec<u8> {
    let port_bytes = port.as_bytes();
    let port_len = u16::try_from(port_bytes.len()).expect("port name too long");
    let auth_len = u32::try_from(client_auth.len()).expect("client auth too long");
    let mut payload = Vec::with_capacity(38 + port_bytes.len() + client_auth.len());
    payload.extend_from_slice(service_id.as_bytes());
    payload.push(mode as u8);
    payload.extend_from_slice(&port_len.to_be_bytes());
    payload.extend_from_slice(port_bytes);
    payload.extend_from_slice(&auth_len.to_be_bytes());
    payload.extend_from_slice(client_auth);
    Ext::new().encode(&mut payload);
    payload
}

/// Parse a STREAM_BEGIN relay cell payload.
/// Returns (service_id, mode, port, client_auth).
pub fn parse_stream_begin_payload(
    data: &[u8],
) -> Result<(
    tarnet_api::types::ServiceId,
    tarnet_api::service::PortMode,
    String,
    Vec<u8>,
)> {
    let mut r = crate::codec::Reader::new(data);
    let sid = r.read_array::<64>()?;
    let mode = port_mode_from_u8(r.read_u8()?)?;
    let port_len = r.read_u16()? as usize;
    let port = String::from_utf8(r.read_bytes(port_len)?)
        .map_err(|_| Error::Wire("STREAM_BEGIN port is not valid UTF-8".into()))?;
    let auth_len = r.read_len()?;
    let client_auth = r.read_bytes(auth_len)?;
    // STREAM_BEGIN terminates here. Ignore optional unknown fields and
    // refuse critical ones before opening the service connection.
    r.read_ext(&[])?;
    r.finish()?;
    Ok((tarnet_api::types::ServiceId(sid), mode, port, client_auth))
}

fn port_mode_from_u8(byte: u8) -> Result<tarnet_api::service::PortMode> {
    match byte {
        0 => Ok(tarnet_api::service::PortMode::ReliableOrdered),
        1 => Ok(tarnet_api::service::PortMode::ReliableUnordered),
        2 => Ok(tarnet_api::service::PortMode::UnreliableUnordered),
        other => Err(Error::Wire(format!("unknown port mode {}", other))),
    }
}

// ---------------------------------------------------------------------------
// Client authentication (`docs/spec/identity.md`, "Client authentication")
// ---------------------------------------------------------------------------

fn client_auth_signed(
    binding: &[u8; 32],
    target: &tarnet_api::types::ServiceId,
    mode: tarnet_api::service::PortMode,
    port: &str,
    ext: &Ext,
) -> Vec<u8> {
    let mut msg = b"tarnet client auth v5".to_vec();
    msg.extend_from_slice(binding);
    msg.extend_from_slice(target.as_bytes());
    msg.push(mode as u8);
    msg.extend_from_slice(tarnet_api::types::PortId::named(port).as_bytes());
    ext.encode(&mut msg);
    msg
}

/// The client's proof of its SID for one connection:
/// `bundle_len(u32) || bundle || ext || sig_len(u32) || sig`, the signature
/// over the circuit binding, the target SID, the mode, the port and `ext`
/// (signed fields for authorization added later; none defined yet). `binding` is the
/// destination's CREATED transcript hash (direct circuits) or the rendezvous
/// transcript hash (hidden services). The circuit's accepted hash binds
/// the proof to that circuit.
pub fn build_client_auth(
    source: &crate::identity::Keypair,
    binding: &[u8; 32],
    target: &tarnet_api::types::ServiceId,
    mode: tarnet_api::service::PortMode,
    port: &str,
) -> Vec<u8> {
    let bundle = source.identity.signing.signing_pubkey_bytes();
    let ext = Ext::new();
    let sig = source.sign(&client_auth_signed(binding, target, mode, port, &ext));
    let mut out = Vec::with_capacity(5 + bundle.len() + sig.len());
    crate::codec::write_len(&mut out, bundle.len());
    out.extend_from_slice(&bundle);
    ext.encode(&mut out);
    crate::codec::write_len(&mut out, sig.len());
    out.extend_from_slice(&sig);
    out
}

/// Check a client's proof; returns the client's verified SID. A missing,
/// malformed or wrong proof is an error: there is no anonymous connection.
pub fn verify_client_auth(
    certs: &crate::identity::CertStore,
    data: &[u8],
    binding: &[u8; 32],
    target: &tarnet_api::types::ServiceId,
    mode: tarnet_api::service::PortMode,
    port: &str,
) -> Result<tarnet_api::types::ServiceId> {
    let mut r = crate::codec::Reader::new(data);
    let len = r.read_len()?;
    let bundle = r.read_bytes(len)?;
    let ext = r.read_ext(&[])?;
    let len = r.read_len()?;
    let sig = r.read_bytes(len)?;
    r.finish()?;
    let client = tarnet_api::types::ServiceId::from_signing_pubkey(&bundle);
    crate::identity::require_signed(
        certs,
        crate::identity::SignedBy::Service(&client),
        None,
        &bundle,
        &client_auth_signed(binding, target, mode, port, &ext),
        &sig,
        "client authentication failed",
    )?;
    Ok(client)
}

// ---------------------------------------------------------------------------
// Rendezvous payload helpers
// ---------------------------------------------------------------------------

/// What a client tells a hidden service in INTRODUCE, sealed to the
/// service's KEM key so the intro point can't read it.
///
/// Plaintext: `rendezvous(64) || cookie(32) || mode(u8) || port_len(u16) ||
/// port || hint_count(u8) || hints || kem_algo(u8) || pk_len(u32) ||
/// client_eph_pk`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Introduction {
    pub rendezvous: PeerId,
    /// Hints toward the rendezvous point.
    pub rendezvous_hints: Vec<PeerId>,
    pub cookie: [u8; 32],
    pub mode: tarnet_api::service::PortMode,
    pub port: String,
    /// The client's ephemeral KEM key: the service answers it, which gives
    /// the end-to-end key forward secrecy.
    pub client_kem_algo: u8,
    pub client_eph_pk: Vec<u8>,
    pub ext: Ext,
}

impl Introduction {
    fn to_plaintext(&self) -> Vec<u8> {
        let port = self.port.as_bytes();
        let mut out = Vec::new();
        out.extend_from_slice(self.rendezvous.as_bytes());
        out.extend_from_slice(&self.cookie);
        out.push(self.mode as u8);
        out.extend_from_slice(&(u16::try_from(port.len()).expect("port name too long")).to_be_bytes());
        out.extend_from_slice(port);
        crate::codec::write_peers(&mut out, &self.rendezvous_hints);
        out.push(self.client_kem_algo);
        crate::codec::write_len(&mut out, self.client_eph_pk.len());
        out.extend_from_slice(&self.client_eph_pk);
        self.ext.encode(&mut out);
        out
    }

    fn from_plaintext(p: &[u8]) -> Result<Self> {
        let mut r = crate::codec::Reader::new(p);
        let rendezvous = PeerId(r.read_array::<64>()?);
        let cookie: [u8; 32] = r.read_array::<32>()?;
        let mode = match r.read_u8()? {
            0 => tarnet_api::service::PortMode::ReliableOrdered,
            1 => tarnet_api::service::PortMode::ReliableUnordered,
            2 => tarnet_api::service::PortMode::UnreliableUnordered,
            other => return Err(Error::Wire(format!("unknown port mode {}", other))),
        };
        let port_len = r.read_u16()? as usize;
        let port = String::from_utf8(r.read_bytes(port_len)?)
            .map_err(|_| Error::Wire("INTRODUCE port is not valid UTF-8".into()))?;
        let rendezvous_hints = r.read_peers(crate::wire::READ_PEERS_MAX, "INTRODUCE hints")?;
        let client_kem_algo = r.read_u8()?;
        let pk_len = r.read_len()?;
        let client_eph_pk = r.read_bytes(pk_len)?;
        let ext = r.read_ext(&[])?;
        r.finish()?;
        Ok(Self {
            rendezvous,
            rendezvous_hints,
            cookie,
            mode,
            port,
            client_kem_algo,
            client_eph_pk,
            ext,
        })
    }
}

/// INTRODUCE's associated data: the service it is meant for, the pair the
/// client picked and the KEM ciphertext it is sealed under, so a sealed
/// introduction can't be moved to another service or ciphertext, and an
/// intro point that rewrites the pick breaks the seal.
fn introduce_aad(service_id: &tarnet_api::types::ServiceId, suite: Choice, kem: u8, kem_ciphertext: &[u8]) -> Vec<u8> {
    let mut aad = b"tarnet introduce v3".to_vec();
    aad.extend_from_slice(service_id.as_bytes());
    aad.extend_from_slice(&suite.to_bytes());
    aad.push(kem);
    aad.extend_from_slice(kem_ciphertext);
    aad
}

/// Seal an [`Introduction`] to the service under the client's pick.
/// Wire: `kem(u8) || ct_len(u32) || kem_ciphertext || aead(plaintext)`.
/// `kem` names which of the service's static keys it is sealed to, so a
/// service can publish intro records under several KEMs. The key comes from
/// this one KEM exchange and is used once, so the nonce is zero.
pub fn build_introduce_payload(
    intro: &Introduction,
    kem: u8,
    kem_ciphertext: &[u8],
    shared_secret: &[u8; 32],
    service_id: &tarnet_api::types::ServiceId,
    suite: Choice,
) -> Vec<u8> {
    let enc_key = suite.hash.kdf("tarnet introduce v3 enc", &[shared_secret]);
    let plain = Zeroizing::new(intro.to_plaintext());
    let ciphertext = suite.cipher.seal(&enc_key, &ZERO_NONCE, &introduce_aad(service_id, suite, kem, kem_ciphertext), &plain);
    let mut payload = Vec::with_capacity(3 + kem_ciphertext.len() + ciphertext.len());
    payload.push(kem);
    crate::codec::write_len(&mut payload, kem_ciphertext.len());
    payload.extend_from_slice(kem_ciphertext);
    payload.extend_from_slice(&ciphertext);
    payload
}

/// Open a sealed INTRODUCE with the service's static key under the KEM it
/// names (refused unless the service's policy accepts that KEM), under the
/// pair the cell names (already checked against the service's policy).
/// Returns the introduction and the KEM secret it was sealed with.
pub fn parse_introduce_payload(
    data: &[u8],
    service: &crate::identity::IdentityKeypair,
    service_id: &tarnet_api::types::ServiceId,
    suite: Choice,
) -> Result<(Introduction, [u8; 32])> {
    let (&kem, data) = data
        .split_first()
        .ok_or_else(|| Error::Wire("INTRODUCE payload too short".into()))?;
    let kem_algo = crate::suite::policy()
        .accept_kem(kem)
        .ok_or_else(|| Error::Crypto(format!("INTRODUCE sealed under KEM {kem:#04x}, which we refuse")))?;
    let ct_len = data
        .get(..4)
        .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize)
        .ok_or_else(|| Error::Wire("INTRODUCE payload too short".into()))?;
    if ct_len > crate::wire::MAX_PAYLOAD || data.len() < 4 + ct_len + 16 {
        return Err(Error::Wire("INTRODUCE payload truncated".into()));
    }
    let kem_ct = &data[4..4 + ct_len];
    let sealed = &data[4 + ct_len..];
    let shared = service
        .static_kem(kem_algo)
        .decapsulate(kem_ct, suite.hash)
        .map_err(|e| Error::Crypto(format!("INTRODUCE KEM decapsulate failed: {}", e)))?;
    let shared = Zeroizing::new(shared);
    let enc_key = suite.hash.kdf("tarnet introduce v3 enc", &[&*shared]);
    let plaintext = Zeroizing::new(
        suite
            .cipher
            .open(&enc_key, &ZERO_NONCE, &introduce_aad(service_id, suite, kem, kem_ct), sealed)
            .ok_or_else(|| Error::Crypto("INTRODUCE AEAD decryption failed".into()))?,
    );
    Ok((Introduction::from_plaintext(&plaintext)?, *shared))
}

/// The INTRODUCE relay-cell payload: `service_id(64) || ext || hash(u16) ||
/// cipher(u16) || sealed`. The intro point reads the service id to pick the
/// service's circuit; `ext` is an extension block for the intro point (none
/// defined yet). The intro point consumes it: unknown entries are ignored,
/// unknown critical ones refused, so proof-of-work can be added (and later
/// required) without a break. It is not forwarded to the service. `hash` and `cipher` are the
/// client's pick from the service's intro record, bound by the seal's AAD.
pub fn build_introduce_cell(
    service_id: &tarnet_api::types::ServiceId,
    ext: &Ext,
    suite: Choice,
    sealed: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(37 + ext.encoded_len() + sealed.len());
    out.extend_from_slice(service_id.as_bytes());
    ext.encode(&mut out);
    out.extend_from_slice(&suite.to_bytes());
    out.extend_from_slice(sealed);
    out
}

/// A parsed INTRODUCE cell. `hash` and `cipher` are raw ids: the service
/// checks them against its own policy.
pub struct IntroduceCell<'a> {
    pub service_id: tarnet_api::types::ServiceId,
    pub ext: Ext,
    pub hash: u16,
    pub cipher: u16,
    pub sealed: &'a [u8],
}

/// Parse an INTRODUCE relay-cell payload.
pub fn parse_introduce_cell(data: &[u8]) -> Result<IntroduceCell<'_>> {
    let mut r = crate::codec::Reader::new(data);
    let sid = r.read_array::<64>()?;
    let ext = r.read_ext(&[])?;
    let hash = r.read_u16()?;
    let cipher = r.read_u16()?;
    let sealed = &data[data.len() - r.remaining()..];
    Ok(IntroduceCell {
        service_id: tarnet_api::types::ServiceId(sid),
        ext,
        hash,
        cipher,
        sealed,
    })
}

/// End-to-end keys of a rendezvous, in the client's orientation, and the
/// tag the service sends to prove it derived them. Mixes the INTRODUCE
/// secret (authenticates the service) with the service's answer to the
/// client's ephemeral key (forward secrecy).
pub fn rendezvous_keys(
    suite: Choice,
    static_secret: &[u8; 32],
    eph_secret: &[u8; 32],
    sealed: &[u8],
    kem_ct: &[u8],
    join_ext: &Ext,
) -> (HopKey, [u8; 16], [u8; 32]) {
    // The transcript binds client proofs to the selected pair and the
    // service's JOIN extensions.
    let join_ext = join_ext.to_bytes();
    let mut raw = Vec::with_capacity(16 + sealed.len() + kem_ct.len() + join_ext.len());
    raw.extend_from_slice(&suite.to_bytes());
    for field in [sealed, kem_ct, &join_ext[..]] {
        raw.extend_from_slice(&(field.len() as u32).to_be_bytes());
        raw.extend_from_slice(field);
    }
    let transcript = suite.hash.hash("tarnet rendezvous transcript v2", &[&raw]);
    let secret = suite.hash.kdf("tarnet rendezvous secret v2", &[static_secret, eph_secret, &transcript]);
    let confirm_key = suite.hash.kdf("tarnet rendezvous confirm key v2", &[&*secret]);
    (
        HopKey::derive(suite, &secret, &transcript),
        suite.hash.mac16(&confirm_key, "tarnet rendezvous confirm v2", &[&transcript]),
        transcript,
    )
}

// ---------------------------------------------------------------------------
// End-to-end layer rekey
// ---------------------------------------------------------------------------

/// Payload of `LayerRekey` and `LayerRekeyed`: `generation(u32) ||
/// kem_algo(u8) || kem_len(u32) || kem || ext`, the initiator's ephemeral
/// KEM key or the responder's ciphertext under KEM `kem_algo`. Sent sealed
/// in the innermost layer, which authenticates both ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerRekeyMsg {
    pub generation: u32,
    pub kem_algo: u8,
    pub kem: Vec<u8>,
    pub ext: Ext,
}

impl LayerRekeyMsg {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = self.generation.to_be_bytes().to_vec();
        buf.push(self.kem_algo);
        crate::codec::write_len(&mut buf, self.kem.len());
        buf.extend_from_slice(&self.kem);
        self.ext.encode(&mut buf);
        buf
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        let mut r = crate::codec::Reader::new(data);
        let generation = r.read_u32()?;
        let kem_algo = r.read_u8()?;
        let len = r.read_len()?;
        let kem = r.read_bytes(len)?;
        let ext = r.read_ext(&[])?;
        r.finish()?;
        Ok(Self { generation, kem_algo, kem, ext })
    }
}

/// New innermost-layer keys (initiator's orientation) and the hash later
/// rekeys chain from. Chaining binds every generation to the circuit's
/// original handshake.
pub fn layer_rekey_keys(
    suite: Choice,
    secret: &[u8; 32],
    chain: &[u8; 32],
    generation: u32,
    kem_algo: u8,
    pk: &[u8],
    ct: &[u8],
    request_ext: &Ext,
    answer_ext: &Ext,
) -> (HopKey, [u8; 32]) {
    // Both sides' extensions are in the transcript, so anything a later
    // release negotiates in them is bound into the new keys.
    let (req_ext, ans_ext) = (request_ext.to_bytes(), answer_ext.to_bytes());
    let mut raw = Vec::with_capacity(57 + pk.len() + ct.len() + req_ext.len() + ans_ext.len());
    raw.extend_from_slice(chain);
    raw.extend_from_slice(&generation.to_be_bytes());
    raw.push(kem_algo);
    for field in [pk, ct, &req_ext[..], &ans_ext[..]] {
        raw.extend_from_slice(&(field.len() as u32).to_be_bytes());
        raw.extend_from_slice(field);
    }
    let transcript = suite.hash.hash("tarnet layer rekey transcript v4", &[&raw]);
    // The next generation chains from a secret, not from this public
    // transcript: whoever later steals one generation's keys can't run a
    // rekey that the two ends would accept as the next one.
    let next = suite.hash.kdf("tarnet layer rekey chain v4", &[secret, &transcript]);
    (HopKey::derive(suite, secret, &transcript), *next)
}

/// A responder's answer to one generation, resent when REKEY is.
#[derive(Debug, Clone)]
struct RekeyReply {
    generation: u32,
    request: [u8; 32],
    ct: Vec<u8>,
}

/// One end's state for end-to-end rekeys of a circuit's innermost layer
/// (`docs/spec/identity.md`, "Key lifetime"). The initiator retries one
/// generation with one KEM key until it gets an answer, so the two ends'
/// chains never diverge.
#[derive(Default)]
pub struct LayerRekeyState {
    /// The other end initiates; we answer.
    pub responder: bool,
    /// Last generation installed (initiator) or answered (responder).
    pub generation: u32,
    /// Hash of the last rekey; `None` until the first one.
    pub chain: Option<[u8; 32]>,
    /// When the current keys were installed; `None` means at circuit setup.
    pub installed_at: Option<Instant>,
    /// Initiator: the offer for `generation + 1`, kept across retries.
    pub offer: Option<std::sync::Arc<crate::key_exchange::KexOffer>>,
    /// Initiator: a rekey task is running.
    pub busy: bool,
    /// Initiator: the KEM the innermost layer's peer accepted at setup.
    /// Rekeys use it, not our current preference, which that peer may
    /// refuse. `None` falls back to our preferred KEM.
    pub kem: Option<tarnet_api::types::KemAlgo>,
    /// Initiator: the extensions sent with the pending request; bound into
    /// the new keys.
    request_ext: Ext,
    reply: Option<RekeyReply>,
}

impl std::fmt::Debug for LayerRekeyState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LayerRekeyState")
            .field("responder", &self.responder)
            .field("generation", &self.generation)
            .field("busy", &self.busy)
            .finish_non_exhaustive()
    }
}

impl LayerRekeyState {
    pub fn responder(chain: [u8; 32]) -> Self {
        Self {
            responder: true,
            chain: Some(chain),
            ..Default::default()
        }
    }

    pub fn initiator(chain: [u8; 32], kem: tarnet_api::types::KemAlgo) -> Self {
        Self {
            chain: Some(chain),
            kem: Some(kem),
            ..Default::default()
        }
    }

    /// Whether the keys are older than `max_age`, measuring from `setup`
    /// before the first rekey.
    pub fn due(&self, setup: Instant, max_age: Duration) -> bool {
        !self.responder && !self.busy && self.installed_at.unwrap_or(setup).elapsed() >= max_age
    }

    /// Responder: answer a REKEY. Returns the reply payload and, the first
    /// time a generation is seen, the new keys in the initiator's
    /// orientation, to stage. `chain` is the hash to chain from when no
    /// rekey happened yet.
    /// `suite` is the layer's pair; the new keys keep it.
    pub fn respond(&mut self, suite: Choice, chain: [u8; 32], msg: &LayerRekeyMsg) -> Result<(Vec<u8>, Option<HopKey>)> {
        let request = tarnet_api::bundle::h(
            "tarnet local layer rekey request",
            &[&[msg.kem_algo], &msg.kem, &msg.ext.to_bytes()],
        );
        if let Some(reply) = &self.reply {
            if reply.generation == msg.generation {
                if reply.request != request {
                    return Err(Error::Protocol("conflicting layer rekey".into()));
                }
                let answer = LayerRekeyMsg {
                    generation: msg.generation,
                    kem_algo: msg.kem_algo,
                    kem: reply.ct.clone(),
                    ext: Ext::new(),
                };
                return Ok((answer.to_bytes(), None));
            }
        }
        if Some(msg.generation) != self.generation.checked_add(1) {
            return Err(Error::Protocol(format!(
                "layer rekey generation {} after {}",
                msg.generation, self.generation
            )));
        }
        let algo = tarnet_api::types::KemAlgo::from_u8(msg.kem_algo).map_err(|e| Error::Protocol(e.into()))?;
        let (secret, ct) = crate::key_exchange::kex_accept(algo, &msg.kem, suite.hash)?;
        let secret = Zeroizing::new(secret);
        let chain = self.chain.unwrap_or(chain);
        let (keys, next) =
            layer_rekey_keys(suite, &secret, &chain, msg.generation, msg.kem_algo, &msg.kem, &ct, &msg.ext, &Ext::new());
        self.generation = msg.generation;
        self.chain = Some(next);
        self.installed_at = Some(Instant::now());
        self.reply = Some(RekeyReply {
            generation: msg.generation,
            request,
            ct: ct.clone(),
        });
        let answer = LayerRekeyMsg {
            generation: msg.generation,
            kem_algo: msg.kem_algo,
            kem: ct,
            ext: Ext::new(),
        };
        Ok((answer.to_bytes(), Some(keys)))
    }

    /// Initiator: the REKEY payload for the next generation, reusing the
    /// pending offer.
    pub fn request(&mut self) -> LayerRekeyMsg {
        let offer = self
            .offer
            .get_or_insert_with(|| {
                let kem = self.kem.unwrap_or_else(|| crate::suite::policy().preferred_kem());
                std::sync::Arc::new(crate::key_exchange::KexOffer::new(kem))
            })
            .clone();
        self.request_ext = Ext::new();
        LayerRekeyMsg {
            generation: self.generation + 1,
            kem_algo: offer.algo_byte(),
            kem: offer.pubkey_bytes(),
            ext: self.request_ext.clone(),
        }
    }

    /// Initiator: finish the pending generation with the responder's answer.
    /// Returns the new keys to install with [`OnionLayers::rekey_last`].
    pub fn complete(&mut self, suite: Choice, chain: [u8; 32], answer: &LayerRekeyMsg) -> Result<HopKey> {
        let offer = self
            .offer
            .as_ref()
            .ok_or_else(|| Error::Protocol("unexpected layer rekey answer".into()))?;
        if answer.generation != self.generation + 1 {
            return Err(Error::Protocol("stale layer rekey answer".into()));
        }
        if answer.kem_algo != offer.algo_byte() {
            return Err(Error::Protocol("layer rekey answer under another KEM".into()));
        }
        let secret = Zeroizing::new(offer.complete(&answer.kem, suite.hash)?);
        let pk = offer.pubkey_bytes();
        let chain = self.chain.unwrap_or(chain);
        let (keys, next) = layer_rekey_keys(
            suite,
            &secret,
            &chain,
            answer.generation,
            answer.kem_algo,
            &pk,
            &answer.kem,
            &self.request_ext,
            &answer.ext,
        );
        self.generation = answer.generation;
        self.chain = Some(next);
        self.installed_at = Some(Instant::now());
        self.offer = None;
        Ok(keys)
    }
}

/// The service's answer carried by JOIN and JOINED:
/// `kem_ct_len(u32) || kem_ct || confirm(16)`.
/// The service's JOIN answer to the client: `ct_len(u32) || kem_ct || ext ||
/// confirm(16)`. `ext` lets the service tell the client things in its one
/// reply (an end-to-end layer version, say); it is in the rendezvous
/// transcript, so the confirm tag covers it.
pub fn build_join(kem_ct: &[u8], ext: &Ext, confirm: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + kem_ct.len() + 16);
    crate::codec::write_len(&mut out, kem_ct.len());
    out.extend_from_slice(kem_ct);
    ext.encode(&mut out);
    out.extend_from_slice(confirm);
    out
}

pub fn parse_join(data: &[u8]) -> Result<(Vec<u8>, Ext, [u8; 16])> {
    let mut r = crate::codec::Reader::new(data);
    let len = r.read_len()?;
    let kem_ct = r.read_bytes(len)?;
    let ext = r.read_ext(&[])?;
    let confirm = r.read_array::<16>()?;
    r.finish()?;
    Ok((kem_ct, ext, confirm))
}

/// Build a rendezvous cookie payload (used by both ESTABLISH and JOIN).
/// Format: cookie(32)
pub fn build_rendezvous_cookie_payload(cookie: &[u8; 32]) -> Vec<u8> {
    cookie.to_vec()
}

/// Parse a rendezvous cookie payload (used by both ESTABLISH and JOIN).
pub fn parse_rendezvous_cookie_payload(data: &[u8], label: &str) -> Result<[u8; 32]> {
    if data.len() < 32 {
        return Err(Error::Wire(format!("{} payload too short", label)));
    }
    let mut cookie = [0u8; 32];
    cookie.copy_from_slice(&data[..32]);
    Ok(cookie)
}

/// RENDEZVOUS_ESTABLISH payload: `cookie(32) || ext`. `ext` carries
/// requests to the rendezvous point (none defined yet; unknown ones are
/// ignored), so features such as proof-of-work can be added without a break.
pub fn build_rendezvous_establish_payload(cookie: &[u8; 32]) -> Vec<u8> {
    let mut out = build_rendezvous_cookie_payload(cookie);
    Ext::new().encode(&mut out);
    out
}

/// Parse a RENDEZVOUS_ESTABLISH payload.
pub fn parse_rendezvous_establish_payload(data: &[u8]) -> Result<[u8; 32]> {
    let mut r = crate::codec::Reader::new(data);
    let cookie = r.read_array::<32>()?;
    r.read_ext(&[])?;
    r.finish()?;
    Ok(cookie)
}

/// RENDEZVOUS_JOIN payload: `cookie(32) || join_len(u32) || join || ext`.
pub fn build_rendezvous_join_payload(cookie: &[u8; 32], join: &[u8]) -> Vec<u8> {
    let mut out = cookie.to_vec();
    crate::codec::write_len(&mut out, join.len());
    out.extend_from_slice(join);
    Ext::new().encode(&mut out);
    out
}

/// Parse a RENDEZVOUS_JOIN payload: `(cookie, join)`.
pub fn parse_rendezvous_join_payload(data: &[u8]) -> Result<([u8; 32], &[u8])> {
    let cookie = parse_rendezvous_cookie_payload(data, "RENDEZVOUS_JOIN")?;
    let short = || Error::Wire("RENDEZVOUS_JOIN payload too short".into());
    let len = data
        .get(32..36)
        .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize)
        .filter(|n| *n <= crate::wire::MAX_PAYLOAD)
        .ok_or_else(short)?;
    let join = data.get(36..36 + len).ok_or_else(short)?;
    let (_, rest) = Ext::decode(&data[36 + len..], &[]).map_err(|e| Error::Wire(e.to_string()))?;
    if !rest.is_empty() {
        return Err(Error::Wire("trailing bytes after RENDEZVOUS_JOIN".into()));
    }
    Ok((cookie, join))
}

/// What a service signs to register at an intro point: bound to the intro
/// point and to the circuit's handshake with it, so the signature can't be
/// replayed elsewhere, and covering the registration's extensions.
pub fn intro_register_message(intro_point: &PeerId, transcript: &[u8; 32], ext: &Ext) -> Vec<u8> {
    let mut msg = b"tarnet intro register v2".to_vec();
    msg.extend_from_slice(intro_point.as_bytes());
    msg.extend_from_slice(transcript);
    ext.encode(&mut msg);
    msg
}

/// INTRO_REGISTER payload:
/// `service_id(64) || pk_len(u32) || signing_pk || sig_len(u32) || sig || ext`.
pub fn build_intro_register_payload(
    service_id: &tarnet_api::types::ServiceId,
    signing_pk: &[u8],
    sig: &[u8],
    ext: &Ext,
) -> Vec<u8> {
    let mut out = service_id.as_bytes().to_vec();
    for field in [signing_pk, sig] {
        crate::codec::write_len(&mut out, field.len());
        out.extend_from_slice(field);
    }
    ext.encode(&mut out);
    out
}

/// Parse and check an INTRO_REGISTER at the intro point: the key must be the
/// service's and the signature must cover our id and our handshake with the
/// registering circuit.
pub fn verify_intro_register(
    certs: &crate::identity::CertStore,
    data: &[u8],
    intro_point: &PeerId,
    transcript: &[u8; 32],
) -> Result<tarnet_api::types::ServiceId> {
    let short = || Error::Wire("INTRO_REGISTER payload too short".into());
    let sid: [u8; 64] = data.get(..64).ok_or_else(short)?.try_into().unwrap();
    let mut at = 64;
    let mut field = || -> Result<&[u8]> {
        let len = data
            .get(at..at + 4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize)
            .filter(|n| *n <= crate::wire::MAX_PAYLOAD)
            .ok_or_else(short)?;
        let bytes = data.get(at + 4..at + 4 + len).ok_or_else(short)?;
        at += 4 + len;
        Ok(bytes)
    };
    let pk = field()?;
    let sig = field()?;
    let (ext, rest) = Ext::decode(&data[at..], &[]).map_err(|e| Error::Wire(e.to_string()))?;
    if !rest.is_empty() {
        return Err(Error::Wire("trailing bytes after INTRO_REGISTER".into()));
    }
    let service_id = tarnet_api::types::ServiceId(sid);
    crate::identity::require_signed(
        certs,
        crate::identity::SignedBy::Service(&service_id),
        None,
        pk,
        &intro_register_message(intro_point, transcript, &ext),
        sig,
        "INTRO_REGISTER not signed by the service",
    )?;
    Ok(service_id)
}

#[cfg(test)]
mod reattach_tests {
    use super::*;

    fn key(id: u32, peer: u8) -> CircuitKey {
        CircuitKey { circuit_id: id, from_peer: PeerId([peer; 64]) }
    }

    #[test]
    fn reattach_tags_bind_key_and_attempt() {
        let suite = SuitePolicy::default().preferred();
        let (k, other) = ([1u8; 32], [2u8; 32]);
        let req = ReattachRequest { attach_id: attach_id(suite, &[3; 32], 0), seq: 5, flags: 0, ext: Ext::new() };
        let body = req.to_body(suite, &k);
        let parsed = ReattachRequest::parse(&body).unwrap();
        assert_eq!((parsed.attach_id, parsed.seq), (req.attach_id, 5));
        assert!(ReattachRequest::verify(&body, suite, &k, 5));
        assert!(!ReattachRequest::verify(&body, suite, &other, 5), "wrong key accepted");
        assert!(!ReattachRequest::verify(&body, suite, &k, 6), "wrong attempt accepted");
        let reply = reattach_reply(suite, &k, &req, &Ext::new());
        assert!(verify_reattach_reply(suite, &k, &req.attach_id, 5, &reply).is_ok());
        assert!(verify_reattach_reply(suite, &other, &req.attach_id, 5, &reply).is_err());
        assert!(verify_reattach_reply(suite, &k, &req.attach_id, 4, &reply).is_err());
        // Names differ per epoch, so two repairs don't share one.
        assert_ne!(attach_id(suite, &[3; 32], 0), attach_id(suite, &[3; 32], 1));
    }

    #[test]
    fn reattach_names_and_counters_refuse_replays_and_survive_lost_acks() {
        let suite = SuitePolicy::default().preferred();
        let id_key = [9u8; 32];
        let kept = key(10, 1);
        let mut table = CircuitTable::new();
        table.register_layer(kept, suite, id_key, Duration::from_secs(300));
        let name = |e| attach_id(suite, &id_key, e);
        assert_eq!(table.find_attach(&name(0)), Some((kept, 0)));
        assert_eq!(table.find_attach(&name(1)), None);

        // First repair, under epoch 0.
        let leg1 = key(20, 2);
        assert!(table.accept_reattach(kept, 0, 1, leg1).is_some());
        assert_eq!(table.resolve(&leg1), kept);
        assert_eq!(table.live_leg(&kept), Some(leg1));
        // Replaying it, onto another leg, is refused.
        assert!(table.accept_reattach(kept, 0, 1, key(21, 3)).is_none());
        assert_eq!(table.live_leg(&kept), Some(leg1));

        // The initiator missed our ack: it tries again under the old name
        // with a new counter, and that still works.
        assert_eq!(table.find_attach(&name(0)), Some((kept, 0)));
        assert_eq!(table.find_attach(&name(1)), Some((kept, 1)));
        let leg2 = key(22, 4);
        assert!(table.accept_reattach(kept, 0, 2, leg2).is_some());
        assert_eq!(table.live_leg(&kept), Some(leg2));
        assert_ne!(table.resolve(&leg1), kept, "the old leg's alias should go");

        // Next repair under the current name moves the names on.
        assert!(table.accept_reattach(kept, 1, 3, key(23, 5)).is_some());
        assert_eq!(table.find_attach(&name(0)), None);
        assert_eq!(table.find_attach(&name(2)), Some((kept, 2)));
    }

    #[test]
    fn detached_layers_go_at_hold_end_or_over_caps() {
        let suite = SuitePolicy::default().preferred();
        let mut table = CircuitTable::new();
        let keys: Vec<_> = (0..3).map(|i| key(i, 7)).collect();
        for k in &keys {
            table.register_layer(*k, suite, [1; 32], Duration::from_secs(60));
            table.detach(*k);
            std::thread::sleep(Duration::from_millis(2));
        }
        let now = Instant::now();
        assert!(table.detached_to_free(now, Duration::ZERO, 10, 10).is_empty());
        // Over two per neighbour: the oldest goes.
        assert_eq!(table.detached_to_free(now, Duration::ZERO, 10, 2), vec![keys[0]]);
        // Past the hold, all go.
        let later = now + Duration::from_secs(61);
        let mut gone = table.detached_to_free(later, Duration::ZERO, 10, 10);
        gone.sort_by_key(|k| k.circuit_id);
        assert_eq!(gone, keys);
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn unknown_relay_length_flags_are_ignored() {
        let mut body = RelayPiece { command: RelayCellCommand::Data, stream_id: 0, more: false, data: vec![7; 10] }.to_cell();
        body[3] |= 0x7E; // bits 9-14 of the length field, as a later release might set
        let piece = RelayPiece::from_cell(&body).unwrap();
        assert_eq!(piece.data, vec![7; 10]);
        assert!(!piece.more);
    }

    #[test]
    fn introduce_names_the_static_key_it_is_sealed_to() {
        use crate::identity::{KemKeypair, Keypair};
        use crate::suite::KemAlgo;
        let service = Keypair::generate_light_identity();
        let sid = service.identity.service_id();
        let suite = SuitePolicy::default().preferred();
        let intro = Introduction {
            rendezvous: PeerId([7; 64]),
            rendezvous_hints: vec![PeerId([8; 64])],
            cookie: [9; 32],
            mode: tarnet_api::service::PortMode::ReliableOrdered,
            port: "80".into(),
            client_kem_algo: KemAlgo::MlKem1024P521 as u8,
            client_eph_pk: vec![1, 2, 3],
            ext: Ext::new(),
        };
        for algo in [KemAlgo::MlKem1024P521, KemAlgo::Hqc256P521] {
            let pk = service.identity.static_kem(algo).kem_pubkey_bytes();
            let (secret, ct) = KemKeypair::encapsulate_to(&pk, algo, suite.hash).unwrap();
            let sealed = build_introduce_payload(&intro, algo as u8, &ct, &secret, &sid, suite);
            let (opened, got) = parse_introduce_payload(&sealed, &service.identity, &sid, suite).unwrap();
            assert_eq!(got, secret);
            assert_eq!(opened.cookie, intro.cookie);
            // Relabelled as the other KEM, it doesn't open.
            let mut wrong = sealed.clone();
            wrong[0] = if algo == KemAlgo::MlKem1024P521 { KemAlgo::Hqc256P521 } else { KemAlgo::MlKem1024P521 } as u8;
            assert!(parse_introduce_payload(&wrong, &service.identity, &sid, suite).is_err());
            // A KEM we don't know is refused.
            wrong[0] = 0x7f;
            assert!(parse_introduce_payload(&wrong, &service.identity, &sid, suite).is_err());
        }
        // The HQC key is stable across loads.
        assert_eq!(
            service.identity.static_kem(KemAlgo::Hqc256P521).kem_pubkey_bytes(),
            service.identity.clone().static_kem(KemAlgo::Hqc256P521).kem_pubkey_bytes()
        );
    }

    /// Releases before 512-bit port ids signed the port's 32-byte SHAKE256
    /// hash. That proof is refused, under its own label or the new one, and
    /// so is one whose port id is right in only one half.
    #[test]
    fn client_auth_with_an_old_or_half_right_port_is_refused() {
        use crate::identity::{CertStore, Keypair};
        use tarnet_api::{service::PortMode::ReliableOrdered, types::PortId};
        let target = Keypair::generate_throwaway().identity.service_id();
        let client = Keypair::generate_throwaway();
        let old = tarnet_api::bundle::h("tarnet port v1", &[b"80"]).to_vec();
        let new = PortId::named("80").as_bytes().to_vec();
        let (mut sha3_only, mut blake_only) = (new.clone(), new.clone());
        sha3_only[32..].fill(0);
        blake_only[..32].fill(0);
        for (label, port, fine) in [
            (&b"tarnet client auth v4"[..], &old, false),
            (b"tarnet client auth v5", &old, false),
            (b"tarnet client auth v4", &new, false),
            (b"tarnet client auth v5", &sha3_only, false),
            (b"tarnet client auth v5", &blake_only, false),
            (b"tarnet client auth v5", &new, true),
        ] {
            let msg = [label, &[1; 32], &target.as_bytes()[..], &[ReliableOrdered as u8], port, &[0]].concat();
            let (bundle, sig) = (client.identity.signing.signing_pubkey_bytes(), client.sign(&msg));
            let mut proof = Vec::new();
            crate::codec::write_len(&mut proof, bundle.len());
            proof.extend_from_slice(&bundle);
            proof.push(0);
            crate::codec::write_len(&mut proof, sig.len());
            proof.extend_from_slice(&sig);
            let got = verify_client_auth(&CertStore::new(), &proof, &[1; 32], &target, ReliableOrdered, "80");
            assert_eq!(got.is_ok(), fine, "{}", String::from_utf8_lossy(label));
        }
    }

    #[test]
    fn client_auth_binds_circuit_target_mode_and_port() {
        use crate::identity::{CertStore, Keypair};
        use tarnet_api::service::PortMode::{ReliableOrdered, ReliableUnordered};
        let target = Keypair::generate_throwaway().identity.service_id();
        for client in [Keypair::generate_light_identity(), Keypair::generate_throwaway()] {
            let certs = CertStore::new();
            let proof = build_client_auth(&client, &[1; 32], &target, ReliableOrdered, "80");
            if let Some(c) = client.identity.signing.cert() {
                // A rooted client's certificate must be fetched first.
                assert!(matches!(
                    verify_client_auth(&certs, &proof, &[1; 32], &target, ReliableOrdered, "80"),
                    Err(Error::NeedCert(_))
                ));
                certs.insert(&c.bytes).unwrap();
            }
            assert_eq!(
                verify_client_auth(&certs, &proof, &[1; 32], &target, ReliableOrdered, "80").unwrap(),
                client.identity.service_id()
            );
            let other = Keypair::generate_throwaway().identity.service_id();
            assert!(verify_client_auth(&certs, &proof, &[2; 32], &target, ReliableOrdered, "80").is_err());
            assert!(verify_client_auth(&certs, &proof, &[1; 32], &other, ReliableOrdered, "80").is_err());
            assert!(verify_client_auth(&certs, &proof, &[1; 32], &target, ReliableUnordered, "80").is_err());
            assert!(verify_client_auth(&certs, &proof, &[1; 32], &target, ReliableOrdered, "81").is_err());
            assert!(verify_client_auth(&certs, &[], &[1; 32], &target, ReliableOrdered, "80").is_err());
            let mut trailing = proof.clone();
            trailing.push(0);
            assert!(verify_client_auth(&certs, &trailing, &[1; 32], &target, ReliableOrdered, "80").is_err());
        }
        // A machine is no client identity.
        let machine = Keypair::generate();
        let proof = build_client_auth(&machine, &[1; 32], &target, ReliableOrdered, "80");
        assert!(verify_client_auth(&CertStore::new(), &proof, &[1; 32], &target, ReliableOrdered, "80").is_err());
    }

    #[test]
    fn stream_begin_carries_the_proof() {
        use tarnet_api::service::PortMode::ReliableOrdered;
        let sid = crate::identity::Keypair::generate().identity.service_id();
        let payload = build_stream_begin_payload(&sid, ReliableOrdered, "ssh", b"proof");
        let (s, m, p, auth) = parse_stream_begin_payload(&payload).unwrap();
        assert_eq!((s, m, p.as_str(), auth.as_slice()), (sid, ReliableOrdered, "ssh", &b"proof"[..]));
        // Exact: trailing junk is refused.
        let mut junk = payload.clone();
        junk.push(0);
        assert!(parse_stream_begin_payload(&junk).is_err());
        // A later release's extension: ignored unless critical.
        let ext_at = payload.len() - 1;
        let with = |ty: u16| {
            let mut e = Ext::new();
            e.set(ty, vec![1, 2]);
            let mut p = payload[..ext_at].to_vec();
            e.encode(&mut p);
            p
        };
        assert!(parse_stream_begin_payload(&with(0x0007)).is_ok());
        assert!(parse_stream_begin_payload(&with(0x8007)).is_err());
    }

    #[test]
    fn intro_register_signs_its_extensions_and_join_is_exact() {
        let service = crate::identity::Keypair::generate_throwaway();
        let sid = service.identity.service_id();
        let intro = pid(4);
        let mut ext = Ext::new();
        ext.set(0x0003, b"later".to_vec());
        let sig = service.sign(&intro_register_message(&intro, &[6; 32], &ext));
        let pk = service.identity.signing.signing_pubkey_bytes();
        let payload = build_intro_register_payload(&sid, &pk, &sig, &ext);
        let certs = crate::identity::CertStore::new();
        assert_eq!(verify_intro_register(&certs, &payload, &intro, &[6; 32]).unwrap(), sid);
        // Stripping the extension breaks the signature.
        let stripped = build_intro_register_payload(&sid, &pk, &sig, &Ext::new());
        assert!(verify_intro_register(&certs, &stripped, &intro, &[6; 32]).is_err());

        let join = build_rendezvous_join_payload(&[1; 32], b"sealed join");
        assert_eq!(parse_rendezvous_join_payload(&join).unwrap(), ([1; 32], &b"sealed join"[..]));
        let mut junk = join.clone();
        junk.push(0);
        assert!(parse_rendezvous_join_payload(&junk).is_err());
    }

    use super::*;

    fn pid(b: u8) -> PeerId {
        PeerId([b; 64])
    }

    #[test]
    fn alloc_random_ids_respect_parity() {
        let table = CircuitTable::new();
        for _ in 0..100 {
            let odd_id = table.alloc_id(true, |_| false);
            assert_ne!(odd_id, 0);
            assert_eq!(odd_id % 2, 1, "initiator ID must be odd");

            let even_id = table.alloc_id(false, |_| false);
            assert_ne!(even_id, 0);
            assert_eq!(even_id % 2, 0, "responder ID must be even");
        }
    }

    #[test]
    fn insert_and_lookup_forward() {
        let mut table = CircuitTable::new();
        let key = CircuitKey {
            circuit_id: 42,
            from_peer: pid(1),
        };
        let action = CircuitAction::Forward {
            next_hop: pid(2),
            next_circuit_id: 73,
            crypto: None,
        };
        table.insert(key, action.clone());

        let result = table.lookup(&key).unwrap();
        match result {
            CircuitAction::Forward {
                next_hop,
                next_circuit_id,
                ..
            } => {
                assert_eq!(*next_hop, pid(2));
                assert_eq!(*next_circuit_id, 73);
            }
            _ => panic!("expected Forward"),
        }
    }

    #[test]
    fn insert_and_lookup_endpoint() {
        let mut table = CircuitTable::new();
        let key = CircuitKey {
            circuit_id: 99,
            from_peer: pid(3),
        };
        table.insert(
            key,
            CircuitAction::Endpoint {
                assembler: Default::default(),
                origin_hop: pid(3),
                crypto: None,
            },
        );

        assert!(matches!(
            table.lookup(&key),
            Some(CircuitAction::Endpoint { .. })
        ));
    }

    #[test]
    fn same_circuit_id_different_peers() {
        let mut table = CircuitTable::new();
        let key1 = CircuitKey {
            circuit_id: 10,
            from_peer: pid(1),
        };
        let key2 = CircuitKey {
            circuit_id: 10,
            from_peer: pid(2),
        };
        table.insert(
            key1,
            CircuitAction::Forward {
                next_hop: pid(3),
                next_circuit_id: 20,
                crypto: None,
            },
        );
        table.insert(
            key2,
            CircuitAction::Forward {
                next_hop: pid(4),
                next_circuit_id: 30,
                crypto: None,
            },
        );

        // Same circuit_id, different from_peer → different entries
        match table.lookup(&key1).unwrap() {
            CircuitAction::Forward { next_hop, .. } => assert_eq!(*next_hop, pid(3)),
            _ => panic!(),
        }
        match table.lookup(&key2).unwrap() {
            CircuitAction::Forward { next_hop, .. } => assert_eq!(*next_hop, pid(4)),
            _ => panic!(),
        }
    }

    #[test]
    fn remove_entry() {
        let mut table = CircuitTable::new();
        let key = CircuitKey {
            circuit_id: 5,
            from_peer: pid(1),
        };
        table.insert(
            key,
            CircuitAction::Endpoint {
                assembler: Default::default(),
                origin_hop: pid(1),
                crypto: None,
            },
        );
        assert!(table.lookup(&key).is_some());
        table.remove(&key);
        assert!(table.lookup(&key).is_none());
    }

    #[test]
    fn remove_peer_cleans_all_entries() {
        let mut table = CircuitTable::new();
        table.insert(
            CircuitKey {
                circuit_id: 1,
                from_peer: pid(2),
            },
            CircuitAction::Forward {
                next_hop: pid(3),
                next_circuit_id: 10,
                crypto: None,
            },
        );
        table.insert(
            CircuitKey {
                circuit_id: 2,
                from_peer: pid(1),
            },
            CircuitAction::Forward {
                next_hop: pid(2),
                next_circuit_id: 20,
                crypto: None,
            },
        );
        table.insert(
            CircuitKey {
                circuit_id: 3,
                from_peer: pid(1),
            },
            CircuitAction::Forward {
                next_hop: pid(3),
                next_circuit_id: 30,
                crypto: None,
            },
        );

        assert_eq!(table.len(), 3);
        table.remove_peer(&pid(2));
        assert_eq!(table.len(), 1);
    }

    // --- Onion routing tests ---

    #[test]
    fn relay_cell_roundtrip() {
        let cell = RelayCell {
            command: RelayCellCommand::Data,
            stream_id: 0,
            data: b"hello onion".to_vec(),
        };
        let serialized = cell.to_cell();
        assert_eq!(serialized.len(), CELL_BODY_SIZE);

        let parsed = RelayCell::from_cell(&serialized).unwrap();
        assert_eq!(parsed.command, RelayCellCommand::Data);
        assert_eq!(parsed.stream_id, 0);
        assert_eq!(parsed.data, b"hello onion");
    }

    #[test]
    fn create_route_ext_is_read_by_relays_and_bound() {
        let mut req = request(pid(7), vec![pid(1)]);
        req.route_ext.set(4, b"pow".to_vec());
        let bytes = req.to_bytes();
        let route = CreateRoute::from_bytes(&bytes).unwrap();
        assert_eq!(route.route_ext.get(4), Some(&b"pow"[..]));
        let back = CreateRequest::from_bytes(&bytes).unwrap();
        assert_eq!(back, req);
        let mut plain = req.clone();
        plain.route_ext = Ext::new();
        let reply = answer(&crate::identity::Keypair::generate(), &req);
        assert_ne!(req.raw_transcript(&reply), plain.raw_transcript(&reply));
        // Each relay acts on it: an unknown critical entry is refused there.
        let mut crit = req.clone();
        crit.route_ext.set(0x8004, vec![]);
        assert!(CreateRoute::from_bytes(&crit.to_bytes()).is_err());
    }

    #[test]
    fn join_answer_carries_a_bound_ext() {
        let mut ext = Ext::new();
        ext.set(5, vec![1]);
        let bytes = build_join(&[9; 40], &ext, &[3; 16]);
        let (ct, back, confirm) = parse_join(&bytes).unwrap();
        assert_eq!((ct, back.get(5), confirm), (vec![9; 40], Some(&[1u8][..]), [3; 16]));
        let mut long = bytes.clone();
        long.push(0);
        assert!(parse_join(&long).is_err());
        // The ext is in the transcript, so the confirm tag covers it.
        let suite = SuitePolicy::default().preferred();
        let (_, a, _) = rendezvous_keys(suite, &[1; 32], &[2; 32], b"s", b"c", &Ext::new());
        let (_, b, _) = rendezvous_keys(suite, &[1; 32], &[2; 32], b"s", b"c", &ext);
        assert_ne!(a, b);
    }

    fn request(dest: PeerId, hints: Vec<PeerId>) -> CreateRequest {
        CreateRequest::new(SuitePolicy::default().preferred(), 0x02, vec![0xBB; 1216], dest, hints)
    }

    #[test]
    fn create_request_roundtrip() {
        let mut req = request(pid(7), vec![pid(1), pid(2), pid(3)]);
        req.ext.set(9, b"later".to_vec());
        let bytes = req.to_bytes();
        assert_eq!(CreateRequest::from_bytes(&bytes).unwrap(), req);
        assert!(CreateRequest::from_bytes(&bytes[..bytes.len() - 1]).is_err());
        // The body starts after destination, hints and its length.
        let body_at = 64 + 1 + 64 * 3 + 4;
        let mut other_version = bytes.clone();
        other_version[body_at] = CELL_CRYPTO_VERSION + 1;
        assert!(CreateRequest::from_bytes(&other_version).is_err());
        // Relays still route a body they can't read.
        let route = CreateRoute::from_bytes(&other_version).unwrap();
        assert_eq!((route.destination, route.hints.len()), (pid(7), 3));
        // Flags: low bits refused until defined, high bits ignored.
        let mut flags = bytes.clone();
        flags[body_at + 5] = 0x01;
        assert!(CreateRequest::from_bytes(&flags).is_err());
        flags[body_at + 5] = 0x80;
        assert_eq!(CreateRequest::from_bytes(&flags).unwrap().flags, 0x80);
        // The pair is checked against policy, not by the decoder.
        let mut unknown = request(pid(7), vec![]);
        unknown.cipher = 0x7777;
        let parsed = CreateRequest::from_bytes(&unknown.to_bytes()).unwrap();
        assert_eq!(parsed.suite(&SuitePolicy::default()), None);
    }

    fn answer(kp: &crate::identity::Keypair, req: &CreateRequest) -> CreatedReply {
        let auth_algorithm = req.auth_algorithms[0];
        let signer = kp.identity.machine_signer(auth_algorithm).unwrap();
        let mut reply = CreatedReply {
            kem_ct: vec![0xDD; 1120],
            signing_pk: signer.signing_pubkey_bytes(),
            sig: Vec::new(),
            auth_algorithm,
            granted_hold: req.requested_hold,
            ext: Ext::new(),
        };
        reply.sig = signer.sign(&created_signed_message(&req.raw_transcript(&reply)));
        reply
    }

    #[test]
    fn created_reply_proves_the_destination() {
        let dest = crate::identity::Keypair::generate();
        let req = request(dest.peer_id(), vec![]);
        let reply = answer(&dest, &req);
        let parsed = CreatedReply::from_bytes(&reply.to_bytes()).unwrap();
        assert_eq!(parsed, reply);
        assert_eq!(
            parsed.verify(&req).unwrap(),
            HashId::from_u16(req.hash).unwrap().hash(CREATE_TRANSCRIPT, &[&req.raw_transcript(&reply)])
        );
        // A relay rewriting the initiator's pick.
        let mut repicked = req.clone();
        repicked.cipher = crate::suite::CipherId::Serpent.as_u16();
        assert!(reply.verify(&repicked).is_err());
        // A relay adding an extension to the reply.
        let mut extended = reply.clone();
        extended.ext.set(3, vec![1]);
        assert!(extended.verify(&req).is_err());

        // A relay on the way answering for the destination.
        let relay = crate::identity::Keypair::generate();
        assert!(answer(&relay, &req).verify(&req).is_err());
        // A relay swapping the ciphertext.
        let mut swapped = reply.clone();
        swapped.kem_ct[0] ^= 1;
        assert!(swapped.verify(&req).is_err());
        // A relay swapping the initiator's ephemeral key.
        let mut other = req.clone();
        other.eph_pk[0] ^= 1;
        assert!(reply.verify(&other).is_err());

        let mut backup_request = req.clone();
        backup_request.auth_algorithms = vec![tarnet_api::bundle::algo::SLHDSA_SHAKE_128F];
        backup_request.requested_hold = 60;
        let mut backup = answer(&dest, &backup_request);
        assert!(backup.verify(&backup_request).is_ok());
        backup.granted_hold -= 1;
        assert!(backup.verify(&backup_request).is_err());
    }

    fn pieces_of(len: usize, stream_id: u16) -> (RelayCell, Vec<RelayPiece>) {
        let cell = RelayCell {
            command: RelayCellCommand::Extend,
            stream_id,
            data: (0..len).map(|i| i as u8).collect(),
        };
        let pieces = cell.pieces().unwrap();
        (cell, pieces)
    }

    #[test]
    fn cells_are_512_bytes() {
        assert_eq!(CELL_SIZE, 512);
    }

    #[test]
    fn small_message_is_one_unflagged_piece() {
        let (cell, pieces) = pieces_of(CELL_PAYLOAD_MAX, 0);
        assert_eq!(pieces.len(), 1);
        assert!(!pieces[0].more);
        let mut a = RelayAssembler::default();
        assert_eq!(a.push(pieces[0].clone()).unwrap().data, cell.data);
    }

    #[test]
    fn post_quantum_extend_spans_cells_and_reassembles() {
        let (cell, pieces) = pieces_of(1216 + 32 + 1, 0);
        assert!(pieces.len() >= 3);
        assert!(pieces[..pieces.len() - 1].iter().all(|p| p.more));
        assert!(!pieces.last().unwrap().more);
        let mut a = RelayAssembler::default();
        let mut out = None;
        for p in &pieces {
            // Through the cell body format.
            let parsed = RelayPiece::from_cell(&p.to_cell()).unwrap();
            assert_eq!(&parsed, p);
            assert!(RelayCell::from_cell(&p.to_cell()).is_err());
            out = a.push(parsed);
        }
        let out = out.unwrap();
        assert_eq!(out.command, RelayCellCommand::Extend);
        assert_eq!(out.data, cell.data);
        assert!(a.is_empty());
    }

    #[test]
    fn single_cells_may_interleave_with_a_multi_cell_message() {
        let (cell, pieces) = pieces_of(1000, 0);
        let mut a = RelayAssembler::default();
        assert!(a.push(pieces[0].clone()).is_none());
        let padding = RelayPiece {
            command: RelayCellCommand::Padding,
            stream_id: 0,
            more: false,
            data: vec![],
        };
        assert_eq!(a.push(padding).unwrap().command, RelayCellCommand::Padding);
        let mut out = None;
        for p in &pieces[1..] {
            out = a.push(p.clone());
        }
        assert_eq!(out.unwrap().data, cell.data);
    }

    #[test]
    fn retransmission_fills_the_gaps_of_a_lossy_attempt() {
        let (cell, pieces) = pieces_of(1900, 3);
        assert!(pieces.len() >= 4);
        let mut a = RelayAssembler::default();
        // First attempt loses pieces 1 and 3; the second loses 0 and 2.
        for (i, p) in pieces.iter().enumerate() {
            if i != 1 && i != 3 {
                assert!(a.push(p.clone()).is_none());
            }
        }
        let retry = cell.pieces().unwrap();
        assert_eq!(retry, pieces, "a retransmission reuses the message id");
        let mut out = None;
        for (i, p) in retry.iter().enumerate() {
            if i == 1 || i == 3 {
                out = a.push(p.clone()).or(out);
            }
        }
        assert_eq!(out.unwrap().data, cell.data);
        assert!(a.is_empty());
        // A retransmission of a completed message is delivered again on its
        // first piece: the sender retries because our answer was lost, and
        // the handler must get the chance to answer again. The rest of that
        // burst doesn't deliver it a third time.
        let later = Instant::now() + REDELIVER_GAP;
        assert_eq!(a.push_at(pieces[2].clone(), later).unwrap().data, cell.data);
        for p in &pieces {
            assert!(a.push_at(p.clone(), later).is_none());
        }
        assert!(a.is_empty(), "redelivery holds no partial");
    }

    #[test]
    fn slow_retransmission_redelivers_once_per_burst() {
        let (cell, pieces) = pieces_of(2500, 0);
        let t0 = Instant::now();
        let spacing = Duration::from_millis(800);
        let mut assembler = RelayAssembler::default();
        let mut now = t0;
        for piece in &pieces {
            assembler.push_at(piece.clone(), now);
            now += spacing;
        }
        now += spacing * 3;
        assert_eq!(assembler.push_at(pieces[1].clone(), now).unwrap().data, cell.data);
        for piece in &pieces[2..] {
            now += spacing;
            assert!(assembler.push_at(piece.clone(), now).is_none());
        }
        now += spacing * 3;
        assert_eq!(assembler.push_at(pieces[0].clone(), now).unwrap().data, cell.data);
    }

    #[test]
    fn repair_can_reach_the_hop_before_an_added_inner_layer() {
        let first_hop = pid(1);
        let hop = HopKey::derive(SuitePolicy::default().preferred(), &[3; 32], &[4; 32]);
        let mut circuit = OutboundCircuit::new(
            first_hop, 7, OnionLayers::new(vec![hop.clone()]), vec![first_hop], CircuitState::Ready,
        );
        let (mut join, _) = pieces_of(1900, 0);
        join.command = RelayCellCommand::RendezvousJoin;
        let pieces = join.pieces().unwrap();
        circuit.send_relay_message(&join).unwrap();
        circuit.layers.push(HopKey::derive(SuitePolicy::default().preferred(), &[5; 32], &[6; 32]));

        let repair = RelayCell {
            command: RelayCellCommand::Repair,
            stream_id: 0,
            data: repair_payload(pieces_slot(&pieces).unwrap(), { let mut h = [0u8; PIECE_SET_BITS / 8]; h[0] = 0x80; h }),
        };
        let reply = seal_outward(&mut hop.backward.clone(), 0, &repair.to_cell());
        let (origin, decoded) = circuit.recv_relay_message(&reply).unwrap();
        assert_eq!(origin, 0);
        let (_, _, cells) = circuit.repair_cells(origin, &decoded.unwrap().data);
        assert_eq!(cells.len(), pieces.len() - 1);
        let mut relay = HopCrypto::new(hop.forward.clone(), CryptoOp::Decrypt);
        for (mut cell, expected) in cells.into_iter().zip(&pieces[1..]) {
            let Peeled::Mine(body) = relay.peel(&mut cell) else { panic!("repair reached the wrong hop") };
            assert_eq!(RelayPiece::from_cell(&body).unwrap(), *expected);
        }
    }

    #[test]
    fn partial_messages_ask_for_exactly_what_is_missing() {
        let (cell, pieces) = pieces_of(1900, 3);
        let t0 = Instant::now();
        let (gap, retry) = (Duration::from_millis(300), Duration::from_secs(1));
        let mut a = RelayAssembler::default();
        for i in [0, 2] {
            assert!(a.push_at(pieces[i].clone(), t0).is_none());
        }
        let watcher = a.start_watching().unwrap();
        assert!(a.start_watching().is_none(), "watched once");
        let slot = pieces_slot(&pieces).unwrap();
        // Too soon: more pieces may be on their way.
        assert_eq!(a.repair(&watcher, t0, gap, retry), RepairStep::Wait(t0 + gap));
        let RepairStep::Ask(payload) = a.repair(&watcher, t0 + gap, gap, retry) else { panic!("should ask") };
        let (asked, have) = parse_repair(&payload).unwrap();
        assert_eq!(asked, slot);
        let mut expected = [0u8; PIECE_SET_BITS / 8];
        expected[0] = 0b1010_0000; // pieces 0 and 2
        assert_eq!(have, expected);
        // The next ask waits for the answer to cross the circuit.
        assert_eq!(a.repair(&watcher, t0 + gap, gap, retry), RepairStep::Wait(t0 + gap + retry));

        // The sender resends only what is missing.
        let mut sent = SentRelay::<()>::default();
        sent.record((), &pieces, t0);
        let resend = sent.missing((), slot, have, t0);
        assert_eq!(resend.len(), pieces.len() - 2);
        let mut out = None;
        for p in resend {
            out = a.push_at(p, t0 + gap).or(out);
        }
        assert_eq!(out.unwrap().data, cell.data);
        assert_eq!(a.repair(&watcher, t0 + gap * 9, gap, retry), RepairStep::Gone);
    }

    #[test]
    fn repairs_are_bounded_both_ways() {
        let (_, pieces) = pieces_of(1900, 1);
        let t0 = Instant::now();
        let mut a = RelayAssembler::default();
        a.push_at(pieces[0].clone(), t0);
        let watcher = a.start_watching().unwrap();
        let slot = pieces_slot(&pieces).unwrap();
        let mut asks = 0;
        let mut now = t0;
        loop {
            now += Duration::from_secs(5);
            match a.repair(&watcher, now, Duration::ZERO, Duration::ZERO) {
                RepairStep::Ask(_) => asks += 1,
                RepairStep::Gone => break,
                RepairStep::Wait(_) => {}
            }
        }
        assert_eq!(asks, MAX_RELAY_REPAIRS as usize);
        let mut sent = SentRelay::<()>::default();
        sent.record((), &pieces, t0);
        let answered = (0..100).filter(|_| !sent.missing((), slot, [0; PIECE_SET_BITS / 8], t0).is_empty()).count();
        assert_eq!(answered, MAX_REPAIRS_ANSWERED);
        // Nothing is kept for a single-cell message, or past its lifetime.
        let (_, one) = pieces_of(10, 1);
        sent.record((), &one, t0);
        let mut fresh = SentRelay::<()>::default();
        fresh.record((), &pieces, t0);
        assert!(fresh.missing((), slot, [0; PIECE_SET_BITS / 8], t0 + SENT_RELAY_TTL).is_empty());
    }

    #[test]
    fn stray_pieces_of_completed_messages_are_evicted_first() {
        let (_, done) = pieces_of(1500, 9);
        let mut a = RelayAssembler::default();
        let mut out = None;
        for p in &done {
            out = a.push(p.clone()).or(out);
        }
        assert!(out.is_some());
        // A late piece of it, then messages in progress filling the rest.
        assert!(a.push(done[1].clone()).is_none());
        let live: Vec<_> = (0..MAX_PARTIAL_RELAY_MESSAGES).map(|n| pieces_of(1000 + n, 0)).collect();
        for (_, pieces) in &live {
            assert!(a.push(pieces[0].clone()).is_none());
        }
        // The stray went, not the oldest live message.
        let (cell, pieces) = &live[0];
        let mut out = None;
        for p in &pieces[1..] {
            out = a.push(p.clone()).or(out);
        }
        assert_eq!(out.unwrap().data, cell.data);
    }

    #[test]
    fn pieces_of_different_messages_never_mix() {
        let (one, p1) = pieces_of(1200, 0);
        let mut other = one.clone();
        other.data[700] ^= 1;
        let p2 = other.pieces().unwrap();
        assert_eq!(p1.len(), p2.len());
        let mut a = RelayAssembler::default();
        // Head of one, continuations of the other: nothing completes.
        assert!(a.push(p1[0].clone()).is_none());
        for p in &p2[1..] {
            assert!(a.push(p.clone()).is_none());
        }
        // Each completes from its own pieces.
        let mut out = None;
        for p in &p1[1..] {
            out = a.push(p.clone()).or(out);
        }
        assert_eq!(out.unwrap().data, one.data);
        assert!(a.push(p2[0].clone()).unwrap().data == other.data);
    }

    #[test]
    fn partial_messages_are_bounded() {
        let mut a = RelayAssembler::default();
        for n in 0..(MAX_PARTIAL_RELAY_MESSAGES + 3) {
            let (_, pieces) = pieces_of(1000 + n, 0);
            assert!(a.push(pieces[0].clone()).is_none());
        }
        assert_eq!(a.partials.len(), MAX_PARTIAL_RELAY_MESSAGES);
        // A stray continuation alone starts a bounded partial too.
        assert!(a.order.len() == a.partials.len());
    }

    #[test]
    fn largest_relay_message_reassembles_and_repairs_every_piece() {
        let (cell, pieces) = pieces_of(RELAY_MESSAGE_MAX, 0);
        assert_eq!(pieces.len(), MAX_PIECES);
        assert!(pieces.len() > 64, "past the old 64-piece bitmap");
        // Every piece but the first and the last two arrives.
        let t0 = Instant::now();
        let mut a = RelayAssembler::default();
        let n = pieces.len();
        for p in &pieces[1..n - 2] {
            assert!(a.push_at(p.clone(), t0).is_none());
        }
        let have = a.partials.values().next().unwrap().have();
        let mut sent = SentRelay::<()>::default();
        sent.record((), &pieces, t0);
        let resend = sent.missing((), pieces_slot(&pieces).unwrap(), have, t0);
        assert_eq!(resend, vec![pieces[0].clone(), pieces[n - 2].clone(), pieces[n - 1].clone()]);
        let mut out = None;
        for p in resend {
            out = a.push_at(p, t0);
        }
        assert_eq!(out.unwrap().data, cell.data);
        assert!(a.is_empty());
    }

    #[test]
    fn oversized_relay_message_is_refused() {
        let cell = RelayCell {
            command: RelayCellCommand::Introduce,
            stream_id: 0,
            data: vec![0; RELAY_MESSAGE_MAX + 1],
        };
        assert!(cell.pieces().is_err());
    }

    #[test]
    fn replay_window_accepts_sequential() {
        let mut rw = ReplayWindow::new();
        for i in 0..100 {
            assert!(rw.accept(i), "should accept nonce {}", i);
        }
    }

    #[test]
    fn replay_window_rejects_duplicate() {
        let mut rw = ReplayWindow::new();
        assert!(rw.accept(5));
        assert!(!rw.accept(5), "duplicate should be rejected");
    }

    #[test]
    fn replay_window_accepts_out_of_order() {
        let mut rw = ReplayWindow::new();
        assert!(rw.accept(10));
        assert!(rw.accept(5), "older-but-unseen should be accepted");
        assert!(rw.accept(8));
        assert!(!rw.accept(5), "now it's a duplicate");
    }

    #[test]
    fn replay_window_rejects_too_old() {
        let mut rw = ReplayWindow::new();
        assert!(rw.accept(0));
        // Advance far ahead
        assert!(rw.accept(2048 + 100));
        // Nonce 0 is now outside the window
        assert!(!rw.accept(0), "too old should be rejected");
        // But something within the window should work
        assert!(rw.accept(2048 + 50));
    }

    #[test]
    fn replay_window_handles_large_gap() {
        let mut rw = ReplayWindow::new();
        assert!(rw.accept(0));
        assert!(rw.accept(10000));
        assert!(rw.accept(10001));
        assert!(!rw.accept(10000), "duplicate after gap");
    }
}
