//! Circuit repair at the initiator (`docs/spec/multipath.md`).
//!
//! A broken circuit keeps its keys and streams while a repair runs. The
//! repair finds the first broken segment (from a DESTROY, a `LegLost`, or by
//! probing every hop) and reattaches the layer behind it over a new routed
//! segment. It keeps trying until the circuit's hold time runs out.

use std::time::{Duration, Instant};

use tokio::sync::oneshot;

use super::{sender, Node};
use crate::circuit::{Break, CircuitKey, RelayCell, RelayCellCommand, ReattachRequest};
use crate::types::{Error, PeerId, Result};
use crate::wire::{CircuitCreateMsg, encode_circuit_relay_cell};

/// First wait between repair attempts, doubling up to the maximum.
const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(16);
/// Repairs a circuit may succeed at within the window; past it, the
/// circuit closes. Someone who keeps cutting links must not get endless
/// re-routes (`docs/spec/multipath.md`, "Privacy").
const REPAIR_CAP: usize = 8;
const REPAIR_CAP_WINDOW: Duration = Duration::from_secs(600);
/// How long a probe waits for a hop's echo, at least.
const PROBE_TIMEOUT_MIN: Duration = Duration::from_secs(3);
/// Resend interval and deadline of a reattach CREATE we send ourselves.
const REATTACH_RESEND: Duration = Duration::from_secs(1);
const REATTACH_TIMEOUT: Duration = Duration::from_secs(8);
/// Waypoints a repair may replace over a circuit's life.
const MAX_REPLACEMENTS: u8 = 4;
const MAX_REPLACEMENTS_HIDDEN: u8 = 2;

impl Node {
    /// Start repairing our circuit `id`, unless a repair already runs.
    pub(super) fn start_circuit_repair(&self, id: u32, brk: Break) {
        if !self.circuits.repairing.lock().unwrap().insert(id) {
            return;
        }
        let Some(node) = self.upgrade_self() else {
            self.circuits.repairing.lock().unwrap().remove(&id);
            return;
        };
        tokio::spawn(async move {
            /// Clears the in-progress mark however the task ends, panics
            /// included, so a later break can start a repair.
            struct Running(std::sync::Arc<std::sync::Mutex<std::collections::HashSet<u32>>>, u32);
            impl Drop for Running {
                fn drop(&mut self) {
                    self.0.lock().unwrap().remove(&self.1);
                }
            }
            let _running = Running(node.circuits.repairing.clone(), id);
            let mut brk = brk;
            loop {
                node.repair_circuit(id, brk).await;
                // A break that came in while this repair was finishing found
                // it still running and was dropped: pick it up.
                let still_broken = node
                    .circuits
                    .outbound
                    .lock()
                    .await
                    .get(&id)
                    .is_some_and(|c| c.broken.is_some() && c.repairable());
                if !still_broken {
                    break;
                }
                brk = Break::Stalled;
            }
        });
    }

    /// A probe's echo (or a keepalive answer) from hop `hop` of circuit `id`.
    /// Only the echo of the probe now waiting counts: a late echo of an
    /// earlier one, or a keepalive's, says nothing about the hop now.
    pub(super) fn probe_answered(&self, id: u32, hop: usize, echo: &[u8]) {
        let mut probes = self.circuits.probes.lock().unwrap();
        if probes.get(&(id, hop)).is_some_and(|(nonce, _)| echo == nonce) {
            if let Some((_, tx)) = probes.remove(&(id, hop)) {
                let _ = tx.send(());
            }
        }
    }

    /// Hop `hop` of circuit `id` lost its downstream leg and is the
    /// circuit's end for now: reattach the next layer behind it.
    pub(super) async fn leg_lost(&self, id: u32, hop: usize) {
        {
            let mut circuits = self.circuits.outbound.lock().await;
            let Some(circuit) = circuits.get_mut(&id) else { return };
            if hop + 1 >= circuit.layers.len() || !circuit.repairable() {
                return;
            }
            // A repair under way truncates and extends on its own; a late
            // LegLost mustn't make it skip a TRUNCATE it needs.
            if self.circuits.repairing.lock().unwrap().contains(&id) {
                return;
            }
            circuit.ends_at = Some(hop);
            circuit.broken.get_or_insert(Instant::now());
        }
        log::debug!("Circuit {} lost the leg after hop {}, repairing", id, hop);
        self.start_circuit_repair(id, Break::Segment(hop + 1));
    }

    /// Our ready circuits: (id, the neighbour each is live through now,
    /// its waypoints, whether a repair is under way). For diagnostics and
    /// tests.
    pub async fn circuit_legs(&self) -> Vec<(u32, PeerId, Vec<PeerId>, bool)> {
        self.circuits
            .outbound
            .lock()
            .await
            .iter()
            .filter(|(_, c)| c.state == crate::circuit::CircuitState::Ready)
            .map(|(id, c)| (*id, c.leg().0, c.waypoints.clone(), c.broken.is_some()))
            .collect()
    }

    /// Test hook: behave like a hostile relay that sends DESTROY both ways
    /// on every circuit it forwards, but keeps forwarding state. DESTROY is
    /// unauthenticated, so anyone on the path can do this.
    #[doc(hidden)]
    pub async fn forge_destroys(&self) -> usize {
        let legs = self.circuits.table.lock().await.keyless_legs();
        for (inbound, next_hop, next_cid) in &legs {
            self.send_destroy(&inbound.from_peer, inbound.circuit_id, sender::Queue::Critical).await;
            self.send_destroy(next_hop, *next_cid, sender::Queue::Critical).await;
        }
        legs.len()
    }

    /// Traffic on circuit `id` stalled: probe it, and repair what broke.
    pub(crate) fn circuit_stalled(&self, id: u32) {
        self.start_circuit_repair(id, Break::Stalled);
    }

    async fn repair_circuit(&self, id: u32, mut brk: Break) {
        let hold = {
            let circuits = self.circuits.outbound.lock().await;
            match circuits.get(&id) {
                Some(c) if c.repairable() => c.hold,
                _ => None,
            }
        };
        let Some(hold) = hold else { return };
        // A stall may be nothing but a slow path: only a hop that doesn't
        // answer a probe makes the circuit broken.
        if brk == Break::Stalled {
            match self.probe_circuit(id).await {
                Some(segment) => brk = Break::Segment(segment),
                None => {
                    // Every hop answers. If something had marked the circuit
                    // broken (a forged DESTROY, a link that came back), it
                    // isn't: clear that, or the caller would probe again.
                    self.repaired(id).await;
                    return;
                }
            }
        }
        let deadline = {
            let mut circuits = self.circuits.outbound.lock().await;
            let Some(circuit) = circuits.get_mut(&id) else { return };
            *circuit.broken.get_or_insert(Instant::now()) + hold
        };
        self.circuit_event(id, true).await;
        // Spread the repairs of many circuits a busy relay carried.
        tokio::time::sleep(Duration::from_millis(rand::random::<u64>() % 1000)).await;
        let mut backoff = BACKOFF_MIN;
        let mut failures = 0u32;
        loop {
            if Instant::now() >= deadline {
                log::info!("Circuit {} not repaired within its hold time, closing", id);
                self.circuits.outbound.lock().await.remove(&id);
                return;
            }
            if !self.circuits.outbound.lock().await.contains_key(&id) {
                return;
            }
            let segment = match brk {
                Break::Segment(i) => Some(i),
                Break::Stalled => self.probe_circuit(id).await,
            };
            let Some(segment) = segment else {
                // Every hop answers: the path came back by itself.
                self.repaired(id).await;
                return;
            };
            let result = if segment == 0 {
                self.reattach_first(id).await
            } else {
                self.reattach_inner(id, segment).await
            };
            match result {
                Ok(()) => {
                    log::info!("Circuit {}: segment {} repaired", id, segment);
                    failures = 0;
                    backoff = BACKOFF_MIN;
                    // Another segment may be broken too.
                    match self.probe_circuit(id).await {
                        None => {
                            self.repaired(id).await;
                            return;
                        }
                        Some(next) => brk = Break::Segment(next),
                    }
                    continue;
                }
                Err(e) => {
                    failures += 1;
                    log::debug!("Circuit {}: repairing segment {} failed: {}", id, segment, e);
                    // Two failed reattaches: the waypoint itself may be gone.
                    // One that isn't the destination can be replaced. The
                    // segment behind the new waypoint is the next step, on
                    // its own: if that fails, the new waypoint isn't to blame.
                    if failures >= 2 && self.replaceable(id, segment).await {
                        match self.replace_waypoint(id, segment).await {
                            Ok(()) => {
                                log::info!("Circuit {}: waypoint {} replaced", id, segment);
                                failures = 0;
                                backoff = BACKOFF_MIN;
                                brk = Break::Segment(segment + 1);
                                continue;
                            }
                            Err(e) => log::debug!("Circuit {}: replacing waypoint {} failed: {}", id, segment, e),
                        }
                    }
                    // A wrong guess about which segment broke shouldn't stick.
                    brk = if failures % 3 == 0 { Break::Stalled } else { Break::Segment(segment) };
                }
            }
            let left = deadline.saturating_duration_since(Instant::now());
            tokio::time::sleep(crate::types::jittered(backoff).min(left)).await;
            backoff = (backoff * 2).min(BACKOFF_MAX);
        }
    }

    /// The circuit works again.
    async fn repaired(&self, id: u32) {
        let over_cap = {
            let mut circuits = self.circuits.outbound.lock().await;
            let Some(circuit) = circuits.get_mut(&id) else { return };
            if circuit.broken.take().is_none() {
                return;
            }
            circuit.ends_at = None;
            let now = Instant::now();
            circuit.repairs.push_back(now);
            while circuit.repairs.front().is_some_and(|t| now.duration_since(*t) > REPAIR_CAP_WINDOW) {
                circuit.repairs.pop_front();
            }
            circuit.last_activity = now;
            circuit.repairs.len() > REPAIR_CAP
        };
        if over_cap {
            log::warn!("Circuit {} broke more than {} times in {:?}, closing", id, REPAIR_CAP, REPAIR_CAP_WINDOW);
            self.circuits.outbound.lock().await.remove(&id);
            return;
        }
        self.stream_resumed(id).await;
        self.circuit_event(id, false).await;
    }

    /// Tell applications a connection on circuit `id` paused or resumed.
    async fn circuit_event(&self, id: u32, suspended: bool) {
        let event = if suspended {
            super::ChannelEvent::CircuitSuspended { circuit_id: id }
        } else {
            super::ChannelEvent::CircuitResumed { circuit_id: id }
        };
        let _ = self.channel_event_tx.try_send(event);
    }

    /// Probe every hop of circuit `id` at once. Returns the first hop that
    /// didn't echo in time (the segment into it is broken), or `None` if all
    /// did.
    pub(super) async fn probe_circuit(&self, id: u32) -> Option<usize> {
        let nonce: [u8; 8] = rand::random();
        let probe = RelayCell { command: RelayCellCommand::Padding, stream_id: 0, data: nonce.to_vec() }.to_cell();
        let (leg, cells) = {
            let mut circuits = self.circuits.outbound.lock().await;
            let circuit = circuits.get_mut(&id)?;
            let cells: Vec<_> = (0..circuit.layers.len()).map(|hop| circuit.layers.seal_to(hop, &probe)).collect();
            (circuit.leg(), cells)
        };
        let mut waiting = Vec::with_capacity(cells.len());
        {
            let mut probes = self.circuits.probes.lock().unwrap();
            for hop in 0..cells.len() {
                let (tx, rx) = oneshot::channel();
                probes.insert((id, hop), (nonce, tx));
                waiting.push(rx);
            }
        }
        let mut sent = true;
        for cell in &cells {
            if self
                .sender
                .to_peer(&leg.0, &encode_circuit_relay_cell(leg.1, cell), sender::Queue::Critical)
                .await
                .is_err()
            {
                sent = false;
                break;
            }
        }
        let first_dead = if !sent {
            Some(0)
        } else {
            let timeout = self.probe_timeout(&leg.0, cells.len()).await;
            let until = tokio::time::Instant::now() + timeout;
            let mut dead = None;
            for (hop, rx) in waiting.into_iter().enumerate() {
                if tokio::time::timeout_at(until, rx).await.map_or(true, |r| r.is_err()) {
                    dead = Some(hop);
                    break;
                }
            }
            dead
        };
        let mut probes = self.circuits.probes.lock().unwrap();
        for hop in 0..cells.len() {
            probes.remove(&(id, hop));
        }
        first_dead
    }

    /// How long to wait for the echoes of a probe across `hops` hops, the
    /// first over the link to `first_hop`.
    async fn probe_timeout(&self, first_hop: &PeerId, hops: usize) -> Duration {
        let step = self.extend_step_timeout(*first_hop, hops.max(1), crate::onion::CELL_SIZE * 2).await;
        step.max(PROBE_TIMEOUT_MIN)
    }

    /// The neighbours to send a reattach toward `dest` through, best first,
    /// the one we used last at the end: it may be the hole.
    async fn reattach_first_hops(&self, dest: &PeerId, hints: &[PeerId], last: PeerId) -> Vec<PeerId> {
        let connected = self.connected_peers().await;
        let mut hops: Vec<PeerId> = if connected.contains(dest) {
            vec![*dest]
        } else {
            self.routing_table
                .lock()
                .await
                .lookup_multi(dest, 3)
                .into_iter()
                .filter(|h| connected.contains(h))
                .collect()
        };
        if hops.is_empty() {
            hops.extend(self.next_hop_toward(dest, hints, &self.peer_id()).await);
        }
        hops.dedup();
        if let Some(i) = hops.iter().position(|h| *h == last) {
            let h = hops.remove(i);
            hops.push(h);
        }
        hops
    }

    /// The next reattach of layer `layer` of circuit `id`: the request body
    /// and what checking the reply takes.
    async fn next_reattach(&self, id: u32, layer: usize) -> Result<Reattach> {
        let mut circuits = self.circuits.outbound.lock().await;
        let circuit = circuits.get_mut(&id).ok_or_else(|| Error::Protocol("circuit gone".into()))?;
        let attach_key = circuit.layers.hops.get(layer).map(|h| h.forward.attach_key());
        let slot = circuit.attach.get_mut(layer);
        let (Some(slot), Some(attach_key)) = (slot, attach_key) else {
            return Err(Error::Protocol("layer can't be reattached".into()));
        };
        slot.seq += 1;
        let req = ReattachRequest {
            attach_id: crate::circuit::attach_id(slot.suite, &slot.id_key, slot.epoch),
            seq: slot.seq,
            flags: 0,
            ext: Default::default(),
        };
        let body = req.to_body(slot.suite, &attach_key);
        Ok(Reattach {
            suite: slot.suite,
            attach_key,
            epoch: slot.epoch,
            req,
            body,
            dest: circuit.waypoints[layer],
            hints: circuit.hints.get(layer).cloned().unwrap_or_default(),
        })
    }

    /// The end of layer `layer` acknowledged attempt `r`.
    async fn reattach_acknowledged(&self, id: u32, layer: usize, r: &Reattach, reply: &[u8]) -> Result<()> {
        crate::circuit::verify_reattach_reply(r.suite, &r.attach_key, &r.req.attach_id, r.req.seq, reply)?;
        if let Some(slot) = self.circuits.outbound.lock().await.get_mut(&id).and_then(|c| c.attach.get_mut(layer)) {
            slot.epoch = slot.epoch.max(r.epoch + 1);
        }
        Ok(())
    }

    /// Repair segment 0: send a reattach CREATE for the first layer
    /// ourselves, over the best first hop that works.
    async fn reattach_first(&self, id: u32) -> Result<()> {
        let last = {
            let circuits = self.circuits.outbound.lock().await;
            let c = circuits.get(&id).ok_or_else(|| Error::Protocol("circuit gone".into()))?;
            c.leg()
        };
        let r0 = self.next_reattach(id, 0).await?;
        let candidates = self.reattach_first_hops(&r0.dest, &r0.hints, last.0).await;
        if candidates.is_empty() {
            return Err(Error::Protocol("no neighbour toward the first waypoint".into()));
        }
        let mut r = Some(r0);
        for hop in candidates {
            let r = match r.take() {
                Some(r) => r,
                None => self.next_reattach(id, 0).await?,
            };
            let cid = self.reserve_leg(hop).await;
            let (tx, rx) = oneshot::channel();
            self.circuits.pending_extends.lock().await.insert(cid, tx);
            let create = CircuitCreateMsg {
                circuit_id: cid,
                encrypted_payload: ReattachRequest::route(r.body.clone(), r.dest, &r.hints),
            }
            .to_wire()
            .encode();
            let reply = self.create_round_trip(hop, cid, &create, rx).await;
            self.circuits.pending_create_peers.lock().await.remove(&cid);
            self.circuits.pending_extends.lock().await.remove(&cid);
            let reply = match reply {
                Ok(reply) => reply,
                Err(e) => {
                    log::debug!("Circuit {}: reattach via {:?} failed: {}", id, hop, e);
                    // It may have got through after all: don't leave the
                    // relays on it holding a leg.
                    self.send_destroy(&hop, cid, sender::Queue::Data).await;
                    continue;
                }
            };
            if let Err(e) = self.reattach_acknowledged(id, 0, &r, &reply).await {
                log::debug!("Circuit {}: reattach via {:?} answered wrongly: {}", id, hop, e);
                self.send_destroy(&hop, cid, sender::Queue::Data).await;
                continue;
            }
            // Move onto the new leg; the old one's keyless relays go.
            self.move_first_leg(id, last, (hop, cid)).await;
            return Ok(());
        }
        Err(Error::Protocol("no first hop reattached the circuit".into()))
    }

    /// Repair segment `segment` (> 0): have the waypoint before it, the
    /// circuit's end once truncated, EXTEND toward the next waypoint with a
    /// reattach body.
    async fn reattach_inner(&self, id: u32, segment: usize) -> Result<()> {
        let prev = segment - 1;
        let (ends_at, first_hop) = {
            let circuits = self.circuits.outbound.lock().await;
            let c = circuits.get(&id).ok_or_else(|| Error::Protocol("circuit gone".into()))?;
            if segment >= c.layers.len() {
                return Err(Error::Protocol("no such segment".into()));
            }
            (c.ends_at, c.leg().0)
        };
        if ends_at != Some(prev) {
            self.truncate_at(id, prev).await?;
            if let Some(c) = self.circuits.outbound.lock().await.get_mut(&id) {
                c.ends_at = Some(prev);
            }
        }
        let r = self.next_reattach(id, segment).await?;
        let extend = RelayCell {
            command: RelayCellCommand::Extend,
            stream_id: 0,
            data: ReattachRequest::route(r.body.clone(), r.dest, &r.hints),
        };
        let timeout = self.repair_step_timeout(id, first_hop, segment, &r.dest, extend.data.len()).await;
        let reply = self.extend_round_trip(id, prev, &extend, timeout).await?;
        if reply.is_empty() {
            return Err(Error::Protocol("reattach EXTEND refused".into()));
        }
        if let Err(e) = self.reattach_acknowledged(id, segment, &r, &reply).await {
            // A late answer to an earlier EXTEND: that one may have worked.
            self.end_unknown(id).await;
            return Err(e);
        }
        if let Some(c) = self.circuits.outbound.lock().await.get_mut(&id) {
            c.ends_at = None;
        }
        Ok(())
    }

    /// Whether waypoint `index` of circuit `id` may be replaced: not the
    /// destination, and within the circuit's replacement budget (Hidden
    /// circuits: 2, so someone cutting links can't steer a circuit through
    /// relays of their choosing at will).
    async fn replaceable(&self, id: u32, index: usize) -> bool {
        self.circuits.outbound.lock().await.get(&id).is_some_and(|c| {
            index + 1 < c.layers.len()
                && c.replacements < if c.hidden { MAX_REPLACEMENTS_HIDDEN } else { MAX_REPLACEMENTS }
        })
    }

    /// Replace waypoint `index` of circuit `id` (not the destination) with
    /// a new relay, then reattach the layer behind it.
    async fn replace_waypoint(&self, id: u32, index: usize) -> Result<()> {
        let (dead, exclude, hidden, hold) = {
            let circuits = self.circuits.outbound.lock().await;
            let c = circuits.get(&id).ok_or_else(|| Error::Protocol("circuit gone".into()))?;
            (c.waypoints[index], c.waypoints.clone(), c.hidden, c.hold.unwrap_or_default())
        };
        let picks = if hidden { super::RelayPicks::Uniform } else { super::RelayPicks::Stable };
        let Some(relay) = self.pick_relays(1, &exclude, picks).await.into_iter().next() else {
            return Err(Error::Protocol("no relay to replace the waypoint with".into()));
        };
        if !hidden {
            self.record_relay_failure(&dead);
        }
        let hints = self.relay_hints(&relay).await;
        let (suite, kem_algo) = self.hop_candidates(&relay).await[0];
        let kex = super::KexOffer::new(kem_algo);
        let mut request =
            crate::circuit::CreateRequest::new(suite, kex.algo_byte(), kex.pubkey_bytes(), relay, hints.clone());
        super::circuit::ask_hold(&mut request, hold);
        let mut first_leg = None;
        let reply = if index == 0 {
            // The first waypoint itself: a fresh first leg from us.
            let last = match self.circuits.outbound.lock().await.get(&id) {
                Some(c) => c.leg(),
                None => return Err(Error::Protocol("circuit gone".into())),
            };
            let candidates = self.reattach_first_hops(&relay, &hints, last.0).await;
            let mut got = None;
            for hop in candidates {
                let cid = self.reserve_leg(hop).await;
                let (tx, rx) = oneshot::channel();
                self.circuits.pending_extends.lock().await.insert(cid, tx);
                let create = CircuitCreateMsg { circuit_id: cid, encrypted_payload: request.to_bytes() }
                    .to_wire()
                    .encode();
                let reply = self.create_round_trip(hop, cid, &create, rx).await;
                self.circuits.pending_create_peers.lock().await.remove(&cid);
                self.circuits.pending_extends.lock().await.remove(&cid);
                match reply {
                    Ok(reply) => {
                        got = Some((reply, (hop, cid)));
                        break;
                    }
                    Err(_) => self.send_destroy(&hop, cid, sender::Queue::Data).await,
                }
            }
            let (reply, new) = got.ok_or_else(|| Error::Protocol("no first hop reached the new waypoint".into()))?;
            first_leg = Some((last, new));
            reply
        } else {
            let prev = index - 1;
            let ends_at = self.circuits.outbound.lock().await.get(&id).and_then(|c| c.ends_at);
            if ends_at != Some(prev) {
                self.truncate_at(id, prev).await?;
                if let Some(c) = self.circuits.outbound.lock().await.get_mut(&id) {
                    c.ends_at = Some(prev);
                }
            }
            let extend = RelayCell { command: RelayCellCommand::Extend, stream_id: 0, data: request.to_bytes() };
            let first_hop = match self.circuits.outbound.lock().await.get(&id) {
                Some(c) => c.leg().0,
                None => return Err(Error::Protocol("circuit gone".into())),
            };
            let timeout = self.repair_step_timeout(id, first_hop, index, &relay, extend.data.len()).await;
            let reply = self.extend_round_trip(id, prev, &extend, timeout).await?;
            if reply.is_empty() {
                return Err(Error::Protocol("new waypoint unreachable".into()));
            }
            reply
        };
        // Check the new waypoint's answer before moving anything onto it.
        let checked = (|| -> Result<_> {
            let reply = crate::circuit::CreatedReply::from_bytes(&reply)?;
            let transcript = reply.verify(&request)?;
            let shared = zeroize::Zeroizing::new(kex.complete(&reply.kem_ct, suite.hash)?);
            Ok((reply, transcript, shared))
        })();
        let (reply, transcript, shared) = match checked {
            Ok(v) => v,
            Err(e) => {
                match first_leg {
                    Some((_, new)) => self.send_destroy(&new.0, new.1, sender::Queue::Data).await,
                    // The waypoint before extended to something we can't use.
                    None => self.end_unknown(id).await,
                }
                return Err(e);
            }
        };
        if let Some((last, new)) = first_leg {
            self.move_first_leg(id, last, new).await;
        }
        let layer = crate::onion::HopKey::derive(suite, &shared, &transcript);
        let granted = (reply.granted_hold != 0).then(|| Duration::from_secs(u64::from(reply.granted_hold)));
        {
            let mut circuits = self.circuits.outbound.lock().await;
            let c = circuits.get_mut(&id).ok_or_else(|| Error::Protocol("circuit gone".into()))?;
            c.attach[index] = crate::circuit::AttachSlot::of(&layer);
            c.layers.replace(index, layer);
            c.transcripts[index] = transcript;
            c.waypoints[index] = relay;
            c.hints[index] = hints;
            c.replacements += 1;
            c.hold = match (c.hold, granted) {
                (Some(a), Some(b)) if !b.is_zero() => Some(a.min(b)),
                _ => None,
            };
            // The new waypoint is the circuit's end until the layer behind
            // it is reattached, which the repair loop does next.
            c.ends_at = Some(index);
        }
        Ok(())
    }

    /// Send a repair EXTEND to hop `hop` of circuit `id` and wait for its
    /// EXTENDED. If it goes unanswered it may still have worked, so the hop
    /// may no longer be the circuit's end.
    async fn extend_round_trip(&self, id: u32, hop: usize, extend: &RelayCell, timeout: Duration) -> Result<Vec<u8>> {
        let (tx, rx) = oneshot::channel();
        self.circuits.repair_extends.lock().await.insert(id, tx);
        if let Err(e) = self.send_to_hop(id, hop, extend).await {
            self.circuits.repair_extends.lock().await.remove(&id);
            return Err(e);
        }
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(reply)) => Ok(reply),
            _ => {
                self.circuits.repair_extends.lock().await.remove(&id);
                self.end_unknown(id).await;
                Err(Error::Protocol("repair EXTEND unanswered".into()))
            }
        }
    }

    /// Move circuit `id` from first leg `last` onto `new`.
    async fn move_first_leg(&self, id: u32, last: (PeerId, u32), new: (PeerId, u32)) {
        let first_hop = {
            let mut circuits = self.circuits.outbound.lock().await;
            let Some(c) = circuits.get_mut(&id) else { return };
            c.live = (new != (c.first_hop, c.first_hop_circuit_id)).then_some(new);
            c.first_hop
        };
        {
            let mut table = self.circuits.table.lock().await;
            let kept = CircuitKey { circuit_id: id, from_peer: first_hop };
            let old_leg = CircuitKey { circuit_id: last.1, from_peer: last.0 };
            if old_leg != kept {
                table.forget_leg(&old_leg);
            }
            let new_leg = CircuitKey { circuit_id: new.1, from_peer: new.0 };
            if new_leg != kept {
                table.alias_leg(new_leg, kept);
            }
        }
        if last != new {
            self.circuits.relay_queues.lock().await.remove(&(last.1, last.0));
            self.send_destroy(&last.0, last.1, sender::Queue::Data).await;
        }
    }

    /// An EXTEND went unanswered: it may still have succeeded, leaving the
    /// waypoint extended and no longer the end. Truncate again before the
    /// next EXTEND.
    async fn end_unknown(&self, id: u32) {
        if let Some(c) = self.circuits.outbound.lock().await.get_mut(&id) {
            c.ends_at = None;
        }
    }

    /// How long one repair EXTEND from waypoint `from_index - 1` toward
    /// `dest` may take: the hops to that waypoint, the routed segment on
    /// (as far as our table can tell), and a CREATE's signature work.
    async fn repair_step_timeout(&self, _id: u32, first_hop: PeerId, from_index: usize, dest: &PeerId, bytes: usize) -> Duration {
        let segment = self
            .routing_table
            .lock()
            .await
            .lookup(dest)
            .map_or(2, |r| (r.cost as usize).clamp(1, 32));
        self.extend_step_timeout(first_hop, from_index + segment + 1, bytes * 3).await
            .max(REATTACH_TIMEOUT / 2)
    }

    /// TRUNCATE at hop `hop` of circuit `id`, and wait for TRUNCATED.
    async fn truncate_at(&self, id: u32, hop: usize) -> Result<()> {
        let truncate = RelayCell { command: RelayCellCommand::Truncate, stream_id: 0, data: Vec::new() };
        let first_hop = match self.circuits.outbound.lock().await.get(&id) {
            Some(c) => c.leg().0,
            None => return Err(Error::Protocol("circuit gone".into())),
        };
        let timeout = self.extend_step_timeout(first_hop, hop + 1, crate::onion::CELL_SIZE * 2).await;
        for _ in 0..2 {
            let (tx, rx) = oneshot::channel();
            self.circuits.pending_truncates.lock().await.insert(id, tx);
            if let Err(e) = self.send_to_hop(id, hop, &truncate).await {
                self.circuits.pending_truncates.lock().await.remove(&id);
                return Err(e);
            }
            if let Ok(Ok(())) = tokio::time::timeout(timeout, rx).await {
                return Ok(());
            }
        }
        self.circuits.pending_truncates.lock().await.remove(&id);
        Err(Error::Protocol("truncate unanswered".into()))
    }

    /// Seal `message` to hop `hop` of circuit `id` and send it.
    async fn send_to_hop(&self, id: u32, hop: usize, message: &RelayCell) -> Result<()> {
        let (leg, cells) = {
            let mut circuits = self.circuits.outbound.lock().await;
            let c = circuits.get_mut(&id).ok_or_else(|| Error::Protocol("circuit gone".into()))?;
            if hop >= c.layers.len() {
                return Err(Error::Protocol("no such hop".into()));
            }
            let pieces = message.pieces()?;
            c.sent.record(hop, &pieces, Instant::now());
            let cells: Vec<_> = pieces.iter().map(|p| c.layers.seal_to(hop, &p.to_cell())).collect();
            (c.leg(), cells)
        };
        self.send_circuit_cells(&leg.0, leg.1, &cells, sender::Queue::Critical).await
    }

    /// Reserve a free circuit id on our link to `hop` for a leg we start.
    async fn reserve_leg(&self, hop: PeerId) -> u32 {
        let we_initiated = self.we_initiated_link(&hop).await;
        let mut reserved = self.circuits.pending_create_peers.lock().await;
        let outbound = self.circuits.outbound.lock().await;
        let table = self.circuits.table.lock().await;
        let id = table.alloc_id(we_initiated, |id| {
            outbound.contains_key(&id)
                || reserved.contains_key(&id)
                || outbound.values().any(|c| c.leg() == (hop, id))
        });
        reserved.insert(id, hop);
        id
    }

    /// Send a CREATE we start on leg `(hop, cid)` and wait for its reply,
    /// resending it meanwhile (either may be lost; the far end answers a
    /// repeat identically).
    async fn create_round_trip(
        &self,
        hop: PeerId,
        cid: u32,
        create: &[u8],
        mut rx: oneshot::Receiver<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        let airtime = self
            .links
            .lock()
            .await
            .get(&hop)
            .map(|l| l.tx_time(2 * create.len() as u64))
            .unwrap_or_default();
        let resend = REATTACH_RESEND.max(airtime * 2);
        let deadline = tokio::time::Instant::now() + REATTACH_TIMEOUT.max(resend * 8);
        self.send_to_peer_critical(&hop, create).await?;
        loop {
            let wait = crate::types::jittered(resend).min(deadline.saturating_duration_since(tokio::time::Instant::now()));
            match tokio::time::timeout(wait, &mut rx).await {
                Ok(Ok(reply)) => return Ok(reply),
                Ok(Err(_)) => return Err(Error::Protocol(format!("reattach on circuit {} refused", cid))),
                Err(_) if tokio::time::Instant::now() >= deadline => {
                    return Err(Error::Protocol("reattach timed out".into()))
                }
                Err(_) => self.send_to_peer_critical(&hop, create).await?,
            }
        }
    }
}

/// One reattach attempt in flight.
struct Reattach {
    suite: crate::suite::Choice,
    attach_key: [u8; 32],
    epoch: u32,
    req: ReattachRequest,
    body: Vec<u8>,
    dest: PeerId,
    hints: Vec<PeerId>,
}
