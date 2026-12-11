//! How much of this node's CPU link peers can spend on DHT record checks.
//!
//! A record check is a post-quantum signature verification: a millisecond
//! on a desktop, hundreds of milliseconds on a Pi Zero. The governor's
//! message budgets count records, not their cost, and a node forwards many
//! more PUTs than it checks, so the CPU is bounded here instead, where the
//! checks run:
//!
//! * checks run as jobs off the peer's control lane, so a slow one never
//!   delays that peer's keepalives, rekeys or GETs;
//! * at most [`MAX_PENDING`] jobs wait or run at once, and at most
//!   [`MAX_PENDING_PER_PEER`] for one peer: past either, the record is
//!   dropped, as an overloaded node sheds any other message;
//! * each peer has a budget of CPU time, refilled at [`PEER_SHARE`] of the
//!   machine's cores and charged with the measured time of its checks. A
//!   slow machine thereby admits fewer checks per peer without being told
//!   its speed, and a check the signature cache answers costs nothing.

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::certs::Slot;
use crate::types::PeerId;

/// Checks waiting or running at once, across all peers.
pub(super) const MAX_PENDING: usize = 64;
/// Checks waiting or running at once for one peer.
pub(super) const MAX_PENDING_PER_PEER: usize = 8;
/// Share of the machine's cores one peer's checks may use, sustained.
const PEER_SHARE: f64 = 0.5;
/// CPU-seconds per core a peer may spend in a burst (a link coming up and
/// its neighbourhood republishing).
const PEER_BURST_SECS: f64 = 4.0;

struct CpuBudget {
    secs: f64,
    at: Instant,
}

pub(crate) struct VerifyGate {
    pending: Arc<Semaphore>,
    per_peer: Arc<StdMutex<HashMap<PeerId, usize>>>,
    budgets: StdMutex<HashMap<PeerId, CpuBudget>>,
    /// CPU-seconds per second refilled to each peer.
    rate: f64,
    /// Most CPU-seconds a peer can hold, and most it can owe.
    burst: f64,
}

/// A reserved check: holds its places in the queue until dropped.
pub(super) struct VerifyTicket {
    _pending: OwnedSemaphorePermit,
    _peer: Slot<PeerId>,
}

impl Default for VerifyGate {
    fn default() -> Self {
        let cores = crate::cpu::cores() as f64;
        Self::with_budget(PEER_SHARE * cores, PEER_BURST_SECS * cores)
    }
}

impl VerifyGate {
    pub(super) fn with_budget(rate: f64, burst: f64) -> Self {
        Self {
            pending: Arc::new(Semaphore::new(MAX_PENDING)),
            per_peer: Arc::default(),
            budgets: StdMutex::new(HashMap::new()),
            rate,
            burst,
        }
    }

    fn refilled<'a>(&self, budgets: &'a mut HashMap<PeerId, CpuBudget>, peer: PeerId, now: Instant) -> &'a mut CpuBudget {
        let b = budgets.entry(peer).or_insert(CpuBudget { secs: self.burst, at: now });
        let elapsed = now.saturating_duration_since(b.at).as_secs_f64();
        b.secs = (b.secs + elapsed * self.rate).min(self.burst);
        b.at = now;
        b
    }

    /// A place for one of `peer`'s checks, if it has CPU budget left and
    /// the queues have room.
    pub(super) fn reserve(&self, peer: PeerId) -> Option<VerifyTicket> {
        {
            let mut budgets = self.budgets.lock().unwrap();
            if self.refilled(&mut budgets, peer, Instant::now()).secs <= 0.0 {
                return None;
            }
        }
        let pending = self.pending.clone().try_acquire_owned().ok()?;
        let slot = Slot::take(&self.per_peer, peer, MAX_PENDING_PER_PEER)?;
        Some(VerifyTicket { _pending: pending, _peer: slot })
    }

    /// Charge `peer` for CPU time its checks took.
    pub(super) fn charge(&self, peer: PeerId, spent: Duration) {
        let mut budgets = self.budgets.lock().unwrap();
        let burst = self.burst;
        let b = self.refilled(&mut budgets, peer, Instant::now());
        b.secs = (b.secs - spent.as_secs_f64()).max(-burst);
    }

    /// Forget a peer whose last link went.
    pub(super) fn peer_gone(&self, peer: &PeerId) {
        self.budgets.lock().unwrap().remove(peer);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_peer_over_its_cpu_share_waits_for_refill() {
        let gate = VerifyGate::with_budget(1.0, 1.0);
        let (a, b) = (PeerId([1; 32]), PeerId([2; 32]));
        assert!(gate.reserve(a).is_some());
        gate.charge(a, Duration::from_millis(1500));
        assert!(gate.reserve(a).is_none(), "a peer in debt got another check");
        assert!(gate.reserve(b).is_some(), "one peer's debt blocked another");
        // Debt is bounded: a peer is never locked out for longer than a
        // full burst takes to refill.
        gate.charge(a, Duration::from_secs(1000));
        assert!(gate.budgets.lock().unwrap()[&a].secs >= -1.0);
    }

    #[test]
    fn pending_checks_are_capped_per_peer_and_overall() {
        let gate = VerifyGate::with_budget(1.0, 1000.0);
        let a = PeerId([1; 32]);
        let held: Vec<_> = (0..MAX_PENDING_PER_PEER).map(|_| gate.reserve(a).unwrap()).collect();
        assert!(gate.reserve(a).is_none());
        drop(held);
        assert!(gate.reserve(a).is_some());
        let mut held = Vec::new();
        for i in 0..MAX_PENDING {
            let peer = PeerId([(i / MAX_PENDING_PER_PEER) as u8 + 10; 32]);
            held.push(gate.reserve(peer).unwrap());
        }
        assert!(gate.reserve(PeerId([99; 32])).is_none());
    }
}
