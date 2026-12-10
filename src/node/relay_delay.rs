//! Relay delay at waypoints (`docs/spec/routing.md`, "Origin hiding without
//! cover traffic").
//!
//! A circuit's initiator can ask a waypoint to hold the cells it forwards on
//! that circuit for an exponentially distributed time. Each direction of a
//! circuit is a FIFO: a cell is never released before the one ahead of it, so
//! order is kept. Cells over a cap are dropped, never sent early, since
//! sending early would expose the timing the delay is there to hide.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rand::Rng;

use super::sender::{Queue, Sender};
use crate::circuit::CircuitKey;
use crate::types::PeerId;

/// Largest mean delay a waypoint grants; larger requests are clamped.
pub(crate) const MAX_RELAY_DELAY_MS: u16 = 200;
/// A single delay is at most this many times the mean.
const DELAY_CAP_FACTOR: f64 = 4.0;
/// Most cells held for one circuit direction.
const MAX_HELD_PER_DIRECTION: usize = 256;
/// Most cells held on the node.
const MAX_HELD_TOTAL: usize = 16384;

struct Direction {
    queue: VecDeque<(Instant, PeerId, Vec<u8>)>,
    /// Release time of the newest queued cell; a later cell never goes before it.
    last_release: Instant,
    /// A drain task owns this direction. Exactly one runs while it is set.
    draining: bool,
}

#[derive(Default)]
struct State {
    directions: HashMap<CircuitKey, Direction>,
    total: usize,
}

/// Cells being held by this node as a waypoint.
#[derive(Clone)]
pub(crate) struct RelayDelay {
    state: Arc<Mutex<State>>,
    sender: Sender,
    /// Cells ever held (testing and stats).
    held_total: Arc<AtomicU64>,
}

/// One draw: `min(Exp(mean), 4 · mean)`.
fn draw(mean: Duration) -> Duration {
    let u: f64 = rand::thread_rng().gen_range(f64::EPSILON..=1.0);
    let factor = (-u.ln()).min(DELAY_CAP_FACTOR);
    mean.mul_f64(factor)
}

impl RelayDelay {
    pub(crate) fn new(sender: Sender) -> Self {
        Self {
            state: Arc::new(Mutex::new(State::default())),
            sender,
            held_total: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Hold `data` for `next_hop`, forwarded on the circuit direction `key`
    /// with a mean delay of `mean_ms` (clamped). Returns false when a cap
    /// drops it.
    pub(crate) fn hold(&self, key: CircuitKey, mean_ms: u16, next_hop: PeerId, data: Vec<u8>) -> bool {
        let mean = Duration::from_millis(mean_ms.min(MAX_RELAY_DELAY_MS) as u64);
        let now = Instant::now();
        let start_drain = {
            let mut state = self.state.lock().unwrap();
            if state.total >= MAX_HELD_TOTAL {
                return false;
            }
            let direction = state.directions.entry(key).or_insert_with(|| Direction {
                queue: VecDeque::new(),
                last_release: now,
                draining: false,
            });
            if direction.queue.len() >= MAX_HELD_PER_DIRECTION {
                return false;
            }
            let release = (now + draw(mean)).max(direction.last_release);
            direction.last_release = release;
            direction.queue.push_back((release, next_hop, data));
            let start = !direction.draining;
            direction.draining = true;
            state.total += 1;
            start
        };
        self.held_total.fetch_add(1, Ordering::Relaxed);
        // One drain task per direction with cells queued. It removes the
        // direction and exits, under the lock, once the queue is empty.
        if start_drain {
            let this = self.clone();
            tokio::spawn(async move { this.drain(key).await });
        }
        true
    }

    async fn drain(self, key: CircuitKey) {
        loop {
            let release = {
                let mut state = self.state.lock().unwrap();
                let front = state.directions.get(&key).and_then(|d| d.queue.front().map(|c| c.0));
                match front {
                    Some(release) => release,
                    None => {
                        state.directions.remove(&key);
                        return;
                    }
                }
            };
            tokio::time::sleep_until(tokio::time::Instant::from_std(release)).await;
            let popped = {
                let mut state = self.state.lock().unwrap();
                let popped = state
                    .directions
                    .get_mut(&key)
                    .and_then(|d| d.queue.pop_front());
                if popped.is_some() {
                    state.total -= 1;
                }
                popped
            };
            let Some((_, next_hop, data)) = popped else {
                continue;
            };
            // Loss here is safe: reliable channels retain the plaintext until
            // its ACK.
            let _ = self.sender.to_peer(&next_hop, &data, Queue::Data).await;
        }
    }

    /// Cells ever held (testing and stats).
    pub(crate) fn held_total(&self) -> u64 {
        self.held_total.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn draws_are_capped_at_four_means() {
        let mean = Duration::from_millis(50);
        for _ in 0..10_000 {
            assert!(draw(mean) <= mean * 4);
        }
    }

    #[test]
    fn draws_average_near_the_mean() {
        let mean = Duration::from_millis(100);
        let n = 20_000;
        let total: Duration = (0..n).map(|_| draw(mean)).sum();
        let avg = total / n;
        // The cap at 4·mean trims the tail: E[min(Exp, 4)] = 1 − e⁻⁴ ≈ 0.98.
        assert!(avg > Duration::from_millis(90) && avg < Duration::from_millis(106), "{avg:?}");
    }
}
