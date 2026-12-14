use super::*;
use crate::suite::HashOps as _;
use zeroize::Zeroizing;

/// How long the initiator waits for CircuitCreated, resending CREATE every
/// `CREATE_RESEND_INTERVAL` meanwhile.
const CREATE_TIMEOUT: Duration = Duration::from_secs(8);
/// Least quiet time after a multi-cell message's last piece before its
/// missing pieces are asked for.
const REPAIR_GAP_MIN: Duration = Duration::from_millis(300);
/// Least time between two repair requests for one message: the answer has
/// to cross the circuit.
const REPAIR_RETRY_MIN: Duration = Duration::from_secs(1);
const CREATE_RESEND_INTERVAL: Duration = Duration::from_secs(1);
/// Floor for one EXTEND step's wait; see [`Node::extend_step_timeout`].
const EXTEND_STEP_FLOOR: Duration = Duration::from_millis(1500);
/// Per built hop allowance in an EXTEND step's wait, on top of airtime.
const EXTEND_PER_HOP: Duration = Duration::from_millis(500);
/// Tries at one EXTEND step before the circuit fails. Between tries the
/// circuit is truncated back to the hops already built.
const EXTEND_ATTEMPTS: usize = 3;
/// Tries at getting TRUNCATED back from the last built hop.
const TRUNCATE_ATTEMPTS: usize = 3;
/// How long a hop keeps its CircuitCreated reply for answering resent CREATEs.
pub(super) const CREATED_REPLY_TTL: Duration = Duration::from_secs(30);
/// Legs a relay holds waiting for their CREATED (routed CREATEs, EXTENDs),
/// and cached CREATED replies.
pub(super) const MAX_PENDING_LEGS: usize = 16 * 1024;
/// How long a CREATE's ephemeral key is remembered to catch loops.
pub(super) const CREATE_KEY_TTL: Duration = Duration::from_secs(30);
/// Ephemeral keys remembered at once.
pub(super) const MAX_CREATE_KEYS: usize = 16 * 1024;
/// A routed CREATE not answered in this time is torn down.
pub(super) const ROUTED_CREATE_TIMEOUT: Duration = Duration::from_secs(30);
/// A relay or endpoint entry that carries no cell for this long is torn
/// down. Live circuits send keepalive padding far more often.
pub(super) const RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(600);
/// The longest hold time this node grants a layer it is the end of
/// (`docs/spec/multipath.md`, "Hold time").
pub(super) const HOLD_GRANT_MAX: Duration = Duration::from_secs(900);
/// The hold time an identity asks for unless set otherwise.
/// Bytes of a Padding cell's data a hop echoes: a probe's nonce.
const PADDING_ECHO_MAX: usize = 16;
pub const HOLD_REQUEST_DEFAULT: Duration = Duration::from_secs(300);
/// Detached layers kept at most, per node and per neighbour their leg went
/// through. Beyond either, the oldest is freed.
pub(super) const MAX_DETACHED: usize = 1024;
pub(super) const MAX_DETACHED_PER_PEER: usize = 64;
/// How long a connection keeps trying a destination it knows how to reach
/// (a route or an address) but can't build a circuit to yet. After a link
/// dies, routes reconverge and addresses are republished well inside this,
/// which is well inside a TCP connect timeout (~127 s).
const CONNECT_PERSIST: Duration = Duration::from_secs(60);
/// Pause between rounds of build attempts, doubling up to the max.
const CONNECT_ROUND_GAP: Duration = Duration::from_secs(1);
const CONNECT_ROUND_GAP_MAX: Duration = Duration::from_secs(8);

/// Empty StreamRefused replies retain their legacy fallback behavior.
/// StreamRefused reason byte: the destination's firewall refused the port.
pub(super) const REFUSED_BY_FIREWALL: u8 = 1;
pub(super) const FIREWALL_REFUSAL: &[u8] = &[REFUSED_BY_FIREWALL];

/// The outcome of claiming a stream slot for an incoming STREAM_BEGIN.
enum StreamAdmission {
    /// The circuit already has a stream (a retransmitted STREAM_BEGIN).
    Duplicate,
    Refused(String),
    Admitted,
}

enum ConnectFailure {
    NoCircuit,
    StreamFailed,
    FirewallRefused,
}

/// Failed or cancelled handshakes must not leave circuits and waiters behind.
pub(super) struct CircuitAttemptGuard {
    circuit_id: u32,
    circuits: CircuitState,
    endpoints: EndpointState,
    first_hop: Option<PeerId>,
    sender: super::sender::Sender,
    pub(super) armed: bool,
}

type LayerCandidate = (crate::suite::Choice, tarnet_api::types::KemAlgo);

/// `all` narrowed to the entries `ok` accepts, or `all` if none is.
fn keep<T: Copy>(all: Vec<T>, ok: &dyn Fn(&T) -> bool) -> Vec<T> {
    let some: Vec<T> = all.iter().copied().filter(|x| ok(x)).collect();
    if some.is_empty() { all } else { some }
}

/// See [`Node::hop_candidates`]: `first`, then combinations stepping every
/// list forward together (any one refused primitive is passed within a few
/// tries), then the rest of the hash × cipher × KEM product, so some
/// candidate avoids any combination of refusals that leaves a pair. Rotated
/// left by `skip`.
fn layer_candidates(
    first: LayerCandidate,
    hashes: &[tarnet_api::suite::HashId],
    ciphers: &[tarnet_api::suite::CipherId],
    kems: &[tarnet_api::types::KemAlgo],
    skip: usize,
) -> Vec<LayerCandidate> {
    let mut out = vec![first];
    let at = |len: usize, pos: Option<usize>, i: usize| (pos.unwrap_or(0) + i) % len;
    let (h0, c0, k0) = (
        hashes.iter().position(|h| *h == first.0.hash),
        ciphers.iter().position(|x| *x == first.0.cipher),
        kems.iter().position(|k| *k == first.1),
    );
    let n = hashes.len().max(ciphers.len()).max(kems.len());
    for i in 1..n.max(2) {
        let cand = (
            crate::suite::Choice {
                hash: hashes[at(hashes.len(), h0, i)],
                cipher: ciphers[at(ciphers.len(), c0, i)],
            },
            kems[at(kems.len(), k0, i)],
        );
        if !out.contains(&cand) {
            out.push(cand);
        }
    }
    for h in hashes {
        for x in ciphers {
            for k in kems {
                let cand = (crate::suite::Choice { hash: *h, cipher: *x }, *k);
                if !out.contains(&cand) {
                    out.push(cand);
                }
            }
        }
    }
    let len = out.len();
    out.rotate_left(skip % len);
    out
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn layer_candidates_skip_any_one_refused_primitive() {
        use tarnet_api::suite::{CipherId, HashId};
        use tarnet_api::types::KemAlgo;
        let hashes = [HashId::Blake2b256, HashId::Shake256];
        let ciphers = [CipherId::ChaCha, CipherId::Aes, CipherId::Serpent];
        let kems = [KemAlgo::MlKem1024P521, KemAlgo::Hqc256P521];
        let first = (crate::suite::Choice { hash: HashId::Blake2b256, cipher: CipherId::ChaCha }, KemAlgo::MlKem1024P521);
        let c = layer_candidates(first, &hashes, &ciphers, &kems, 0);
        assert_eq!(c[0], first);
        // The second differs from the first in every primitive.
        assert!(c[1].0.hash != first.0.hash && c[1].0.cipher != first.0.cipher && c[1].1 != first.1);
        // Every cipher shows up within three tries.
        let seen: std::collections::HashSet<_> = c.iter().take(3).map(|x| x.0.cipher).collect();
        assert_eq!(seen.len(), 3);
        // A failure remembered at this waypoint starts the next build later.
        assert_eq!(layer_candidates(first, &hashes, &ciphers, &kems, 1)[0], c[1]);
        // Any one hash with any one cipher refused (BLAKE2b-256 + AES, say)
        // still leaves a candidate.
        for h in hashes {
            for x in ciphers {
                assert!(c.iter().any(|y| y.0.hash != h && y.0.cipher != x), "{h:?} + {x:?}");
            }
        }
        // With one entry per list there is only the one candidate.
        assert_eq!(layer_candidates(first, &hashes[..1], &ciphers[..1], &kems[..1], 3), vec![first]);
    }

    fn circuit(peer: PeerId) -> OutboundCircuit {
        OutboundCircuit::new(
            peer,
            7,
            OnionLayers::new(vec![HopKey::derive(crate::suite::SuitePolicy::default().preferred(), &[42; 32], &[0; 32])]),
            vec![peer],
            CircuitPhase::Ready,
        )
    }

    #[test]
    fn backward_cells_open_by_origin_and_replays_are_rejected() {
        let mut outbound = circuit(PeerId([1; 64]));
        let first = outbound.layers.hops[0].clone();
        let last = HopKey::derive(crate::suite::SuitePolicy::default().preferred(), &[43; 32], &[0; 32]);
        outbound.layers.push(last.clone());
        let decode = |encoded: Vec<u8>| -> [u8; CELL_SIZE] {
            CircuitRelayMsg::from_bytes(&WireMessage::decode(&encoded).unwrap().payload)
                .unwrap()
                .data
                .try_into()
                .unwrap()
        };
        let seal = |mut keys: LayerKeys, counter, text: &[u8]| {
            let keys = &mut keys;
            decode(seal_backward_cell(
                keys,
                counter,
                7,
                &write_cell_body(RelayCellCommand::Repair, 0, text),
            ))
        };
        // A mid-path hop may answer only a single-cell repair.
        let first_reply = seal(first.backward.clone(), 0, b"first hop");
        let mut corrupted = first_reply;
        corrupted[3] ^= 1;
        assert!(outbound.recv_relay_message(&corrupted).is_err());
        let (origin, cell) = outbound.recv_relay_message(&first_reply).unwrap();
        assert_eq!((origin, cell.unwrap().data), (0, b"first hop".to_vec()));

        // The last hop's cell gains the first hop's layer on the way.
        let mut last_reply = seal(last.backward.clone(), 0, b"last hop");
        let mut relay = HopCrypto::new(first.backward.clone(), CryptoOp::Encrypt);
        assert!(relay.wrap(&mut last_reply));
        let (origin, cell) = outbound.recv_relay_message(&last_reply).unwrap();
        assert_eq!((origin, cell.unwrap().data), (1, b"last hop".to_vec()));
        assert!(outbound.recv_relay_message(&last_reply).is_err());
        // Each origin keeps its own replay window.
        assert!(outbound.recv_relay_message(&first_reply).is_err());
    }

    #[tokio::test]
    async fn inbound_id_collision_does_not_touch_another_peers_stream_or_waiter() {
        let node = Node::new(Keypair::generate());
        let local_peer = PeerId([1; 64]);
        let remote_peer = PeerId([2; 64]);
        node.circuits
            .outbound
            .lock()
            .await
            .insert(7, node.manage_circuit(7, circuit(local_peer)));
        let local_key = CircuitKey {
            circuit_id: 7,
            from_peer: local_peer,
        };
        let remote_key = CircuitKey {
            circuit_id: 7,
            from_peer: remote_peer,
        };
        node.circuits.table.lock().await.insert(
            remote_key,
            CircuitAction::Endpoint {
                assembler: Default::default(),
                crypto: None,
                origin_hop: remote_peer,
            },
        );
        let (local_tx, mut local_rx) = mpsc::channel(1);
        let (remote_tx, mut remote_rx) = mpsc::channel(1);
        node.endpoints
            .data_txs
            .lock()
            .await
            .extend([(local_key, local_tx), (remote_key, remote_tx)]);
        let (pending_tx, mut pending_rx) = oneshot::channel();
        node.circuits
            .pending_extends
            .lock()
            .await
            .insert(7, pending_tx);
        node.handle_circuit_destroy(
            remote_peer,
            &CircuitDestroyMsg::new(7).to_wire().payload,
        )
        .await
        .unwrap();
        assert!(remote_rx.recv().await.is_none());
        assert!(!local_rx.is_closed());
        assert!(pending_rx.try_recv().is_err());
        assert!(node.circuits.pending_extends.lock().await.contains_key(&7));
        assert!(node.circuits.outbound.lock().await.contains_key(&7));
        node.cleanup_peer_circuits(remote_peer).await;
        assert!(!local_rx.is_closed());
        assert!(node.circuits.pending_extends.lock().await.contains_key(&7));
        node.handle_circuit_destroy(
            local_peer,
            &CircuitDestroyMsg::new(7).to_wire().payload,
        )
        .await
        .unwrap();
        assert!(local_rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn foreign_destroy_does_not_close_outbound_stream() {
        let node = Node::new(Keypair::generate());
        let peer = Keypair::generate().peer_id();
        let stranger = Keypair::generate().peer_id();
        node.circuits
            .outbound
            .lock()
            .await
            .insert(7, node.manage_circuit(7, circuit(peer)));
        let (tx, mut rx) = mpsc::channel(1);
        node.endpoints.data_txs.lock().await.insert(
            CircuitKey {
                circuit_id: 7,
                from_peer: peer,
            },
            tx,
        );
        let payload = CircuitDestroyMsg::new(7).to_wire().payload;
        node.handle_circuit_destroy(stranger, &payload)
            .await
            .unwrap();
        assert!(node.circuits.outbound.lock().await.contains_key(&7));
        assert!(!rx.is_closed());
        node.handle_circuit_destroy(peer, &payload).await.unwrap();
        assert!(!node.circuits.outbound.lock().await.contains_key(&7));
        assert_eq!(rx.recv().await, None);
    }

    #[tokio::test]
    async fn destroy_removes_both_relay_directions() {
        let node = Node::new(Keypair::generate());
        let upstream = Keypair::generate().peer_id();
        let downstream = Keypair::generate().peer_id();
        let mut table = node.circuits.table.lock().await;
        table.insert(
            CircuitKey {
                circuit_id: 7,
                from_peer: upstream,
            },
            CircuitAction::Forward {
                next_hop: downstream,
                next_circuit_id: 8,
                crypto: None,
            },
        );
        table.insert(
            CircuitKey {
                circuit_id: 8,
                from_peer: downstream,
            },
            CircuitAction::Forward {
                next_hop: upstream,
                next_circuit_id: 7,
                crypto: None,
            },
        );
        drop(table);
        node.handle_circuit_destroy(
            upstream,
            &CircuitDestroyMsg::new(7).to_wire().payload,
        )
        .await
        .unwrap();
        assert!(node.circuits.table.lock().await.is_empty());
    }

    #[tokio::test]
    async fn idle_relay_entries_expire_but_busy_ones_stay() {
        let node = Node::new(Keypair::generate());
        let up = Keypair::generate().peer_id();
        let down = Keypair::generate().peer_id();
        let pair = |a: u32, b: u32| {
            [
                (
                    CircuitKey { circuit_id: a, from_peer: up },
                    CircuitAction::Forward { next_hop: down, next_circuit_id: b, crypto: None },
                ),
                (
                    CircuitKey { circuit_id: b, from_peer: down },
                    CircuitAction::Forward { next_hop: up, next_circuit_id: a, crypto: None },
                ),
            ]
        };
        {
            let mut table = node.circuits.table.lock().await;
            for (k, v) in pair(1, 2).into_iter().chain(pair(3, 4)) {
                table.insert(k, v);
            }
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
        // Circuit 3/4 carries a backward cell: both directions stay.
        node.circuits
            .table
            .lock()
            .await
            .lookup_mut(&CircuitKey { circuit_id: 4, from_peer: down });
        node.expire_idle_relay_entries(Duration::from_millis(50)).await;
        let table = node.circuits.table.lock().await;
        assert_eq!(table.len(), 2);
        assert!(table.lookup(&CircuitKey { circuit_id: 3, from_peer: up }).is_some());
    }

    #[tokio::test]
    async fn create_failure_cleans_up_pending_handshake() {
        let node = Node::new(Keypair::generate());
        let peer = Keypair::generate().peer_id();
        assert!(node.build_circuit(peer, vec![peer]).await.is_err());
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if node.circuits.pending_extends.lock().await.is_empty()
                    && node.circuits.pending_create_peers.lock().await.is_empty()
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("failed CREATE leaked its pending entries");
    }

    #[tokio::test]
    async fn foreign_created_does_not_consume_pending_handshake() {
        let node = Node::new(Keypair::generate());
        let peer = Keypair::generate().peer_id();
        let stranger = Keypair::generate().peer_id();
        let (tx, mut rx) = oneshot::channel();
        node.circuits.pending_extends.lock().await.insert(7, tx);
        node.circuits
            .pending_create_peers
            .lock()
            .await
            .insert(7, peer);
        let payload = CircuitCreatedMsg {
            circuit_id: 7,
            encrypted_reply: vec![1, 2, 3],
        }
        .to_wire()
        .payload;
        node.handle_circuit_created(stranger, &payload)
            .await
            .unwrap();
        assert!(rx.try_recv().is_err());
        assert!(node.circuits.pending_extends.lock().await.contains_key(&7));
        node.handle_circuit_created(peer, &payload).await.unwrap();
        assert_eq!(rx.await.unwrap(), vec![1, 2, 3]);
    }

    #[tokio::test]
    async fn sender_exits_when_queued_data_loses_its_circuit() {
        let node = Node::new(Keypair::generate());
        let peer = Keypair::generate().peer_id();
        node.circuits
            .outbound
            .lock()
            .await
            .insert(7, node.manage_circuit(7, circuit(peer)));
        let conn = node
            .circuit_connection(
                node.default_service_id().await,
                tarnet_api::service::PortMode::ReliableOrdered,
                "80",
                7,
            )
            .await;
        node.circuits.outbound.lock().await.remove(&7);
        conn.send(b"queued data").await.unwrap();
        assert!(tokio::time::timeout(Duration::from_secs(1), conn.recv())
            .await
            .expect("sender waited forever on a missing circuit")
            .is_err());
        assert!(node.endpoints.streams.lock().await.is_empty());
    }

    #[tokio::test]
    async fn lost_peer_closes_outbound_stream_immediately() {
        let node = Node::new(Keypair::generate());
        let peer = Keypair::generate().peer_id();
        node.circuits
            .outbound
            .lock()
            .await
            .insert(7, node.manage_circuit(7, circuit(peer)));
        let (tx, mut rx) = mpsc::channel(1);
        node.endpoints.data_txs.lock().await.insert(
            CircuitKey {
                circuit_id: 7,
                from_peer: peer,
            },
            tx,
        );
        node.cleanup_peer_circuits(peer).await;
        assert!(node.circuits.outbound.lock().await.is_empty());
        assert_eq!(rx.recv().await, None);
    }

    #[tokio::test]
    async fn stream_setup_failure_cleans_up_receive_channel() {
        let node = Node::new(Keypair::generate());
        let peer = Keypair::generate().peer_id();
        node.circuits
            .outbound
            .lock()
            .await
            .insert(7, node.manage_circuit(7, circuit(peer)));
        assert!(node
            .setup_circuit_connection(
                node.default_service_id().await,
                tarnet_api::service::PortMode::ReliableOrdered,
                "80",
                7,
                &Keypair::generate(),
            )
            .await
            .is_err());
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if node.endpoints.data_txs.lock().await.is_empty()
                    && node.endpoints.pending_connects.lock().await.is_empty()
                    && node.circuits.outbound.lock().await.is_empty()
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("failed stream setup leaked state");
    }

    #[tokio::test]
    async fn rendezvous_without_introduction_points_returns_error() {
        let node = Node::new(Keypair::generate());
        assert!(node
            .connect_via_rendezvous(
                node.default_service_id().await,
                tarnet_api::service::PortMode::ReliableOrdered,
                "80",
                &[],
                1,
            )
            .await
            .is_err());
    }
}

impl Drop for CircuitAttemptGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let id = self.circuit_id;
        let circuits = self.circuits.clone();
        let endpoints = self.endpoints.clone();
        let first_hop = self.first_hop;
        let sender = self.sender.clone();
        tokio::spawn(async move {
            circuits.pending_extends.lock().await.remove(&id);
            circuits.pending_create_peers.lock().await.remove(&id);
            endpoints.pending_connects.lock().await.remove(&id);
            let peer = first_hop.or(circuits.outbound.lock().await.get(&id).map(|c| c.first_hop));
            if let Some(peer) = peer {
                endpoints
                    .close_stream(CircuitKey {
                        circuit_id: id,
                        from_peer: peer,
                    })
                    .await;
            }
            let removed = circuits.outbound.lock().await.remove(&id);
            if removed.is_none() {
                if let Some(peer) = first_hop {
                    let destroy = CircuitDestroyMsg::new(id).to_wire().encode();
                    let _ = sender
                        .to_peer(&peer, &destroy, super::sender::Queue::Critical)
                        .await;
                }
            }
        });
    }
}

/// Seal a relay cell at this hop for the circuit initiator. Returns the
/// encoded wire message.
pub(super) fn seal_backward_cell(
    keys: &mut LayerKeys,
    counter: u64,
    circuit_id: u32,
    body: &[u8; CELL_BODY_SIZE],
) -> Vec<u8> {
    encode_circuit_relay_cell(circuit_id, &seal_outward(keys, counter, body))
}

impl super::HopBackward {
    /// Seal `body` at this hop for the circuit initiator, taking the next
    /// backward counter. `None` once the counter is exhausted.
    pub(super) fn seal(&mut self, circuit_id: u32, body: &[u8; CELL_BODY_SIZE]) -> Option<Vec<u8>> {
        let n = self.counter;
        self.counter = n.checked_add(1)?;
        Some(seal_backward_cell(&mut self.keys, n, circuit_id, body))
    }
}

/// Handle a STREAM_BEGIN again once the client's certificate has arrived
/// (boxed: the handler's own future can't contain itself).
fn stream_begin_again(
    node: Arc<Node>,
    from: PeerId,
    circuit_id: u32,
    payload: Vec<u8>,
) -> futures_util::future::BoxFuture<'static, Result<()>> {
    Box::pin(async move { node.handle_stream_begin(from, circuit_id, &payload, false).await })
}

impl Node {
    pub(super) fn circuit_attempt_guard(&self, circuit_id: u32) -> CircuitAttemptGuard {
        CircuitAttemptGuard {
            circuit_id,
            circuits: self.circuits.clone(),
            endpoints: self.endpoints.clone(),
            first_hop: None,
            sender: self.sender.clone(),
            armed: true,
        }
    }
    // ── Circuit message handlers ──

    /// Handle an incoming CircuitRelay cell: look up forwarding table, rewrite circuit_id, forward.
    /// `payload` is the raw wire payload: circuit_id(4 BE) || cell_data.
    /// We parse circuit_id and borrow cell_data directly to avoid allocating a Vec.
    pub(super) async fn handle_circuit_relay(&self, from: PeerId, payload: &[u8]) -> Result<()> {
        if payload.len() < 4 {
            return Err(Error::Wire("CircuitRelay too short".into()));
        }
        let circuit_id = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
        // Every cell is CELL_SIZE on every hop; anything else is dropped, so a
        // relay can't mark a circuit by changing cell sizes.
        let Ok(mut cell) = <[u8; CELL_SIZE]>::try_from(&payload[4..]) else {
            log::debug!("CircuitRelay of wrong size from {:?}, dropping", from);
            return Ok(());
        };

        let leg = CircuitKey {
            circuit_id,
            from_peer: from,
        };

        let mut table = self.circuits.table.lock().await;
        // A reattached layer keeps its first key; the live leg maps to it.
        let key = table.resolve(&leg);
        let (circuit_id, from) = (key.circuit_id, key.from_peer);
        match table.lookup_mut(&key) {
            Some(CircuitAction::Forward {
                next_hop,
                next_circuit_id,
                crypto,
            }) => {
                let next = CircuitKey { circuit_id: *next_circuit_id, from_peer: *next_hop };
                match crypto {
                    Some(hop) if hop.op == CryptoOp::Decrypt => match hop.peel(&mut cell) {
                        Peeled::Replayed => return Ok(()),
                        Peeled::Through => {
                            if let Some(wrap) = hop.splice.as_mut() {
                                if !wrap.wrap(&mut cell) {
                                    return Ok(());
                                }
                            }
                        }
                        // A forwarding hop still recognises TRUNCATE addressed
                        // to it: the initiator uses it to undo an EXTEND whose
                        // reply never came.
                        // And REPAIR: its EXTENDED reply, sent once it began
                        // forwarding, may have lost pieces.
                        // And probes and deliberate teardown
                        // (`docs/spec/multipath.md`).
                        Peeled::Mine(body) => {
                            drop(table);
                            match RelayPiece::from_cell(&body) {
                                Ok(p) if p.command == RelayCellCommand::Truncate => {
                                    return self.handle_truncate(from, circuit_id).await;
                                }
                                Ok(p) if p.command == RelayCellCommand::Repair && !p.more => {
                                    return self.answer_repair(from, circuit_id, &p.data).await;
                                }
                                Ok(p) if p.command == RelayCellCommand::Padding => {
                                    let echo = &p.data[..p.data.len().min(PADDING_ECHO_MAX)];
                                    return self
                                        .send_endpoint_relay_cell(from, circuit_id, RelayCellCommand::Padding, echo)
                                        .await;
                                }
                                Ok(p) if p.command == RelayCellCommand::Close => {
                                    self.free_layer(key).await;
                                    return Ok(());
                                }
                                _ => return Ok(()),
                            }
                        }
                    },
                    Some(hop) => {
                        if !hop.wrap(&mut cell) {
                            return Ok(());
                        }
                    }
                    None => {}
                }
                // Toward a reattached layer's upstream side, the live leg;
                // nothing while that layer is detached.
                let Some(out) = table.live_leg(&next) else {
                    return Ok(());
                };
                drop(table);
                let encoded = encode_circuit_relay_cell(out.circuit_id, &cell);
                self.stats.record_relay();
                self.send_to_peer(&out.from_peer, &encoded).await
            }
            Some(CircuitAction::Endpoint {
                crypto: Some(hop), ..
            }) => {
                let Peeled::Mine(body) = hop.peel(&mut cell) else {
                    return Ok(());
                };
                let promoted = hop.take_promoted();
                drop(table);
                if promoted {
                    self.adopt_rekeyed_backward(circuit_id, from).await;
                }
                self.handle_endpoint_relay_cell(from, circuit_id, &body)
                    .await
            }
            Some(CircuitAction::Endpoint { crypto: None, .. }) => Ok(()),
            None => {
                drop(table);

                // Check if this is a backward cell for an outbound circuit we initiated.
                let mut circuits = self.circuits.outbound.lock().await;
                let Some(circuit) = circuits.get_mut(&circuit_id).filter(|c| from == c.first_hop) else {
                    drop(circuits);
                    log::debug!(
                        "Unknown circuit_id {} from {:?}, dropping",
                        circuit_id,
                        from
                    );
                    return Ok(());
                };
                let decoded = circuit.recv_relay_message(&cell);
                if decoded.is_ok() {
                    circuit.last_activity = Instant::now();
                }
                let from_live = circuit.leg().0;
                if let Some(watcher) = circuit.assembler.start_watching() {
                    let end = super::certs::CircuitEnd::Initiator { circuit_id };
                    self.watch_relay_partials(end, from_live, watcher);
                }
                if let Ok((origin, Some(rc))) = &decoded {
                    if rc.command == RelayCellCommand::Repair {
                        let (fh, cid, cells) = circuit.repair_cells(*origin, &rc.data);
                        drop(circuits);
                        self.send_circuit_cells(&fh, cid, &cells, sender::Queue::Critical).await?;
                        return Ok(());
                    }
                }
                drop(circuits);
                match decoded {
                    // Piece of a multi-cell message; more to come.
                    Ok((_, None)) => Ok(()),
                    Ok((origin, Some(relay_cell))) => {
                        self.handle_initiator_cell(from, circuit_id, origin, relay_cell).await
                    }
                    Err(_) => {
                        log::warn!("Backward relay cell parse failed circuit={}", circuit_id);
                        log::debug!(
                            "Unknown circuit_id {} from {:?}, dropping",
                            circuit_id,
                            from
                        );
                        Ok(())
                    }
                }
            }
        }
    }

    /// Handle a complete relay message from the far end of a circuit we
    /// initiated.
    async fn handle_initiator_cell(&self, from: PeerId, circuit_id: u32, origin: usize, relay_cell: RelayCell) -> Result<()> {
        let key = CircuitKey {
            circuit_id,
            from_peer: from,
        };
        if relay_cell.stream_id != 0 {
            // Streams other than 0 are for a later release (several streams
            // per circuit, resumed streams); never mix them into stream 0.
            return Ok(());
        }
        match relay_cell.command {
            // A probe's echo, or an idle circuit's keepalive answer.
            RelayCellCommand::Padding => {
                self.probe_answered(circuit_id, origin, &relay_cell.data);
                Ok(())
            }
            RelayCellCommand::LegLost => {
                self.leg_lost(circuit_id, origin).await;
                Ok(())
            }
            RelayCellCommand::Truncated => {
                let mut pending = self.circuits.pending_truncates.lock().await;
                if let Some(tx) = pending.remove(&circuit_id) {
                    let _ = tx.send(());
                }
                Ok(())
            }
            // The one waiting on this circuit (circuit construction, intro
            // registration, introduction, rendezvous join) gets the reply.
            RelayCellCommand::Extended
            | RelayCellCommand::IntroRegistered
            | RelayCellCommand::IntroduceAck
            | RelayCellCommand::RendezvousJoined => {
                if relay_cell.command == RelayCellCommand::Extended {
                    if let Some(tx) = self.circuits.repair_extends.lock().await.remove(&circuit_id) {
                        let _ = tx.send(relay_cell.data);
                        return Ok(());
                    }
                }
                let mut pending = self.circuits.pending_extends.lock().await;
                if let Some(tx) = pending.remove(&circuit_id) {
                    let _ = tx.send(relay_cell.data);
                }
                Ok(())
            }
            RelayCellCommand::LayerRekey => {
                self.handle_layer_rekey_on_circuit(circuit_id, &relay_cell.data).await
            }
            RelayCellCommand::LayerRekeyed => {
                let waiting = self.circuits.pending_layer_rekeys.lock().await.remove(&circuit_id);
                if let Some(tx) = waiting {
                    let _ = tx.send(relay_cell.data);
                }
                Ok(())
            }
            RelayCellCommand::Data => self.handle_stream_data(key, &relay_cell.data).await,
            RelayCellCommand::StreamAck => self.handle_stream_ack(key, &relay_cell.data).await,
            RelayCellCommand::StreamDataAck => {
                self.handle_stream_data_ack(key, &relay_cell.data).await
            }
            RelayCellCommand::RendezvousReady => {
                // The first READY carries the client's proof to
                // the service task, which verifies it and then
                // answers; a retransmitted READY after that
                // only needs the answer again, once the
                // proof has been accepted.
                let waiting = self.circuits.pending_extends.lock().await.remove(&circuit_id);
                if let Some(tx) = waiting {
                    let _ = tx.send(relay_cell.data);
                } else if self.circuits.outbound.lock().await.get(&circuit_id)
                    .is_some_and(|circuit| circuit.client_ready_verified)
                {
                    self.send_circuit_data_cmd(circuit_id, RelayCellCommand::StreamConnected, &[])
                        .await?;
                }
                Ok(())
            }
            RelayCellCommand::StreamConnected => {
                let mut pending = self.endpoints.pending_connects.lock().await;
                if let Some(tx) = pending.remove(&circuit_id) {
                    let _ = tx.send(StreamConnectReply::Connected);
                }
                Ok(())
            }
            RelayCellCommand::StreamRefused => {
                let mut pending = self.endpoints.pending_connects.lock().await;
                if let Some(tx) = pending.remove(&circuit_id) {
                    let reply = if relay_cell.data.first() == Some(&REFUSED_BY_FIREWALL) {
                        StreamConnectReply::FirewallRefused
                    } else {
                        StreamConnectReply::Refused
                    };
                    let _ = tx.send(reply);
                }
                Ok(())
            }
            RelayCellCommand::StreamEnd => {
                // The endpoint closed the stream (backend EOF, dial
                // failed, or backend restart). Drop the data channel
                // so the app's recv() errors and splice() resets the
                // local client (e.g. Chromium) socket — without this,
                // the client keeps reusing a dead pooled connection.
                self.endpoints.close_stream(key).await;
                Ok(())
            }
            RelayCellCommand::Introduce => {
                // INTRODUCE forwarded to us (the hidden service) through
                // our intro point circuit. Answering takes a circuit build,
                // so it runs off this circuit's queue, a few at a time.
                let node = self.upgrade_self();
                let permit = self.hidden.introduce_slots.clone().try_acquire_owned();
                match (node, permit) {
                    (Some(node), Ok(permit)) => {
                        tokio::spawn(async move {
                            node.handle_introduce_at_service(circuit_id, &relay_cell.data)
                                .await;
                            drop(permit);
                        });
                    }
                    _ => log::debug!("INTRODUCE dropped: too many in progress"),
                }
                Ok(())
            }
            RelayCellCommand::CertRequest => {
                self.handle_circuit_cert_request(
                    super::certs::CircuitEnd::Initiator { circuit_id },
                    &relay_cell.data,
                )
                .await
            }
            RelayCellCommand::CertData => self.handle_circuit_cert_data(None, circuit_id, &relay_cell.data),
            _ => {
                log::debug!(
                    "Backward relay cell: circuit_id={}, cmd={:?}",
                    circuit_id,
                    relay_cell.command
                );
                Ok(())
            }
        }
    }

    /// Handle a relay cell addressed to us as a circuit's endpoint.
    async fn handle_endpoint_relay_cell(
        &self,
        from: PeerId,
        circuit_id: u32,
        body: &[u8; CELL_BODY_SIZE],
    ) -> Result<()> {
        let key = CircuitKey {
            circuit_id,
            from_peer: from,
        };
        let piece = match RelayPiece::from_cell(body) {
            Ok(piece) => piece,
            Err(e) => {
                log::debug!(
                    "Relay cell parse failed at endpoint circuit_id={}: {}",
                    circuit_id,
                    e
                );
                return Ok(());
            }
        };
        // Pieces of a larger message are held on the circuit entry, so they
        // go away with the circuit.
        let (relay_cell, watcher) = {
            let mut table = self.circuits.table.lock().await;
            let Some(CircuitAction::Endpoint { assembler, .. }) = table.lookup_mut(&key) else {
                return Ok(());
            };
            let relay_cell = assembler.push(piece);
            (relay_cell, assembler.start_watching())
        };
        if let Some(watcher) = watcher {
            let end = super::certs::CircuitEnd::Endpoint { from, circuit_id };
            self.watch_relay_partials(end, from, watcher);
        }
        let Some(relay_cell) = relay_cell else {
            return Ok(());
        };
        if relay_cell.stream_id != 0 {
            // See `handle_initiator_cell`: stream 0 is the only one today.
            return Ok(());
        }

        match relay_cell.command {
            RelayCellCommand::Repair => {
                self.answer_repair(from, circuit_id, &relay_cell.data).await
            }
            RelayCellCommand::Truncate => self.handle_truncate(from, circuit_id).await,
            RelayCellCommand::Extend => {
                self.handle_extend_at_relay(from, circuit_id, &relay_cell.data)
                    .await
            }
            RelayCellCommand::Data => self.handle_stream_data(key, &relay_cell.data).await,
            RelayCellCommand::StreamAck => self.handle_stream_ack(key, &relay_cell.data).await,
            RelayCellCommand::StreamDataAck => {
                self.handle_stream_data_ack(key, &relay_cell.data).await
            }
            RelayCellCommand::StreamBegin => {
                self.handle_stream_begin(from, circuit_id, &relay_cell.data, true)
                    .await
            }
            RelayCellCommand::StreamEnd => {
                self.endpoints.close_stream(key).await;
                Ok(())
            }
            RelayCellCommand::Introduce => {
                self.handle_introduce(from, circuit_id, &relay_cell.data)
                    .await
            }
            RelayCellCommand::IntroRegister => {
                self.handle_intro_register(from, circuit_id, &relay_cell.data)
                    .await
            }
            RelayCellCommand::RendezvousEstablish => {
                self.handle_rendezvous_establish(from, circuit_id, &relay_cell.data)
                    .await
            }
            RelayCellCommand::RendezvousJoin => {
                self.handle_rendezvous_join(from, circuit_id, &relay_cell.data)
                    .await
            }
            RelayCellCommand::LayerRekey => {
                self.handle_layer_rekey_at_endpoint(from, circuit_id, &relay_cell.data)
                    .await
            }
            RelayCellCommand::Padding => {
                // Echo padding back to the initiator: keepalive and probes.
                // A probe's nonce comes back with it.
                let echo = &relay_cell.data[..relay_cell.data.len().min(PADDING_ECHO_MAX)];
                self.send_endpoint_relay_cell(from, circuit_id, RelayCellCommand::Padding, echo)
                    .await
            }
            RelayCellCommand::Close => {
                self.free_layer(key).await;
                Ok(())
            }
            RelayCellCommand::CertRequest => {
                self.handle_circuit_cert_request(super::certs::CircuitEnd::Endpoint { from, circuit_id }, &relay_cell.data)
                    .await
            }
            RelayCellCommand::CertData => self.handle_circuit_cert_data(Some(from), circuit_id, &relay_cell.data),
            _ => {
                log::debug!(
                    "Unhandled relay cell command {:?} at endpoint",
                    relay_cell.command
                );
                Ok(())
            }
        }
    }

    /// Send a relay cell back from a circuit endpoint to the initiator.
    pub(super) async fn send_endpoint_relay_cell(
        &self,
        from: PeerId,
        circuit_id: u32,
        command: RelayCellCommand,
        data: &[u8],
    ) -> Result<()> {
        let message = RelayCell {
            command,
            stream_id: 0,
            data: data.to_vec(),
        };
        let pieces = message.pieces()?;
        if pieces.len() > 1 {
            let key = CircuitKey {
                circuit_id,
                from_peer: from,
            };
            if let Some(sent) = self.circuits.table.lock().await.sent_mut(&key) {
                sent.record((), &pieces, Instant::now());
            }
        }
        self.send_backward_pieces(from, circuit_id, &pieces).await
    }

    /// Resend the pieces a `Repair` from the originator says are missing
    /// from a message we sent back on this circuit.
    async fn answer_repair(&self, from: PeerId, circuit_id: u32, data: &[u8]) -> Result<()> {
        let key = CircuitKey {
            circuit_id,
            from_peer: from,
        };
        let pieces = match crate::circuit::parse_repair(data) {
            Some((slot, have)) => self
                .circuits
                .table
                .lock()
                .await
                .sent_mut(&key)
                .map(|sent| sent.missing((), slot, have, Instant::now()))
                .unwrap_or_default(),
            None => return Ok(()),
        };
        self.send_backward_pieces(from, circuit_id, &pieces).await
    }

    async fn send_backward_pieces(&self, from: PeerId, circuit_id: u32, pieces: &[crate::circuit::RelayPiece]) -> Result<()> {
        for piece in pieces {
            let (to, encoded) = self
                .seal_backward(circuit_id, from, &piece.to_cell())
                .await
                .ok_or_else(|| Error::Protocol("no backward keys or live leg for circuit".into()))?;
            self.send_to_peer_critical(&to, &encoded).await?;
        }
        Ok(())
    }

    /// How long a partial message waits with nothing arriving before its
    /// missing pieces are asked for, and between asks, on a circuit whose
    /// cells come from `neighbour`. A message's pieces are sent back to
    /// back, so a quiet spell of a few cell times means the rest was lost.
    async fn repair_timing(&self, neighbour: &PeerId) -> (Duration, Duration) {
        let airtime = self
            .links
            .lock()
            .await
            .get(neighbour)
            .map(|l| l.message_airtime(crate::onion::CELL_SIZE + 4))
            .unwrap_or_default();
        let gap = (airtime * 4).max(REPAIR_GAP_MIN);
        let retry = (airtime * 16).max(REPAIR_RETRY_MIN);
        (gap, retry)
    }

    /// Watch all partial messages for this circuit direction in one task.
    fn watch_relay_partials(&self, end: super::certs::CircuitEnd, neighbour: PeerId, watcher: Arc<()>) {
        use super::certs::CircuitEnd;
        use crate::circuit::RepairStep;

        let Some(node) = self.upgrade_self() else { return };
        tokio::spawn(async move {
            let (gap, retry) = node.repair_timing(&neighbour).await;
            loop {
                let now = Instant::now();
                let step = match end {
                    CircuitEnd::Endpoint { from, circuit_id } => {
                        let key = CircuitKey { circuit_id, from_peer: from };
                        match node.circuits.table.lock().await.lookup_mut(&key) {
                            Some(CircuitAction::Endpoint { assembler, .. }) => assembler.repair(&watcher, now, gap, retry),
                            _ => RepairStep::Gone,
                        }
                    }
                    CircuitEnd::Initiator { circuit_id } => {
                        match node.circuits.outbound.lock().await.get_mut(&circuit_id) {
                            Some(c) => c.assembler.repair(&watcher, now, gap, retry),
                            None => RepairStep::Gone,
                        }
                    }
                };
                match step {
                    RepairStep::Gone => break,
                    // Recheck at the minimum gap so a newly arrived partial
                    // doesn't wait for a different message's repair timer.
                    RepairStep::Wait(at) => tokio::time::sleep_until(at.min(now + gap).into()).await,
                    RepairStep::Ask(payload) => {
                        let _ = node.send_cert_cell(end, RelayCellCommand::Repair, &payload).await;
                    }
                }
            }
        });
    }

    /// Handle TRUNCATE at the hop it is addressed to: undo whatever this hop
    /// started downstream (an EXTEND whose reply the initiator never got),
    /// become the circuit's endpoint again and answer TRUNCATED. Idempotent:
    /// a hop with nothing downstream just answers.
    async fn handle_truncate(&self, from: PeerId, circuit_id: u32) -> Result<()> {
        let key = CircuitKey {
            circuit_id,
            from_peer: from,
        };
        match self.circuits.table.lock().await.lookup(&key) {
            Some(CircuitAction::Forward { .. } | CircuitAction::Endpoint { .. }) => {}
            None => return Ok(()),
        }
        if let Some((next_hop, next_circuit_id)) = self.revert_extend(key).await {
            log::debug!(
                "TRUNCATE on circuit_id={} from {:?}: dropping leg to {:?}",
                circuit_id,
                from,
                next_hop
            );
            self.refuse_create(&next_hop, next_circuit_id).await;
        }
        self.send_endpoint_relay_cell(from, circuit_id, RelayCellCommand::Truncated, &[])
            .await
    }

    /// A strong handle to this node, for a task that must outlive the call.
    /// `None` once the node is gone (or before it was wrapped in an `Arc`).
    pub(crate) fn upgrade_self(&self) -> Option<Arc<Node>> {
        self.weak_self.get().and_then(|w| w.upgrade())
    }

    /// A certificate the far end of an endpoint circuit must show is missing
    /// (`r` names it). Off this handler, ask for it over the circuit, then
    /// run `then` with whether it arrived. At most one such fetch runs per
    /// circuit and per peer; if the limit is hit, or the node is stopping,
    /// nothing runs.
    fn after_cert_fetch<F, Fut>(&self, from: PeerId, circuit_id: u32, r: tarnet_api::bundle::RootedRef, then: F)
    where
        F: FnOnce(Arc<Node>, bool) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        if let (Some(node), Some(permit)) = (
            self.upgrade_self(),
            self.reserve_circuit_cert_verification(CircuitKey { circuit_id, from_peer: from }),
        ) {
            tokio::spawn(async move {
                let _permit = permit;
                let end = super::certs::CircuitEnd::Endpoint { from, circuit_id };
                let found = node.fetch_cert_over_circuit(end, r).await;
                then(node, found).await;
            });
        }
    }

    /// Answer a STREAM_BEGIN with STREAM_REFUSED; `reason` is empty, or
    /// [`FIREWALL_REFUSAL`].
    async fn refuse_stream(&self, from: PeerId, circuit_id: u32, reason: &[u8]) -> Result<()> {
        self.send_endpoint_relay_cell(from, circuit_id, RelayCellCommand::StreamRefused, reason)
            .await
    }

    /// Per-peer and global stream limits to prevent SYN flood, checked and
    /// claimed in one step so concurrent STREAM_BEGINs can't overrun them.
    async fn admit_stream_slot(&self, key: CircuitKey, from: PeerId) -> StreamAdmission {
        let mut owners = self.endpoints.stream_owners.lock().await;
        if owners.contains_key(&key) {
            return StreamAdmission::Duplicate;
        }
        let peer_count = owners.values().filter(|p| **p == from).count();
        if owners.len() >= super::MAX_STREAMS_GLOBAL {
            StreamAdmission::Refused("global stream limit reached".to_string())
        } else if peer_count >= super::MAX_STREAMS_PER_PEER {
            StreamAdmission::Refused(format!(
                "peer {:?} at stream limit ({}/{})",
                from,
                peer_count,
                super::MAX_STREAMS_PER_PEER
            ))
        } else {
            owners.insert(key, from);
            StreamAdmission::Admitted
        }
    }

    /// Handle STREAM_BEGIN at the endpoint — the client wants to open a connection.
    /// Check if we're listening, create an incoming Connection, queue it for accept().
    ///
    /// Idempotent: if this circuit already has a stream (retransmitted StreamBegin),
    /// re-send StreamConnected without re-creating channels.
    async fn handle_stream_begin(
        &self,
        from: PeerId,
        circuit_id: u32,
        payload: &[u8],
        allow_cert_fetch: bool,
    ) -> Result<()> {
        let key = CircuitKey {
            circuit_id,
            from_peer: from,
        };
        // A StreamBegin we can't read (an unknown mode, an unknown critical
        // extension) is refused at once rather than left to time out.
        let (service_id, mode, port, client_auth) = match parse_stream_begin_payload(payload) {
            Ok(v) => v,
            Err(e) => {
                let _ = self.refuse_stream(from, circuit_id, &[]).await;
                return Err(e);
            }
        };

        // Idempotent: if we already set up a stream on this circuit,
        // just re-send StreamConnected (the first one may have been dropped).
        // Only for the same request: a different one is not confirmed.
        let begun = begin_identity(&service_id, mode, &port);
        {
            let streams = self.endpoints.streams.lock().await;
            if let Some(stream) = streams.get(&key) {
                if !stream.accepted.load(Ordering::Acquire) {
                    return Ok(());
                }
                if stream.begun.get().is_some_and(|b| *b != begun) {
                    log::debug!("STREAM_BEGIN on circuit {circuit_id} differs from the first; ignored");
                    return Ok(());
                }
                drop(streams);
                log::debug!(
                    "STREAM_BEGIN retransmit on circuit {}, re-sending StreamConnected",
                    circuit_id,
                );
                self.send_endpoint_relay_cell(
                    from,
                    circuit_id,
                    RelayCellCommand::StreamConnected,
                    &[],
                )
                .await?;
                return Ok(());
            }
        }

        // A Hidden identity is reached only through its rendezvous circuits.
        // Refuse exactly as a node that doesn't host it would, so probing
        // candidate hosts with direct streams finds nothing.
        let hidden = self
            .identity_store
            .lock()
            .await
            .get_by_service_id(&service_id)
            .is_some_and(|id| matches!(id.privacy, tarnet_api::types::PrivacyLevel::Hidden { .. }));
        // Every connection names its client: a proof bound to our handshake
        // with this circuit, or the stream is refused.
        let binding = self
            .circuits
            .hop_backward_keys
            .lock()
            .await
            .get(&(circuit_id, from))
            .map(|hop| hop.transcript);
        let client = binding
            .ok_or_else(|| Error::Crypto("no handshake for this circuit".into()))
            .and_then(|b| crate::circuit::verify_client_auth(&self.certs, &client_auth, &b, &service_id, mode, &port));
        if let Err(Error::NeedCert(r)) = client {
            if !allow_cert_fetch {
                return Ok(());
            }
            log::debug!("STREAM_BEGIN on circuit {} is waiting for a client certificate", circuit_id);
            // Ask the client for its certificate over this circuit, off this
            // handler, then handle this STREAM_BEGIN again. Waiting for a
            // retransmission instead would need every cell of it to arrive
            // again: on a lossy path that can take many tries.
            let payload = payload.to_vec();
            self.after_cert_fetch(from, circuit_id, r, move |node, found| async move {
                if !found {
                    log::debug!("STREAM_BEGIN rejected: client certificate not found");
                    let _ = node.refuse_stream(from, circuit_id, &[]).await;
                    return;
                }
                if let Err(e) = stream_begin_again(node, from, circuit_id, payload).await {
                    log::debug!("STREAM_BEGIN after certificate fetch failed: {}", e);
                }
            });
            return Ok(());
        }
        let client = match client {
            Ok(c) => c,
            Err(e) => {
                log::debug!("STREAM_BEGIN rejected: {}", e);
                return self.refuse_stream(from, circuit_id, &[]).await;
            }
        };
        let action = if hidden {
            ServiceAction::Accept
        } else {
            self.service_firewall(service_id, client, &port, mode)
        };
        match action {
            ServiceAction::Drop => return Ok(()),
            ServiceAction::Reject => {
                return self.refuse_stream(from, circuit_id, FIREWALL_REFUSAL).await;
            }
            _ => {}
        }
        if hidden
            || (action == ServiceAction::Accept
                && !self.has_matching_listener(service_id, mode, &port).await)
        {
            log::debug!(
                "STREAM_BEGIN rejected: not listening on {:?} mode {:?} port {}",
                service_id,
                mode,
                port,
            );
            return self.refuse_stream(from, circuit_id, &[]).await;
        }

        match self.admit_stream_slot(key, from).await {
            StreamAdmission::Duplicate => return Ok(()),
            StreamAdmission::Refused(reason) => {
                log::warn!("STREAM_BEGIN rejected: {}", reason);
                return self.refuse_stream(from, circuit_id, &[]).await;
            }
            StreamAdmission::Admitted => {}
        }

        log::info!(
            "Incoming connection: {:?} mode {:?} port {} on circuit_id={}",
            service_id,
            mode,
            port,
            circuit_id
        );

        let (mut conn, stream) = self
            .stream_connection(service_id, mode, &port, key, false)
            .await;
        conn.remote_service_id = client;
        if let Some(stream) = self.endpoints.streams.lock().await.get(&key) {
            let _ = stream.begun.set(begun);
        }

        if let ServiceAction::Redirect {
            to,
            port: target_port,
        } = action
        {
            let Some(node) = self.upgrade_self() else {
                self.endpoints.close_stream(key).await;
                return Err(Error::Protocol("node stopped during redirect".into()));
            };
            tokio::spawn(async move {
                // Cancel a pending backend dial when its caller goes away.
                let Some(sender) = stream.app_tx.upgrade() else {
                    return;
                };
                let result = tokio::select! {
                    _ = sender.closed() => return,
                    result = node.dial_redirect(
                        service_id,
                        to,
                        mode,
                        target_port.as_deref().unwrap_or(&port),
                        MAX_LOCAL_REDIRECTS,
                    ) => result,
                };
                drop(sender);
                match result {
                    Ok(backend) => {
                        if node.confirm_endpoint_stream(key, &stream).await.is_ok() {
                            Self::relay_redirect(conn, backend);
                        }
                    }
                    Err(e) => {
                        log::debug!("Firewall redirect failed: {e}");
                        if !node
                            .endpoints
                            .streams
                            .lock()
                            .await
                            .get(&key)
                            .is_some_and(|active| Arc::ptr_eq(active, &stream))
                        {
                            return;
                        }
                        node.endpoints.close_stream(key).await;
                        let _ = node.refuse_stream(from, circuit_id, FIREWALL_REFUSAL).await;
                    }
                }
            });
            return Ok(());
        }

        let port_name = conn.port.clone();
        let dispatch = self
            .dispatch_incoming_connection(service_id, mode, &port_name, conn)
            .await;
        if !matches!(dispatch, ListenerDispatch::Enqueued) {
            let reason = match dispatch {
                ListenerDispatch::NoListener => "listener disappeared before enqueue",
                ListenerDispatch::QueueFull => "listener queue full",
                ListenerDispatch::Enqueued => unreachable!(),
            };
            log::warn!(
                "STREAM_BEGIN rejected: {} on circuit {}",
                reason,
                circuit_id
            );
            self.endpoints.close_stream(key).await;
            return self.refuse_stream(from, circuit_id, &[]).await;
        }

        self.confirm_endpoint_stream(key, &stream).await
    }

    async fn confirm_endpoint_stream(
        &self,
        key: CircuitKey,
        expected: &Arc<super::stream::StreamState>,
    ) -> Result<()> {
        {
            let streams = self.endpoints.streams.lock().await;
            let stream = streams
                .get(&key)
                .filter(|stream| Arc::ptr_eq(stream, expected))
                .ok_or_else(|| Error::Protocol("stream closed during setup".into()))?;
            stream.accepted.store(true, Ordering::Release);
        }
        self.send_endpoint_relay_cell(
            key.from_peer,
            key.circuit_id,
            RelayCellCommand::StreamConnected,
            &[],
        )
        .await
    }

    /// The neighbour to pass a routed CREATE to on its way to `dest`: `dest`
    /// itself if linked, else the next hop of our route to it, else toward
    /// the last hint we can reach. Never back to `from`.
    pub(super) async fn next_hop_toward(&self, dest: &PeerId, hints: &[PeerId], from: &PeerId) -> Option<PeerId> {
        self.sender.next_hop(dest, hints, Some(from)).await
    }

    /// Drop our backward keys for a circuit hop and its relay queue (dropping
    /// the sender makes the queue's processing task exit on its next recv()).
    async fn forget_hop(&self, circuit_id: u32, peer: PeerId) {
        self.circuits.hop_backward_keys.lock().await.remove(&(circuit_id, peer));
        self.circuits.relay_queues.lock().await.remove(&(circuit_id, peer));
    }

    /// Whether `key`'s circuit id is already taken on its link: by a circuit
    /// entry, an outbound circuit whose first hop it is, or a reservation.
    /// Called with the reservation, outbound and table locks held.
    fn leg_in_use(
        table: &CircuitTable,
        reserved: &HashMap<u32, PeerId>,
        outbound: &HashMap<u32, ManagedCircuit>,
        key: &CircuitKey,
    ) -> bool {
        table.leg_taken(key)
            || outbound.get(&key.circuit_id).is_some_and(|c| c.first_hop == key.from_peer)
            || outbound.values().any(|c| c.leg() == (key.from_peer, key.circuit_id))
            || reserved.get(&key.circuit_id) == Some(&key.from_peer)
    }

    /// Reserve a circuit id on our link to `next_hop`. Must be called with
    /// the reservation, outbound and table locks held, in that order.
    fn alloc_leg_id(
        table: &CircuitTable,
        reserved: &HashMap<u32, PeerId>,
        outbound: &HashMap<u32, ManagedCircuit>,
        we_initiated: bool,
    ) -> u32 {
        table.alloc_id(we_initiated, |id| {
            outbound.contains_key(&id) || reserved.contains_key(&id)
        })
    }

    pub(super) async fn we_initiated_link(&self, peer: &PeerId) -> bool {
        self.links
            .lock()
            .await
            .get(peer)
            .map(|l| l.is_initiator())
            .unwrap_or(true)
    }

    /// Remember a CREATE's ephemeral key. Returns false if another circuit
    /// already used it: the CREATE looped, or was copied.
    async fn note_create_key(&self, body: &[u8], key: CircuitKey) -> bool {
        let id = tarnet_api::bundle::h("tarnet local create key", &[body]);
        let mut seen = self.circuits.create_keys.lock().await;
        match seen.get(&id) {
            Some(k) => *k == key,
            None => seen.try_insert(id, key).is_ok(),
        }
    }

    /// Admit a new circuit leg on `from`'s behalf (a CREATE from it, or an
    /// EXTEND it asked of us): its circuit cap and create rate.
    /// Admit a leg `from` asks us to install. A reattach (body version
    /// `0x80`, visible to relays) draws on its own budget.
    async fn admit_circuit(&self, from: &PeerId, body: &[u8]) -> bool {
        let reattach = body.first() == Some(&crate::circuit::REATTACH_TAG);
        let circuits = self.circuits.table.lock().await.circuits_for_peer(from);
        self.governor.lock().await.admit_circuit(from, circuits, reattach)
    }

    /// Answer a refused CREATE (or tear down a leg) with DESTROY, best effort.
    async fn refuse_create(&self, to: &PeerId, circuit_id: u32) {
        self.send_destroy(to, circuit_id, sender::Queue::Data).await;
    }

    /// Send DESTROY for `circuit_id` on our link to `peer`, best effort.
    pub(super) async fn send_destroy(&self, peer: &PeerId, circuit_id: u32, queue: sender::Queue) {
        let destroy = CircuitDestroyMsg::new(circuit_id).to_wire().encode();
        let _ = self.sender.to_peer(peer, &destroy, queue).await;
    }

    /// Handle EXTEND at the circuit's last waypoint: send a routed CREATE
    /// toward the next waypoint. Our entry becomes a Forward with our layer;
    /// the nodes in between install keyless entries. The destination's
    /// CREATED comes back as EXTENDED; a failure as an empty EXTENDED.
    async fn handle_extend_at_relay(
        &self,
        from: PeerId,
        inbound_circuit_id: u32,
        extend_data: &[u8],
    ) -> Result<()> {
        let fail = || async {
            self.send_endpoint_relay_cell(from, inbound_circuit_id, RelayCellCommand::Extended, &[])
                .await
        };
        let Ok(req) = crate::circuit::CreateRoute::from_bytes(extend_data) else {
            return fail().await;
        };
        if req.destination == self.peer_id() {
            return fail().await;
        }
        // A new segment may head back the way the circuit came: waypoints
        // are random, so the next one can lie behind us.
        let Some(next_hop) = self
            .sender
            .next_hop_spread(&req.destination, &req.hints, Some(&self.peer_id()))
            .await
        else {
            log::debug!("EXTEND: no route to {:?}", req.destination);
            return fail().await;
        };
        // The legs installed here are work done for `from`: the same
        // budget and circuit cap as a CREATE from it.
        if !self.admit_circuit(&from, &req.body).await {
            log::debug!("EXTEND over budget for {:?}, refusing", from);
            return fail().await;
        }
        let we_initiated_next = self.we_initiated_link(&next_hop).await;

        let reserved = self.circuits.pending_create_peers.lock().await;
        let outbound = self.circuits.outbound.lock().await;
        let mut table = self.circuits.table.lock().await;
        let inbound_key = CircuitKey {
            circuit_id: inbound_circuit_id,
            from_peer: from,
        };
        let existing_crypto = match table.lookup(&inbound_key) {
            Some(CircuitAction::Endpoint { crypto, .. }) => crypto.clone(),
            _ => {
                log::debug!("EXTEND on non-endpoint circuit_id={}", inbound_circuit_id);
                return Ok(());
            }
        };
        let outbound_id = Self::alloc_leg_id(&table, &reserved, &outbound, we_initiated_next);
        let out_key = CircuitKey {
            circuit_id: outbound_id,
            from_peer: next_hop,
        };
        // Claim the pending leg before installing anything.
        if self
            .circuits
            .relay_extend_pending
            .lock()
            .await
            .try_insert(out_key, (from, inbound_circuit_id))
            .is_err()
        {
            drop((table, outbound, reserved));
            return fail().await;
        }
        // Cells from downstream gain our layer on their way to the initiator.
        let bwd_crypto = self
            .circuits
            .hop_backward_keys
            .lock()
            .await
            .get(&(inbound_circuit_id, from))
            .map(|hop| HopCrypto::new(hop.keys.clone(), CryptoOp::Encrypt));
        table.insert(
            inbound_key,
            CircuitAction::Forward {
                next_hop,
                next_circuit_id: outbound_id,
                crypto: existing_crypto,
            },
        );
        table.insert(
            out_key,
            CircuitAction::Forward {
                next_hop: from,
                next_circuit_id: inbound_circuit_id,
                crypto: bwd_crypto,
            },
        );
        drop(table);
        drop(outbound);
        drop(reserved);

        // A loop that brings this CREATE back to us must be recognised.
        self.note_create_key(&req.body, out_key).await;
        let create = CircuitCreateMsg {
            circuit_id: outbound_id,
            encrypted_payload: extend_data.to_vec(),
        };
        self.send_to_peer_critical(&next_hop, &create.to_wire().encode())
            .await
    }

    /// Undo an EXTEND at the waypoint that answered it: drop the leg it
    /// started and become the circuit's endpoint again. Returns the dropped
    /// leg.
    async fn revert_extend(&self, inbound: CircuitKey) -> Option<(PeerId, u32)> {
        let mut table = self.circuits.table.lock().await;
        let Some(CircuitAction::Forward {
            next_hop,
            next_circuit_id,
            crypto: Some(crypto),
        }) = table.lookup(&inbound).cloned()
        else {
            return None;
        };
        if crypto.op != CryptoOp::Decrypt || crypto.splice.is_some() {
            return None;
        }
        let leg = CircuitKey {
            circuit_id: next_circuit_id,
            from_peer: next_hop,
        };
        table.remove(&leg);
        table.insert(
            inbound,
            CircuitAction::Endpoint {
                assembler: Default::default(),
                origin_hop: inbound.from_peer,
                crypto: Some(crypto),
            },
        );
        drop(table);
        self.circuits.relay_extend_pending.lock().await.remove(&leg);
        Some((next_hop, next_circuit_id))
    }

    /// Handle CircuitCreate. A CREATE names its destination: the destination
    /// answers with a signed CREATED and becomes the circuit's endpoint; any
    /// other node passes it on along the route and installs keyless entries.
    pub(super) async fn handle_circuit_create(&self, from: PeerId, payload: &[u8]) -> Result<()> {
        let msg = CircuitCreateMsg::from_bytes(payload)?;
        let key = CircuitKey {
            circuit_id: msg.circuit_id,
            from_peer: from,
        };

        // A resend of a CREATE already answered: the reply was lost. Answer
        // identically; fresh keys would not match.
        let create_hash = tarnet_api::bundle::h("tarnet local create resend", &[&msg.encrypted_payload]);
        let cached = self
            .circuits
            .created_replies
            .lock()
            .await
            .get(&key)
            .filter(|c| c.create_hash == create_hash)
            .map(|c| (c.reply.clone(), c.sent_at));
        if let Some((reply, sent_at)) = cached {
            if self.circuits.table.lock().await.leg_taken(&key) {
                // The sender times its resends by its own link. On a slow
                // uplink of ours the last copy may still be on air: a ~3 KB
                // post-quantum CREATED takes seconds on an HC-12-class line,
                // and copies queued behind each other hold it for all of
                // them. Replay only once the last copy had time to arrive.
                let airtime = self.links.lock().await.get(&from).map(|l| l.message_airtime(reply.len()));
                if airtime.is_some_and(|a| sent_at.elapsed() < a * 2) {
                    log::debug!("CircuitCreate {} resent by {:?}, last reply still in flight", msg.circuit_id, from);
                    return Ok(());
                }
                log::debug!("CircuitCreate {} resent by {:?}, replaying reply", msg.circuit_id, from);
                if let Some(c) = self.circuits.created_replies.lock().await.get_mut(&key) {
                    c.sent_at = Instant::now();
                }
                return self.send_to_peer_critical(&from, &reply).await;
            }
        }
        // A resend of a CREATE we passed on and still wait for: pass it on again.
        let passed_on = self
            .circuits
            .routed_pending
            .lock()
            .await
            .iter()
            .find(|(_, p)| p.upstream == key && p.hash == create_hash)
            .map(|(down, p)| (down.from_peer, p.create.clone()));
        if let Some((next_hop, create)) = passed_on {
            return self.send_to_peer_critical(&next_hop, &create).await;
        }

        // Relays read only the route; the body is the destination's.
        let req = match crate::circuit::CreateRoute::from_bytes(&msg.encrypted_payload) {
            Ok(req) => req,
            Err(e) => {
                self.refuse_create(&from, msg.circuit_id).await;
                return Err(e);
            }
        };
        if !self.admit_circuit(&from, &req.body).await {
            log::debug!("CREATE over budget for {:?}, refusing", from);
            self.refuse_create(&from, msg.circuit_id).await;
            return Ok(());
        }
        if !self.note_create_key(&req.body, key).await {
            log::debug!("CREATE from {:?} reuses a key in flight (loop), refusing", from);
            self.refuse_create(&from, msg.circuit_id).await;
            return Ok(());
        }

        if req.destination == self.peer_id() && req.body.first() == Some(&crate::circuit::REATTACH_TAG) {
            return self.answer_reattach(key, &req.body, create_hash).await;
        }
        if req.destination == self.peer_id() {
            let req = match CreateRequest::from_route(&req) {
                Ok(req) => req,
                Err(e) => {
                    log::debug!("CREATE from {:?} we can't read: {}", from, e);
                    self.refuse_create(&from, msg.circuit_id).await;
                    return Ok(());
                }
            };
            return self.answer_create(key, &req, create_hash).await;
        }

        let Some(next_hop) = self.sender.next_hop_spread(&req.destination, &req.hints, Some(&from)).await else {
            log::debug!("CREATE: no route to {:?}", req.destination);
            self.refuse_create(&from, msg.circuit_id).await;
            return Ok(());
        };
        let we_initiated_next = self.we_initiated_link(&next_hop).await;
        let reserved = self.circuits.pending_create_peers.lock().await;
        let outbound = self.circuits.outbound.lock().await;
        let mut table = self.circuits.table.lock().await;
        if Self::leg_in_use(&table, &reserved, &outbound, &key) {
            return Err(Error::Protocol("circuit ID already in use on this link".into()));
        }
        let outbound_id = Self::alloc_leg_id(&table, &reserved, &outbound, we_initiated_next);
        let down = CircuitKey {
            circuit_id: outbound_id,
            from_peer: next_hop,
        };
        table.insert(
            key,
            CircuitAction::Forward {
                next_hop,
                next_circuit_id: outbound_id,
                crypto: None,
            },
        );
        table.insert(
            down,
            CircuitAction::Forward {
                next_hop: from,
                next_circuit_id: msg.circuit_id,
                crypto: None,
            },
        );
        drop(table);
        drop(outbound);
        drop(reserved);

        let create = CircuitCreateMsg {
            circuit_id: outbound_id,
            encrypted_payload: msg.encrypted_payload,
        }
        .to_wire()
        .encode();
        let routed = RoutedCreate {
            upstream: key,
            hash: create_hash,
            create: create.clone(),
        };
        if self.circuits.routed_pending.lock().await.try_insert(down, routed).is_err() {
            let mut table = self.circuits.table.lock().await;
            table.remove(&down);
            table.remove(&key);
            drop(table);
            self.refuse_create(&from, msg.circuit_id).await;
            return Ok(());
        }
        self.send_to_peer_critical(&next_hop, &create).await
    }

    /// We are a CREATE's destination: accept the key exchange, sign the
    /// handshake and become the circuit's endpoint.
    /// Answer a reattach CREATE arriving on leg `leg`: move the layer it
    /// names onto that leg (`docs/spec/multipath.md`). Anything we can't
    /// accept gets the same DESTROY as an unknown name.
    async fn answer_reattach(&self, leg: CircuitKey, body: &[u8], create_hash: [u8; 32]) -> Result<()> {
        let refuse = || self.refuse_create(&leg.from_peer, leg.circuit_id);
        let Ok(req) = crate::circuit::ReattachRequest::parse(body) else {
            refuse().await;
            return Ok(());
        };
        let accepted = {
            let reserved = self.circuits.pending_create_peers.lock().await;
            let outbound = self.circuits.outbound.lock().await;
            let mut table = self.circuits.table.lock().await;
            // The id names something else on this link: not ours to take
            // over, and not ours to DESTROY either.
            if Self::leg_in_use(&table, &reserved, &outbound, &leg) {
                return Err(Error::Protocol("reattach on a circuit ID already in use on this link".into()));
            }
            drop((reserved, outbound));
            match table.find_attach(&req.attach_id) {
                Some((kept, epoch)) => {
                    let suite = table.attach_state(&kept).map(|a| a.suite);
                    let key = suite.and_then(|suite| {
                        table
                            .attach_keys(&kept)
                            .into_iter()
                            .find(|k| crate::circuit::ReattachRequest::verify(body, suite, k, req.seq))
                            .map(|k| (suite, k))
                    });
                    match key {
                        Some((suite, attach_key)) => table
                            .accept_reattach(kept, epoch, req.seq, leg)
                            .map(|old| (kept, old, suite, attach_key)),
                        None => None,
                    }
                }
                None => None,
            }
        };
        let Some((kept, old, suite, attach_key)) = accepted else {
            log::debug!("Reattach on circuit {} from {:?} refused", leg.circuit_id, leg.from_peer);
            refuse().await;
            return Ok(());
        };
        log::info!(
            "Circuit {} reattached: now via {:?} (circuit {})",
            kept.circuit_id,
            leg.from_peer,
            leg.circuit_id
        );
        // The leg it replaces may still be up (a hung relay further on).
        if let Some(old) = old {
            self.circuits.relay_queues.lock().await.remove(&(old.circuit_id, old.from_peer));
            self.refuse_create(&old.from_peer, old.circuit_id).await;
        }
        let reply = crate::circuit::reattach_reply(suite, &attach_key, &req, &tarnet_api::ext::Ext::new());
        let reply = CircuitCreatedMsg {
            circuit_id: leg.circuit_id,
            encrypted_reply: reply,
        }
        .to_wire()
        .encode();
        self.cache_created_reply(leg, create_hash, reply.clone()).await;
        self.send_to_peer_critical(&leg.from_peer, &reply).await?;
        // Our downstream died while we were detached: say so now.
        if self.circuits.table.lock().await.take_owed_leg_lost(&kept) {
            let _ = self
                .send_endpoint_relay_cell(kept.from_peer, kept.circuit_id, RelayCellCommand::LegLost, &[])
                .await;
        }
        // Our side of the circuit's streams resends what waited, now.
        self.streams_restored(|k| *k == kept).await;
        Ok(())
    }

    /// Free a layer we hold, by its kept key: on `Close`, or once its hold
    /// time ran out. Tells both neighbours, so the keyless relays on either
    /// side go too.
    pub(super) async fn free_layer(&self, key: CircuitKey) {
        let (action, live, reverse) = {
            let mut table = self.circuits.table.lock().await;
            let live = table.live_leg(&key).filter(|l| *l != key);
            let upstream_live = table.live_leg(&key);
            let action = table.remove(&key);
            let mut reverse = None;
            if let Some(CircuitAction::Forward { next_hop, next_circuit_id, crypto }) = &action {
                let leg = CircuitKey { circuit_id: *next_circuit_id, from_peer: *next_hop };
                let splice = crypto.as_ref().is_some_and(|c| c.splice.is_some());
                if splice {
                    // A rendezvous point frees both sides: the connection
                    // they joined is over.
                    let other_live = table.live_leg(&leg);
                    table.remove(&leg);
                    reverse = Some((leg, other_live));
                } else if table.remove(&leg).is_some() {
                    reverse = Some((leg, Some(leg)));
                }
            }
            (action, upstream_live.map(|u| (u, live)), reverse)
        };
        if action.is_none() {
            return;
        }
        log::debug!("Freeing circuit {} from {:?}", key.circuit_id, key.from_peer);
        if let Some((upstream, alias)) = live {
            self.refuse_create(&upstream.from_peer, upstream.circuit_id).await;
            if let Some(a) = alias {
                self.circuits.relay_queues.lock().await.remove(&(a.circuit_id, a.from_peer));
            }
        }
        // The other side: its state is under its own kept key; DESTROY goes
        // on its live leg, if it has one.
        if let Some((other, other_live)) = reverse {
            if let Some(down) = other_live {
                self.refuse_create(&down.from_peer, down.circuit_id).await;
                if down != other {
                    self.circuits.relay_queues.lock().await.remove(&(down.circuit_id, down.from_peer));
                }
            }
            self.forget_hop(other.circuit_id, other.from_peer).await;
            self.endpoints.close_stream(other).await;
            self.forget_circuit_side_state(other).await;
        }
        self.endpoints.close_stream(key).await;
        self.forget_hop(key.circuit_id, key.from_peer).await;
        self.forget_circuit_side_state(key).await;
        self.circuits.created_replies.lock().await.remove(&key);
    }

    /// Per-circuit state beyond the table that a freed layer leaves behind:
    /// intro registrations, rendezvous entries, pending routed CREATEs.
    async fn forget_circuit_side_state(&self, key: CircuitKey) {
        self.hidden.intro_registrations.lock().await.remove(&key);
        self.hidden.rendezvous.lock().await.retain(|_, entry| {
            !(entry.client_circuit_id == key.circuit_id && entry.client_from == key.from_peer)
                && !(entry.service_circuit_id == Some(key.circuit_id) && entry.service_from == Some(key.from_peer))
        });
        self.circuits.relay_extend_pending.lock().await.retain(|id, _| *id != key);
        self.circuits.routed_pending.lock().await.retain(|down, p| *down != key && p.upstream != key);
    }

    async fn answer_create(&self, key: CircuitKey, req: &CreateRequest, create_hash: [u8; 32]) -> Result<()> {
        // An unknown or refused KEM gets DESTROY, like a refused pair, so
        // the initiator can try another.
        let Some(algo) = crate::suite::policy().accept_kem(req.kem_algo) else {
            log::debug!("CREATE from {:?} uses KEM {:#04x}, which we refuse", key.from_peer, req.kem_algo);
            self.refuse_create(&key.from_peer, key.circuit_id).await;
            return Ok(());
        };
        // The initiator's pick for this layer; one we refuse gets DESTROY so
        // it can try its next pair (`docs/spec/agility.md`, "Circuit hops").
        let Some(suite) = req.suite(&crate::suite::policy()) else {
            log::debug!(
                "CREATE from {:?} picks hash {:#06x}, cipher {:#06x}, which we refuse",
                key.from_peer,
                req.hash,
                req.cipher
            );
            self.refuse_create(&key.from_peer, key.circuit_id).await;
            return Ok(());
        };
        let Some(auth_algorithm) = crate::identity::policy::machine().into_iter()
            .find(|algorithm| req.auth_algorithms.contains(algorithm))
        else {
            self.refuse_create(&key.from_peer, key.circuit_id).await;
            return Ok(());
        };
        let (shared, kem_ct) = kex_accept(algo, &req.eph_pk, suite.hash)?;
        let shared = Zeroizing::new(shared);
        let hold = Duration::from_secs(u64::from(req.requested_hold)).min(HOLD_GRANT_MAX);
        let identity = self.identity.clone();
        let signer = crate::cpu::offload(move || identity.identity.machine_signer(auth_algorithm))
            .await.map_err(|e| Error::Crypto(e.into()))?;
        let mut reply = CreatedReply {
            signing_pk: signer.signing_pubkey_bytes(),
            sig: Vec::new(),
            kem_ct,
            auth_algorithm,
            granted_hold: hold.as_secs() as u32,
            ext: Default::default(),
        };
        let raw = req.raw_transcript(&reply);
        let transcript = suite.hash.hash(crate::circuit::CREATE_TRANSCRIPT, &[&raw]);
        let hop_keys = HopKey::derive(suite, &shared, &transcript);
        reply.sig = crate::cpu::offload(move || signer.sign(&created_signed_message(&raw))).await;

        let reserved = self.circuits.pending_create_peers.lock().await;
        let outbound = self.circuits.outbound.lock().await;
        let mut table = self.circuits.table.lock().await;
        if Self::leg_in_use(&table, &reserved, &outbound, &key) {
            return Err(Error::Protocol("circuit ID already in use on this link".into()));
        }
        table.insert(
            key,
            CircuitAction::Endpoint {
                assembler: Default::default(),
                origin_hop: key.from_peer,
                crypto: Some(HopCrypto::new(hop_keys.forward.clone(), CryptoOp::Decrypt)),
            },
        );
        if !hold.is_zero() {
            table.register_layer(key, suite, hop_keys.forward.attach_id_key(), hold);
        }
        drop(table);
        drop(outbound);
        drop(reserved);
        self.store_hop_backward_crypto(key.circuit_id, key.from_peer, hop_keys.backward, transcript)
            .await;

        let reply = CircuitCreatedMsg {
            circuit_id: key.circuit_id,
            encrypted_reply: reply.to_bytes(),
        }
        .to_wire()
        .encode();
        self.cache_created_reply(key, create_hash, reply.clone()).await;
        self.send_to_peer_critical(&key.from_peer, &reply).await
    }

    /// Tear down routed CREATEs older than [`ROUTED_CREATE_TIMEOUT`]: drop
    /// both keyless entries and tell both neighbours.
    pub(super) async fn expire_routed_creates(&self) {
        let stale: Vec<(CircuitKey, CircuitKey)> = self
            .circuits
            .routed_pending
            .lock()
            .await
            .drain_expired(Instant::now())
            .into_iter()
            .map(|(down, p)| (down, p.upstream))
            .collect();
        for (down, up) in stale {
            {
                let mut table = self.circuits.table.lock().await;
                table.remove(&down);
                table.remove(&up);
            }
            log::debug!("Routed CREATE toward {:?} unanswered, tearing down", down.from_peer);
            self.refuse_create(&down.from_peer, down.circuit_id).await;
            self.refuse_create(&up.from_peer, up.circuit_id).await;
        }
    }

    /// Tear down relay and endpoint entries idle for `max_idle`, with
    /// DESTROY both ways, so a circuit whose ends vanished without a DESTROY
    /// doesn't hold state forever.
    pub(super) async fn expire_idle_relay_entries(&self, max_idle: Duration) {
        let now = Instant::now();
        let (idle, expired) = {
            let mut table = self.circuits.table.lock().await;
            table.prune_repair_caches(now);
            let expired = table.detached_to_free(now, Duration::ZERO, MAX_DETACHED, MAX_DETACHED_PER_PEER);
            (table.idle_entries(max_idle), expired)
        };
        // Detached layers whose hold ran out, or over a cap.
        for key in expired {
            log::debug!("Detached circuit {} from {:?} not reattached, freeing", key.circuit_id, key.from_peer);
            self.free_layer(key).await;
        }
        for circuit in self.circuits.outbound.lock().await.values_mut() {
            circuit.sent.prune(now);
            circuit.assembler.prune_completed(now);
        }
        for key in idle {
            // Tearing down one direction of a pair removes the other too.
            let held = {
                let table = self.circuits.table.lock().await;
                if table.lookup(&key).is_none() {
                    continue;
                }
                table.layer_of(&key)
            };
            // A layer held for repair that nothing used for this long: its
            // initiator is gone. Free it by its kept key (its live leg may
            // differ, so a DESTROY on the kept key wouldn't match it).
            if let Some(layer) = held {
                log::debug!("Held circuit {} from {:?} idle, freeing", layer.circuit_id, layer.from_peer);
                self.free_layer(layer).await;
                continue;
            }
            log::debug!(
                "Circuit entry {} from {:?} idle, tearing down",
                key.circuit_id,
                key.from_peer
            );
            let destroy = CircuitDestroyMsg::new(key.circuit_id);
            // As if `from_peer` had sent DESTROY: clears our state and
            // passes it on downstream.
            let _ = self
                .handle_circuit_destroy(key.from_peer, &destroy.to_bytes())
                .await;
            self.refuse_create(&key.from_peer, key.circuit_id).await;
        }
    }

    async fn cache_created_reply(&self, key: CircuitKey, create_hash: [u8; 32], reply: Vec<u8>) {
        // Best effort: when full, a resend just gets no cached reply.
        let _ = self
            .circuits
            .created_replies
            .lock()
            .await
            .upsert(
                key,
                super::CachedCreated {
                    create_hash,
                    reply,
                    sent_at: Instant::now(),
                },
            );
    }

    /// Handle CircuitCreated: pass it back along a routed CREATE, turn it
    /// into EXTENDED at the waypoint that sent the CREATE, or hand it to the
    /// initiator.
    pub(super) async fn handle_circuit_created(&self, from: PeerId, payload: &[u8]) -> Result<()> {
        let msg = CircuitCreatedMsg::from_bytes(payload)?;
        let key = CircuitKey {
            circuit_id: msg.circuit_id,
            from_peer: from,
        };
        let expected = self.circuits.table.lock().await.lookup(&key).is_some();

        if expected {
            let routed = self.circuits.routed_pending.lock().await.remove(&key);
            if let Some(p) = routed {
                let reply = CircuitCreatedMsg {
                    circuit_id: p.upstream.circuit_id,
                    encrypted_reply: msg.encrypted_reply,
                }
                .to_wire()
                .encode();
                self.cache_created_reply(p.upstream, p.hash, reply.clone()).await;
                return self.send_to_peer_critical(&p.upstream.from_peer, &reply).await;
            }
            let extend = self.circuits.relay_extend_pending.lock().await.remove(&key);
            if let Some((inbound_from, inbound_circuit_id)) = extend {
                return self
                    .send_endpoint_relay_cell(
                        inbound_from,
                        inbound_circuit_id,
                        RelayCellCommand::Extended,
                        &msg.encrypted_reply,
                    )
                    .await;
            }
        }

        // Otherwise, this is for the circuit initiator.
        let expected = self.circuits.pending_create_peers.lock().await;
        if expected.get(&msg.circuit_id) != Some(&from) {
            return Ok(());
        }
        drop(expected);
        // Hop 1 is already built (the partial circuit is stored before any
        // EXTEND waiter is registered under the same id): this is a duplicate
        // reply to a resent CREATE and must not reach an EXTEND waiter.
        if self.circuits.outbound.lock().await.contains_key(&msg.circuit_id) {
            log::trace!("Duplicate CircuitCreated for circuit {}", msg.circuit_id);
            return Ok(());
        }
        let mut pending = self.circuits.pending_extends.lock().await;
        if let Some(tx) = pending.remove(&msg.circuit_id) {
            let _ = tx.send(msg.encrypted_reply);
        } else {
            log::debug!(
                "No pending extend for CircuitCreated circuit_id={}",
                msg.circuit_id
            );
        }
        Ok(())
    }

    /// Handle CircuitDestroy — teardown a circuit hop.
    ///
    /// DESTROY isn't authenticated, so a layer we hold never ends on one
    /// (`docs/spec/multipath.md`): from upstream it detaches the layer to
    /// wait for a reattach, from a waypoint's downstream side it makes the
    /// waypoint the circuit's end again. Keyless entries go as before. On
    /// our own circuit's first leg it starts a repair.
    pub(super) async fn handle_circuit_destroy(&self, from: PeerId, payload: &[u8]) -> Result<()> {
        let msg = CircuitDestroyMsg::from_bytes(payload)?;
        let leg = CircuitKey {
            circuit_id: msg.circuit_id,
            from_peer: from,
        };

        enum Held {
            Detached(CircuitKey),
            DownstreamLost(CircuitKey),
            Ignore,
            NotHeld,
        }
        let held = {
            let mut table = self.circuits.table.lock().await;
            let kept = table.resolve(&leg);
            match table.lookup(&kept) {
                Some(_) if table.reattachable(&kept) => {
                    if table.live_leg(&kept) == Some(leg) {
                        table.detach(kept);
                        Held::Detached(kept)
                    } else {
                        // A leg a reattach replaced, or a repeat.
                        Held::Ignore
                    }
                }
                Some(CircuitAction::Forward { next_hop, next_circuit_id, crypto: Some(c) })
                    if c.op == CryptoOp::Encrypt =>
                {
                    let up = CircuitKey { circuit_id: *next_circuit_id, from_peer: *next_hop };
                    let points_back = matches!(table.lookup(&up), Some(CircuitAction::Forward { next_hop, next_circuit_id, .. })
                        if *next_hop == leg.from_peer && *next_circuit_id == leg.circuit_id);
                    if points_back && table.reattachable(&up) && table.make_end(&up).is_some() {
                        Held::DownstreamLost(up)
                    } else {
                        Held::NotHeld
                    }
                }
                _ => Held::NotHeld,
            }
        };
        match held {
            Held::Detached(kept) => {
                log::debug!(
                    "Circuit {} lost its upstream leg (DESTROY from {:?}), detached",
                    kept.circuit_id,
                    from
                );
                self.circuits.relay_queues.lock().await.remove(&(leg.circuit_id, leg.from_peer));
                return Ok(());
            }
            Held::DownstreamLost(up) => {
                log::debug!("Circuit {} lost its downstream leg (DESTROY from {:?})", up.circuit_id, from);
                self.circuits.relay_queues.lock().await.remove(&(leg.circuit_id, leg.from_peer));
                self.circuits.relay_extend_pending.lock().await.remove(&leg);
                if self.circuits.table.lock().await.leg_lost_now(&up) {
                    let _ = self
                        .send_endpoint_relay_cell(up.from_peer, up.circuit_id, RelayCellCommand::LegLost, &[])
                        .await;
                }
                return Ok(());
            }
            Held::Ignore => return Ok(()),
            Held::NotHeld => {}
        }

        // Our own circuit: the map key and first hop name it; the DESTROY
        // came on its live leg.
        let key = self.circuits.table.lock().await.resolve(&leg);
        {
            let mut outbound = self.circuits.outbound.lock().await;
            if let Some(circuit) = outbound
                .get_mut(&key.circuit_id)
                .filter(|c| c.first_hop == key.from_peer && c.leg() == (from, msg.circuit_id))
            {
                if circuit.repairable() {
                    circuit.broken.get_or_insert(Instant::now());
                    drop(outbound);
                    log::debug!("Circuit {} lost its first leg (DESTROY from {:?}), repairing", key.circuit_id, from);
                    self.start_circuit_repair(key.circuit_id, crate::circuit::Break::Segment(0));
                    return Ok(());
                }
            }
        }

        let local_attempt = self
            .circuits
            .outbound
            .lock()
            .await
            .get(&key.circuit_id)
            .is_some_and(|c| c.first_hop == key.from_peer)
            || self
                .circuits
                .pending_create_peers
                .lock()
                .await
                .get(&msg.circuit_id)
                == Some(&from);

        let action = {
            let mut table = self.circuits.table.lock().await;
            let action = table.remove(&leg);
            if let Some(CircuitAction::Forward {
                next_hop,
                next_circuit_id,
                ..
            }) = &action
            {
                let reverse = CircuitKey {
                    circuit_id: *next_circuit_id,
                    from_peer: *next_hop,
                };
                if matches!(table.lookup(&reverse), Some(CircuitAction::Forward {
                    next_hop, next_circuit_id, ..
                }) if *next_hop == from && *next_circuit_id == msg.circuit_id)
                {
                    table.remove(&reverse);
                    self.forget_hop(reverse.circuit_id, reverse.from_peer).await;
                }
            }
            action
        };
        if let Some(action) = action {
            // Propagate destroy to the next hop
            if let CircuitAction::Forward {
                next_hop,
                next_circuit_id,
                ..
            } = action
            {
                // Pass the reason and extensions on unchanged, so the
                // initiator learns why (a relay must not erase it).
                let destroy = CircuitDestroyMsg {
                    circuit_id: next_circuit_id,
                    reason: msg.reason,
                    ext: msg.ext.clone(),
                };
                let _ = self
                    .send_to_peer_critical(&next_hop, &destroy.to_wire().encode())
                    .await;
            }
            log::debug!(
                "Circuit destroyed: circuit_id={} from {:?}",
                msg.circuit_id,
                from
            );
        } else {
            // IDs are scoped to a link. An unrelated peer must not tear down
            // an outbound circuit or its application's receive channel.
            let mut outbound = self.circuits.outbound.lock().await;
            let owns_outbound = outbound
                .get(&key.circuit_id)
                .is_some_and(|c| c.first_hop == key.from_peer && c.leg() == (from, msg.circuit_id));
            if owns_outbound {
                outbound.remove(&key.circuit_id);
            }
            drop(outbound);
            let mut pending = self.circuits.pending_create_peers.lock().await;
            let owns_pending = pending.get(&msg.circuit_id) == Some(&from);
            if owns_pending {
                pending.remove(&msg.circuit_id);
            }
            if !owns_outbound && !owns_pending {
                return Ok(());
            }
        }

        self.endpoints.close_stream(key).await;
        if local_attempt {
            self.endpoints
                .pending_connects
                .lock()
                .await
                .remove(&msg.circuit_id);
            self.circuits
                .pending_extends
                .lock()
                .await
                .remove(&msg.circuit_id);
        }
        self.circuits
            .relay_extend_pending
            .lock()
            .await
            .retain(|id, (peer, cid)| *id != leg && !(*peer == from && *cid == msg.circuit_id));
        self.circuits
            .routed_pending
            .lock()
            .await
            .retain(|down, p| *down != leg && p.upstream != leg);
        self.forget_hop(msg.circuit_id, from).await;
        // Clean up intro point registration if this circuit was an intro point.
        self.hidden.intro_registrations.lock().await.remove(&leg);
        // Clean up rendezvous entries where this circuit was a participant.
        self.hidden.rendezvous.lock().await.retain(|_, entry| {
            !(entry.client_circuit_id == msg.circuit_id && entry.client_from == from)
                && !(entry.service_circuit_id == Some(msg.circuit_id)
                    && entry.service_from == Some(from))
        });

        Ok(())
    }

    // ── Rendezvous protocol handlers ──

    /// Handle INTRO_REGISTER: a hidden service registers with us as an intro point.
    async fn handle_intro_register(
        &self,
        from: PeerId,
        circuit_id: u32,
        payload: &[u8],
    ) -> Result<()> {
        // The registration must be signed by the service's key and bound to
        // our handshake with this circuit.
        let transcript = self
            .circuits
            .hop_backward_keys
            .lock()
            .await
            .get(&(circuit_id, from))
            .map(|hop| hop.transcript);
        let Some(transcript) = transcript else {
            return Ok(());
        };
        let me = self.peer_id();
        match verify_intro_register(&self.certs, payload, &me, &transcript) {
            Ok(sid) => self.complete_intro_register(from, circuit_id, transcript, sid).await,
            Err(Error::NeedCert(r)) => {
                // Ask the service for its certificate over this circuit.
                let payload = payload.to_vec();
                self.after_cert_fetch(from, circuit_id, r, move |node, found| async move {
                    if !found {
                        log::warn!("IntroRegister refused on circuit_id={}: service certificate not found", circuit_id);
                        return;
                    }
                    match verify_intro_register(&node.certs, &payload, &me, &transcript) {
                        Ok(sid) => {
                            let _ = node.complete_intro_register(from, circuit_id, transcript, sid).await;
                        }
                        Err(e) => log::warn!("IntroRegister refused on circuit_id={}: {}", circuit_id, e),
                    }
                });
                Ok(())
            }
            Err(e) => {
                log::warn!("IntroRegister refused on circuit_id={}: {}", circuit_id, e);
                Ok(())
            }
        }
    }

    /// Record a verified INTRO_REGISTER and acknowledge it.
    async fn complete_intro_register(
        &self,
        from: PeerId,
        circuit_id: u32,
        transcript: [u8; 32],
        service_id: tarnet_api::types::ServiceId,
    ) -> Result<()> {
        // A registration that waited for a certificate may outlive its
        // circuit: never register a circuit that is gone.
        let mut registrations = self.hidden.intro_registrations.lock().await;
        if !self.circuits.hop_backward_keys.lock().await.get(&(circuit_id, from))
            .is_some_and(|hop| hop.transcript == transcript)
        {
            log::debug!("IntroRegister on circuit_id={} dropped: circuit closed", circuit_id);
            return Ok(());
        }
        log::info!(
            "IntroRegister: service {:?} registered on circuit_id={}",
            service_id,
            circuit_id,
        );
        registrations.insert(CircuitKey { circuit_id, from_peer: from }, (service_id, from));
        drop(registrations);

        // Send IntroRegistered back (empty payload)
        self.send_endpoint_relay_cell(from, circuit_id, RelayCellCommand::IntroRegistered, &[])
            .await
    }

    /// Handle INTRODUCE at an intro point: forward the INTRODUCE data to the registered service.
    async fn handle_introduce(&self, from: PeerId, circuit_id: u32, payload: &[u8]) -> Result<()> {
        log::info!(
            "Introduce received at intro point on circuit_id={}",
            circuit_id,
        );

        // The client prefixes the target ServiceId so we forward to the circuit
        // of the service it actually wants. Without this we'd forward to an
        // arbitrary registered service, and any node hosting more than one
        // hidden service (which typically share intro points) would be
        // unreachable for all but one of them.
        let cell = match parse_introduce_cell(payload) {
            Ok(v) => v,
            Err(e) => {
                log::warn!("[B-INTRO] malformed INTRODUCE cell: {}", e);
                return Ok(());
            }
        };

        self.forward_introduce(&cell.service_id, cell.hash, cell.cipher, cell.sealed).await;

        // Send IntroduceAck back to the client
        self.send_endpoint_relay_cell(from, circuit_id, RelayCellCommand::IntroduceAck, &[])
            .await
    }

    /// As an intro point: pass a sealed INTRODUCE to the service registered
    /// for `target_sid`, on its circuit to us. Returns whether one was.
    /// The service gets `ext || hash || cipher || sealed`: `ext` is for the
    /// intro point to tell the service things (none defined yet). The outer
    /// client extensions are for the intro point. Client-to-service
    /// extensions are carried untouched in the sealed introduction.
    pub(super) async fn forward_introduce(
        &self,
        target_sid: &tarnet_api::types::ServiceId,
        hash: u16,
        cipher: u16,
        sealed: &[u8],
    ) -> bool {
        let service = self
            .hidden
            .intro_registrations
            .lock()
            .await
            .iter()
            .find(|(_, (sid, _))| sid == target_sid)
            .map(|(key, _)| *key);
        let Some(service) = service else {
            log::warn!("No service {:?} registered at this intro point", target_sid);
            return false;
        };
        let mut forwarded = Vec::with_capacity(5 + sealed.len());
        tarnet_api::ext::Ext::new().encode(&mut forwarded);
        forwarded.extend_from_slice(&hash.to_be_bytes());
        forwarded.extend_from_slice(&cipher.to_be_bytes());
        forwarded.extend_from_slice(sealed);
        self.send_endpoint_relay_cell(
            service.from_peer,
            service.circuit_id,
            RelayCellCommand::Introduce,
            &forwarded,
        )
        .await
        .is_ok()
    }

    /// Handle RENDEZVOUS_ESTABLISH: client registers a cookie at the rendezvous point.
    async fn handle_rendezvous_establish(
        &self,
        from: PeerId,
        circuit_id: u32,
        payload: &[u8],
    ) -> Result<()> {
        let cookie = parse_rendezvous_establish_payload(payload)?;
        log::info!(
            "RendezvousEstablish: cookie registered on circuit_id={} from {:?}",
            circuit_id,
            from,
        );
        let entry = RendezvousEntry {
            client_circuit_id: circuit_id,
            client_from: from,
            service_circuit_id: None,
            service_from: None,
            created_at: Instant::now(),
        };
        let mut table = self.hidden.rendezvous.lock().await;
        let on_circuit = table
            .iter()
            .filter(|(_, e)| e.client_circuit_id == circuit_id && e.client_from == from)
            .count();
        if on_circuit >= super::MAX_RENDEZVOUS_PER_CIRCUIT {
            log::debug!("RendezvousEstablish: too many cookies on circuit_id={}", circuit_id);
            return Ok(());
        }
        // A cookie already in use is not taken over.
        if let Err(e) = table.try_insert(cookie, entry) {
            log::debug!("RendezvousEstablish refused: {:?}", e);
        }
        Ok(())
    }

    /// Handle RENDEZVOUS_JOIN: service connects to rendezvous with a cookie.
    async fn handle_rendezvous_join(
        &self,
        from: PeerId,
        circuit_id: u32,
        payload: &[u8],
    ) -> Result<()> {
        let (cookie, join) = parse_rendezvous_join_payload(payload)?;
        log::info!(
            "RendezvousJoin: cookie lookup on circuit_id={} from {:?}",
            circuit_id,
            from,
        );

        let mut table = self.hidden.rendezvous.lock().await;
        let entry = match table.get_mut(&cookie) {
            Some(e) if e.service_circuit_id.is_none() => e,
            _ => {
                log::debug!("RendezvousJoin: unknown or used cookie");
                return Ok(());
            }
        };
        entry.service_circuit_id = Some(circuit_id);
        entry.service_from = Some(from);
        let client = CircuitKey {
            circuit_id: entry.client_circuit_id,
            from_peer: entry.client_from,
        };
        drop(table);
        let service = CircuitKey {
            circuit_id,
            from_peer: from,
        };

        // Splice the circuits. A cell from one side loses our layer of that
        // circuit and gains our layer of the other, so both ends keep all
        // their hop keys and the end-to-end layer rides inside.
        let backward = |key: CircuitKey| async move {
            self.circuits
                .hop_backward_keys
                .lock()
                .await
                .get(&(key.circuit_id, key.from_peer))
                .map(|hop| HopCrypto::new(hop.keys.clone(), CryptoOp::Encrypt))
        };
        let (Some(to_client), Some(to_service)) = (backward(client).await, backward(service).await)
        else {
            return Ok(());
        };
        {
            let mut ct = self.circuits.table.lock().await;
            let peel = |ct: &CircuitTable, key: &CircuitKey| match ct.lookup(key) {
                Some(CircuitAction::Endpoint {
                    crypto: Some(c), ..
                }) => Some(c.clone()),
                _ => None,
            };
            let (Some(from_client), Some(from_service)) = (peel(&ct, &client), peel(&ct, &service))
            else {
                return Ok(());
            };
            ct.insert(
                client,
                CircuitAction::Forward {
                    next_hop: service.from_peer,
                    next_circuit_id: service.circuit_id,
                    crypto: Some(from_client.spliced(to_service)),
                },
            );
            ct.insert(
                service,
                CircuitAction::Forward {
                    next_hop: client.from_peer,
                    next_circuit_id: client.circuit_id,
                    crypto: Some(from_service.spliced(to_client)),
                },
            );
        }

        // Pass the service's answer to the client.
        self.send_endpoint_relay_cell(
            client.from_peer,
            client.circuit_id,
            RelayCellCommand::RendezvousJoined,
            join,
        )
        .await
    }

    async fn store_hop_backward_crypto(
        &self,
        circuit_id: u32,
        from_peer: PeerId,
        keys: LayerKeys,
        transcript: [u8; 32],
    ) {
        let seed = keys.rekey_seed();
        self.circuits.hop_backward_keys.lock().await.insert(
            (circuit_id, from_peer),
            super::HopBackward {
                keys,
                counter: 0,
                transcript,
                rekey: crate::circuit::LayerRekeyState::responder(seed),
                pending: None,
            },
        );
    }

    /// Seal a cell at our layer of a circuit for its initiator, taking the
    /// next backward counter. `None` once the circuit is gone.
    /// Seal a cell we send back on circuit `(circuit_id, from_peer)` (its
    /// kept key) and encode it for its live leg. Returns the neighbour to
    /// send it to; `None` without keys, or while the layer is detached.
    pub(super) async fn seal_backward(
        &self,
        circuit_id: u32,
        from_peer: PeerId,
        body: &[u8; CELL_BODY_SIZE],
    ) -> Option<(PeerId, Vec<u8>)> {
        let live = self.circuits.table.lock().await.live_leg(&CircuitKey { circuit_id, from_peer })?;
        let mut map = self.circuits.hop_backward_keys.lock().await;
        let encoded = map.get_mut(&(circuit_id, from_peer))?.seal(live.circuit_id, body)?;
        Some((live.from_peer, encoded))
    }

    /// How long to wait for one EXTEND step: a floor, plus per built hop an
    /// allowance and the airtime of the step's cells on our first link. The
    /// first link is the only one whose speed we know; on a slow chain it is
    /// usually the slow part.
    pub(super) async fn extend_step_timeout(&self, first_hop: PeerId, hops_built: usize, bytes: usize) -> Duration {
        let airtime = self
            .links
            .lock()
            .await
            .get(&first_hop)
            .map(|l| l.tx_time(bytes as u64))
            .unwrap_or_default();
        EXTEND_STEP_FLOOR.max((EXTEND_PER_HOP + airtime * 4) * hops_built as u32)
    }

    /// Send an outbound circuit's already-sealed `cells` to its first hop,
    /// in order. Never call this holding the circuit map locked.
    pub(super) async fn send_circuit_cells(
        &self,
        first_hop: &PeerId,
        circuit_id: u32,
        cells: &[[u8; CELL_SIZE]],
        queue: sender::Queue,
    ) -> Result<()> {
        for cell in cells {
            self.sender
                .to_peer(first_hop, &encode_circuit_relay_cell(circuit_id, cell), queue)
                .await?;
        }
        Ok(())
    }

    /// Seal a relay message (one cell or several) to an outbound circuit's
    /// last hop and send it on `queue`. Returns the circuit's layer count at
    /// the time of sending.
    pub(super) async fn send_on_circuit(
        &self,
        circuit_id: u32,
        message: &RelayCell,
        queue: sender::Queue,
    ) -> Result<usize> {
        let (first_hop, cid, cells, layers) = {
            let mut circuits = self.circuits.outbound.lock().await;
            let circuit = circuits
                .get_mut(&circuit_id)
                .ok_or_else(|| Error::Protocol("no such outbound circuit".into()))?;
            let (first_hop, cid, cells) = circuit.send_relay_message(message)?;
            (first_hop, cid, cells, circuit.layers.len())
        };
        self.send_circuit_cells(&first_hop, cid, &cells, queue).await?;
        Ok(layers)
    }

    /// Send a relay message to the circuit's current last hop, on the
    /// critical queue.
    pub(super) async fn send_to_last_hop(&self, circuit_id: u32, message: &RelayCell) -> Result<usize> {
        self.send_on_circuit(circuit_id, message, sender::Queue::Critical).await
    }

    /// One EXTEND step toward `waypoint`, returning the new layer once the
    /// waypoint has proven itself. If the reply doesn't come in time, truncate
    /// back to the hops already built and try again, so a lost cell costs one
    /// step rather than the whole circuit. A step the waypoint's route can't
    /// make (empty EXTENDED) is retried too: routes change.
    async fn extend_step(
        &self,
        circuit_id: u32,
        first_hop: PeerId,
        waypoint: &PeerId,
        hints: &[PeerId],
        hold: Duration,
    ) -> Result<(HopKey, [u8; 32], tarnet_api::types::KemAlgo, Option<Duration>)> {
        // Links the routed CREATE may cross, as far as our table can tell.
        let segment = self
            .routing_table
            .lock()
            .await
            .lookup(waypoint)
            .map_or(2, |r| (r.cost as usize).clamp(1, 32));
        let skip = self.circuits.suite_fallback.lock().unwrap().get(waypoint).copied().unwrap_or(0);
        let candidates = self.hop_candidates(waypoint).await;
        for attempt in 1..=EXTEND_ATTEMPTS {
            // A refusal may mean the waypoint no longer takes the pair its
            // hello advertised: each retry tries the next candidate.
            let (suite, kem_algo) = candidates[(attempt - 1) % candidates.len()];
            let kex = KexOffer::new(kem_algo);
            let mut request = CreateRequest::new(suite, kex.algo_byte(), kex.pubkey_bytes(), *waypoint, hints.to_vec());
            ask_hold(&mut request, hold);
            let extend_cell = RelayCell {
                command: RelayCellCommand::Extend,
                stream_id: 0,
                data: request.to_bytes(),
            };

            // Register before sending: a fast EXTENDED reply must not be lost.
            let (tx, rx) = oneshot::channel();
            self.circuits
                .pending_extends
                .lock()
                .await
                .insert(circuit_id, tx);

            let hops_built = self.send_to_last_hop(circuit_id, &extend_cell).await?;
            // The signed reply is about twice the request.
            let timeout = self
                .extend_step_timeout(first_hop, hops_built + segment, extend_cell.data.len() * 3)
                .await;

            match tokio::time::timeout(timeout, rx).await {
                Ok(Ok(data)) if data.is_empty() => {
                    self.note_suite_failure(waypoint);
                    log::debug!(
                        "EXTEND toward {:?} on circuit {} failed (try {})",
                        waypoint,
                        circuit_id,
                        attempt
                    );
                }
                Ok(Ok(data)) => {
                    let (hop, transcript, granted) = Self::complete_hop(suite, &kex, &request, &data)?;
                    // Remember the candidate that worked, so the next build
                    // starts there instead of failing on the first again.
                    if attempt > 1 {
                        let _ = self.circuits.suite_fallback.lock().unwrap().upsert(*waypoint, skip + attempt - 1);
                    }
                    return Ok((hop, transcript, kem_algo, granted));
                }
                Ok(Err(_)) => {
                    self.circuits.pending_extends.lock().await.remove(&circuit_id);
                    return Err(Error::Protocol("circuit extend channel dropped".into()));
                }
                Err(_) => {
                    self.circuits.pending_extends.lock().await.remove(&circuit_id);
                    if attempt == EXTEND_ATTEMPTS {
                        break;
                    }
                    log::debug!(
                        "EXTEND toward {:?} on circuit {} timed out (try {}), truncating",
                        waypoint,
                        circuit_id,
                        attempt
                    );
                    self.truncate_circuit(circuit_id, timeout).await?;
                }
            }
        }
        Err(Error::Protocol(format!("could not extend to {:?}", waypoint)))
    }

    /// Check a CREATED (or EXTENDED) reply against our request and derive
    /// the new layer. Fails unless the destination itself answered.
    /// The new layer, its transcript, and the hold time it granted.
    fn complete_hop(
        suite: crate::suite::Choice,
        kex: &KexOffer,
        request: &CreateRequest,
        reply: &[u8],
    ) -> Result<(HopKey, [u8; 32], Option<Duration>)> {
        let reply = CreatedReply::from_bytes(reply)?;
        let transcript = reply.verify(request)?;
        let shared = Zeroizing::new(kex.complete(&reply.kem_ct, suite.hash)?);
        let hold = (reply.granted_hold != 0).then(|| Duration::from_secs(u64::from(reply.granted_hold)));
        Ok((HopKey::derive(suite, &shared, &transcript), transcript, hold))
    }

    /// The pair for a layer at `waypoint`: the best our policy accepts from
    /// its signed hello, or our preferred pair when we have no hello (a
    /// waypoint that refuses it answers DESTROY).
    async fn hop_suite(&self, waypoint: &PeerId) -> crate::suite::Choice {
        let policy = crate::suite::policy();
        self.lookup_hello(waypoint)
            .await
            .and_then(|hello| policy.choose(&hello.offer))
            .unwrap_or_else(|| policy.preferred())
    }

    /// Pairs and KEMs to set up a layer at `waypoint` with, in the order to
    /// try them: the choice from its hello (or our preference) first, then
    /// combinations from our own lists that differ from it in every
    /// primitive we have a second of, so one refused primitive is skipped
    /// by the next try. Starts later in the list after recent failures
    /// there.
    pub(super) async fn hop_candidates(&self, waypoint: &PeerId) -> Vec<(crate::suite::Choice, tarnet_api::types::KemAlgo)> {
        let policy = crate::suite::policy();
        let first = (self.hop_suite(waypoint).await, self.hop_kem(waypoint).await);
        let skip = self.circuits.suite_fallback.lock().unwrap().get(waypoint).copied().unwrap_or(0);
        // Fallbacks stay within what the waypoint's signed hello says it
        // accepts: a forged refusal can only move us to another primitive
        // both sides accept, never to one the waypoint never offered. An
        // empty intersection (a stale record) falls back to our own lists.
        let offer = self.lookup_hello(waypoint).await.map(|h| h.offer);
        let (hashes, ciphers, kems) = match &offer {
            Some(o) => (
                keep(policy.hashes().to_vec(), &|h: &tarnet_api::suite::HashId| o.hashes.contains(&h.as_u16())),
                keep(policy.ciphers().to_vec(), &|c: &tarnet_api::suite::CipherId| o.ciphers.contains(&c.as_u16())),
                keep(policy.kems().to_vec(), &|k: &tarnet_api::types::KemAlgo| o.kems.contains(&k.as_u8())),
            ),
            None => (policy.hashes().to_vec(), policy.ciphers().to_vec(), policy.kems().to_vec()),
        };
        layer_candidates(first, &hashes, &ciphers, &kems, skip)
    }

    /// A layer setup at `waypoint` failed: the next build starts at the
    /// next candidate.
    fn note_suite_failure(&self, waypoint: &PeerId) {
        let mut map = self.circuits.suite_fallback.lock().unwrap();
        let next = map.get(waypoint).copied().unwrap_or(0) + 1;
        let _ = map.upsert(*waypoint, next);
    }

    /// The KEM for a CREATE to `waypoint`: our first choice among the KEMs
    /// its hello record offers, or our preferred one without a record.
    async fn hop_kem(&self, waypoint: &PeerId) -> tarnet_api::types::KemAlgo {
        let policy = crate::suite::policy();
        self.lookup_hello(waypoint)
            .await
            .and_then(|hello| policy.choose_kem(&hello.offer))
            .unwrap_or_else(|| policy.preferred_kem())
    }

    /// Ask the circuit's last built hop to drop anything it started
    /// downstream, and wait for it to confirm.
    async fn truncate_circuit(&self, circuit_id: u32, timeout: Duration) -> Result<()> {
        let truncate = RelayCell {
            command: RelayCellCommand::Truncate,
            stream_id: 0,
            data: Vec::new(),
        };
        for _ in 0..TRUNCATE_ATTEMPTS {
            let (tx, rx) = oneshot::channel();
            self.circuits
                .pending_truncates
                .lock()
                .await
                .insert(circuit_id, tx);
            self.send_to_last_hop(circuit_id, &truncate).await?;
            if let Ok(Ok(())) = tokio::time::timeout(timeout, rx).await {
                return Ok(());
            }
        }
        self.circuits.pending_truncates.lock().await.remove(&circuit_id);
        Err(Error::Protocol("circuit truncate timed out".into()))
    }

    /// Number of onion layers on one of our circuits (testing).
    #[doc(hidden)]
    pub async fn circuit_layer_count(&self, circuit_id: u32) -> Option<usize> {
        self.circuits
            .outbound
            .lock()
            .await
            .get(&circuit_id)
            .map(|c| c.layers.len())
    }

    pub async fn build_circuit(&self, first_hop: PeerId, waypoints: Vec<PeerId>) -> Result<u32> {
        self.build_circuit_hinted(first_hop, waypoints, &[], HOLD_REQUEST_DEFAULT).await
    }

    /// Hints for the CREATE to waypoint `i`: `target_hints` for the last one
    /// if given, else what relay sampling found.
    async fn waypoint_hints(&self, waypoints: &[PeerId], i: usize, target_hints: &[PeerId]) -> Vec<PeerId> {
        if i + 1 == waypoints.len() && !target_hints.is_empty() {
            return target_hints.to_vec();
        }
        self.relay_hints(&waypoints[i]).await
    }

    /// Build a circuit through `waypoints`, the last reached with
    /// `target_hints` (if any) rather than hints of our own.
    pub(super) async fn build_circuit_hinted(
        &self,
        first_hop: PeerId,
        waypoints: Vec<PeerId>,
        target_hints: &[PeerId],
        hold: Duration,
    ) -> Result<u32> {
        if waypoints.is_empty() {
            return Err(Error::Protocol("circuit waypoints are empty".into()));
        }

        let we_initiated = self.we_initiated_link(&first_hop).await;
        let circuit_id = {
            let mut reserved = self.circuits.pending_create_peers.lock().await;
            let oc = self.circuits.outbound.lock().await;
            let id = self
                .circuits
                .table
                .lock()
                .await
                .alloc_id(we_initiated, |id| {
                    oc.contains_key(&id) || reserved.contains_key(&id)
                });
            reserved.insert(id, first_hop);
            id
        };
        let mut attempt = self.circuit_attempt_guard(circuit_id);
        attempt.first_hop = Some(first_hop);

        log::debug!(
            "Building circuit: circuit_id={}, first_hop={:?}, waypoints={:?}",
            circuit_id,
            first_hop,
            waypoints
        );

        let mut hop_keys = Vec::with_capacity(waypoints.len());

        // --- First waypoint: a CREATE routed from our first hop ---
        // The first candidate; a failure here moves the next build on to
        // the next one (see `hop_candidates`).
        let (suite, kem_algo) = self.hop_candidates(&waypoints[0]).await[0];
        let kex = KexOffer::new(kem_algo);
        let first_hints = self.waypoint_hints(&waypoints, 0, target_hints).await;
        let mut request = CreateRequest::new(
            suite,
            kex.algo_byte(),
            kex.pubkey_bytes(),
            waypoints[0],
            first_hints.clone(),
        );
        ask_hold(&mut request, hold);
        let create_payload = request.to_bytes();

        // Register pending extend before sending
        let (tx, rx) = oneshot::channel();
        self.circuits
            .pending_extends
            .lock()
            .await
            .insert(circuit_id, tx);

        let create = CircuitCreateMsg {
            circuit_id,
            encrypted_payload: create_payload,
        };
        let create = create.to_wire().encode();
        self.send_to_peer_critical(&first_hop, &create).await?;

        // Wait for CircuitCreated, resending the identical CREATE meanwhile:
        // either message may be lost, and the hop answers a repeat with the
        // same reply. On a slow link, wait for the CREATE and its reply to be
        // on the air before resending.
        let airtime = self
            .links
            .lock()
            .await
            .get(&first_hop)
            .map(|l| l.tx_time(2 * create.len() as u64))
            .unwrap_or_default();
        let resend_interval = CREATE_RESEND_INTERVAL.max(airtime * 2);
        let deadline = tokio::time::Instant::now() + CREATE_TIMEOUT.max(resend_interval * 8);
        let mut rx = rx;
        let reply = loop {
            let wait = crate::types::jittered(resend_interval)
                .min(deadline.saturating_duration_since(tokio::time::Instant::now()));
            match tokio::time::timeout(wait, &mut rx).await {
                Ok(r) => {
                    break r.map_err(|_| {
                        // DESTROY: the waypoint (or a hop toward it) refused.
                        self.note_suite_failure(&waypoints[0]);
                        Error::Protocol("circuit create channel dropped".into())
                    })?
                }
                Err(_) if tokio::time::Instant::now() >= deadline => {
                    self.circuits.pending_extends.lock().await.remove(&circuit_id);
                    self.note_suite_failure(&waypoints[0]);
                    return Err(Error::Protocol("circuit create timed out".into()));
                }
                Err(_) => {
                    log::debug!("CircuitCreate {} to {:?} resent", circuit_id, first_hop);
                    self.send_to_peer_critical(&first_hop, &create).await?;
                }
            }
        };

        // Success keeps whatever candidate offset got us here (it expires
        // after 30 minutes, and the hello choice comes first again).
        let (first_layer, first_transcript, first_hold) = Self::complete_hop(suite, &kex, &request, &reply)?;
        let first_slot = crate::circuit::AttachSlot::of(&first_layer);
        hop_keys.push(first_layer);
        log::debug!("Circuit hop 1 ({:?}) established", waypoints[0]);

        // Store the partial circuit so backward relay cells can be decrypted
        // during construction of subsequent hops.
        {
            let mut circuit = OutboundCircuit::new(
                first_hop,
                circuit_id,
                OnionLayers::new(hop_keys.clone()),
                waypoints.clone(),
                CircuitPhase::Extending,
            );
            circuit.transcripts.push(first_transcript);
            circuit.rekey.kem = Some(kem_algo);
            circuit.attach.push(first_slot);
            circuit.hints.push(first_hints);
            circuit.hold = first_hold;
            let managed = self.manage_circuit(circuit_id, circuit);
            self.circuits
                .outbound
                .lock()
                .await
                .insert(circuit_id, managed);
        }
        self.circuits
            .pending_create_peers
            .lock()
            .await
            .remove(&circuit_id);

        // --- Each further waypoint: one EXTEND step ---
        for (i, waypoint) in waypoints.iter().enumerate().skip(1) {
            let hints = self.waypoint_hints(&waypoints, i, target_hints).await;
            let (hop, transcript, kem, granted) = self
                .extend_step(circuit_id, first_hop, waypoint, &hints, hold)
                .await?;
            let hops_built = {
                let mut circuits = self.circuits.outbound.lock().await;
                let circuit = circuits
                    .get_mut(&circuit_id)
                    .ok_or_else(|| Error::Protocol("circuit gone during extension".into()))?;
                circuit.attach.push(crate::circuit::AttachSlot::of(&hop));
                circuit.hints.push(hints);
                // The repair window is the shortest hold any layer granted.
                circuit.hold = circuit.hold.zip(granted).map(|(a, b)| a.min(b));
                circuit.layers.push(hop);
                circuit.transcripts.push(transcript);
                // Rekeys of the innermost layer use the KEM its peer took.
                circuit.rekey.kem = Some(kem);
                circuit.layers.len()
            };
            log::debug!("Circuit hop {} established (waypoint {:?})", hops_built, waypoint);
        }

        // Mark circuit as ready.
        let final_hops = {
            let mut circuits = self.circuits.outbound.lock().await;
            let circuit = circuits
                .get_mut(&circuit_id)
                .ok_or_else(|| Error::Protocol("circuit gone during construction".into()))?;
            circuit.state = CircuitPhase::Ready;
            circuit.layers.len()
        };

        log::info!(
            "Circuit built: circuit_id={}, {} hops, {} waypoints",
            circuit_id,
            final_hops,
            waypoints.len()
        );
        attempt.armed = false;
        Ok(circuit_id)
    }

    /// Submit application data to the circuit's Channel, never bypassing its
    /// delivery semantics. Bare circuits must establish a stream first.
    pub async fn send_circuit_data(&self, circuit_id: u32, data: &[u8]) -> Result<()> {
        let peer = self
            .circuits
            .outbound
            .lock()
            .await
            .get(&circuit_id)
            .map(|c| c.first_hop)
            .ok_or_else(|| Error::Protocol("no such outbound circuit".into()))?;
        let key = CircuitKey {
            circuit_id,
            from_peer: peer,
        };
        let tx = self
            .endpoints
            .streams
            .lock()
            .await
            .get(&key)
            .and_then(|stream| stream.app_tx.upgrade())
            .ok_or_else(|| Error::Protocol("circuit has no open stream".into()))?;
        tx.send(data.to_vec())
            .await
            .map_err(|_| Error::Protocol("stream closed".into()))
    }

    /// Send a circuit control command; application DATA goes through Channel.
    pub(super) async fn send_circuit_data_cmd(
        &self,
        circuit_id: u32,
        command: RelayCellCommand,
        data: &[u8],
    ) -> Result<()> {
        // One-shot control cells with no retransmission: Critical, not the
        // droppable Data queue. Messages past one cell (a certificate slice)
        // go as several.
        let relay_cell = RelayCell {
            command,
            stream_id: 0,
            data: data.to_vec(),
        };
        self.send_on_circuit(circuit_id, &relay_cell, sender::Queue::Critical)
            .await
            .map(|_| ())
    }

    /// Destroy an outbound circuit. Removing it from the map triggers the
    /// [`CircuitDropGuard`] which sends CircuitDestroy and cleans up connections.
    pub async fn destroy_circuit(&self, circuit_id: u32) -> Result<()> {
        let removed = self.circuits.outbound.lock().await.remove(&circuit_id);
        if removed.is_some() {
            log::debug!("Destroyed outbound circuit {}", circuit_id);
        }
        Ok(())
    }

    /// Connect to a remote service via onion circuit.
    /// Builds a circuit, returns a Connection for bidirectional data exchange.
    ///
    /// Resolution order:
    /// 1. If `dest_peer` hint provided, route directly to that node.
    /// 2. Try every reachable peer — build circuit, send StreamBegin.
    ///    The remote node matches ServiceId against its listeners.
    /// 3. Fall back to rendezvous via TNS intro points (hidden services).
    pub async fn circuit_connect(
        &self,
        service_id: tarnet_api::types::ServiceId,
        mode: tarnet_api::service::PortMode,
        port: &str,
        dest_peer: Option<PeerId>,
        source_identity: Option<tarnet_api::types::ServiceId>,
    ) -> Result<tarnet_api::service::Connection> {
        self.circuit_connect_inner(
            service_id,
            mode,
            port,
            dest_peer,
            source_identity,
            MAX_LOCAL_REDIRECTS,
        )
        .await
    }

    pub(super) async fn circuit_connect_inner(
        &self,
        service_id: tarnet_api::types::ServiceId,
        mode: tarnet_api::service::PortMode,
        port: &str,
        dest_peer: Option<PeerId>,
        source_identity: Option<tarnet_api::types::ServiceId>,
        redirects_remaining: u8,
    ) -> Result<Connection> {
        let (source, min_hops) = {
            let identities = self.identity_store.lock().await;
            let identity = match source_identity {
                Some(sid) => identities
                    .get_by_service_id(&sid)
                    .ok_or_else(|| Error::Protocol("unknown source identity".into()))?,
                None => identities.default_identity(),
            };
            (identity.keypair.clone(), identity.outbound_hops as usize)
        };
        if let Some(conn) = self
            .connect_local(service_id, mode, port, source.identity.service_id(), redirects_remaining)
            .await?
        {
            return Ok(conn);
        }

        let connected = self.connected_peers().await;
        log::info!(
            "circuit_connect: service={:?} mode={:?} port={} connected_peers={}",
            service_id,
            mode,
            port,
            connected.len()
        );

        // A remote service checking client authentication must be able to
        // find our certificate.
        self.ensure_cert_published(&source).await;

        // 1. Explicit peer hint — build circuit via DV routing.
        if let Some(dest_peer) = dest_peer {
            log::info!("circuit_connect: trying explicit peer hint {:?}", dest_peer);
            if let Some(conn) = self
                .try_connect_to_peer(
                    service_id, mode, port, &dest_peer, min_hops, &connected, &source,
                )
                .await?
            {
                return Ok(conn);
            }
        }

        // 2. Resolve ServiceId via TNS peer record (public services).
        //    The peer record is signed by the service's signing key and verified
        //    against the expected ServiceId — forged records are rejected.
        let peer_resolution = crate::tns::resolve(self, service_id, "peer").await;
        if let crate::tns::TnsResolution::Records(records) = &peer_resolution {
            for record in records {
                if let Ok(peer) = crate::tns::verify_peer_record(self.certs(), record, &service_id) {
                    // Already tried, and waited for, as the explicit hint.
                    if Some(peer) == dest_peer {
                        continue;
                    }
                    let dest_peer = peer;
                    log::info!(
                        "circuit_connect: TNS peer record resolved {:?} → {:?}",
                        service_id,
                        dest_peer
                    );
                    if let Some(conn) = self
                        .try_connect_to_peer(
                            service_id, mode, port, &dest_peer, min_hops, &connected, &source,
                        )
                        .await?
                    {
                        return Ok(conn);
                    }
                } else {
                    log::warn!(
                        "circuit_connect: TNS peer record for {:?} failed verification, ignoring",
                        service_id
                    );
                }
            }
        }

        // 3. Rendezvous via TNS intro points (hidden services).
        self.connect_via_intro_points(service_id, mode, port, min_hops, &source).await
    }

    /// Apply the local identity's input policy and use loopback when a rule
    /// redirects or a listener handles an accepted connection. A wildcard
    /// listener still requires us to own the destination. `None` when the
    /// destination isn't served here and the connection must go out.
    async fn connect_local(
        &self,
        service_id: tarnet_api::types::ServiceId,
        mode: tarnet_api::service::PortMode,
        port: &str,
        source_sid: tarnet_api::types::ServiceId,
        redirects_remaining: u8,
    ) -> Result<Option<Connection>> {
        let is_local_service = self.keypair_for_service(&service_id).await.is_some();
        let mut backend = None;
        if is_local_service {
            match self.service_firewall(service_id, source_sid, port, mode) {
                ServiceAction::Accept => {}
                ServiceAction::Reject => {
                    return Err(Error::FirewallRefused);
                }
                ServiceAction::Drop => {
                    tokio::time::sleep(Duration::from_secs(35)).await;
                    return Err(Error::Protocol("local stream connect timed out".into()));
                }
                ServiceAction::Redirect {
                    to,
                    port: target_port,
                } => {
                    backend = Some(
                        self.dial_redirect(
                            service_id,
                            to,
                            mode,
                            target_port.as_deref().unwrap_or(port),
                            redirects_remaining,
                        )
                        .await?,
                    );
                }
            }
        }
        if backend.is_some()
            || (is_local_service && self.has_matching_listener(service_id, mode, port).await)
        {
            log::info!(
                "circuit_connect: loopback to local identity {:?} mode {:?} port {}",
                service_id,
                mode,
                port
            );
            let (client_tx, server_rx) = mpsc::channel::<Vec<u8>>(256);
            let (server_tx, client_rx) = mpsc::channel::<Vec<u8>>(256);
            let conn_id = {
                let oc = self.circuits.outbound.lock().await;
                self.circuits
                    .table
                    .lock()
                    .await
                    .alloc_id(true, |id| oc.contains_key(&id))
            };

            let server_conn = tarnet_api::service::Connection::new(
                source_sid,
                mode,
                port.to_string(),
                conn_id,
                server_tx,
                server_rx,
            );
            if let Some(backend) = backend {
                Self::relay_redirect(server_conn, backend);
            } else {
                match self
                    .dispatch_incoming_connection(service_id, mode, port, server_conn)
                    .await
                {
                    ListenerDispatch::Enqueued => {}
                    ListenerDispatch::NoListener => {
                        return Err(Error::Protocol("no listener for local service".into()));
                    }
                    ListenerDispatch::QueueFull => {
                        return Err(Error::Protocol("listener queue full".into()));
                    }
                }
            }

            // Return client-side Connection
            return Ok(Some(tarnet_api::service::Connection::new(
                service_id,
                mode,
                port.to_string(),
                conn_id,
                client_tx,
                client_rx,
            )));
        }
        Ok(None)
    }

    /// Rendezvous via TNS intro points (hidden services). A service moves
    /// its intro points every few minutes, while a resolved set is cached
    /// for the root's lifetime: if the cached set fails, ask once more for
    /// the current one.
    async fn connect_via_intro_points(
        &self,
        service_id: tarnet_api::types::ServiceId,
        mode: tarnet_api::service::PortMode,
        port: &str,
        min_hops: usize,
        source: &Keypair,
    ) -> Result<Connection> {
        let mut last_err = None;
        for _ in 0..2 {
            let resolution = crate::tns::resolve(self, service_id, "intro").await;
            let crate::tns::TnsResolution::Records(records) = resolution else {
                break;
            };
            let intro_points: Vec<_> = records
                .iter()
                .filter_map(|r| match r {
                    crate::tns::TnsRecord::IntroductionPoint {
                        relay_peer_id,
                        kem_algo,
                        kem_pubkey,
                        offer,
                    } => Some((*relay_peer_id, *kem_algo, kem_pubkey.clone(), offer.clone())),
                    _ => None,
                })
                .collect();
            if intro_points.is_empty() {
                break;
            }
            match self
                .connect_via_rendezvous_as(service_id, mode, port, &intro_points, min_hops, source)
                .await
            {
                Ok(conn) => return Ok(conn),
                Err(e) => {
                    if matches!(e, Error::FirewallRefused) {
                        return Err(e);
                    }
                    self.tns_cache().lock().await.forget(&service_id, "intro");
                    last_err = Some(e);
                }
            }
        }
        if let Some(e) = last_err {
            return Err(e);
        }

        Err(Error::Protocol(
            "cannot reach service: no reachable peer hosts this ServiceId and no intro points found".into(),
        ))
    }

    /// Try to connect via this peer. A firewall refusal ends the attempt;
    /// other failures leave the caller free to try alternate destinations.
    async fn try_connect_to_peer(
        &self,
        service_id: tarnet_api::types::ServiceId,
        mode: tarnet_api::service::PortMode,
        port: &str,
        dest_peer: &PeerId,
        min_hops: usize,
        connected: &[PeerId],
        source: &Keypair,
    ) -> Result<Option<Connection>> {
        // A node that keeps few links makes the one to its destination now.
        let linked = self.link_for_session(dest_peer, min_hops).await;
        let now_connected;
        let connected = if linked {
            now_connected = self.connected_peers().await;
            &now_connected[..]
        } else {
            connected
        };
        let deadline = tokio::time::Instant::now() + CONNECT_PERSIST;
        let mut gap = CONNECT_ROUND_GAP;
        // Waiting is worth it for a destination we knew how to reach when we
        // started (routes may be reconverging after a link died), and for
        // any destination while our table is not a complete view: its
        // address may not be resolvable yet, or a lookup may have been
        // lost. In a small network a destination we have no route to
        // doesn't exist.
        let known = connected.contains(dest_peer)
            || self.route_cost(dest_peer).await.is_some()
            || !self.routing_table.lock().await.is_complete()
            || !self.relay_hints(dest_peer).await.is_empty();
        loop {
            let picks = if self.identity_is_hidden(&source.identity.service_id()).await {
                RelayPicks::Uniform
            } else {
                RelayPicks::Stable
            };
            let (waypoints, first_hops) =
                self.plan_circuit_path(dest_peer, min_hops, connected, picks).await;

            // No route to try.
            if first_hops.is_empty() {
                log::info!("try_connect_to_peer: no route to {:?}", dest_peer);
                return Ok(None);
            }

            let failure = match self
                .try_build_with_hops(
                    service_id,
                    mode,
                    port,
                    dest_peer,
                    &waypoints,
                    &first_hops,
                    source,
                )
                .await
            {
                Ok(conn) => return Ok(Some(conn)),
                Err(ConnectFailure::FirewallRefused) => return Err(Error::FirewallRefused),
                Err(failure) => failure,
            };
            // A stale address may be why: look it up afresh next time.
            self.forget_address(dest_peer).await;
            // A circuit was built but the stream failed: the service said
            // no, which waiting won't change.
            if matches!(failure, ConnectFailure::StreamFailed)
                || !known
                || tokio::time::Instant::now() + gap >= deadline
            {
                return Ok(None);
            }
            log::info!(
                "try_connect_to_peer: no circuit to {:?} yet, trying again in {:?}",
                dest_peer,
                gap
            );
            tokio::time::sleep(crate::types::jittered(gap)).await;
            gap = (gap * 2).min(CONNECT_ROUND_GAP_MAX);
        }
    }

    /// Try each first_hop candidate to build a circuit and establish a connection.
    /// Distinguishes circuit build failures from stream setup failures.
    ///
    /// The whole sweep is retried with backoff: mid-path relays forward
    /// EXTEND/EXTENDED as opaque cells they may drop under congestion, so a
    /// build failure is often transient. Each retry starts a fresh circuit
    /// (new circuit_id, new KEM offers), which keeps the protocol free of
    /// duplicate-EXTEND idempotency concerns.
    async fn try_build_with_hops(
        &self,
        service_id: tarnet_api::types::ServiceId,
        mode: tarnet_api::service::PortMode,
        port: &str,
        dest_peer: &PeerId,
        waypoints: &[PeerId],
        first_hops: &[PeerId],
        source: &Keypair,
    ) -> std::result::Result<Connection, ConnectFailure> {
        const BUILD_ATTEMPTS: u32 = 3;
        let mut failure = ConnectFailure::NoCircuit;
        for attempt in 0..BUILD_ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(200 << attempt)).await;
            }
            let sid = source.identity.service_id();
            let hidden = self.identity_is_hidden(&sid).await;
            // The hold is in every CREATE, readable by each hop: a Hidden
            // identity asks what everyone asks, so a custom value can't tag
            // its circuits.
            let hold = if hidden { HOLD_REQUEST_DEFAULT } else { self.identity_hold(&sid) };
            for first_hop in first_hops {
                match self.build_circuit_hinted(*first_hop, waypoints.to_vec(), &[], hold).await {
                    Ok(circuit_id) => {
                        if let Some(c) = self.circuits.outbound.lock().await.get_mut(&circuit_id) {
                            c.hidden = hidden;
                        }
                        // Relays that carried a build are working.
                        if !hidden {
                            for w in &waypoints[..waypoints.len().saturating_sub(1)] {
                                self.record_relay_success(w);
                            }
                        }
                        failure = ConnectFailure::StreamFailed;
                        match self
                            .setup_circuit_connection(service_id, mode, port, circuit_id, source)
                            .await
                        {
                            Ok(conn) => return Ok(conn),
                            Err(Error::FirewallRefused) => {
                                return Err(ConnectFailure::FirewallRefused)
                            }
                            Err(e) => {
                                log::info!(
                                    "circuit_connect: StreamBegin to {:?} failed: {}",
                                    dest_peer,
                                    e
                                );
                            }
                        }
                    }
                    Err(e) => {
                        log::info!(
                            "circuit_connect: build_circuit to {:?} failed (attempt {}): {}",
                            dest_peer,
                            attempt + 1,
                            e
                        );
                    }
                }
            }
        }
        Err(failure)
    }

    /// Plan the full circuit path: choose waypoints and determine first hops,
    /// using a single routing table lock.
    ///
    /// `min_hops == 1`: waypoints = `[dest]` — DV routes directly.
    /// `min_hops > 1`: waypoints = `[random_peer, ..., dest]` — random intermediate
    /// waypoints add hops for privacy before reaching the destination.
    ///
    /// Returns `(waypoints, first_hops)` where first_hops are up to 3 candidate
    /// first hops for multipath diversity.
    async fn plan_circuit_path(
        &self,
        dest: &PeerId,
        min_hops: usize,
        connected: &[PeerId],
        picks: RelayPicks,
    ) -> (Vec<PeerId>, Vec<PeerId>) {
        // --- Choose waypoints ---
        let waypoints = if min_hops <= 1 {
            vec![*dest]
        } else {
            // Never fewer hops than asked for: a circuit that quietly
            // skips waypoints gives its user less privacy than they chose.
            // Public identities favour relays that stay up; Hidden ones pick
            // uniformly, so nothing about them depends on traffic.
            let mut wps = self.pick_relays(min_hops - 1, &[*dest], picks).await;
            if wps.len() < min_hops - 1 {
                log::info!(
                    "plan_circuit_path: {} hops asked, only {} relays known",
                    min_hops,
                    wps.len()
                );
                return (vec![*dest], Vec::new());
            }
            wps.push(*dest);
            wps
        };
        // A sampled waypoint may lie beyond our table; its hints reach it.
        let hinted = self
            .next_hop_toward(
                &waypoints[0],
                &self.relay_hints(&waypoints[0]).await,
                &self.peer_id(),
            )
            .await;
        let rt = self.routing_table.lock().await;

        // --- Determine first hops ---
        let target = waypoints[0]; // first waypoint determines routing
        let first_hops = if connected.contains(&target) {
            // Target is a direct neighbor — use it as first hop
            vec![target]
        } else {
            let hops = rt.lookup_multi(&target, 3);
            let mut result: Vec<PeerId> =
                hops.into_iter().filter(|h| connected.contains(h)).collect();
            if result.is_empty() {
                result.extend(hinted);
            }
            if result.is_empty() {
                // Fallback: try routing to dest directly
                if connected.contains(dest) {
                    result.push(*dest);
                } else {
                    // Destination unknown — pick a random connected peer and
                    // let relay-decided routing figure it out hop-by-hop.
                    use rand::seq::SliceRandom;
                    let mut rng = rand::thread_rng();
                    let mut candidates: Vec<PeerId> = connected.to_vec();
                    candidates.shuffle(&mut rng);
                    if let Some(peer) = candidates.first() {
                        log::debug!(
                            "plan_circuit_path: no route to {:?}, using random first hop {:?}",
                            target,
                            peer,
                        );
                        result.push(*peer);
                    }
                }
            }
            result
        };

        drop(rt);
        (waypoints, first_hops)
    }

    /// Set up a Connection over an already-built circuit (sends STREAM_BEGIN, wires data channels).
    ///
    /// Uses TCP-style retransmission with exponential backoff and jitter:
    /// retries StreamBegin up to `MAX_STREAM_RETRIES` times if no response,
    /// because relay cells can be silently dropped under link congestion.
    async fn setup_circuit_connection(
        &self,
        service_id: tarnet_api::types::ServiceId,
        mode: tarnet_api::service::PortMode,
        port: &str,
        circuit_id: u32,
        source: &Keypair,
    ) -> Result<tarnet_api::service::Connection> {
        let mut attempt = self.circuit_attempt_guard(circuit_id);
        // A backend may send a greeting as soon as it accepts. Register the
        // receive channel before STREAM_BEGIN so that first DATA is buffered.
        let conn = self
            .circuit_connection(service_id, mode, port, circuit_id)
            .await;
        // Our proof is bound to the destination's handshake: the last hop
        // the circuit reached.
        let binding = self
            .circuits
            .outbound
            .lock()
            .await
            .get(&circuit_id)
            .and_then(|c| c.transcripts.last().copied())
            .ok_or_else(|| Error::Protocol("circuit gone during stream setup".into()))?;
        let client_auth = crate::circuit::build_client_auth(source, &binding, &service_id, mode, port);
        let stream_begin_payload = build_stream_begin_payload(&service_id, mode, port, &client_auth);
        self.wait_stream_connected(
            circuit_id,
            RelayCellCommand::StreamBegin,
            stream_begin_payload,
        )
        .await?;
        attempt.armed = false;
        Ok(conn)
    }

    pub(super) async fn wait_stream_connected(
        &self,
        circuit_id: u32,
        command: RelayCellCommand,
        payload: Vec<u8>,
    ) -> Result<()> {
        // With the client's proof this message spans several cells, each of
        // which a lossy path drops on its own. The far end keeps the pieces of
        // every attempt (see `RelayAssembler`), so each retry fills gaps rather
        // than starting over: retry often, with a capped backoff, instead of
        // a few long waits. A four-cell message on a path losing half of
        // everything is complete after k tries with probability
        // (1 - 2^-k)^4: 87% after five, 99.8% after eleven.
        const MAX_STREAM_RETRIES: u32 = 10;
        const INITIAL_TIMEOUT_MS: u64 = 1000;
        const MAX_TIMEOUT_MS: u64 = 4000;
        // Never retry before the message has had time to go out.
        let airtime_ms = {
            let first_hop = self.circuits.outbound.lock().await.get(&circuit_id).map(|c| c.leg().0);
            let link = match first_hop {
                Some(p) => self.links.lock().await.get(&p).cloned(),
                None => None,
            };
            link.map_or(0, |l| {
                let cells = payload.len().div_ceil(crate::circuit::CELL_PAYLOAD_MAX - 6).max(1);
                l.message_airtime(crate::onion::CELL_SIZE + 4).as_millis() as u64 * cells as u64
            })
        };
        let initial_ms = INITIAL_TIMEOUT_MS.max(airtime_ms * 2);
        let max_ms = MAX_TIMEOUT_MS.max(airtime_ms * 4);
        let mut timeout_ms = initial_ms;

        for attempt in 0..=MAX_STREAM_RETRIES {
            // Register a fresh pending connect each attempt.
            let (connect_tx, connect_rx) = oneshot::channel::<StreamConnectReply>();
            self.endpoints
                .pending_connects
                .lock()
                .await
                .insert(circuit_id, connect_tx);

            // Send STREAM_BEGIN. With the client's proof, STREAM_BEGIN and
            // READY span several cells.
            let stream_begin = RelayCell {
                command,
                stream_id: 0,
                data: payload.clone(),
            };
            self.send_on_circuit(circuit_id, &stream_begin, sender::Queue::Critical)
                .await?;

            // Wait for StreamConnected or StreamRefused.
            match tokio::time::timeout(Duration::from_millis(timeout_ms), connect_rx).await {
                Ok(Ok(StreamConnectReply::Connected)) => break,
                Ok(Ok(StreamConnectReply::FirewallRefused)) => return Err(Error::FirewallRefused),
                Ok(Ok(StreamConnectReply::Refused)) => {
                    return Err(Error::Protocol(
                        "stream refused: remote is not listening on this ServiceId/port".into(),
                    ));
                }
                Ok(Err(_)) => {
                    return Err(Error::Protocol("stream connect channel dropped".into()));
                }
                Err(_) => {
                    // Timeout — retransmit with exponential backoff + jitter.
                    if attempt == MAX_STREAM_RETRIES {
                        self.endpoints
                            .pending_connects
                            .lock()
                            .await
                            .remove(&circuit_id);
                        return Err(Error::Protocol(
                            "stream connect timeout after retries".into(),
                        ));
                    }
                    log::debug!(
                        "StreamBegin timeout on circuit {} (attempt {}/{}), retrying",
                        circuit_id,
                        attempt + 1,
                        MAX_STREAM_RETRIES,
                    );
                    // Exponential backoff, capped: 1s, 2s, 4s, 4s, ...
                    timeout_ms = (timeout_ms * 2).min(max_ms);
                    // Add jitter: ±25% of current timeout
                    let jitter = (timeout_ms / 4) as i64;
                    let jitter_val =
                        (rand::random::<u64>() % (jitter as u64 * 2 + 1)) as i64 - jitter;
                    timeout_ms = (timeout_ms as i64 + jitter_val).max(500) as u64;
                }
            }
        }

        Ok(())
    }

    /// Wire an application connection to an outbound circuit. Shared by direct
    /// streams and both sides of a bridged hidden-service circuit.
    pub(super) async fn circuit_connection(
        &self,
        service_id: tarnet_api::types::ServiceId,
        mode: tarnet_api::service::PortMode,
        port: &str,
        circuit_id: u32,
    ) -> Connection {
        let peer = self
            .circuits
            .outbound
            .lock()
            .await
            .get(&circuit_id)
            .map(|c| c.first_hop)
            .unwrap_or(self.peer_id());
        self.stream_connection(
            service_id,
            mode,
            port,
            CircuitKey {
                circuit_id,
                from_peer: peer,
            },
            true,
        )
        .await
        .0
    }
}

/// Ask the layer a CREATE sets up to hold it for `hold` once its upstream
/// leg breaks (`docs/spec/multipath.md`, "Hold time").
pub(super) fn ask_hold(request: &mut CreateRequest, hold: Duration) {
    request.requested_hold = hold.as_secs().min(u64::from(u32::MAX)) as u32;
}

/// What a STREAM_BEGIN asks for, to tell a retransmission from a different
/// request on the same circuit.
fn begin_identity(service: &tarnet_api::types::ServiceId, mode: tarnet_api::service::PortMode, port: &str) -> Vec<u8> {
    let mut v = service.as_bytes().to_vec();
    v.push(mode as u8);
    v.extend_from_slice(port.as_bytes());
    v
}
