use super::*;
use zeroize::Zeroizing;

const ANY_PORT: &str = "*";

fn port_matches(listener_port: &str, port: &str) -> bool {
    listener_port == ANY_PORT || listener_port == port
}

fn listener_matches(
    listener: &Listener,
    service_id: tarnet_api::types::ServiceId,
    mode: tarnet_api::service::PortMode,
    port: &str,
) -> bool {
    listener.mode == mode
        && port_matches(&listener.port, port)
        && (listener.service_id.is_all() || listener.service_id == service_id)
}

fn listeners_overlap(a: &Listener, b: &Listener) -> bool {
    let port_overlap = port_matches(&a.port, &b.port) || port_matches(&b.port, &a.port);
    let service_overlap =
        a.service_id.is_all() || b.service_id.is_all() || a.service_id == b.service_id;
    a.mode == b.mode && port_overlap && service_overlap
}

/// Rendezvous points a client tries before giving up.
const RENDEZVOUS_ATTEMPTS: usize = 3;
/// How long a client waits for the service to join at the rendezvous
/// point: the service builds a multi-hop circuit first.
const JOIN_TIMEOUT: Duration = Duration::from_secs(20);
/// Rounds of relays tried when registering intro points.
const INTRO_ROUNDS: usize = 3;
/// Room a sealed label needs beyond its record set and the zone's
/// signature and key reference: header, lengths, extensions.
const INTRO_SET_OVERHEAD: usize = 2 * 1024;

impl Node {
    /// The neighbour to send a CREATE for `dest` to, using `hints` when we
    /// have no route.
    async fn first_hop_toward(&self, dest: &PeerId, hints: &[PeerId]) -> Option<PeerId> {
        self.next_hop_toward(dest, hints, &self.peer_id()).await
    }

    /// Build a circuit to `target` through `hops - 1` random waypoints first,
    /// reaching `target` with `target_hints` if given. Fails rather than
    /// using fewer waypoints.
    pub(super) async fn build_private_circuit(
        &self,
        target: PeerId,
        target_hints: &[PeerId],
        hops: usize,
        exclude: &[PeerId],
    ) -> Result<u32> {
        // Intro records carry no hints: reach the target by its address.
        let target_hints = if target_hints.is_empty() {
            self.relay_hints(&target).await
        } else {
            target_hints.to_vec()
        };
        let target_hints = target_hints.as_slice();
        let mut avoid = exclude.to_vec();
        avoid.push(target);
        let want = hops.saturating_sub(1);
        let mut waypoints = self.pick_relays(want, &avoid, RelayPicks::Uniform).await;
        if waypoints.len() < want {
            return Err(Error::Protocol(format!(
                "{} relays needed for {} hops, {} known",
                want,
                hops,
                waypoints.len()
            )));
        }
        let first_hints = if waypoints.is_empty() {
            target_hints.to_vec()
        } else {
            self.relay_hints(&waypoints[0]).await
        };
        waypoints.push(target);
        let first_hop = self
            .first_hop_toward(&waypoints[0], &first_hints)
            .await
            .ok_or_else(|| Error::Protocol(format!("no route to {:?}", waypoints[0])))?;
        let id = self
            .build_circuit_hinted(first_hop, waypoints, target_hints, super::circuit::HOLD_REQUEST_DEFAULT)
            .await?;
        // Hidden-service circuits get the conservative repair rules.
        if let Some(c) = self.circuits.outbound.lock().await.get_mut(&id) {
            c.hidden = true;
        }
        Ok(id)
    }

    /// Whether `sid` is a Hidden identity.
    pub(super) async fn identity_is_hidden(&self, sid: &tarnet_api::types::ServiceId) -> bool {
        self.identity_store.lock().await.get_by_service_id(sid).is_some_and(|id| {
            matches!(id.privacy, tarnet_api::types::PrivacyLevel::Hidden { .. })
        })
    }

    /// An identity's hop count (1 for unknown identities).
    pub(super) async fn identity_hops(&self, sid: &tarnet_api::types::ServiceId) -> usize {
        self.identity_store
            .lock()
            .await
            .get_by_service_id(sid)
            .map_or(1, |id| id.outbound_hops.max(1) as usize)
    }

    /// Connect to a hidden service through one of its intro points. `hops` is
    /// the client's hop count to the intro and rendezvous points. A
    /// rendezvous point that doesn't work out (for instance the service's own
    /// host) is replaced by another.
    pub async fn connect_via_rendezvous(
        &self,
        service_id: tarnet_api::types::ServiceId,
        mode: tarnet_api::service::PortMode,
        port: &str,
        intro_points: &[(PeerId, u8, Vec<u8>, tarnet_api::suite::Offer)],
        hops: usize,
    ) -> Result<tarnet_api::service::Connection> {
        let source = self.identity_store.lock().await.default_identity().keypair.clone();
        self.connect_via_rendezvous_as(service_id, mode, port, intro_points, hops, &source)
            .await
    }

    /// [`connect_via_rendezvous`](Self::connect_via_rendezvous) as `source`,
    /// whose SID the service learns (and verifies) from READY.
    pub async fn connect_via_rendezvous_as(
        &self,
        service_id: tarnet_api::types::ServiceId,
        mode: tarnet_api::service::PortMode,
        port: &str,
        intro_points: &[(PeerId, u8, Vec<u8>, tarnet_api::suite::Offer)],
        hops: usize,
        source: &Keypair,
    ) -> Result<tarnet_api::service::Connection> {
        if intro_points.is_empty() {
            return Err(Error::Protocol(
                "no introduction points for rendezvous".into(),
            ));
        }
        let mut tried = Vec::new();
        let mut last_err = Error::Protocol("no rendezvous point available".into());
        for _ in 0..RENDEZVOUS_ATTEMPTS {
            match self
                .try_rendezvous(service_id, mode, port, intro_points, hops, &mut tried, source)
                .await
            {
                Ok(conn) => return Ok(conn),
                Err(Error::FirewallRefused) => return Err(Error::FirewallRefused),
                Err(e) => {
                    log::debug!("Rendezvous attempt for {:?} failed: {}", service_id, e);
                    last_err = e;
                }
            }
        }
        Err(last_err)
    }

    async fn try_rendezvous(
        &self,
        service_id: tarnet_api::types::ServiceId,
        mode: tarnet_api::service::PortMode,
        port: &str,
        intro_points: &[(PeerId, u8, Vec<u8>, tarnet_api::suite::Offer)],
        hops: usize,
        tried: &mut Vec<PeerId>,
        source: &Keypair,
    ) -> Result<tarnet_api::service::Connection> {
        use rand::seq::SliceRandom;
        // Only intro records we can use: a service may publish its key under
        // several KEMs, and picking one we refuse would waste the attempt.
        let policy = crate::suite::policy();
        let usable: Vec<_> = intro_points
            .iter()
            .filter(|(_, kem, _, offer)| {
                policy.accept_kem(*kem).is_some() && policy.choose(offer).is_some() && policy.choose_kem(offer).is_some()
            })
            .collect();
        // Of those, the ones under the KEM we rank highest: an accepted but
        // not preferred KEM (HQC, larger) is used only when it's all there is.
        let rank = |kem: u8| policy.kems().iter().position(|k| k.as_u8() == kem).unwrap_or(usize::MAX);
        let best = usable.iter().map(|(_, kem, _, _)| rank(*kem)).min();
        let usable: Vec<_> = usable.into_iter().filter(|(_, kem, _, _)| Some(rank(*kem)) == best).collect();
        let (intro_peer, kem_algo_byte, kem_pubkey, service_offer) = (*usable
            .choose(&mut rand::thread_rng())
            .ok_or_else(|| Error::Crypto("no intro record under a KEM and suite we accept".into()))?)
        .clone();

        // Rendezvous point: a random relay, preferably not the intro point.
        let mut avoid = tried.clone();
        avoid.push(intro_peer);
        let mut rp = self.pick_relays(1, &avoid, RelayPicks::Uniform).await;
        if rp.is_empty() {
            rp = self.pick_relays(1, tried, RelayPicks::Uniform).await;
        }
        let rendezvous_peer = *rp
            .first()
            .ok_or_else(|| Error::Protocol("no relay for a rendezvous point".into()))?;
        tried.push(rendezvous_peer);
        // How to reach it: only nodes near the rendezvous point, so the
        // service learns nothing about where we are.
        let rendezvous_hints = self.relay_hints(&rendezvous_peer).await;

        let mut cookie = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut cookie);

        let rend_circuit_id = self
            .build_private_circuit(rendezvous_peer, &rendezvous_hints, hops, &[intro_peer])
            .await?;
        let mut rend_attempt = self.circuit_attempt_guard(rend_circuit_id);
        self.send_on_circuit(
            rend_circuit_id,
            &RelayCell {
                command: RelayCellCommand::RendezvousEstablish,
                stream_id: 0,
                data: build_rendezvous_establish_payload(&cookie),
            },
            sender::Queue::Critical,
        )
        .await?;

        // We may be one of the service's intro points ourselves; then the
        // INTRODUCE needs no circuit.
        let intro_circuit_id = if intro_peer == self.peer_id() {
            None
        } else {
            Some(
                self.build_private_circuit(intro_peer, &[], hops, &[rendezvous_peer])
                    .await?,
            )
        };
        let _intro_attempt = intro_circuit_id.map(|id| self.circuit_attempt_guard(id));

        // Seal the introduction to the service's KEM key; only the service
        // can read it. A fresh client key lets the service's answer give the
        // end-to-end key forward secrecy.
        // No round trip to negotiate in: pick from the service's signed
        // intro record (`docs/spec/agility.md`, "Hidden services"). The
        // service's static key is under one KEM, which we must trust.
        let policy = crate::suite::policy();
        let kem_algo = policy
            .accept_kem(kem_algo_byte)
            .ok_or_else(|| Error::Crypto(format!("service key under KEM {kem_algo_byte:#04x}, which we refuse")))?;
        let suite = policy
            .choose(&service_offer)
            .ok_or_else(|| Error::Crypto("service accepts no hash or no cipher we accept".into()))?;
        let client_kem = policy
            .choose_kem(&service_offer)
            .ok_or_else(|| Error::Crypto("service accepts no KEM we accept".into()))?;
        let (static_secret, kem_ciphertext) =
            crate::identity::KemKeypair::encapsulate_to(&kem_pubkey, kem_algo, suite.hash)
                .map_err(|e| Error::Crypto(format!("INTRODUCE KEM encapsulate failed: {}", e)))?;
        let static_secret = Zeroizing::new(static_secret);
        let client_kex = KexOffer::new(client_kem);
        let introduction = crate::circuit::Introduction {
            rendezvous: rendezvous_peer,
            rendezvous_hints: rendezvous_hints.clone(),
            cookie,
            mode,
            port: port.to_string(),
            client_kem_algo: client_kex.algo_byte(),
            client_eph_pk: client_kex.pubkey_bytes(),
            ext: tarnet_api::ext::Ext::new(),
        };
        let sealed =
            build_introduce_payload(&introduction, kem_algo_byte, &kem_ciphertext, &static_secret, &service_id, suite);

        // Register receivers before sending: replies may be immediate.
        let (joined_tx, joined_rx) = oneshot::channel();
        self.circuits
            .pending_extends
            .lock()
            .await
            .insert(rend_circuit_id, joined_tx);
        match intro_circuit_id {
            Some(intro_circuit_id) => {
                let (ack_tx, ack_rx) = oneshot::channel();
                self.circuits
                    .pending_extends
                    .lock()
                    .await
                    .insert(intro_circuit_id, ack_tx);
                self.send_on_circuit(
                    intro_circuit_id,
                    &RelayCell {
                        command: RelayCellCommand::Introduce,
                        stream_id: 0,
                        data: build_introduce_cell(&service_id, &tarnet_api::ext::Ext::new(), suite, &sealed),
                    },
                    sender::Queue::Critical,
                )
                .await?;
                tokio::time::timeout(Duration::from_secs(10), ack_rx)
                    .await
                    .map_err(|_| Error::Protocol("IntroduceAck timeout".into()))?
                    .map_err(|_| Error::Protocol("IntroduceAck channel dropped".into()))?;
            }
            None => {
                if !self.forward_introduce(&service_id, suite.hash.as_u16(), suite.cipher.as_u16(), &sealed).await {
                    return Err(Error::Protocol("service not registered at our intro point".into()));
                }
            }
        }
        let join = tokio::time::timeout(JOIN_TIMEOUT, joined_rx)
            .await
            .map_err(|_| Error::Protocol("RendezvousJoined timeout".into()))?
            .map_err(|_| Error::Protocol("RendezvousJoined channel dropped".into()))?;

        // The service proves it read the introduction and answered our key.
        let (join_ct, join_ext, confirm) = crate::circuit::parse_join(&join)?;
        let eph_secret = Zeroizing::new(client_kex.complete(&join_ct, suite.hash)?);
        let (e2e, expected, rendezvous_transcript) =
            crate::circuit::rendezvous_keys(suite, &static_secret, &eph_secret, &sealed, &join_ct, &join_ext);
        if !bool::from(subtle::ConstantTimeEq::ct_eq(&confirm[..], &expected[..])) {
            return Err(Error::Crypto("rendezvous confirmation failed".into()));
        }
        {
            let mut circuits = self.circuits.outbound.lock().await;
            let circuit = circuits
                .get_mut(&rend_circuit_id)
                .ok_or_else(|| Error::Protocol("rendezvous circuit disappeared".into()))?;
            // The end-to-end layer rides inside every hop's layer.
            let seed = e2e.forward.rekey_seed();
            circuit.layers.push(e2e);
            circuit.rekey = crate::circuit::LayerRekeyState::initiator(seed, client_kem);
        }
        log::info!(
            "Rendezvous established for {:?} on circuit_id={}",
            service_id,
            rend_circuit_id,
        );

        let conn = self
            .circuit_connection(service_id, mode, port, rend_circuit_id)
            .await;
        // READY carries our proof, bound to this rendezvous.
        let client_auth =
            crate::circuit::build_client_auth(source, &rendezvous_transcript, &service_id, mode, port);
        self.wait_stream_connected(rend_circuit_id, RelayCellCommand::RendezvousReady, client_auth)
            .await?;
        // The introduction circuit is only needed for the handshake.
        if let Some(intro_circuit_id) = intro_circuit_id {
            self.destroy_circuit(intro_circuit_id).await?;
        }
        rend_attempt.armed = false;
        Ok(conn)
    }

    /// Register a listener for incoming circuit connections.
    pub async fn circuit_listen(
        &self,
        service_id: tarnet_api::types::ServiceId,
        mode: tarnet_api::service::PortMode,
        port: &str,
        options: ListenerOptions,
    ) -> Result<Listener> {
        let mut listeners = self.listeners.lock().await;
        let pending = Listener {
            id: 0,
            service_id,
            mode,
            port: port.to_string(),
            options,
        };

        for existing in listeners.values() {
            if listeners_overlap(&existing.listener, &pending)
                && !(existing.listener.options.reuse_port && options.reuse_port)
            {
                return Err(Error::Protocol(format!(
                    "listener overlap on {:?} port {}",
                    service_id, port
                )));
            }
        }

        let listener_id = loop {
            let id = self.listener_next_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 && !listeners.contains_key(&id) {
                break id;
            }
        };
        let listener = Listener {
            id: listener_id,
            service_id,
            mode,
            port: port.to_string(),
            options,
        };
        let (tx, rx) = mpsc::channel(64);
        listeners.insert(
            listener_id,
            Arc::new(ListenerState {
                listener: listener.clone(),
                tx: Mutex::new(Some(tx)),
                rx: Mutex::new(rx),
            }),
        );
        log::info!("Listening on {:?} port {}", service_id, port);
        Ok(listener)
    }

    /// Accept the next incoming circuit connection.
    pub async fn circuit_accept(&self, listener_id: u32) -> Result<Connection> {
        let listener = {
            let listeners = self.listeners.lock().await;
            listeners
                .get(&listener_id)
                .cloned()
                .ok_or_else(|| Error::Protocol("unknown listener id".into()))?
        };
        let mut rx = listener.rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| Error::Protocol("listener channel closed".into()))
    }

    pub async fn circuit_close_listener(&self, listener_id: u32) -> Result<()> {
        let removed = self.listeners.lock().await.remove(&listener_id);
        match removed {
            Some(listener) => {
                listener.tx.lock().await.take();
                listener.rx.lock().await.close();
                Ok(())
            }
            None => Err(Error::Protocol("unknown listener id".into())),
        }
    }

    pub(super) fn service_firewall(
        &self,
        identity: tarnet_api::types::ServiceId,
        from: tarnet_api::types::ServiceId,
        port: &str,
        mode: tarnet_api::service::PortMode,
    ) -> ServiceAction {
        self.firewall_ruleset
            .lock()
            .unwrap()
            .evaluate(identity, from, port, mode)
    }

    pub(super) fn dial_redirect<'a>(
        &'a self,
        identity: tarnet_api::types::ServiceId,
        to: tarnet_api::types::ServiceId,
        mode: tarnet_api::service::PortMode,
        port: &'a str,
        redirects_remaining: u8,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Connection>> + Send + 'a>> {
        Box::pin(async move {
            let remaining = redirects_remaining
                .checked_sub(1)
                .ok_or_else(|| Error::Protocol("too many local firewall redirects".into()))?;
            let _permit = self
                .redirect_dials
                .try_acquire()
                .map_err(|_| Error::Protocol("too many pending firewall redirects".into()))?;
            tokio::time::timeout(
                Duration::from_secs(25),
                self.circuit_connect_inner(to, mode, port, None, Some(identity), remaining),
            )
            .await
            .map_err(|_| Error::Protocol("firewall redirect timed out".into()))?
        })
    }

    pub(super) fn relay_redirect(incoming: Connection, backend: Connection) {
        async fn forward(mut rx: mpsc::Receiver<Vec<u8>>, tx: mpsc::Sender<Vec<u8>>) {
            loop {
                tokio::select! {
                    _ = tx.closed() => break,
                    message = rx.recv() => {
                        let Some(message) = message else { break };
                        if tx.send(message).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }

        let (incoming_tx, incoming_rx) = incoming.into_split();
        let (backend_tx, backend_rx) = backend.into_split();
        tokio::spawn(async move {
            tokio::join!(
                forward(incoming_rx, backend_tx),
                forward(backend_rx, incoming_tx)
            );
        });
    }

    pub(super) async fn has_matching_listener(
        &self,
        service_id: tarnet_api::types::ServiceId,
        mode: tarnet_api::service::PortMode,
        port: &str,
    ) -> bool {
        let listeners = self.listeners.lock().await;
        listeners
            .values()
            .any(|listener| listener_matches(&listener.listener, service_id, mode, port))
    }

    pub(super) async fn dispatch_incoming_connection(
        &self,
        service_id: tarnet_api::types::ServiceId,
        mode: tarnet_api::service::PortMode,
        port: &str,
        conn: Connection,
    ) -> ListenerDispatch {
        let listeners = {
            let listeners = self.listeners.lock().await;
            let mut matches: Vec<_> = listeners
                .values()
                .filter(|listener| listener_matches(&listener.listener, service_id, mode, port))
                .cloned()
                .collect();
            matches.sort_by_key(|listener| listener.listener.id);
            matches
        };

        if listeners.is_empty() {
            return ListenerDispatch::NoListener;
        }

        let index = if listeners.len() == 1 {
            0
        } else {
            (self.listener_rr.fetch_add(1, Ordering::Relaxed) as usize) % listeners.len()
        };

        let tx = listeners[index].tx.lock().await.clone();
        match tx {
            Some(tx) => match tx.try_send(conn) {
                Ok(()) => ListenerDispatch::Enqueued,
                Err(_) => ListenerDispatch::QueueFull,
            },
            None => ListenerDispatch::NoListener,
        }
    }

    /// Publish a hidden service with introduction points: random relays,
    /// each reached by a circuit with the service identity's hop count and
    /// registered with a signature bound to that circuit.
    pub async fn publish_hidden_service(
        &self,
        service_id: tarnet_api::types::ServiceId,
        num_intro_points: usize,
    ) -> Result<()> {
        let zone_keypair = {
            let is = self.identity_store.lock().await;
            let kp = is
                .keypair_for(&service_id)
                .ok_or_else(|| Error::Protocol("no keypair for hidden service".into()))?;
            kp.clone()
        };
        // A Hidden identity has no peer record. Drop it before anything can
        // fail, and re-sign at once, so a root naming this host is never
        // signed again (copies already out there expire).
        self.drop_zone_label(&service_id, "peer").await;
        // Intro points check our registration: they must find our certificate.
        self.ensure_cert_published(&zone_keypair).await;
        let hops = self.identity_hops(&service_id).await;
        let mut intro_records = Vec::new();
        let mut intro_circuits: Vec<(PeerId, u32)> = Vec::new();
        let mut tried: Vec<PeerId> = Vec::new();
        // A build to a sampled relay can fail (a lost CREATE, stale hints):
        // try others rather than publish fewer intro points, a few rounds.
        for _ in 0..INTRO_ROUNDS {
            let want = num_intro_points.saturating_sub(intro_circuits.len());
            if want == 0 {
                break;
            }
            let candidates = self.pick_relays(want, &tried, RelayPicks::Uniform).await;
            if candidates.is_empty() {
                break;
            }
            for intro_peer in candidates {
                tried.push(intro_peer);
                match self
                    .register_intro_point(&zone_keypair, service_id, intro_peer, hops)
                    .await
                {
                    Ok(circuit_id) => {
                        log::info!(
                            "Intro point registered: {:?} on circuit_id={}",
                            intro_peer,
                            circuit_id,
                        );
                        // One record per KEM this service accepts, so a
                        // client that refuses one still reaches it.
                        let policy = crate::suite::policy();
                        for kem in policy.kems() {
                            intro_records.push(crate::tns::TnsRecord::IntroductionPoint {
                                relay_peer_id: intro_peer,
                                kem_algo: kem.as_u8(),
                                kem_pubkey: zone_keypair.identity.static_kem(*kem).kem_pubkey_bytes(),
                                offer: policy.offer(),
                            });
                        }
                        intro_circuits.push((intro_peer, circuit_id));
                    }
                    Err(e) => log::info!("Intro point {:?} failed: {}", intro_peer, e),
                }
            }
        }
        if intro_circuits.is_empty() {
            // Stop advertising intro points that lead nowhere. The zone's
            // other labels are kept alive by `maintain_hidden_service`.
            self.drop_zone_label(&service_id, "intro").await;
            return Err(Error::Protocol(if tried.is_empty() {
                "no relays for intro points".into()
            } else {
                "no intro point could be registered".into()
            }));
        }
        let count = intro_circuits.len();
        self.hidden
            .intros
            .lock()
            .await
            .insert(service_id, intro_circuits);

        // Records under KEMs other than our first choice are extras, but a
        // client refusing our first choice needs one: drop them, last first,
        // keeping each KEM on at least one intro point, until the set fits a
        // TNS label with room to spare.
        let preferred_kem = crate::suite::policy().preferred_kem().as_u8();
        // What fits a TNS label once the zone's own signature and key
        // reference are in (SLH-DSA alone is about 17 KB).
        let budget = {
            let kp = zone_keypair.clone();
            let signed = tokio::task::spawn_blocking(move || kp.identity.signing.sign(b"size").len() + kp.identity.signing.signing_pubkey_bytes().len())
                .await
                .unwrap_or(32 * 1024);
            crate::tns::publication::MAX_VALUE_BYTES.saturating_sub(signed + INTRO_SET_OVERHEAD)
        };
        let fits = |r: &[crate::tns::TnsRecord]| crate::tns::serialize_record_set(r).len() <= budget;
        let kem_of = |r: &crate::tns::TnsRecord| match r {
            crate::tns::TnsRecord::IntroductionPoint { kem_algo, .. } => Some(*kem_algo),
            _ => None,
        };
        while !fits(&intro_records) {
            let Some(i) = intro_records.iter().enumerate().rev().position(|(i, r)| {
                kem_of(r).is_some_and(|k| {
                    k != preferred_kem && intro_records.iter().enumerate().any(|(j, o)| j != i && kem_of(o) == Some(k))
                })
            }) else {
                break;
            };
            intro_records.remove(intro_records.len() - 1 - i);
        }
        // Still too big (many intro points): publish fewer of them, but
        // keep every KEM that's left on some record.
        while !fits(&intro_records) {
            let Some(i) = intro_records.iter().enumerate().rev().position(|(i, r)| {
                kem_of(r).is_none_or(|k| intro_records.iter().enumerate().any(|(j, o)| j != i && kem_of(o) == Some(k)))
            }) else {
                break;
            };
            if intro_records.len() == 1 {
                break;
            }
            intro_records.remove(intro_records.len() - 1 - i);
        }
        // Last resort (huge keys or signatures): one record under our first
        // choice, as before.
        while intro_records.len() > 1 && !fits(&intro_records) {
            let Some(i) = intro_records.iter().rposition(|r| kem_of(r) != Some(preferred_kem)) else {
                intro_records.truncate(1);
                break;
            };
            intro_records.remove(i);
        }
        let intro = crate::tns::serialize_record_set(&intro_records);
        // Re-signs the zone publication even if the intro set is unchanged: this is
        // the hidden zone's refresh timer.
        crate::tns::set_zone_label(self, &zone_keypair, "intro", Some(intro)).await?;
        crate::tns::refresh_zone(self, &zone_keypair).await?;

        log::info!(
            "Hidden service published: {:?} with {} intro points",
            service_id,
            count,
        );
        Ok(())
    }

    /// The intro points a hidden service of ours is registered at (testing).
    #[doc(hidden)]
    pub async fn hidden_intro_peers(&self, service_id: &tarnet_api::types::ServiceId) -> Vec<PeerId> {
        self.hidden
            .intros
            .lock()
            .await
            .get(service_id)
            .map(|v| v.iter().map(|(peer, _)| *peer).collect())
            .unwrap_or_default()
    }

    /// Build a circuit to `intro_peer` and register the service there.
    async fn register_intro_point(
        &self,
        zone_keypair: &crate::identity::Keypair,
        service_id: tarnet_api::types::ServiceId,
        intro_peer: PeerId,
        hops: usize,
    ) -> Result<u32> {
        let circuit_id = self.build_private_circuit(intro_peer, &[], hops, &[]).await?;
        let mut attempt = self.circuit_attempt_guard(circuit_id);
        let transcript = self
            .circuits
            .outbound
            .lock()
            .await
            .get(&circuit_id)
            .and_then(|c| c.transcripts.last().copied())
            .ok_or_else(|| Error::Protocol("circuit disappeared".into()))?;
        let register_ext = tarnet_api::ext::Ext::new();
        let sig = zone_keypair.sign(&crate::circuit::intro_register_message(&intro_peer, &transcript, &register_ext));
        let register = RelayCell {
            command: RelayCellCommand::IntroRegister,
            stream_id: 0,
            data: build_intro_register_payload(
                &service_id,
                &zone_keypair.identity.signing.signing_pubkey_bytes(),
                &sig,
                &register_ext,
            ),
        };
        let (tx, rx) = oneshot::channel();
        self.circuits
            .pending_extends
            .lock()
            .await
            .insert(circuit_id, tx);
        self.send_on_circuit(circuit_id, &register, sender::Queue::Critical).await?;
        tokio::time::timeout(Duration::from_secs(10), rx)
            .await
            .map_err(|_| Error::Protocol("IntroRegister timeout".into()))?
            .map_err(|_| Error::Protocol("IntroRegister channel dropped".into()))?;
        attempt.armed = false;
        Ok(circuit_id)
    }

    /// Drop one of the identity's own labels (`peer`, `intro`) from its zone,
    /// re-signing the root without it if it was there. Unlike
    /// [`crate::tns::set_zone_label`] the drop sticks even if the re-sign
    /// fails: a Hidden zone's `peer` label must never be signed again.
    pub(super) async fn drop_zone_label(
        &self,
        service_id: &tarnet_api::types::ServiceId,
        label: &str,
    ) {
        let Some(kp) = self.keypair_for_service(service_id).await else {
            return;
        };
        if let Err(e) = crate::tns::retire_zone_label(self, &kp, label).await {
            log::warn!(
                "Retiring zone {:?} label '{}' failed: {}",
                service_id,
                label,
                e
            );
        }
    }

    /// Tear down all intro circuits for a hidden service and remove tracking
    /// state, including its intro points in its zone.
    pub(super) async fn teardown_hidden_service(&self, service_id: &tarnet_api::types::ServiceId) {
        self.drop_zone_label(service_id, "intro").await;
        let removed = self.hidden.intros.lock().await.remove(service_id);
        self.hidden.last_publish.lock().await.remove(service_id);
        if let Some(circuits) = removed {
            log::info!(
                "Tearing down {} intro circuit(s) for {:?}",
                circuits.len(),
                service_id
            );
            // Circuits will be cleaned up via their drop guards
            let mut oc = self.circuits.outbound.lock().await;
            for (_, circuit_id) in circuits {
                oc.remove(&circuit_id);
            }
        }
    }

    /// Publish a signed peer record for a public identity in TNS.
    /// This allows other nodes to resolve ServiceId → PeerId without scanning.
    pub async fn publish_peer_record(
        &self,
        service_id: tarnet_api::types::ServiceId,
    ) -> Result<()> {
        let zone_keypair = {
            let is = self.identity_store.lock().await;
            match is.keypair_for(&service_id) {
                Some(kp) => kp.clone(),
                None => {
                    return Err(Error::Protocol("no keypair found for service".into()));
                }
            }
        };

        let peer_id = self.peer_id();
        // Keep the peer record we have while it still says the same thing:
        // signatures are randomized, so a fresh one would look like a change
        // and publish the label once more before the refresh below does.
        let current = self.zone_label_current(&service_id, "peer").await;
        let same = current.as_deref().and_then(|set| crate::tns::deserialize_record_set(set).ok()).is_some_and(|records| {
            matches!(records.as_slice(), [r @ crate::tns::TnsRecord::Peer { peer_id: p, .. }]
                if *p == peer_id && crate::tns::verify_peer_record(&self.certs, r, &service_id).is_ok())
        });
        let mut fresh = None;
        if !same {
            let record = crate::tns::build_peer_record(&zone_keypair, &peer_id);
            let peer = crate::tns::serialize_record_set(&[record]);
            if crate::tns::set_zone_label(self, &zone_keypair, "peer", Some(peer)).await? {
                fresh = Some("peer");
            }
        }
        // Re-signs the zone publication, with every label the zone publishes
        // (but one just published): this is the zone's refresh timer.
        crate::tns::refresh_zone_except(self, &zone_keypair, fresh).await?;
        // A refresh made while isolated reached nobody and does not count.
        if !self.links.lock().await.is_empty() {
            self.zone_refreshed.lock().await.insert(service_id, Instant::now());
        }

        log::info!("Published peer record for {:?} → {:?}", service_id, peer_id);
        Ok(())
    }

    /// Publish peer records for all public identities whose zone is due a
    /// refresh: not refreshed (with a link up) in the last third of the
    /// record lifetime. Called every [`HIDDEN_SERVICE_MAINTAIN_INTERVAL`],
    /// which with the default lifetime makes every call a refresh.
    pub(super) async fn maintain_peer_records(&self) {
        let public_identities: Vec<tarnet_api::types::ServiceId> = {
            let store = self.identity_store.lock().await;
            store
                .list()
                .into_iter()
                .filter_map(|(_, sid, privacy, _, _, _, _)| match privacy {
                    tarnet_api::types::PrivacyLevel::Public => Some(sid),
                    _ => None,
                })
                .collect()
        };

        if public_identities.is_empty() {
            return;
        }

        // Publish to the local store even while isolated, so the first
        // neighbour can resolve our services as soon as its link comes up.
        let fresh_for = self.record_ttl() / 3;
        for sid in public_identities {
            let fresh = self.zone_refreshed.lock().await.get(&sid).is_some_and(|at| at.elapsed() < fresh_for);
            if fresh {
                continue;
            }
            match self.publish_peer_record(sid).await {
                Ok(()) => {}
                Err(e) => {
                    log::warn!("Failed to publish peer record for {:?}: {}", sid, e);
                }
            }
        }
    }

    /// Start a maintenance task for every Hidden identity that lacks one.
    ///
    /// Each identity gets its own task with its own random timing. A single
    /// loop republishing all of them back to back would link the identities:
    /// an observer seeing their intro records refreshed together learns they
    /// share a host.
    pub(super) async fn maintain_hidden_services(self: &Arc<Self>) {
        let hidden_identities: Vec<tarnet_api::types::ServiceId> = {
            let store = self.identity_store.lock().await;
            store
                .list()
                .into_iter()
                .filter_map(|(_, sid, privacy, _, _, _, _)| match privacy {
                    tarnet_api::types::PrivacyLevel::Hidden { .. } => Some(sid),
                    _ => None,
                })
                .collect()
        };

        let mut maintained = self.hidden.maintained.lock().await;
        for sid in hidden_identities {
            if maintained.insert(sid) {
                let node = self.clone();
                tokio::spawn(async move { node.maintain_hidden_service(sid).await });
            }
        }
    }

    /// Desired intro point count if `sid` is still a Hidden identity.
    async fn hidden_intro_points(&self, sid: &tarnet_api::types::ServiceId) -> Option<u8> {
        let store = self.identity_store.lock().await;
        store
            .list()
            .into_iter()
            .find_map(|(_, s, privacy, _, _, _, _)| match privacy {
                tarnet_api::types::PrivacyLevel::Hidden { intro_points } if s == *sid => {
                    Some(intro_points)
                }
                _ => None,
            })
    }

    /// Keep one Hidden identity's intro points alive until it stops being
    /// Hidden. Republishes when intro circuits have failed, or once the
    /// records are past a random point between a third and half of their TTL,
    /// drawn afresh after every publish.
    async fn maintain_hidden_service(&self, sid: tarnet_api::types::ServiceId) {
        use rand::Rng;
        // Intro labels and the key descriptor share this bounded lifetime.
        let ttl = self.record_ttl();
        let draw_republish_after = || rand::thread_rng().gen_range(ttl / 3..ttl / 2);
        let mut republish_after = draw_republish_after();
        let mut warned_no_intros = false;

        loop {
            let wait = rand::thread_rng().gen_range(HIDDEN_SERVICE_CHECK_INTERVAL);
            tokio::time::sleep(wait).await;

            let Some(desired_intros) = self.hidden_intro_points(&sid).await else {
                self.hidden.maintained.lock().await.remove(&sid);
                return;
            };

            // Hidden with no intro points: nobody can connect, but the zone's
            // other labels (delegations, aliases, text) are still served.
            if desired_intros == 0 {
                if !warned_no_intros {
                    log::warn!(
                        "Hidden identity {:?} has 0 intro points: it cannot be reached, only its names are published",
                        sid
                    );
                    warned_no_intros = true;
                }
                self.drop_zone_label(&sid, "intro").await;
                if self.refresh_zone_if_stale(sid, republish_after).await {
                    republish_after = draw_republish_after();
                }
                continue;
            }
            warned_no_intros = false;

            if self.connected_peers().await.is_empty() {
                log::debug!("maintain_hidden_service: no peers, skipping");
                continue;
            }

            let needs_publish = {
                let intros = self.hidden.intros.lock().await;
                let last_pub = self.hidden.last_publish.lock().await;
                let has_enough = intros
                    .get(&sid)
                    .map(|v| v.len() >= desired_intros as usize)
                    .unwrap_or(false);
                let stale = last_pub
                    .get(&sid)
                    .map(|t| t.elapsed() > republish_after)
                    .unwrap_or(true); // never published
                !has_enough || stale
            };

            if !needs_publish {
                continue;
            }

            // Tear down stale intro circuits before re-publishing
            {
                let mut intros = self.hidden.intros.lock().await;
                if let Some(old) = intros.remove(&sid) {
                    let mut oc = self.circuits.outbound.lock().await;
                    for (_, circuit_id) in old {
                        oc.remove(&circuit_id);
                    }
                }
            }

            match self
                .publish_hidden_service(sid, desired_intros as usize)
                .await
            {
                Ok(()) => {
                    self.hidden
                        .last_publish
                        .lock()
                        .await
                        .insert(sid, Instant::now());
                    republish_after = draw_republish_after();
                    log::info!("Hidden service {:?} maintained successfully", sid);
                }
                Err(e) => {
                    log::warn!("Failed to maintain hidden service {:?}: {}", sid, e);
                    // Keep the zone's other labels alive until intro points
                    // can be had again (which is retried every check).
                    if self.refresh_zone_if_stale(sid, republish_after).await {
                        republish_after = draw_republish_after();
                    }
                }
            }
        }
    }

    /// Re-sign a Hidden zone that has no intro points, if it was last signed
    /// longer than `republish_after` ago, so its other labels don't expire.
    /// Returns whether it was re-signed.
    async fn refresh_zone_if_stale(&self, sid: tarnet_api::types::ServiceId, republish_after: Duration) -> bool {
        let stale = self
            .hidden
            .last_publish
            .lock()
            .await
            .get(&sid)
            .map_or(true, |t| t.elapsed() > republish_after);
        if !stale {
            return false;
        }
        let Some(kp) = self.keypair_for_service(&sid).await else {
            return false;
        };
        if let Err(e) = crate::tns::refresh_zone(self, &kp).await {
            log::warn!("Re-signing hidden zone {:?} failed: {}", sid, e);
            return false;
        }
        // Signed while isolated, it reached nobody: sign again next check.
        if self.links.lock().await.is_empty() {
            return false;
        }
        self.hidden.last_publish.lock().await.insert(sid, Instant::now());
        true
    }

    /// Handle an INTRODUCE message arriving at the service (forwarded by intro point).
    pub(super) async fn handle_introduce_at_service(&self, intro_circuit_id: u32, payload: &[u8]) {
        // Resolve which hidden service this INTRODUCE is for. The cell arrived on
        // the circuit we built to an intro point when publishing one specific
        // service, so map that circuit back to the owning service. Using the
        // default identity here would decrypt with the wrong key for every
        // non-default hidden service and silently drop the connection.
        let service_sid = {
            let intros = self.hidden.intros.lock().await;
            intros.iter().find_map(|(sid, circuits)| {
                circuits
                    .iter()
                    .any(|(_, cid)| *cid == intro_circuit_id)
                    .then_some(*sid)
            })
        };
        let service_sid = match service_sid {
            Some(sid) => sid,
            None => {
                log::debug!(
                    "INTRODUCE on circuit {} not owned by any hidden service, dropping",
                    intro_circuit_id
                );
                return;
            }
        };

        // Decrypt the INTRODUCE payload using that service's KEM keypair.
        // The client encrypted it to our KEM public key so the intro point can't read it.
        let service_keypair = {
            let is = self.identity_store.lock().await;
            match is.keypair_for(&service_sid) {
                Some(kp) => kp.clone(),
                None => {
                    log::debug!(
                        "No keypair for hidden service {:?}, dropping INTRODUCE",
                        service_sid
                    );
                    return;
                }
            }
        };

        let digest = tarnet_api::bundle::h("tarnet local introduce seen", &[payload]);
        if self.hidden.introduce_seen.lock().await.contains_key(&digest) {
            log::debug!("Replayed INTRODUCE for {:?}, dropping", service_sid);
            return;
        }
        // `ext || hash || cipher || sealed`: the intro point's extensions,
        // then the client's pick, passed on by the intro point; the seal's
        // AAD binds it.
        let Ok((_ext, payload)) = tarnet_api::ext::Ext::decode(payload, &[]) else {
            return;
        };
        let Some(((hash, cipher), sealed)) = crate::suite::Choice::decode_raw(payload) else {
            return;
        };
        let Some(suite) = crate::suite::policy().accept(hash, cipher) else {
            log::debug!("INTRODUCE for {:?} picks a pair we refuse, dropping", service_sid);
            return;
        };
        let (intro, static_secret) =
            match parse_introduce_payload(sealed, &service_keypair.identity, &service_sid, suite) {
                Ok(v) => v,
                Err(e) => {
                    log::debug!("Failed to parse INTRODUCE at service: {}", e);
                    return;
                }
            };
        let static_secret = Zeroizing::new(static_secret);
        // Remembered only once it decrypted, so junk can't fill the table;
        // a racing copy loses here.
        if self.hidden.introduce_seen.lock().await.try_insert(digest, ()).is_err() {
            log::debug!("Replayed (or too many) INTRODUCE for {:?}, dropping", service_sid);
            return;
        }
        log::info!("Service received INTRODUCE: rendezvous={:?}", intro.rendezvous);

        // Answer the client's ephemeral key: the end-to-end key then needs
        // both it and the service key, which gives forward secrecy.
        let Ok(client_algo) = tarnet_api::types::KemAlgo::from_u8(intro.client_kem_algo) else {
            return;
        };
        let Ok((eph_secret, join_ct)) = kex_accept(client_algo, &intro.client_eph_pk, suite.hash) else {
            return;
        };
        let eph_secret = Zeroizing::new(eph_secret);
        let join_ext = tarnet_api::ext::Ext::new();
        let (e2e, confirm, rendezvous_transcript) =
            crate::circuit::rendezvous_keys(suite, &static_secret, &eph_secret, sealed, &join_ct, &join_ext);

        // The client may have picked our host as rendezvous point without
        // knowing it. Our circuit then goes out through a waypoint and back,
        // so nothing looks different from outside.
        let mut hops = self.identity_hops(&service_sid).await;
        if intro.rendezvous == self.peer_id() {
            hops = hops.max(2);
        }
        let circuit_id = match self
            .build_private_circuit(intro.rendezvous, &intro.rendezvous_hints, hops, &[])
            .await {
            Ok(id) => id,
            Err(e) => {
                log::debug!("Failed to build circuit to rendezvous: {}", e);
                return;
            }
        };
        let mut attempt = self.circuit_attempt_guard(circuit_id);

        let (ready_tx, ready_rx) = oneshot::channel();
        self.circuits
            .pending_extends
            .lock()
            .await
            .insert(circuit_id, ready_tx);

        // Seal JOIN to the rendezvous point, then add the end-to-end layer
        // before sending: the client may answer immediately.
        let join_cell = RelayCell {
            command: RelayCellCommand::RendezvousJoin,
            stream_id: 0,
            data: crate::circuit::build_rendezvous_join_payload(
                &intro.cookie,
                &crate::circuit::build_join(&join_ct, &join_ext, &confirm),
            ),
        };
        let sealed_join = {
            let mut circuits = self.circuits.outbound.lock().await;
            let Some(circuit) = circuits.get_mut(&circuit_id) else {
                return;
            };
            let Ok(sealed) = circuit.send_relay_message(&join_cell) else {
                return;
            };
            let seed = e2e.forward.rekey_seed();
            circuit.layers.push(e2e.responder());
            circuit.rekey = crate::circuit::LayerRekeyState::responder(seed);
            sealed
        };
        let (mode, port) = (intro.mode, intro.port);
        let (fh, cid, cells) = sealed_join;
        if let Err(e) = self.send_circuit_cells(&fh, cid, &cells, sender::Queue::Critical).await {
            log::debug!("Failed to send RendezvousJoin: {}", e);
            return;
        }

        // Do not expose the backend until the client has installed e2e keys
        // and its receive channel, and proved which SID it is. READY is
        // retried by the client and carries the proof.
        let Ok(Ok(client_auth)) = tokio::time::timeout(Duration::from_secs(60), ready_rx).await else {
            log::debug!("Hidden-service client did not become ready");
            return;
        };
        let check = |certs: &crate::identity::CertStore| {
            crate::circuit::verify_client_auth(certs, &client_auth, &rendezvous_transcript, &service_sid, mode, &port)
        };
        let mut verdict = check(&self.certs);
        if let Err(Error::NeedCert(r)) = verdict {
            // Ask the client for its certificate over the joined circuit.
            let end = super::certs::CircuitEnd::Initiator { circuit_id };
            if self.fetch_cert_over_circuit(end, r).await {
                verdict = check(&self.certs);
            }
        }
        let client = match verdict {
            Ok(client) => client,
            Err(e) => {
                log::debug!("Hidden-service client refused: {}", e);
                let _ = self
                    .send_circuit_data_cmd(circuit_id, RelayCellCommand::StreamRefused, &[])
                    .await;
                return;
            }
        };
        let backend = match self.service_firewall(service_sid, client, &port, mode) {
            ServiceAction::Accept => None,
            ServiceAction::Drop => {
                // Leave the caller's READY unanswered through its setup window.
                tokio::time::sleep(Duration::from_secs(60)).await;
                return;
            }
            ServiceAction::Reject => {
                let _ = self
                    .send_circuit_data_cmd(
                        circuit_id,
                        RelayCellCommand::StreamRefused,
                        super::circuit::FIREWALL_REFUSAL,
                    )
                    .await;
                return;
            }
            ServiceAction::Redirect {
                to,
                port: target_port,
            } => {
                match self
                    .dial_redirect(
                        service_sid,
                        to,
                        mode,
                        target_port.as_deref().unwrap_or(&port),
                        MAX_LOCAL_REDIRECTS,
                    )
                    .await
                {
                    Ok(backend) => Some(backend),
                    Err(e) => {
                        log::debug!("Hidden-service firewall redirect failed: {e}");
                        let _ = self
                            .send_circuit_data_cmd(
                                circuit_id,
                                RelayCellCommand::StreamRefused,
                                super::circuit::FIREWALL_REFUSAL,
                            )
                            .await;
                        return;
                    }
                }
            }
        };
        let mut conn = self
            .circuit_connection(service_sid, mode, &port, circuit_id)
            .await;
        conn.remote_service_id = client;
        {
            let mut circuits = self.circuits.outbound.lock().await;
            let Some(circuit) = circuits.get_mut(&circuit_id) else {
                return;
            };
            circuit.client_ready_verified = true;
        }
        let connected = self
            .send_circuit_data_cmd(circuit_id, RelayCellCommand::StreamConnected, &[])
            .await;
        if connected.is_err() {
            return;
        }
        attempt.armed = false;
        if let Some(backend) = backend {
            Self::relay_redirect(conn, backend);
            return;
        }
        let port_name = conn.port.clone();
        match self
            .dispatch_incoming_connection(service_sid, mode, &port_name, conn)
            .await
        {
            ListenerDispatch::Enqueued => {}
            ListenerDispatch::NoListener => {
                log::debug!(
                    "Dropping hidden-service connection: no listener for {:?}",
                    service_sid
                );
            }
            ListenerDispatch::QueueFull => {
                log::warn!(
                    "Dropping hidden-service connection: listener queue full for {:?}",
                    service_sid
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listener(
        service_id: tarnet_api::types::ServiceId,
        mode: tarnet_api::service::PortMode,
        port: &str,
        reuse_port: bool,
    ) -> Listener {
        Listener {
            id: 1,
            service_id,
            mode,
            port: port.to_string(),
            options: ListenerOptions { reuse_port },
        }
    }

    #[test]
    fn listener_matching_and_overlap_follow_wildcards() {
        let mode = tarnet_api::service::PortMode::ReliableOrdered;
        let exact = listener(tarnet_api::types::ServiceId::LOCAL, mode, "80", false);
        let any_port = listener(tarnet_api::types::ServiceId::LOCAL, mode, ANY_PORT, false);
        let any_service = listener(tarnet_api::types::ServiceId::ALL, mode, "80", false);

        assert!(listener_matches(
            &exact,
            tarnet_api::types::ServiceId::LOCAL,
            mode,
            "80"
        ));
        assert!(!listener_matches(
            &exact,
            tarnet_api::types::ServiceId::LOCAL,
            mode,
            "81"
        ));
        assert!(listener_matches(
            &any_port,
            tarnet_api::types::ServiceId::LOCAL,
            mode,
            "81"
        ));
        assert!(listener_matches(
            &any_service,
            tarnet_api::types::ServiceId::LOCAL,
            mode,
            "80"
        ));

        assert!(listeners_overlap(&exact, &any_port));
        assert!(listeners_overlap(&exact, &any_service));
        assert!(!listeners_overlap(
            &exact,
            &listener(tarnet_api::types::ServiceId::LOCAL, mode, "81", false)
        ));
        assert!(!listeners_overlap(
            &exact,
            &listener(
                tarnet_api::types::ServiceId::LOCAL,
                tarnet_api::service::PortMode::UnreliableUnordered,
                "80",
                false,
            )
        ));
    }

    #[tokio::test]
    async fn public_service_records_are_available_before_the_first_link() {
        let node = Node::new(Keypair::generate());
        let sid = node.default_service_id().await;

        node.maintain_peer_records().await;

        assert_eq!(node.dht_held(&crate::dht::zone_key(&sid)).await.len(), 1);
        assert!(matches!(
            crate::tns::lookup_label(&node, &sid, "peer").await.as_slice(),
            [crate::tns::TnsRecord::Peer { peer_id, .. }] if *peer_id == node.peer_id()
        ));
    }

    /// Link-up republish carries only the node's own records, never an
    /// identity's (a Hidden one's would let a watcher trigger it by opening a
    /// link to a suspected host): those have their owners' timers.
    #[tokio::test]
    async fn hidden_identity_records_are_not_event_republished() {
        use tarnet_api::types::{IdentityScheme, PrivacyLevel};

        let node = Node::new(Keypair::generate());
        let hidden = node
            .create_identity("h", PrivacyLevel::Hidden { intro_points: 1 }, 1, IdentityScheme::DEFAULT)
            .await
            .unwrap();
        let public = node
            .create_identity("p", PrivacyLevel::Public, 1, IdentityScheme::DEFAULT)
            .await
            .unwrap();
        let hidden_kp = node.keypair_for_service(&hidden).await.unwrap();
        let public_kp = node.keypair_for_service(&public).await.unwrap();
        for kp in [&hidden_kp, &public_kp] {
            for record in crate::dht::VerifiedRecord::new_zone_key(
                kp,
                node.next_dht_sequence().await,
                Duration::from_secs(600),
            ) {
                node.dht_publish(record).await.unwrap();
            }
        }

        let signers: Vec<PeerId> = node
            .own_records_to_republish()
            .await
            .iter()
            .map(|r| r.signer)
            .collect();
        assert!(!signers.contains(&hidden_kp.peer_id()));
        assert!(!signers.contains(&public_kp.peer_id()));
        node.dht_put_signed_content(b"node's own", 600).await.unwrap();
        assert_eq!(node.own_records_to_republish().await.len(), 1);
    }

    #[test]
    fn record_ttl_is_clamped_and_a_hello_capped() {
        use crate::tns::publication::{MAX_TTL, MIN_TTL, TTL};
        let mut node = Node::new(Keypair::generate());
        assert_eq!(node.record_ttl(), Duration::from_secs(TTL as u64));
        assert_eq!(node.hello_ttl(), Duration::from_secs(TTL as u64));
        node.set_record_ttl(Duration::from_secs(2 * 3600));
        assert_eq!(node.record_ttl(), Duration::from_secs(2 * 3600));
        assert_eq!(node.hello_ttl(), crate::dht::MAX_HELLO_TTL);
        node.set_record_ttl(Duration::ZERO);
        assert_eq!(node.record_ttl(), Duration::from_secs(MIN_TTL as u64));
        node.set_record_ttl(Duration::MAX);
        assert_eq!(node.record_ttl(), Duration::from_secs(MAX_TTL as u64));
    }

    /// The candidates held for a zone's `peer` label, and the shortest
    /// lifetime left among them and the zone's key descriptor.
    async fn peer_label_candidates(node: &Node, sid: &tarnet_api::types::ServiceId) -> (HashSet<PeerId>, Duration) {
        let kp = node.keypair_for_service(sid).await.unwrap();
        let mut keys = crate::tns::label_lookup_keys(&crate::tns::ZoneKeys::of(&kp).unwrap(), "peer").unwrap();
        let lanes = keys.len();
        keys.push(crate::dht::zone_key(sid));
        let (mut candidates, mut shortest) = (HashSet::new(), Duration::MAX);
        for (i, key) in keys.iter().enumerate() {
            let held = node.dht_held(key).await;
            assert!(!held.is_empty(), "nothing published at key {i}");
            for record in held {
                shortest = shortest.min(record.remaining_ttl());
                if i < lanes {
                    candidates.insert(record.signer);
                }
            }
        }
        (candidates, shortest)
    }

    /// A node's identities are published with the lifetime it chose.
    #[tokio::test]
    async fn identity_records_carry_the_nodes_record_ttl() {
        use tarnet_api::types::{IdentityScheme, PrivacyLevel};

        let mut node = Node::new(Keypair::generate());
        node.set_record_ttl(Duration::from_secs(3600));
        let sid = node.create_identity("p", PrivacyLevel::Public, 1, IdentityScheme::DEFAULT).await.unwrap();
        let (_, shortest) = peer_label_candidates(&node, &sid).await;
        assert!(shortest > Duration::from_secs(3500), "label or descriptor lives only {shortest:?}");
        assert!(matches!(
            crate::tns::lookup_label(&node, &sid, "peer").await.as_slice(),
            [crate::tns::TnsRecord::Peer { peer_id, .. }] if *peer_id == node.peer_id()
        ));

        let default = Node::new(Keypair::generate());
        let sid = default.create_identity("p", PrivacyLevel::Public, 1, IdentityScheme::DEFAULT).await.unwrap();
        let (_, shortest) = peer_label_candidates(&default, &sid).await;
        assert!(shortest <= Duration::from_secs(600) && shortest > Duration::from_secs(500), "{shortest:?}");
    }

    /// A Public zone is refreshed once a third of its record lifetime has
    /// passed since the last refresh that went out, not on every maintenance
    /// pass; a refresh made while isolated reached nobody and does not count.
    #[tokio::test]
    async fn public_zone_refresh_follows_the_record_ttl() {
        use tarnet_api::types::{IdentityScheme, PrivacyLevel};

        let mut node = Node::new(Keypair::generate());
        node.set_record_ttl(Duration::from_secs(90));
        let sid = node.create_identity("p", PrivacyLevel::Public, 1, IdentityScheme::DEFAULT).await.unwrap();
        let published = peer_label_candidates(&node, &sid).await.0;

        // Isolated: the publication above was not counted, nor is this one.
        node.maintain_peer_records().await;
        let isolated = peer_label_candidates(&node, &sid).await.0;
        assert_ne!(isolated, published, "an isolated node keeps refreshing");
        assert!(node.zone_refreshed.lock().await.is_empty());

        // Refreshed a moment ago with a link up: left alone.
        node.zone_refreshed.lock().await.insert(sid, Instant::now());
        node.maintain_peer_records().await;
        assert_eq!(peer_label_candidates(&node, &sid).await.0, isolated);

        // A third of the lifetime later it is due again.
        let long_ago = Instant::now().checked_sub(Duration::from_secs(31)).expect("monotonic clock past 31 s");
        node.zone_refreshed.lock().await.insert(sid, long_ago);
        node.maintain_peer_records().await;
        assert_ne!(peer_label_candidates(&node, &sid).await.0, isolated);
    }
}
