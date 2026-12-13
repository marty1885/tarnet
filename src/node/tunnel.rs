use super::*;
use zeroize::Zeroizing;

/// Tunnel key exchange resend schedule: first after this, doubling to the max,
/// for as long as the pending exchange lives.
const KEX_RETRY_INITIAL: Duration = Duration::from_millis(500);
const KEX_RETRY_MAX: Duration = Duration::from_secs(1);
pub(super) const KEX_RETRY_WINDOW: Duration = Duration::from_secs(30);
/// Key exchanges this node has in flight at once.
pub(super) const MAX_PENDING_KEX: usize = 4096;

impl Node {
    /// Handle incoming TunnelKeyExchange — routed to us as destination.
    pub(super) async fn handle_tunnel_key_exchange(
        &self,
        _from: PeerId,
        payload: &[u8],
    ) -> Result<()> {
        let ke = TunnelKeyExchangeMsg::from_bytes(payload)?;

        // Authenticate the offer before doing any other work (so a forged
        // message can't even pollute the replay cache). The signature must bind
        // the ephemeral KEM key to the claimed initiator identity and to us as
        // the intended responder; otherwise an on-path relay could substitute
        // its own ephemeral key and MITM the end-to-end tunnel.
        let Ok(signer_algo) = tarnet_api::types::SigningAlgo::from_u8(ke.signer_algo) else {
            log::warn!(
                "TunnelKeyExchange from {:?}: unknown signer algo {}, rejecting",
                ke.initiator_peer_id,
                ke.signer_algo
            );
            return Ok(());
        };
        if !crate::identity::verify_with_pubkey(
            signer_algo,
            &ke.signer_pubkey,
            &ke.initiator_peer_id,
            &ke.signed_bytes(&self.peer_id()),
            &ke.signature,
        ) {
            log::warn!(
                "TunnelKeyExchange from {:?}: signature verification failed, rejecting",
                ke.initiator_peer_id
            );
            return Ok(());
        }
        // Reply with a committed key the authenticated initiator already
        // uses. Choosing our preferred key here could strand a peer that
        // has switched off that algorithm.
        let initiator = tarnet_api::bundle::Bundle::parse(&ke.signer_pubkey)
            .ok_or_else(|| Error::Crypto("invalid tunnel machine bundle".into()))?;
        let auth_algorithm = crate::identity::policy::machine().into_iter()
            .find(|id| initiator.key(*id).is_some())
            .ok_or_else(|| Error::Crypto("no shared tunnel authentication".into()))?;

        // Check nonce replay. A validly signed repeat of an exchange we
        // already answered is the initiator retrying after a lost response:
        // send the same response again rather than new keys.
        let cached = self
            .kex_seen
            .lock()
            .await
            .get(&ke.nonce)
            .filter(|(initiator, _)| *initiator == ke.initiator_peer_id)
            .and_then(|(_, msg)| msg.clone());
        if let Some(msg) = cached {
            log::debug!("TunnelKeyExchange from {:?} retried, resending response", ke.initiator_peer_id);
            let hints = self.known_hints(&ke.initiator_peer_id).await;
            return self.route_message(&ke.initiator_peer_id, &hints, &msg).await;
        }
        // A replay of an exchange that created or replaced our current tunnel
        // with the initiator would swap in keys the initiator doesn't hold.
        // The tunnel remembers those exchanges for as long as it lives, so no
        // clock and no flushable global cache is needed; without a tunnel, a
        // replay only builds one nobody can use.
        let replayed = self
            .tunnel_table
            .lock()
            .await
            .get(&ke.initiator_peer_id)
            .is_some_and(|t| t.kex_nonces.contains(&ke.nonce));
        if replayed {
            log::warn!(
                "TunnelKeyExchange from {:?}: replayed nonce, rejecting",
                ke.initiator_peer_id
            );
            return Ok(());
        }
        // Record the nonce; its response is added once sent.
        match self
            .kex_seen
            .lock()
            .await
            .try_insert(ke.nonce, (ke.initiator_peer_id, None))
        {
            Ok(()) => {}
            Err(crate::bounded::Refused::Duplicate) => {
                log::warn!(
                    "TunnelKeyExchange from {:?}: replayed nonce, rejecting",
                    ke.initiator_peer_id
                );
                return Ok(());
            }
            Err(crate::bounded::Refused::Full) => {
                log::debug!("TunnelKeyExchange from {:?}: too many in progress", ke.initiator_peer_id);
                return Ok(());
            }
        }

        // Complete key exchange using KEM
        let offer_algo = tarnet_api::types::KemAlgo::from_u8(ke.kem_algo)
            .map_err(|e| Error::Wire(format!("TunnelKeyExchange unknown KEM algo: {}", e)))?;
        let Some(suite) = crate::suite::policy().choose(&ke.offer) else {
            log::warn!(
                "TunnelKeyExchange from {:?}: offers no hash or no cipher we accept",
                ke.initiator_peer_id
            );
            return Ok(());
        };
        let (shared_bytes, reply_ciphertext) = kex_accept(offer_algo, &ke.ephemeral_pubkey, suite.hash)?;
        let shared_bytes = Zeroizing::new(shared_bytes);

        // Generate our own nonce for the response
        let mut rng = rand::rngs::OsRng;
        let mut resp_nonce = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rng, &mut resp_nonce);

        // The initiator may be beyond our local area: reach it by its address.
        let hints = self.address_hints(&ke.initiator_peer_id).await;
        let identity = self.identity.clone();
        let signer = crate::cpu::offload(move || identity.identity.machine_signer(auth_algorithm))
            .await.map_err(|e| Error::Crypto(e.into()))?;
        let mut response = TunnelKeyResponseMsg {
            kem_algo: ke.kem_algo,
            hash: suite.hash.as_u16(),
            cipher: suite.cipher.as_u16(),
            ciphertext: reply_ciphertext,
            responder_peer_id: self.peer_id(),
            nonce: resp_nonce,
            initiator_nonce: ke.nonce,
            ext: tarnet_api::ext::Ext::new(),
            signer_algo: signer.algo() as u8,
            signer_pubkey: signer.signing_pubkey_bytes(),
            signature: Vec::new(),
        };
        // Authenticate the response: bind the KEM ciphertext and our choice
        // to our static identity and to the initiator's *original* message
        // (the one we received). The initiator verifies against what it
        // actually sent, so a relay that swapped the ephemeral key or the
        // offer is detected.
        let response_signed = response.signed_bytes(&ke.signed_bytes(&self.peer_id()));
        response.signature = crate::cpu::offload({
            let message = response_signed.clone();
            move || signer.sign(&message)
        }).await;
        let transcript = crate::tunnel::kex_transcript(suite.hash, &response_signed);
        let mut tunnel = Tunnel::new(ke.initiator_peer_id, suite, &shared_bytes, &transcript, false);
        tunnel.hints = hints.clone();
        {
            // With a tunnel already up, the new keys wait for the initiator
            // to use them: a replayed exchange can't replace live keys.
            let mut table = self.tunnel_table.lock().await;
            match table.get_mut(&ke.initiator_peer_id) {
                Some(live) => live.stage(tunnel, ke.nonce),
                None => {
                    tunnel.remember_kex(ke.nonce);
                    table.add(tunnel);
                }
            }
        }


        // Send response back via routed DataMsg (not EncryptedData since tunnel isn't established on initiator yet)
        let msg = DataMsg {
            ext: Default::default(),
            origin: self.peer_id(),
            destination: ke.initiator_peer_id,
            ttl: crate::wire::DATA_TTL,
            hints: hints.clone(),
            data: response.to_wire().encode(),
        };
        let encoded = msg.to_wire().encode();
        if let Some(seen) = self.kex_seen.lock().await.get_mut(&ke.nonce) {
            seen.1 = Some(encoded.clone());
        }
        self.route_message(&ke.initiator_peer_id, &hints, &encoded).await?;

        log::info!(
            "Tunnel established (responder) with {:?}",
            ke.initiator_peer_id
        );
        let _ = self.tunnel_notify_tx.send(ke.initiator_peer_id).await;
        Ok(())
    }

    /// Handle incoming TunnelKeyResponse — completes a key exchange we initiated.
    pub(super) async fn handle_tunnel_key_response(
        &self,
        _from: PeerId,
        payload: &[u8],
    ) -> Result<()> {
        let kr = TunnelKeyResponseMsg::from_bytes(payload)?;

        // Authenticate and complete the response before consuming the pending
        // exchange.  The nonce is visible in the routed handshake envelope, so
        // an on-path peer can race a forged response; removing first would let
        // that invalid response cancel the legitimate exchange.
        let mut pending = self.pending_key_exchanges.lock().await;
        if let Some((kex, _, dest, ke_signed)) = pending.get(&kr.initiator_nonce) {
            let dest = *dest;
            if kr.kem_algo != kex.algo_byte() {
                log::warn!("TunnelKeyResponse from {:?} names KEM {} but we offered {}", dest, kr.kem_algo, kex.algo_byte());
                return Ok(());
            }
            // Verify the response is from the expected peer
            if kr.responder_peer_id != dest {
                log::warn!(
                    "TunnelKeyResponse responder mismatch: expected {:?}, got {:?}",
                    dest,
                    kr.responder_peer_id
                );
                return Ok(());
            }

            // Authenticate the responder: the signature must bind the KEM
            // ciphertext to the responder's static identity (which must hash to
            // `dest`) and to the ephemeral key WE actually sent. A relay that
            // substituted a different ephemeral key signed over that key and
            // fails this check, so the MITM cannot complete the handshake.
            let Ok(signer_algo) = tarnet_api::types::SigningAlgo::from_u8(kr.signer_algo) else {
                log::warn!(
                    "TunnelKeyResponse from {:?}: unknown signer algo {}, rejecting",
                    dest,
                    kr.signer_algo
                );
                return Ok(());
            };
            if !crate::identity::verify_with_pubkey(
                signer_algo,
                &kr.signer_pubkey,
                &dest,
                &kr.signed_bytes(ke_signed),
                &kr.signature,
            ) {
                log::warn!(
                    "TunnelKeyResponse from {:?}: signature verification failed, rejecting",
                    dest
                );
                return Ok(());
            }
            // The choice must come from our own offer (which its signature
            // covers, so nobody narrowed it on the way).
            let Some(suite) = crate::suite::policy().accept(kr.hash, kr.cipher) else {
                log::warn!("TunnelKeyResponse from {:?}: choice outside our offer, rejecting", dest);
                return Ok(());
            };

            let shared_bytes = Zeroizing::new(kex.complete(&kr.ciphertext, suite.hash)?);
            let transcript = crate::tunnel::kex_transcript(suite.hash, &kr.signed_bytes(ke_signed));

            // Authentication and decapsulation both succeeded.  Only now is it
            // safe to consume the one-shot state and notifier.
            // (It may have just expired, between the check above and now.)
            let Some((_, notifier, _, _)) = pending.remove(&kr.initiator_nonce) else {
                return Ok(());
            };
            drop(pending);

            let mut tunnel = Tunnel::new(dest, suite, &shared_bytes, &transcript, true);
            tunnel.hints = self.known_hints(&dest).await;
            let mut table = self.tunnel_table.lock().await;
            if let Some(old) = table.remove(&dest) {
                tunnel.succeed(old);
            }
            table.add(tunnel);
            drop(table);
            // Prove to the responder we hold the new keys, so it switches
            // over now rather than at our next data frame.
            if let Err(e) = self.send_tunnel_payload(&dest, crate::tunnel::PAYLOAD_CONFIRM, &[]).await {
                log::debug!("Tunnel confirm to {:?} not sent: {}", dest, e);
            }

            log::info!("Tunnel established (initiator) with {:?}", dest);
            let _ = notifier.send(dest);
        } else {
            log::debug!("TunnelKeyResponse with unknown initiator_nonce, ignoring");
        }
        Ok(())
    }

    /// Handle incoming EncryptedData — tunnel-encrypted payload routed to us.
    pub(super) async fn handle_encrypted_data(&self, from: PeerId, payload: &[u8]) -> Result<()> {
        let mut msg = EncryptedDataMsg::from_bytes(payload)?;

        if msg.destination == self.peer_id() && msg.ext.unknown_critical(&[]).is_some() {
            log::debug!("EncryptedData with an unknown critical extension, dropping");
            return Ok(());
        }
        if msg.destination == self.peer_id() {
            // We are the destination — decrypt via tunnel
            let mut tt = self.tunnel_table.lock().await;
            if let Some(tunnel) = tt.get_mut(&msg.origin) {
                let plaintext = tunnel.decrypt(&msg.data)?;
                let remote = tunnel.remote_peer;
                drop(tt);

                match plaintext.split_first() {
                    Some((&crate::tunnel::PAYLOAD_SIGNAL, body)) => {
                        self.handle_webrtc_signal(remote, body).await;
                    }
                    Some((&crate::tunnel::PAYLOAD_APP, body)) => {
                        let _ = self.app_tx.send((remote, body.to_vec())).await;
                    }
                    // Its work (switching keys) happened in `decrypt`.
                    Some((&crate::tunnel::PAYLOAD_CONFIRM, _)) => {}
                    _ => log::debug!("Tunnel payload of unknown kind from {:?}, dropping", remote),
                }
            } else {
                log::warn!(
                    "EncryptedData from {:?}: no tunnel for origin {:?}",
                    from,
                    msg.origin
                );
            }
            return Ok(());
        }

        // Forward to next hop (same logic as handle_data)
        // The TTL comes from the wire: never more than a sender starts with.
        msg.ttl = msg.ttl.min(crate::wire::DATA_TTL);
        if msg.ttl == 0 {
            log::debug!(
                "Dropping encrypted data with expired TTL for {:?}",
                msg.destination
            );
            return Ok(());
        }
        msg.ttl -= 1;

        let next_hop = self
            .next_hop_toward(&msg.destination, &msg.hints, &from)
            .await
            .ok_or(Error::NotFound)?;
        self.send_to_peer(&next_hop, &msg.to_wire_encrypted().encode())
            .await
    }

    pub(super) async fn handle_data(&self, from: PeerId, payload: &[u8]) -> Result<()> {
        let mut data = DataMsg::from_bytes(payload)?;

        if data.destination == self.peer_id() && data.ext.unknown_critical(&[]).is_some() {
            log::debug!("Data with an unknown critical extension, dropping");
            return Ok(());
        }
        if data.destination == self.peer_id() {
            // Check if this carries a tunnel key exchange/response inside
            if let Ok(inner) = WireMessage::decode(&data.data) {
                // A message carried inside pays what it would cost arriving
                // on the link, to the neighbour that delivered it.
                if matches!(
                    inner.msg_type,
                    MessageType::TunnelKeyExchange | MessageType::TunnelKeyResponse
                ) && self
                    .governor
                    .lock()
                    .await
                    .evaluate(&from, inner.msg_type, &inner.payload)
                    == crate::governor::Verdict::Shed
                {
                    return Ok(());
                }
                match inner.msg_type {
                    MessageType::TunnelKeyExchange => {
                        return self.handle_tunnel_key_exchange(from, &inner.payload).await;
                    }
                    MessageType::TunnelKeyResponse => {
                        return self.handle_tunnel_key_response(from, &inner.payload).await;
                    }
                    _ => {}
                }
            }
            // Regular application data
            log::debug!(
                "Data arrived from {:?} ({} bytes)",
                data.origin,
                data.data.len()
            );
            let _ = self.app_tx.send((data.origin, data.data)).await;
            return Ok(());
        }

        // Forward to next hop
        // The TTL comes from the wire: never more than a sender starts with.
        data.ttl = data.ttl.min(crate::wire::DATA_TTL);
        if data.ttl == 0 {
            log::debug!("Dropping data with expired TTL for {:?}", data.destination);
            return Ok(());
        }
        data.ttl -= 1;

        let next_hop = self
            .next_hop_toward(&data.destination, &data.hints, &from)
            .await
            .ok_or(Error::NotFound)?;
        log::debug!(
            "Forwarding data for {:?} via {:?} (ttl={})",
            data.destination,
            next_hop,
            data.ttl
        );
        self.send_to_peer(&next_hop, &data.to_wire().encode()).await
    }

    /// Send application data to a remote peer, routed through the overlay.
    /// Per-hop encrypted by the link layer. TTL limits forwarding hops.
    pub async fn send_data(&self, dest: &PeerId, payload: &[u8]) -> Result<()> {
        let hints = self.address_hints(dest).await;
        let msg = DataMsg {
            ext: Default::default(),
            origin: self.peer_id(),
            destination: *dest,
            ttl: crate::wire::DATA_TTL,
            hints: hints.clone(),
            data: payload.to_vec(),
        };
        self.route_message(dest, &hints, &msg.to_wire().encode())
            .await
    }

    /// Send data to a peer through routing (finds next hop).
    pub async fn send_routed(&self, dest: &PeerId, data: &[u8]) -> Result<()> {
        let hints = self.known_hints(dest).await;
        self.route_message(dest, &hints, data).await
    }

    /// Route a message to a destination peer: directly, via our route, or
    /// toward the last of `hints` we can reach.
    pub(super) async fn route_message(&self, dest: &PeerId, hints: &[PeerId], data: &[u8]) -> Result<()> {
        self.sender.routed(dest, hints, data).await
    }

    pub async fn create_tunnel(&self, dest: PeerId) -> Result<oneshot::Receiver<PeerId>> {
        // Loopback: tunnel to self — no actual tunnel needed.
        if dest == self.peer_id() {
            let (tx, rx) = oneshot::channel();
            let _ = tx.send(dest);
            return Ok(rx);
        }

        // Wait for a route to the destination, or (beyond our local area)
        // its address (up to 30s).
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let hints = loop {
            let connected = self.connected_peers().await;
            if connected.contains(&dest) {
                break Vec::new();
            }
            let has_route = self.routing_table.lock().await.lookup(&dest).is_some();
            if has_route {
                break Vec::new();
            }
            let hints = self.address_hints(&dest).await;
            if !hints.is_empty() {
                break hints;
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(Error::Protocol(format!("no route to {:?}", dest)));
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        };

        // The destination's signed Hello can be stale or absent. After an
        // unanswered exchange, the next attempt tries another combination
        // from the locally allowed KEMs and committed machine keys.
        let (kem_algo, auth_algorithm) = {
            let policy = crate::suite::policy();
            let hello = self.lookup_hello(&dest).await;
            let first = hello.as_ref()
                .and_then(|hello| policy.choose_kem(&hello.offer))
                .unwrap_or_else(|| policy.preferred_kem());
            let kems: Vec<_> =
                std::iter::once(first).chain(policy.kems().iter().copied().filter(|k| *k != first)).collect();
            let mut auth = crate::identity::policy::machine();
            let offer = hello.and_then(|hello| hello.machine_auth_offer()).unwrap_or_default();
            let linked_auth = self.links.lock().await.get(&dest).and_then(|link| link.machine_auth_algorithm());
            auth.sort_by_key(|id| (linked_auth != Some(*id), !offer.contains(id)));
            let skip = self.circuits.tunnel_crypto_fallback.lock().unwrap().get(&dest).copied().unwrap_or(0);
            (kems[skip % kems.len()], auth[(skip / kems.len()) % auth.len()])
        };
        let kex = KexOffer::new(kem_algo);
        let identity = self.identity.clone();
        let signer = crate::cpu::offload(move || identity.identity.machine_signer(auth_algorithm))
            .await.map_err(|e| Error::Crypto(e.into()))?;

        let mut rng = rand::rngs::OsRng;
        let mut nonce = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rng, &mut nonce);

        let mut ke = TunnelKeyExchangeMsg {
            kem_algo: kex.algo_byte(),
            offer: crate::suite::policy().offer(),
            ephemeral_pubkey: kex.pubkey_bytes(),
            initiator_peer_id: self.peer_id(),
            nonce,
            ext: tarnet_api::ext::Ext::new(),
            signer_algo: signer.algo() as u8,
            signer_pubkey: signer.signing_pubkey_bytes(),
            signature: Vec::new(),
        };
        // Authenticate the offer: bind the ephemeral KEM key to our static
        // identity and to `dest` as the intended responder, so an on-path relay
        // cannot substitute its own ephemeral key and MITM the tunnel.
        let ke_signed = ke.signed_bytes(&dest);
        ke.signature = crate::cpu::offload({
            let message = ke_signed.clone();
            move || signer.sign(&message)
        }).await;

        // Wrap in a DataMsg for routing
        let inner = ke.to_wire().encode();
        let msg = DataMsg {
            ext: Default::default(),
            origin: self.peer_id(),
            destination: dest,
            ttl: crate::wire::DATA_TTL,
            hints: hints.clone(),
            data: inner,
        };

        // Store pending state keyed by nonce
        let (tx, rx) = oneshot::channel();
        if self
            .pending_key_exchanges
            .lock()
            .await
            .try_insert(nonce, (kex, tx, dest, ke_signed))
            .is_err()
        {
            return Err(Error::Protocol("too many tunnel key exchanges in flight".into()));
        }

        let encoded = msg.to_wire().encode();
        self.route_message(&dest, &hints, &encoded).await?;

        // The offer or its response may be lost: resend the identical offer
        // (same nonce, same ephemeral key) until the response arrives. The
        // responder answers a repeat with its cached response.
        let pending = self.pending_key_exchanges.clone();
        let sender = self.sender.clone();
        let fallback = self.circuits.tunnel_crypto_fallback.clone();
        tokio::spawn(async move {
            let mut wait = KEX_RETRY_INITIAL;
            let give_up = Instant::now() + KEX_RETRY_WINDOW;
            loop {
                tokio::time::sleep(crate::types::jittered(wait)).await;
                let still_pending = pending.lock().await.contains_key(&nonce);
                if !still_pending {
                    return;
                }
                if Instant::now() >= give_up {
                    // No answer: the destination may refuse this KEM or key.
                    let mut map = fallback.lock().unwrap();
                    let next = map.get(&dest).copied().unwrap_or(0) + 1;
                    let _ = map.upsert(dest, next);
                    return;
                }
                if sender.routed(&dest, &hints, &encoded).await.is_ok()
                {
                    log::debug!("Tunnel key exchange to {:?} resent", dest);
                }
                wait = (wait * 2).min(KEX_RETRY_MAX);
            }
        });

        log::info!("Tunnel key exchange initiated to {:?}", dest);
        Ok(rx)
    }

    /// Start a fresh key exchange for every tunnel we initiated that is due
    /// for one (an hour old, or 65536 messages sent) and has none in flight.
    /// The new tunnel replaces the old one; the old receive keys stay usable,
    /// so nothing in flight is lost.
    pub(super) async fn rekey_tunnels(self: &Arc<Self>) {
        let due = self.tunnel_table.lock().await.rekey_due();
        for dest in due {
            let in_flight = self
                .pending_key_exchanges
                .lock()
                .await
                .iter()
                .any(|(_, (_, _, d, _))| *d == dest);
            if in_flight {
                continue;
            }
            let node = self.clone();
            tokio::spawn(async move {
                match node.create_tunnel(dest).await {
                    Ok(_) => log::debug!("Tunnel rekey to {:?} started", dest),
                    Err(e) => log::debug!("Tunnel rekey to {:?} failed: {}", dest, e),
                }
            });
        }
    }

    /// Take the application data receiver (for consuming delivered messages).
    pub async fn take_app_receiver(&self) -> Option<mpsc::Receiver<(PeerId, Vec<u8>)>> {
        self.app_rx.lock().await.take()
    }

    /// Send raw application data over the tunnel to `dest`.
    pub async fn send_tunnel_data(&self, dest: &PeerId, data: &[u8]) -> Result<()> {
        // Loopback: deliver to self directly.
        if *dest == self.peer_id() {
            let _ = self.app_tx.send((self.peer_id(), data.to_vec())).await;
            return Ok(());
        }
        self.send_tunnel_payload(dest, crate::tunnel::PAYLOAD_APP, data).await
    }

    pub(super) async fn send_tunnel_payload(&self, dest: &PeerId, kind: u8, body: &[u8]) -> Result<()> {
        let mut tt = self.tunnel_table.lock().await;
        let tunnel = tt
            .get_mut(dest)
            .ok_or_else(|| Error::Protocol(format!("no tunnel to {:?}", dest)))?;
        let encrypted = tunnel.encrypt(&crate::tunnel::frame_payload(kind, body))?;
        let hints = tunnel.hints.clone();
        drop(tt);

        let msg = EncryptedDataMsg {
            ext: Default::default(),
            origin: self.peer_id(),
            destination: *dest,
            ttl: crate::wire::DATA_TTL,
            hints: hints.clone(),
            data: encrypted,
        };
        self.route_message(dest, &hints, &msg.to_wire_encrypted().encode())
            .await
    }
}
