use super::*;
use tarnet_api::types::PortId;

// WebRTC signaling rides tunnel payloads of kind `PAYLOAD_SIGNAL`:
//
//   port(64) || tag(u8) || session(u64 BE) || sdp (UTF-8)
//
// The initiator sends an OFFER carrying its whole SDP (every gathered ICE
// candidate in it) and resends it, backing off, until an ANSWER for that
// session arrives or the attempt times out. The responder answers each
// session once and caches the answer, so a resent offer gets the same answer
// again. Every message is self-contained and idempotent: loss, duplication and
// reordering need no reliable channel underneath. Unknown tags are ignored.

/// Bytes in front of the SDP.
const SIGNAL_HEADER: usize = PortId::LEN + 1 + 8;
/// Offer: the initiator's SDP.
const TAG_OFFER: u8 = 0x01;
/// Answer: the responder's SDP for the offer with the same session.
const TAG_ANSWER: u8 = 0x02;
/// First resend of an unanswered offer; doubles up to `SIGNAL_RESEND_MAX`.
const SIGNAL_RESEND_FIRST: Duration = Duration::from_secs(1);
const SIGNAL_RESEND_MAX: Duration = Duration::from_secs(8);
/// An offer unanswered this long is given up.
const SIGNAL_DEADLINE: Duration = Duration::from_secs(30);
/// How long a sent answer is kept to repeat for a resent offer.
const ANSWER_KEEP: Duration = Duration::from_secs(60);
/// Most offers being answered or remembered at once (all peers together).
const MAX_ANSWERED: usize = 32;
/// Longest wait for the data channel to open after signaling.
const WEBRTC_OPEN_TIMEOUT: Duration = Duration::from_secs(60);

/// Signaling state: our offers awaiting answers, and offers we answered.
#[derive(Default)]
pub(super) struct WebRtcSignaling {
    awaiting: Mutex<HashMap<(PeerId, u64), oneshot::Sender<String>>>,
    /// `None` while the answer is being prepared.
    answered: Mutex<HashMap<(PeerId, u64), (Instant, Option<String>)>>,
}

fn signal_msg(port: &PortId, tag: u8, session: u64, sdp: &str) -> Vec<u8> {
    let mut msg = Vec::with_capacity(SIGNAL_HEADER + sdp.len());
    msg.extend_from_slice(port.as_bytes());
    msg.push(tag);
    msg.extend_from_slice(&session.to_be_bytes());
    msg.extend_from_slice(sdp.as_bytes());
    msg
}

fn parse_signal(body: &[u8]) -> Option<(PortId, u8, u64, &str)> {
    let (port, rest) = body.split_first_chunk::<{ PortId::LEN }>()?;
    let (&tag, rest) = rest.split_first()?;
    let (session, sdp) = rest.split_first_chunk::<8>()?;
    Some((PortId::from_wire(*port), tag, u64::from_be_bytes(*session), std::str::from_utf8(sdp).ok()?))
}

impl Node {
    // ── WebRTC ──────────────────────────────────────────────────

    /// Enable WebRTC transport with the given STUN servers.
    /// Must be called before `run()`.
    /// Enable mainline DHT bootstrap announcing.
    /// The node will periodically announce its TCP port on the mainline DHT
    /// so that `--bootstrap mainline:<peer-id-hex>` can find it.
    /// Must be called before `run()`. The TCP listen port must be provided.
    #[cfg(feature = "mainline-bootstrap")]
    pub fn enable_mainline(&mut self, port: u16) {
        self.mainline_enabled = true;
        let peer_id = self.peer_id();
        let addr = bootstrap::format_mainline_addr(&peer_id);
        log::info!("Mainline DHT bootstrap enabled");
        log::info!("Other nodes can bootstrap with: --bootstrap {}", addr);

        // Spawn periodic announce task
        tokio::spawn(async move {
            // Initial delay to let the network settle
            tokio::time::sleep(Duration::from_secs(5)).await;
            loop {
                match bootstrap::MainlineDht::new() {
                    Ok(dht) => {
                        if let Err(e) = dht.announce(&peer_id, port) {
                            log::warn!("Mainline DHT announce failed: {}", e);
                        } else {
                            log::debug!("Mainline DHT announce succeeded on port {}", port);
                        }
                    }
                    Err(e) => {
                        log::warn!("Mainline DHT client init failed: {}", e);
                    }
                }
                // Re-announce every 20 minutes (mainline announcements expire ~30 min)
                tokio::time::sleep(Duration::from_secs(1200)).await;
            }
        });
    }

    pub fn enable_webrtc(&mut self, stun_servers: Vec<String>) -> Result<()> {
        let connector = WebRtcConnector::new(stun_servers)?;
        self.webrtc_connector = Some(Arc::new(connector));
        Ok(())
    }

    /// Initiate a WebRTC connection to a remote peer, signaling over a tunnel.
    /// Returns once the first offer is out; resends and the link follow in
    /// the background.
    pub async fn connect_webrtc(&self, peer_id: PeerId) -> Result<()> {
        let connector = self
            .webrtc_connector
            .clone()
            .ok_or_else(|| Error::Protocol("WebRTC not enabled".into()))?;
        if !connector.udp_path_usable().await {
            return Err(Error::Protocol("WebRTC disabled on destination-pinned UDP path".into()));
        }
        let node = self
            .upgrade_self()
            .ok_or_else(|| Error::Protocol("node is shutting down".into()))?;

        // The peer's hello record names its signaling port.
        let hello = self
            .find_hello(&peer_id, Duration::from_secs(5))
            .await
            .ok_or_else(|| Error::Protocol("no hello record for WebRTC target".into()))?;
        // Only peers holding the hello can compute it.
        let port = PortId::webrtc_signaling(&hello.signaling_secret);

        let tunnel_rx = self.create_tunnel(peer_id).await?;
        let _ = tunnel_rx
            .await
            .map_err(|_| Error::Protocol("tunnel setup cancelled".into()))?;

        let (sdp_offer, transport_rx, attempt) = connector.initiate(peer_id).await?;
        let session: u64 = rand::random();
        let (answer_tx, mut answer_rx) = oneshot::channel();
        self.webrtc_signal
            .awaiting
            .lock()
            .await
            .insert((peer_id, session), answer_tx);
        let offer = signal_msg(&port, TAG_OFFER, session, &sdp_offer);
        if let Err(e) = self
            .send_tunnel_payload(&peer_id, crate::tunnel::PAYLOAD_SIGNAL, &offer)
            .await
        {
            self.webrtc_signal.awaiting.lock().await.remove(&(peer_id, session));
            connector.cancel(&attempt).await;
            return Err(e);
        }

        tokio::spawn(async move {
            let deadline = Instant::now() + SIGNAL_DEADLINE;
            let mut wait = SIGNAL_RESEND_FIRST;
            let answer = loop {
                let left = deadline.saturating_duration_since(Instant::now());
                match tokio::time::timeout(wait.min(left), &mut answer_rx).await {
                    Ok(Ok(sdp)) => break Some(sdp),
                    Ok(Err(_)) => break None,
                    Err(_) if Instant::now() >= deadline => break None,
                    Err(_) => {}
                }
                // Lost offer or lost answer: the responder repeats its answer.
                let _ = node
                    .send_tunnel_payload(&peer_id, crate::tunnel::PAYLOAD_SIGNAL, &offer)
                    .await;
                wait = (wait * 2).min(SIGNAL_RESEND_MAX);
            };
            node.webrtc_signal.awaiting.lock().await.remove(&(peer_id, session));
            let Some(sdp) = answer else {
                log::debug!("WebRTC offer to {:?} went unanswered", peer_id);
                connector.cancel(&attempt).await;
                return;
            };
            if let Err(e) = connector.handle_answer(&attempt, &sdp).await {
                log::warn!("WebRTC handle_answer failed: {}", e);
                connector.cancel(&attempt).await;
                return;
            }
            node.finish_webrtc_link(&connector, peer_id, transport_rx, &attempt, true).await;
        });
        Ok(())
    }

    /// A `PAYLOAD_SIGNAL` tunnel payload from `remote`.
    pub(super) async fn handle_webrtc_signal(&self, remote: PeerId, body: &[u8]) {
        let Some((port, tag, session, sdp)) = parse_signal(body) else {
            log::debug!("Malformed WebRTC signaling from {:?}", remote);
            return;
        };
        let key = (remote, session);
        match tag {
            TAG_ANSWER => {
                if let Some(tx) = self.webrtc_signal.awaiting.lock().await.remove(&key) {
                    let _ = tx.send(sdp.to_string());
                }
            }
            TAG_OFFER => {
                let Some(connector) = self.webrtc_connector.clone() else {
                    return;
                };
                if !connector.udp_path_usable().await {
                    return;
                }
                if port != PortId::webrtc_signaling(&self.signaling_secret) {
                    log::debug!("WebRTC offer from {:?} on a port that isn't ours", remote);
                    return;
                }
                {
                    let mut answered = self.webrtc_signal.answered.lock().await;
                    let now = Instant::now();
                    answered.retain(|_, (at, _)| now.duration_since(*at) < ANSWER_KEEP);
                    match answered.get(&key) {
                        // A resent offer: our answer was lost, repeat it.
                        Some((_, Some(answer))) => {
                            let msg = signal_msg(&port, TAG_ANSWER, session, answer);
                            drop(answered);
                            let _ = self
                                .send_tunnel_payload(&remote, crate::tunnel::PAYLOAD_SIGNAL, &msg)
                                .await;
                            return;
                        }
                        // Still preparing it.
                        Some((_, None)) => return,
                        None => {}
                    }
                    if answered.len() >= MAX_ANSWERED {
                        log::debug!("WebRTC offer from {:?} dropped: too many in progress", remote);
                        return;
                    }
                    answered.insert(key, (now, None));
                }
                let Some(node) = self.upgrade_self() else {
                    return;
                };
                let offer = sdp.to_string();
                tokio::spawn(async move {
                    let (answer, transport_rx, attempt) = match connector.handle_offer(remote, &offer).await {
                        Ok(v) => v,
                        Err(e) => {
                            log::warn!("WebRTC handle_offer failed: {}", e);
                            node.webrtc_signal.answered.lock().await.remove(&key);
                            return;
                        }
                    };
                    let msg = signal_msg(&port, TAG_ANSWER, session, &answer);
                    if let Some(entry) = node.webrtc_signal.answered.lock().await.get_mut(&key) {
                        entry.1 = Some(answer);
                    }
                    // If this is lost, the initiator's resent offer gets it again.
                    let _ = node
                        .send_tunnel_payload(&remote, crate::tunnel::PAYLOAD_SIGNAL, &msg)
                        .await;
                    node.finish_webrtc_link(&connector, remote, transport_rx, &attempt, false).await;
                });
            }
            _ => log::debug!("WebRTC signaling: unknown tag {} from {:?}", tag, remote),
        }
    }

    /// Wait for the data channel, then run the link handshake over it.
    async fn finish_webrtc_link(
        &self,
        connector: &WebRtcConnector,
        peer_id: PeerId,
        transport_rx: oneshot::Receiver<crate::transport::webrtc::WebRtcTransport>,
        attempt: &crate::transport::webrtc::WebRtcAttempt,
        initiator: bool,
    ) {
        let role = if initiator { "initiator" } else { "responder" };
        let transport = match tokio::time::timeout(WEBRTC_OPEN_TIMEOUT, transport_rx).await {
            Ok(Ok(t)) => t,
            _ => {
                log::debug!("WebRTC data channel with {:?} never opened ({role})", peer_id);
                connector.cancel(attempt).await;
                return;
            }
        };
        let transport = crate::transport::metered::MeteredTransport::wrap(
            Box::new(transport),
            self.bandwidth.clone(),
            self.stats.clone(),
        );
        let link = if initiator {
            crate::link::PeerLink::initiator(transport, &self.identity, Some(peer_id)).await
        } else {
            crate::link::PeerLink::responder(transport, &self.identity).await
        };
        match link {
            Ok(link) => {
                let link = Arc::new(link);
                log::info!("WebRTC link established ({role}) to {:?}", link.remote_peer());
                let _ = self
                    .lifecycle_tx
                    .send(NodeEvent::LinkUp(link.remote_peer(), link))
                    .await;
            }
            Err(e) => log::warn!("WebRTC PeerLink handshake failed ({role}): {}", e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signals_round_trip_and_short_ones_are_refused() {
        let port = PortId::webrtc_signaling(&[7; 16]);
        let msg = signal_msg(&port, TAG_OFFER, 42, "v=0");
        assert_eq!(msg.len(), 64 + 1 + 8 + 3);
        assert_eq!(parse_signal(&msg), Some((port, TAG_OFFER, 42, "v=0")));
        assert_eq!(parse_signal(&msg[..SIGNAL_HEADER]), Some((port, TAG_OFFER, 42, "")));
        for n in 0..SIGNAL_HEADER {
            assert_eq!(parse_signal(&msg[..n]), None, "{n} bytes");
        }
        assert_eq!(parse_signal(&[&msg[..], &[0xFF]].concat()), None, "not UTF-8");
    }

    /// Releases before 512-bit port ids put a 32-byte port in front.
    #[test]
    fn an_old_signal_never_names_our_port() {
        let secret = [7; 16];
        let old_port = tarnet_api::bundle::h("tarnet webrtc signaling port v2", &[&secret]);
        let sdp = "v=0\r\n".repeat(40);
        let old = [&old_port[..], &[TAG_OFFER], &42u64.to_be_bytes(), sdp.as_bytes()].concat();
        if let Some((port, ..)) = parse_signal(&old) {
            assert_ne!(port, PortId::webrtc_signaling(&secret));
        }
    }
}
