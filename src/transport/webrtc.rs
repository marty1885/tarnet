use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, Mutex, OnceCell};
use webrtc::api::media_engine::MediaEngine;
use webrtc::api::setting_engine::SettingEngine;
use webrtc::api::APIBuilder;
use webrtc::api::API;
use webrtc::data_channel::data_channel_init::RTCDataChannelInit;
use webrtc::data_channel::RTCDataChannel;
use webrtc::ice_transport::ice_server::RTCIceServer;
use webrtc::peer_connection::configuration::RTCConfiguration;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;
use webrtc::peer_connection::RTCPeerConnection;

use super::Transport;
use crate::types::{Error, PeerId, Result};

/// Maximum message size for WebRTC data channel transport.
const WEBRTC_MTU: usize = 16384;
/// Longest wait for ICE candidate gathering before the SDP is sent anyway.
const GATHER_TIMEOUT: Duration = Duration::from_secs(8);

/// WebRTC data channel transport — implements the same `Transport` trait as TCP.
/// Uses a reliable, ordered data channel so PeerLink handshake works unchanged.
pub struct WebRtcTransport {
    dc: Arc<RTCDataChannel>,
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    _pc: Arc<RTCPeerConnection>,
}

impl WebRtcTransport {
    /// Wrap an open data channel and its peer connection into a Transport.
    /// `rx` receives incoming messages bridged from the data channel's on_message callback.
    pub fn new(
        dc: Arc<RTCDataChannel>,
        rx: mpsc::Receiver<Vec<u8>>,
        pc: Arc<RTCPeerConnection>,
    ) -> Self {
        Self {
            dc,
            rx: Mutex::new(rx),
            _pc: pc,
        }
    }
}

impl Drop for WebRtcTransport {
    fn drop(&mut self) {
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let pc = self._pc.clone();
            runtime.spawn(async move {
                let _ = pc.close().await;
            });
        }
    }
}

#[async_trait]
impl Transport for WebRtcTransport {
    async fn send(&self, data: &[u8]) -> Result<()> {
        let bytes = bytes::Bytes::copy_from_slice(data);
        self.dc
            .send(&bytes)
            .await
            .map_err(|e| Error::Io(std::io::Error::new(std::io::ErrorKind::Other, e)))?;
        Ok(())
    }

    async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        let mut rx = self.rx.lock().await;
        let data = rx.recv().await.ok_or_else(|| {
            Error::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "data channel closed",
            ))
        })?;
        if data.len() > buf.len() {
            return Err(Error::Wire(format!(
                "message {} bytes exceeds buffer {}",
                data.len(),
                buf.len()
            )));
        }
        buf[..data.len()].copy_from_slice(&data);
        Ok(data.len())
    }

    fn mtu(&self) -> usize {
        WEBRTC_MTU
    }

    fn is_reliable(&self) -> bool {
        true
    }

    fn name(&self) -> &'static str {
        "webrtc"
    }
}

type Pending =
    Arc<Mutex<HashMap<u64, (Arc<RTCPeerConnection>, oneshot::Sender<WebRtcTransport>)>>>;

/// Identifies one connection attempt even when both peers send offers at once.
pub struct WebRtcAttempt {
    id: u64,
    peer_id: PeerId,
    pc: Arc<RTCPeerConnection>,
}

/// Manages pending WebRTC connection establishments.
pub struct WebRtcConnector {
    api: API,
    config: RTCConfiguration,
    stun_servers: Vec<String>,
    udp_path_usable: OnceCell<bool>,
    /// Pending connections keyed by attempt, since a peer may have both an
    /// incoming and an outgoing offer in progress simultaneously.
    pending: Pending,
    next_attempt: AtomicU64,
}

impl WebRtcConnector {
    /// Create a new connector.
    ///
    /// `stun_servers` — list of STUN server URLs (e.g. `"stun:stun.l.google.com:19302"`).
    pub fn new(stun_servers: Vec<String>) -> Result<Self> {
        // Data-channel-only usage: no media codecs or interceptors needed.
        let media_engine = MediaEngine::default();

        // Give ICE more time — signaling goes through the overlay network,
        // so candidates arrive slower than in a direct browser-to-browser scenario.
        let mut setting_engine = SettingEngine::default();
        setting_engine.set_ice_timeouts(
            Some(Duration::from_secs(15)), // disconnected_timeout (default 5s)
            Some(Duration::from_secs(30)), // failed_timeout (default 25s)
            Some(Duration::from_secs(5)),  // keep_alive_interval (default 2s)
        );
        // ICE's UDP bind path has no interface scope for link-local IPv6.
        // Any wire message in one data-channel message (the library's 64 KiB
        // default would cap a later release's handshakes). Receivers don't
        // check this size; it limits only what we send.
        setting_engine.set_sctp_max_message_size_can_send(
            webrtc::api::setting_engine::SctpMaxMessageSize::Bounded(
                (crate::wire::HEADER_SIZE + crate::wire::MAX_PAYLOAD) as u32,
            ),
        );
        setting_engine.set_ip_filter(Box::new(|ip| {
            !matches!(ip, std::net::IpAddr::V6(ip) if ip.is_unicast_link_local())
        }));

        let api = APIBuilder::new()
            .with_media_engine(media_engine)
            .with_setting_engine(setting_engine)
            .build();

        let config = RTCConfiguration {
            ice_servers: vec![RTCIceServer {
                urls: stun_servers.clone(),
                ..Default::default()
            }],
            ..Default::default()
        };

        Ok(Self {
            api,
            config,
            stun_servers,
            udp_path_usable: OnceCell::new(),
            pending: Arc::new(Mutex::new(HashMap::new())),
            next_attempt: AtomicU64::new(0),
        })
    }

    /// Probe once per node. A matched STUN response from the first server to
    /// a request addressed to the second reveals destination-pinned UDP.
    pub async fn udp_path_usable(&self) -> bool {
        *self
            .udp_path_usable
            .get_or_init(|| async {
                let usable = tokio::time::timeout(Duration::from_secs(6), self.probe_udp_path())
                    .await
                    .unwrap_or(true);
                if !usable {
                    log::warn!("WebRTC direct UDP disabled: STUN requests to another destination return from the first server");
                }
                usable
            })
            .await
    }

    async fn probe_udp_path(&self) -> bool {
        // A TURN allocation can carry peer traffic over its established
        // connection even when direct UDP to the peer is unavailable.
        if self.stun_servers.iter().any(|url| url.starts_with("turn:") || url.starts_with("turns:")) {
            return true;
        }
        let Some(primary) = self.stun_servers.iter().find_map(|url| url.strip_prefix("stun:")) else {
            return true;
        };
        let reference = self
            .stun_servers
            .iter()
            .filter_map(|url| url.strip_prefix("stun:"))
            .find(|server| *server != primary)
            .unwrap_or(if primary == "stun.cloudflare.com:3478" {
                "stun.l.google.com:19302"
            } else {
                "stun.cloudflare.com:3478"
            });
        let Some(first) = tokio::net::lookup_host(primary)
            .await
            .ok()
            .and_then(|mut addrs| addrs.find(|addr| addr.is_ipv4())) else {
            return true;
        };
        let Some(second) = tokio::net::lookup_host(reference)
            .await
            .ok()
            .and_then(|mut addrs| addrs.find(|addr| addr.is_ipv4())) else {
            return true;
        };
        if first == second {
            return true;
        }
        let Ok(socket) = UdpSocket::bind("0.0.0.0:0").await else {
            return true;
        };
        Self::stun_path_usable(&socket, first, second).await
    }

    async fn stun_path_usable(
        socket: &UdpSocket,
        first: std::net::SocketAddr,
        second: std::net::SocketAddr,
    ) -> bool {
        if Self::stun_response_source(socket, first).await != Some(first) {
            return true;
        }
        Self::stun_response_source(socket, second).await != Some(first)
    }

    async fn stun_response_source(
        socket: &UdpSocket,
        target: std::net::SocketAddr,
    ) -> Option<std::net::SocketAddr> {
        let mut request = [0u8; 20];
        request[1] = 1;
        request[4..8].copy_from_slice(&0x2112_a442u32.to_be_bytes());
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut request[8..]);
        socket.send_to(&request, target).await.ok()?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let mut reply = [0u8; 512];
        while let Ok(Ok((size, source))) =
            tokio::time::timeout_at(deadline, socket.recv_from(&mut reply)).await
        {
            if size >= 20
                && reply[..2] == [1, 1]
                && reply[4..20] == request[4..20]
                && size >= 20 + u16::from_be_bytes([reply[2], reply[3]]) as usize
            {
                return Some(source);
            }
        }
        None
    }

    async fn new_pc(&self) -> Result<Arc<RTCPeerConnection>> {
        Ok(Arc::new(
            self.api
                .new_peer_connection(self.config.clone())
                .await
                .map_err(|e| Error::Protocol(format!("WebRTC new_peer_connection: {}", e)))?,
        ))
    }

    /// Wait (bounded) for ICE gathering, then return the local description,
    /// which now lists every gathered candidate. Signaling sends this one SDP
    /// rather than trickling candidates, so a lost or reordered message is
    /// repaired by resending the whole offer or answer.
    async fn gathered_sdp(pc: &RTCPeerConnection) -> Result<String> {
        let mut done = pc.gathering_complete_promise().await;
        // A STUN server that never answers must not stall signaling: send
        // what has been gathered by then (host candidates at least).
        let _ = tokio::time::timeout(GATHER_TIMEOUT, done.recv()).await;
        pc.local_description()
            .await
            .map(|d| d.sdp)
            .ok_or_else(|| Error::Protocol("WebRTC: no local description".into()))
    }

    /// Bridge data channel messages to an mpsc, and when the channel opens
    /// resolve the pending entry for this attempt with a `WebRtcTransport`.
    fn wire_channel(
        pending: Pending,
        attempt_id: u64,
        pc: Arc<RTCPeerConnection>,
        dc: Arc<RTCDataChannel>,
    ) {
        let (msg_tx, msg_rx) = mpsc::channel(256);
        dc.on_message(Box::new(move |raw| {
            let tx = msg_tx.clone();
            Box::pin(async move {
                let _ = tx.send(raw.data.to_vec()).await;
            })
        }));

        let dc_for_open = Arc::downgrade(&dc);
        let pc_for_open = Arc::downgrade(&pc);
        dc.on_open(Box::new(move || {
            let pending = pending.clone();
            let dc_for_open = dc_for_open.clone();
            let pc_for_open = pc_for_open.clone();
            Box::pin(async move {
                let (Some(dc), Some(pc)) = (dc_for_open.upgrade(), pc_for_open.upgrade()) else {
                    return;
                };
                let mut p = pending.lock().await;
                if p.get(&attempt_id)
                    .is_some_and(|(current, _)| Arc::ptr_eq(current, &pc))
                {
                    let (_, tx) = p.remove(&attempt_id).expect("matching pending connection");
                    let transport = WebRtcTransport::new(dc, msg_rx, pc);
                    let _ = tx.send(transport);
                }
            })
        }));
    }

    /// Initiate a WebRTC connection to a remote peer.
    /// Returns the SDP offer (with every gathered ICE candidate) and a receiver
    /// that yields the transport once the data channel opens.
    pub async fn initiate(
        &self,
        peer_id: PeerId,
    ) -> Result<(String, oneshot::Receiver<WebRtcTransport>, WebRtcAttempt)> {
        let pc = self.new_pc().await?;
        let id = self.next_attempt.fetch_add(1, Ordering::Relaxed);

        // Create a reliable, ordered data channel
        let dc = pc
            .create_data_channel(
                "tarnet",
                Some(RTCDataChannelInit {
                    ordered: Some(true),
                    ..Default::default()
                }),
            )
            .await
            .map_err(|e| Error::Protocol(format!("WebRTC create_data_channel: {}", e)))?;

        let (tx, rx) = oneshot::channel();
        Self::wire_channel(self.pending.clone(), id, pc.clone(), dc);

        // Generate offer
        let offer = pc
            .create_offer(None)
            .await
            .map_err(|e| Error::Protocol(format!("WebRTC create_offer: {}", e)))?;
        pc.set_local_description(offer)
            .await
            .map_err(|e| Error::Protocol(format!("WebRTC set_local_description: {}", e)))?;

        let sdp = Self::gathered_sdp(&pc).await?;
        let attempt = WebRtcAttempt { id, peer_id, pc: pc.clone() };
        self.pending.lock().await.insert(id, (pc, tx));

        Ok((sdp, rx, attempt))
    }

    /// Handle an incoming SDP offer from a remote peer.
    /// Returns the SDP answer (with every gathered ICE candidate) and a
    /// receiver that yields the transport once the data channel opens.
    pub async fn handle_offer(
        &self,
        peer_id: PeerId,
        sdp_offer: &str,
    ) -> Result<(String, oneshot::Receiver<WebRtcTransport>, WebRtcAttempt)> {
        let pc = self.new_pc().await?;
        let id = self.next_attempt.fetch_add(1, Ordering::Relaxed);

        let (tx, rx) = oneshot::channel();

        // Handle incoming data channel (responder side)
        let pending = self.pending.clone();
        let pc_clone = Arc::downgrade(&pc);
        pc.on_data_channel(Box::new(move |dc: Arc<RTCDataChannel>| {
            let pending = pending.clone();
            let pc_clone = pc_clone.clone();
            Box::pin(async move {
                if let Some(pc) = pc_clone.upgrade() {
                    Self::wire_channel(pending, id, pc, dc);
                }
            })
        }));

        let offer = RTCSessionDescription::offer(sdp_offer.to_string())
            .map_err(|e| Error::Protocol(format!("WebRTC parse offer: {}", e)))?;
        pc.set_remote_description(offer)
            .await
            .map_err(|e| Error::Protocol(format!("WebRTC set_remote_description: {}", e)))?;

        // Create answer
        let answer = pc
            .create_answer(None)
            .await
            .map_err(|e| Error::Protocol(format!("WebRTC create_answer: {}", e)))?;
        pc.set_local_description(answer)
            .await
            .map_err(|e| Error::Protocol(format!("WebRTC set_local_description: {}", e)))?;

        let sdp = Self::gathered_sdp(&pc).await?;
        let attempt = WebRtcAttempt { id, peer_id, pc: pc.clone() };
        self.pending.lock().await.insert(id, (pc, tx));

        Ok((sdp, rx, attempt))
    }

    /// Drop and close a pending connection that will not complete.
    pub async fn cancel(&self, attempt: &WebRtcAttempt) {
        let entry = {
            let mut pending = self.pending.lock().await;
            if pending.get(&attempt.id)
                .is_some_and(|(pc, _)| Arc::ptr_eq(pc, &attempt.pc))
            {
                pending.remove(&attempt.id)
            } else {
                None
            }
        };
        if let Some((pc, _)) = entry {
            let _ = pc.close().await;
        }
    }

    /// Handle an incoming SDP answer for a pending outbound connection.
    pub async fn handle_answer(&self, attempt: &WebRtcAttempt, sdp_answer: &str) -> Result<()> {
        let pc = {
            let pending = self.pending.lock().await;
            pending
                .get(&attempt.id)
                .filter(|(pc, _)| Arc::ptr_eq(pc, &attempt.pc))
                .map(|(pc, _)| pc.clone())
                .ok_or_else(|| {
                    Error::Protocol(format!("no pending WebRTC connection to {:?}", attempt.peer_id))
                })?
        };

        let answer = RTCSessionDescription::answer(sdp_answer.to_string())
            .map_err(|e| Error::Protocol(format!("WebRTC parse answer: {}", e)))?;
        pc.set_remote_description(answer)
            .await
            .map_err(|e| Error::Protocol(format!("WebRTC set_remote_description: {}", e)))?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn channel_callbacks_do_not_retain_their_channel_or_connection() {
        let connector = WebRtcConnector::new(Vec::new()).unwrap();
        let pc = connector.new_pc().await.unwrap();
        let dc = pc.create_data_channel("test", None).await.unwrap();
        let pc_refs = Arc::strong_count(&pc);
        let dc_refs = Arc::strong_count(&dc);

        WebRtcConnector::wire_channel(
            connector.pending.clone(),
            0,
            pc.clone(),
            dc.clone(),
        );
        assert_eq!(Arc::strong_count(&pc), pc_refs);
        assert_eq!(Arc::strong_count(&dc), dc_refs);

        pc.close().await.unwrap();
    }

    #[tokio::test]
    async fn simultaneous_attempts_to_one_peer_remain_independent() {
        let connector = WebRtcConnector::new(Vec::new()).unwrap();
        let peer_id = PeerId([1; 64]);
        let old = connector.new_pc().await.unwrap();
        let current = connector.new_pc().await.unwrap();
        let old_attempt = WebRtcAttempt { id: 0, peer_id, pc: old.clone() };
        let current_attempt = WebRtcAttempt { id: 1, peer_id, pc: current.clone() };
        let (old_tx, _old_rx) = oneshot::channel();
        let (current_tx, _current_rx) = oneshot::channel();
        let mut pending = connector.pending.lock().await;
        pending.insert(0, (old.clone(), old_tx));
        pending.insert(1, (current, current_tx));
        drop(pending);

        connector.cancel(&old_attempt).await;
        assert!(connector.pending.lock().await.contains_key(&1));
        connector.cancel(&current_attempt).await;
        assert!(connector.pending.lock().await.is_empty());
    }

    #[tokio::test]
    async fn detects_destination_pinned_stun_replies() {
        for pinned in [false, true] {
            let first = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let first_addr = first.local_addr().unwrap();
            let second_addr = second.local_addr().unwrap();
            let responder = first.clone();
            let first_task = tokio::spawn(async move {
                let mut request = [0u8; 20];
                let (_, client) = responder.recv_from(&mut request).await.unwrap();
                request[0] = 1;
                responder.send_to(&request, client).await.unwrap();
            });
            let second_task = tokio::spawn(async move {
                let mut request = [0u8; 20];
                let (_, client) = second.recv_from(&mut request).await.unwrap();
                request[0] = 1;
                if pinned {
                    first.send_to(&request, client).await.unwrap();
                } else {
                    second.send_to(&request, client).await.unwrap();
                }
            });
            assert_eq!(
                WebRtcConnector::stun_path_usable(&client, first_addr, second_addr).await,
                !pinned
            );
            first_task.await.unwrap();
            second_task.await.unwrap();
        }
    }
}
