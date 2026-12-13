#[cfg(all(feature = "bluetooth", any(target_os = "linux", target_os = "macos")))]
pub mod bluetooth;
pub mod firewall;
pub(crate) mod metered;
pub mod tcp;
pub mod webrtc;
pub mod ws;

use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, Mutex};

use crate::types::{Error, Result};

/// Write one u32-big-endian length-prefixed frame of at most `max` bytes,
/// handing the body to `writer` in pieces of `chunk` bytes (a slow link's
/// backpressure works per write) and flushing at the end.
pub(crate) async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
    max: usize,
    chunk: usize,
) -> Result<()> {
    if data.len() > max {
        return Err(Error::Wire(format!("frame {} bytes exceeds limit {}", data.len(), max)));
    }
    writer.write_u32(data.len() as u32).await?;
    for piece in data.chunks(chunk) {
        writer.write_all(piece).await?;
    }
    writer.flush().await?;
    Ok(())
}

/// Read one length-prefixed frame into `buf`, refusing a length above `max`
/// or above `buf` before reading the body. Returns the frame length.
pub(crate) async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    max: usize,
) -> Result<usize> {
    let len = reader.read_u32().await? as usize;
    if len > max || len > buf.len() {
        return Err(Error::Wire(format!(
            "frame {} bytes exceeds limit {} / buffer {}",
            len,
            max,
            buf.len()
        )));
    }
    reader.read_exact(&mut buf[..len]).await?;
    Ok(len)
}

/// Abstract transport for sending and receiving framed messages.
/// Implementations handle framing internally (e.g., length-prefix for TCP).
#[async_trait]
pub trait Transport: Send + Sync {
    /// Send a complete message.
    async fn send(&self, data: &[u8]) -> Result<()>;
    /// Send an encrypted link frame with its scheduler class. Handshake sends
    /// use `send`; both paths are charged by the common I/O policy.
    async fn send_frame(&self, data: &[u8], _control: bool) -> Result<()> {
        self.send(data).await
    }
    /// Bind subsequent I/O statistics to the authenticated peer.
    fn authenticated(&self, _peer: crate::types::PeerId) {}
    /// Mark successful frame authentication, before any delivery throttle.
    fn authenticated_frame(&self) {}
    /// Account for local delivery time after frame authentication. The
    /// receive itself must finish before authentication can be checked.
    async fn deliver_frame(&self, _bytes: usize, _authenticated: bool) {}
    /// Authenticated activity, adjusted for time paused by local throttling.
    fn receive_activity(&self) -> Option<std::time::Instant> { None }
    /// Receive a complete message into the buffer. Returns bytes written.
    ///
    /// Not required to be cancel-safe: dropping an in-progress `recv` may
    /// lose stream framing (TCP reads a length prefix, then the body). Callers
    /// must let a started `recv` finish unless they are abandoning the
    /// transport.
    async fn recv(&self, buf: &mut [u8]) -> Result<usize>;
    /// Receive an established-link frame. The network stall deadline is
    /// slightly longer than the node heartbeat timeout (180 s). I/O policies
    /// apply delivery throttling outside that deadline.
    async fn recv_frame(&self, buf: &mut [u8]) -> Result<usize> {
        tokio::time::timeout(std::time::Duration::from_secs(210), self.recv(buf))
            .await.map_err(|_| crate::types::Error::Wire("link recv stalled".into()))?
    }
    /// Maximum transmission unit (payload size per message).
    fn mtu(&self) -> usize;
    /// Whether this transport guarantees ordered, reliable delivery.
    fn is_reliable(&self) -> bool;
    /// Human-readable transport name (e.g. "tcp", "ws", "webrtc").
    /// Pluggable transports return their own name (e.g. "obfs4", "rs232").
    fn name(&self) -> &'static str;
    /// The remote network address, for per-source admission limits. `None`
    /// where there is none (memory, serial, relayed).
    fn remote_ip(&self) -> Option<std::net::IpAddr> {
        None
    }
    /// Remote TCP endpoint, including the receiving interface for IPv6 link-local.
    fn tcp_peer_addr(&self) -> Option<std::net::SocketAddr> {
        None
    }
    /// Approximate bandwidth in bytes/s, if known. Links use it to size frames
    /// and to scale timers, so a slow radio link isn't timed out while a
    /// message is still on the air. `None` means fast or unknown.
    fn bandwidth_hint(&self) -> Option<u64> {
        None
    }
}

/// Accepts and initiates transport connections.
#[async_trait]
pub trait Discovery: Send + Sync {
    /// Whether this discovery understands the address syntax. Custom
    /// discoveries retain the existing try-in-order behavior by default.
    fn supports_address(&self, _addr: &str) -> bool {
        true
    }
    /// Accept an incoming connection.
    async fn accept(&self) -> Result<Box<dyn Transport>>;
    /// Connect to a peer at the given address.
    async fn connect(&self, addr: &str) -> Result<Box<dyn Transport>>;
}

/// Combines multiple Discovery implementations into one.
/// Accepts from all listeners, dispatches connect by trying compatible
/// discoveries in order. Unsupported address schemes cannot mask a failure
/// from the transport that actually understands the address.
pub struct MultiDiscovery {
    accept_rx: Mutex<mpsc::Receiver<Box<dyn Transport>>>,
    accept_tx: mpsc::Sender<Box<dyn Transport>>,
    discoveries: Arc<RwLock<Vec<Arc<dyn Discovery>>>>,
}

impl MultiDiscovery {
    pub fn new(discoveries: Vec<Box<dyn Discovery>>) -> Self {
        let (tx, rx) = mpsc::channel(128);
        let combined = Self {
            accept_rx: Mutex::new(rx),
            accept_tx: tx,
            discoveries: Arc::default(),
        };
        for disc in discoveries {
            Self::register(&combined.discoveries, combined.accept_tx.clone(), disc);
        }
        combined
    }

    /// Initialize an optional transport alongside the already registered ones.
    pub fn add_when_ready(
        &self,
        open: impl std::future::Future<Output = Option<Box<dyn Discovery>>> + Send + 'static,
    ) {
        let discoveries = Arc::downgrade(&self.discoveries);
        let tx = self.accept_tx.clone();
        tokio::spawn(async move {
            let disc = tokio::select! {
                _ = tx.closed() => return,
                disc = open => disc,
            };
            if let (Some(disc), Some(discoveries)) = (disc, discoveries.upgrade()) {
                Self::register(&discoveries, tx, disc);
            }
        });
    }

    fn register(
        discoveries: &RwLock<Vec<Arc<dyn Discovery>>>,
        tx: mpsc::Sender<Box<dyn Transport>>,
        disc: Box<dyn Discovery>,
    ) {
        let disc: Arc<dyn Discovery> = Arc::from(disc);
        discoveries.write().unwrap().push(disc.clone());
        tokio::spawn(async move {
            loop {
                let result = tokio::select! {
                    _ = tx.closed() => break,
                    result = disc.accept() => result,
                };
                match result {
                    Ok(transport) => {
                        if tx.send(transport).await.is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        log::error!("MultiDiscovery accept error: {}", e);
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    }
                }
            }
        });
    }
}

#[async_trait]
impl Discovery for MultiDiscovery {
    fn supports_address(&self, addr: &str) -> bool {
        self.discoveries
            .read()
            .unwrap()
            .iter()
            .any(|disc| disc.supports_address(addr))
    }

    async fn accept(&self) -> Result<Box<dyn Transport>> {
        let mut rx = self.accept_rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| Error::Wire("all listeners closed".into()))
    }

    async fn connect(&self, addr: &str) -> Result<Box<dyn Transport>> {
        let mut last_err = None;
        let discoveries = self.discoveries.read().unwrap().clone();
        for disc in &discoveries {
            if !disc.supports_address(addr) {
                continue;
            }
            match disc.connect(addr).await {
                Ok(t) => return Ok(t),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err
            .unwrap_or_else(|| Error::Wire(format!("no discovery can connect to {}", addr))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn deferred_listener_does_not_delay_existing_transports() {
        let timeout = std::time::Duration::from_secs(2);
        let addr = "127.0.0.1:0";
        let immediate = tcp::TcpDiscovery::bind(&[addr.into()]).await.unwrap();
        let immediate_addr = immediate.local_addrs()[0].to_string();
        let deferred = tcp::TcpDiscovery::bind(&[addr.into()]).await.unwrap();
        let deferred_addr = deferred.local_addrs()[0];
        let discovery = MultiDiscovery::new(vec![Box::new(immediate)]);
        let (ready, wait) = tokio::sync::oneshot::channel();
        discovery.add_when_ready(async move {
            wait.await.ok()?;
            Some(Box::new(deferred) as Box<dyn Discovery>)
        });

        let _client = discovery.connect(&immediate_addr).await.unwrap();
        let _server = tokio::time::timeout(timeout, discovery.accept())
            .await
            .unwrap()
            .unwrap();

        ready.send(()).unwrap();
        let _client = tokio::net::TcpStream::connect(deferred_addr).await.unwrap();
        tokio::time::timeout(timeout, discovery.accept())
            .await
            .unwrap()
            .unwrap();
    }

    async fn discovery() -> MultiDiscovery {
        MultiDiscovery::new(vec![
            Box::new(ws::WsConnector::new()),
            Box::new(tcp::TcpDiscovery::bind(&["127.0.0.1:0".into()]).await.unwrap()),
        ])
    }

    #[tokio::test]
    async fn websocket_http_response_is_not_masked_by_tcp() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await.unwrap());
            }
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await.unwrap();
        });
        let error = match discovery().await.connect(&url).await {
            Err(error) => error,
            Ok(_) => panic!("ordinary HTTP endpoint should fail WebSocket upgrade"),
        };
        let message = error.to_string();
        assert!(matches!(error, Error::Protocol(_)));
        assert!(message.contains("invalid WebSocket communication"), "{message}");
        assert!(message.contains("expected HTTP 101"), "{message}");
        assert!(message.contains("received HTTP 200"), "{message}");
        assert!(message.contains(&url), "{message}");
        assert!(!message.contains("invalid port"), "{message}");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn tcp_address_skips_websocket_connector() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let transport = discovery().await.connect(&listener.local_addr().unwrap().to_string()).await.unwrap();
        assert_eq!(transport.name(), "tcp");
    }

    #[tokio::test]
    async fn websocket_address_connects() {
        let listener = ws::WsDiscovery::bind("127.0.0.1:0", "/tarnet".into()).await.unwrap();
        let url = format!("ws://{}/tarnet", listener.local_addr());
        let transport = discovery().await.connect(&url).await.unwrap();
        assert_eq!(transport.name(), "ws");
    }
}
