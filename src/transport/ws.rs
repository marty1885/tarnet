use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex, Semaphore};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use super::{Discovery, Transport};
use crate::types::{Error, Result};

const MAX_PENDING_UPGRADES: usize = 64;
const UPGRADE_TIMEOUT: Duration = Duration::from_secs(10);
/// Messages read ahead of the link per connection. With the size cap below,
/// a connection pins at most about 1 MB before anyone has authenticated.
const READ_AHEAD: usize = 16;

/// Nothing above the link sends a WebSocket message larger than one link
/// frame. tungstenite's defaults (64 MB messages, 16 MB frames) would let an
/// unauthenticated peer make us buffer that much per message before the
/// link layer could refuse it.
fn ws_config() -> WebSocketConfig {
    WebSocketConfig {
        max_message_size: Some(crate::link::MAX_LINK_FRAME),
        max_frame_size: Some(crate::link::MAX_LINK_FRAME),
        ..WebSocketConfig::default()
    }
}

/// WebSocket transport — uses binary WebSocket frames for message delivery.
/// WebSocket handles framing natively, so no length-prefix is needed.
pub struct WsTransport {
    tx: mpsc::Sender<Vec<u8>>,
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    reader: tokio::task::JoinHandle<()>,
    writer: tokio::task::JoinHandle<()>,
    remote: Option<std::net::IpAddr>,
}

impl WsTransport {
    /// Wrap a WebSocket stream into a Transport.
    pub fn wrap<S>(ws: WebSocketStream<S>) -> Self
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (mut sink, mut stream) = ws.split();
        let (write_tx, mut write_rx) = mpsc::channel::<Vec<u8>>(64);
        let (read_tx, read_rx) = mpsc::channel::<Vec<u8>>(READ_AHEAD);

        let writer = tokio::spawn(async move {
            while let Some(data) = write_rx.recv().await {
                if sink.send(Message::Binary(data)).await.is_err() {
                    break;
                }
            }
        });

        let reader = tokio::spawn(async move {
            while let Some(Ok(msg)) = stream.next().await {
                match msg {
                    Message::Binary(data) => {
                        if read_tx.send(data).await.is_err() {
                            break;
                        }
                    }
                    Message::Close(_) => break,
                    _ => {} // ping/pong handled internally by tungstenite
                }
            }
        });

        Self {
            tx: write_tx,
            rx: Mutex::new(read_rx),
            reader,
            writer,
            remote: None,
        }
    }
}

impl Drop for WsTransport {
    fn drop(&mut self) {
        self.reader.abort();
        self.writer.abort();
    }
}

#[async_trait]
impl Transport for WsTransport {
    fn remote_ip(&self) -> Option<std::net::IpAddr> {
        self.remote
    }

    async fn send(&self, data: &[u8]) -> Result<()> {
        self.tx
            .send(data.to_vec())
            .await
            .map_err(|_| Error::Wire("WebSocket closed".into()))
    }

    async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        let mut rx = self.rx.lock().await;
        let data = rx
            .recv()
            .await
            .ok_or_else(|| Error::Wire("WebSocket closed".into()))?;
        if data.len() > buf.len() {
            return Err(Error::Wire(format!(
                "WS message {} bytes exceeds buffer {}",
                data.len(),
                buf.len()
            )));
        }
        buf[..data.len()].copy_from_slice(&data);
        Ok(data.len())
    }

    fn mtu(&self) -> usize {
        65535
    }

    fn is_reliable(&self) -> bool {
        true
    }

    fn name(&self) -> &'static str {
        "ws"
    }
}

/// WebSocket listener that accepts upgrades on a configurable HTTP path.
/// Designed to sit behind a reverse proxy — server speaks plain ws://,
/// TLS termination is handled by nginx/caddy/etc.
pub struct WsDiscovery {
    path: String,
    local_addr: SocketAddr,
    accept_rx: Mutex<mpsc::Receiver<Box<dyn Transport>>>,
}

impl WsDiscovery {
    /// Bind a WebSocket listener. Only requests matching `path` are upgraded.
    pub async fn bind(addr: &str, path: String) -> Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        log::info!("WebSocket listening on {} (path: {})", local_addr, path);

        let (tx, rx) = mpsc::channel(64);
        let accept_path = path.clone();

        tokio::spawn(async move {
            let upgrades = Arc::new(Semaphore::new(MAX_PENDING_UPGRADES));
            let sources = crate::node::SourceSlots::default();
            loop {
                let accepted = tokio::select! {
                    _ = tx.closed() => break,
                    accepted = listener.accept() => accepted,
                };
                match accepted {
                    Ok((stream, peer_addr)) => {
                        let Ok(upgrade) = upgrades.clone().try_acquire_owned() else {
                            continue;
                        };
                        let Some(source) = sources.try_acquire(peer_addr.ip()) else {
                            continue;
                        };
                        let _ = super::tcp::apply_keepalive(&stream);
                        let tx = tx.clone();
                        let path = accept_path.clone();
                        tokio::spawn(async move {
                            let _upgrade = upgrade;
                            let _source = source;
                            let result = tokio::time::timeout(UPGRADE_TIMEOUT, async {
                                let ws = ws_accept(stream, &path).await?;
                                if let Ok(slot) = tx.reserve().await {
                                    let mut ws = WsTransport::wrap(ws);
                                    ws.remote = Some(peer_addr.ip());
                                    let transport: Box<dyn Transport> = Box::new(ws);
                                    slot.send(transport);
                                }
                                Ok::<(), Error>(())
                            })
                            .await;
                            match result {
                                Ok(Ok(())) => {}
                                Ok(Err(e)) => log::debug!("WebSocket upgrade failed from {}: {}", peer_addr, e),
                                Err(_) => log::debug!("WebSocket upgrade timed out from {}", peer_addr),
                            }
                        });
                    }
                    Err(e) => {
                        log::error!("WS accept error on {}: {}", local_addr, e);
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    }
                }
            }
        });

        Ok(Self {
            path,
            local_addr,
            accept_rx: Mutex::new(rx),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn path(&self) -> &str {
        &self.path
    }
}

/// Perform WebSocket upgrade with path validation.
async fn ws_accept(stream: TcpStream, expected_path: &str) -> Result<WebSocketStream<TcpStream>> {
    let expected = expected_path.to_string();
    tokio_tungstenite::accept_hdr_async_with_config(
        stream,
        |req: &tokio_tungstenite::tungstenite::http::Request<()>, resp| {
            if req.uri().path() != expected {
                let mut err =
                    tokio_tungstenite::tungstenite::http::Response::new(Some("Not Found".into()));
                *err.status_mut() = tokio_tungstenite::tungstenite::http::StatusCode::NOT_FOUND;
                return Err(err);
            }
            Ok(resp)
        },
        Some(ws_config()),
    )
    .await
    .map_err(|e| Error::Wire(format!("WebSocket handshake: {}", e)))
}

/// Outbound-only WebSocket connector. Always available, no listener required.
pub struct WsConnector;

impl WsConnector {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Discovery for WsConnector {
    fn supports_address(&self, addr: &str) -> bool {
        addr.starts_with("ws://") || addr.starts_with("wss://")
    }

    async fn accept(&self) -> Result<Box<dyn Transport>> {
        // Never accepts — this is outbound-only.
        futures_util::future::pending().await
    }

    async fn connect(&self, addr: &str) -> Result<Box<dyn Transport>> {
        ws_connect(addr).await
    }
}

#[async_trait]
impl Discovery for WsDiscovery {
    fn supports_address(&self, addr: &str) -> bool {
        addr.starts_with("ws://") || addr.starts_with("wss://")
    }

    async fn accept(&self) -> Result<Box<dyn Transport>> {
        let mut rx = self.accept_rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| Error::Wire("WS listener closed".into()))
    }

    async fn connect(&self, addr: &str) -> Result<Box<dyn Transport>> {
        ws_connect(addr).await
    }
}

async fn ws_connect(addr: &str) -> Result<Box<dyn Transport>> {
    if !addr.starts_with("ws://") && !addr.starts_with("wss://") {
        return Err(Error::Wire("not a WebSocket URL".into()));
    }
    let (ws, _) = tokio_tungstenite::connect_async_with_config(addr, Some(ws_config()), false)
        .await
        .map_err(|e| match e {
            tokio_tungstenite::tungstenite::Error::Http(response) => Error::Protocol(format!(
                "invalid WebSocket communication from {}: expected HTTP 101 Switching Protocols, received HTTP {}; check the bootstrap URL path and reverse proxy configuration",
                addr, response.status()
            )),
            other => Error::Protocol(format!("WebSocket connect to {}: {}", addr, other)),
        })?;
    // Enable TCP keepalive on the underlying socket so suspend/resume is detected.
    match ws.get_ref() {
        tokio_tungstenite::MaybeTlsStream::Plain(s) => {
            let _ = super::tcp::apply_keepalive(s);
        }
        tokio_tungstenite::MaybeTlsStream::Rustls(s) => {
            let _ = super::tcp::apply_keepalive(s.get_ref().0);
        }
        _ => {}
    }
    log::debug!("WebSocket connected to {}", addr);
    Ok(Box::new(WsTransport::wrap(ws)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn stalled_upgrade_expires_without_blocking_valid_connections() {
        let discovery = WsDiscovery::bind("127.0.0.1:0", "/tarnet".into()).await.unwrap();
        let mut stalled = TcpStream::connect(discovery.local_addr()).await.unwrap();
        let url = format!("ws://{}/tarnet", discovery.local_addr());
        let (client, server) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(discovery.connect(&url), discovery.accept())
        })
        .await
        .expect("stalled upgrade blocked another connection");
        let client = client.unwrap();
        let server = server.unwrap();
        client.send(b"hello").await.unwrap();
        let mut received = [0; 5];
        assert_eq!(server.recv(&mut received).await.unwrap(), 5);
        assert_eq!(&received, b"hello");

        let mut byte = [0];
        let bytes_read = tokio::time::timeout(
            UPGRADE_TIMEOUT + Duration::from_secs(2),
            stalled.read(&mut byte),
        )
        .await
        .expect("stalled upgrade stayed open")
        .unwrap();
        assert_eq!(bytes_read, 0);
    }

    /// A peer using tungstenite's defaults can send 64 MB messages. We accept
    /// a full link frame and close the connection on anything larger, before
    /// buffering it.
    #[tokio::test]
    async fn messages_larger_than_a_link_frame_close_the_connection() {
        let discovery = WsDiscovery::bind("127.0.0.1:0", "/tarnet".into()).await.unwrap();
        let url = format!("ws://{}/tarnet", discovery.local_addr());
        let (client, server) = tokio::join!(tokio_tungstenite::connect_async(url), discovery.accept());
        let (mut client, _) = client.unwrap();
        let server = server.unwrap();
        // Room for the oversized message, so only the transport's cap can
        // refuse it, not the caller's buffer.
        let mut buf = vec![0u8; 2 * crate::link::MAX_LINK_FRAME];

        client.send(Message::Binary(vec![7; crate::link::MAX_LINK_FRAME])).await.unwrap();
        let n = server.recv(&mut buf).await.unwrap();
        assert_eq!(n, crate::link::MAX_LINK_FRAME);

        client.send(Message::Binary(vec![7; crate::link::MAX_LINK_FRAME + 1])).await.unwrap();
        let r = tokio::time::timeout(Duration::from_secs(2), server.recv(&mut buf))
            .await
            .expect("oversized message neither delivered nor refused");
        assert!(r.is_err(), "oversized message was delivered");
    }
}
