use std::net::SocketAddr;
use std::time::Duration;

use async_trait::async_trait;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex};

use super::{Discovery, Transport};
use crate::types::{Error, Result};

/// How long sent data may stay unacknowledged before the kernel resets the
/// connection (`TCP_USER_TIMEOUT`). Where the link layer only declares a
/// link dead after silence, this is what ends a connection that is
/// black-holed while we write to it; a slow path that still acknowledges
/// data is never cut, because every ack restarts the clock.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) const TCP_USER_TIMEOUT: Duration = Duration::from_secs(20);

/// Enable TCP keepalive probes so suspend/resume or silent network drops
/// surface as socket errors within ~30s instead of hanging indefinitely,
/// and bound how long sent data may stay unacknowledged.
pub(crate) fn apply_keepalive(stream: &TcpStream) -> std::io::Result<()> {
    let sock = socket2::SockRef::from(stream);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    sock.set_tcp_user_timeout(Some(TCP_USER_TIMEOUT))?;
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(15))
        .with_interval(Duration::from_secs(3));
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let ka = ka.with_retries(5);
    sock.set_tcp_keepalive(&ka)
}

/// Length-prefix framed TCP transport.
pub struct TcpTransport {
    reader: Mutex<tokio::net::tcp::OwnedReadHalf>,
    writer: Mutex<tokio::net::tcp::OwnedWriteHalf>,
    remote: Option<SocketAddr>,
}

impl TcpTransport {
    pub fn new(stream: TcpStream) -> Self {
        let remote = stream.peer_addr().ok();
        let (reader, writer) = stream.into_split();
        Self {
            reader: Mutex::new(reader),
            writer: Mutex::new(writer),
            remote,
        }
    }
}

#[async_trait]
impl Transport for TcpTransport {
    fn remote_ip(&self) -> Option<std::net::IpAddr> {
        self.remote.map(|addr| addr.ip())
    }

    fn tcp_peer_addr(&self) -> Option<SocketAddr> {
        self.remote
    }

    async fn send(&self, data: &[u8]) -> Result<()> {
        let mut writer = self.writer.lock().await;
        super::write_frame(&mut *writer, data, u32::MAX as usize, usize::MAX).await
    }

    async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        let mut reader = self.reader.lock().await;
        super::read_frame(&mut *reader, buf, u32::MAX as usize).await
    }

    fn mtu(&self) -> usize {
        65535 // TCP has no inherent MTU limit; this is the link frame size, not the wire message cap
    }

    fn is_reliable(&self) -> bool {
        true
    }

    fn name(&self) -> &'static str {
        "tcp"
    }
}

/// TCP listener that accepts connections on one or more addresses.
pub struct TcpDiscovery {
    local_addrs: Vec<SocketAddr>,
    accept_rx: Mutex<mpsc::Receiver<(TcpStream, SocketAddr)>>,
}

impl TcpDiscovery {
    /// Bind to one or more addresses. Spawns an accept task per listener.
    pub async fn bind(addrs: &[String]) -> Result<Self> {
        if addrs.is_empty() {
            return Err(Error::Wire("no listen addresses specified".into()));
        }

        let (tx, rx) = mpsc::channel(64);
        let mut local_addrs = Vec::new();

        for addr in addrs {
            let socket_addr = crate::types::parse_socket_addr(addr)?;
            let listener = TcpListener::bind(socket_addr).await?;
            let local = listener.local_addr()?;
            log::info!("TCP listening on {}", local);
            local_addrs.push(local);

            let tx = tx.clone();
            tokio::spawn(async move {
                loop {
                    match listener.accept().await {
                        Ok(conn) => {
                            if tx.send(conn).await.is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            log::error!("TCP accept error on {}: {}", local, e);
                            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        }
                    }
                }
            });
        }

        Ok(Self {
            local_addrs,
            accept_rx: Mutex::new(rx),
        })
    }

    pub fn local_addrs(&self) -> &[SocketAddr] {
        &self.local_addrs
    }
}

#[async_trait]
impl Discovery for TcpDiscovery {
    fn supports_address(&self, addr: &str) -> bool {
        !addr.contains("://")
    }

    async fn accept(&self) -> Result<Box<dyn Transport>> {
        let mut rx = self.accept_rx.lock().await;
        let (stream, addr) = rx
            .recv()
            .await
            .ok_or_else(|| Error::Wire("all listeners closed".into()))?;
        stream.set_nodelay(true)?;
        apply_keepalive(&stream)?;
        log::debug!("TCP accepted connection from {}", addr);
        Ok(Box::new(TcpTransport::new(stream)))
    }

    async fn connect(&self, addr: &str) -> Result<Box<dyn Transport>> {
        let socket_addr = crate::types::parse_socket_addr(addr)?;
        let stream = TcpStream::connect(socket_addr).await?;
        stream.set_nodelay(true)?;
        apply_keepalive(&stream)?;
        log::debug!("TCP connected to {}", addr);
        Ok(Box::new(TcpTransport::new(stream)))
    }
}
