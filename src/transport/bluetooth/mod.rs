//! Tarnet frames over Bluetooth LE credit-based L2CAP channels.

use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::Mutex,
};

use super::Transport;
use crate::types::{Error, Result};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;

#[cfg(target_os = "linux")]
pub use linux::BluetoothDiscovery;
#[cfg(target_os = "macos")]
pub use macos::{BluetoothDiscovery, CHILD_MODE};

/// Link frame size on Bluetooth (what `mtu()` reports).
const MTU: usize = 65535;
/// Largest message accepted or sent: any wire message, so a handshake of a
/// later release (bigger keys and signatures) still crosses Bluetooth. The
/// caller's buffer bounds what is actually read.
const MAX_MESSAGE: usize = crate::wire::HEADER_SIZE + crate::wire::MAX_PAYLOAD;
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(40);

struct BluetoothTransport<R, W, C> {
    reader: Mutex<R>,
    writer: Mutex<W>,
    // Keeps platform resources alive for the duration of the link.
    _connection: C,
}

impl<R, W, C> BluetoothTransport<R, W, C> {
    fn new(reader: R, writer: W, connection: C) -> Self {
        Self {
            reader: Mutex::new(reader),
            writer: Mutex::new(writer),
            _connection: connection,
        }
    }
}

#[async_trait::async_trait]
impl<R, W, C> Transport for BluetoothTransport<R, W, C>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
    C: Send + Sync,
{
    async fn send(&self, data: &[u8]) -> Result<()> {
        let mut writer = self.writer.lock().await;
        // Small writes: the controller's credit-based backpressure works per write.
        super::write_frame(&mut *writer, data, MAX_MESSAGE, 64).await
    }

    async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        let mut reader = self.reader.lock().await;
        super::read_frame(&mut *reader, buf, MAX_MESSAGE).await
    }

    fn mtu(&self) -> usize {
        MTU
    }

    fn is_reliable(&self) -> bool {
        true
    }

    fn name(&self) -> &'static str {
        "bluetooth"
    }

    fn bandwidth_hint(&self) -> Option<u64> {
        // Keep handshake retransmissions behind the airtime of the original
        // message on controllers with short packets and long LE intervals.
        Some(512)
    }
}

fn bluetooth_error(error: impl std::fmt::Display) -> Error {
    Error::Protocol(format!("Bluetooth: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn frames_survive_short_reads_and_writes() {
        let (left, right) = tokio::io::duplex(17);
        let (left_rx, left_tx) = tokio::io::split(left);
        let (right_rx, right_tx) = tokio::io::split(right);
        let left = BluetoothTransport::new(left_rx, left_tx, ());
        let right = BluetoothTransport::new(right_rx, right_tx, ());

        let message = vec![0x63; MTU];
        let (sent, ()) = tokio::join!(
            async {
                left.send(&message).await?;
                left.send(b"next frame").await
            },
            async {
                let mut buffer = vec![0; MTU];
                let len = right.recv(&mut buffer).await.unwrap();
                assert_eq!(&buffer[..len], message);
                let len = right.recv(&mut buffer).await.unwrap();
                assert_eq!(&buffer[..len], b"next frame");
            }
        );
        sent.unwrap();
    }

    #[tokio::test]
    async fn rejects_oversize_frames_before_reading_the_body() {
        let (left, mut right) = tokio::io::duplex(17);
        let (left_rx, left_tx) = tokio::io::split(left);
        let transport = BluetoothTransport::new(left_rx, left_tx, ());

        assert!(transport.send(&vec![0; MAX_MESSAGE + 1]).await.is_err());
        right.write_u32(MAX_MESSAGE as u32 + 1).await.unwrap();
        assert!(transport.recv(&mut [0; 32]).await.is_err());
    }
}
