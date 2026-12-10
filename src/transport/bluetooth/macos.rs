use std::{path::PathBuf, process::Stdio};

use tokio::{
    io::AsyncReadExt,
    net::UnixListener,
    process::{Child, ChildStdin, Command},
    sync::Mutex,
};

use super::{bluetooth_error, BluetoothTransport, CONNECT_TIMEOUT};
use crate::{
    transport::{Discovery, Transport},
    types::Result,
};

pub const CHILD_MODE: &str = "--internal-core-bluetooth";

pub struct BluetoothDiscovery {
    helper: PathBuf,
    listener: UnixListener,
    listener_process: Mutex<Child>,
    _lifetime: ChildStdin,
    _directory: tempfile::TempDir,
}

async fn ready(reader: &mut (impl AsyncReadExt + Unpin)) -> Result<()> {
    let ready = tokio::time::timeout(CONNECT_TIMEOUT, reader.read_u8())
        .await
        .map_err(bluetooth_error)?
        .map_err(|error| bluetooth_error(format!("Core Bluetooth helper failed: {error}")))?;
    if ready != 1 {
        return Err(bluetooth_error("invalid Core Bluetooth helper response"));
    }
    Ok(())
}

impl BluetoothDiscovery {
    pub async fn open() -> Result<Self> {
        let helper = std::env::current_exe()?;
        let directory = tempfile::Builder::new()
            .prefix("tarnet-bt-")
            .tempdir_in("/tmp")?;
        let socket = directory.path().join("link");
        let listener = UnixListener::bind(&socket)?;
        let mut child = Command::new(&helper)
            .arg(CHILD_MODE)
            .arg("listen")
            .arg(&socket)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|error| bluetooth_error(format!("starting {}: {error}", helper.display())))?;
        ready(&mut child.stdout.take().expect("piped Bluetooth stdout")).await?;
        let lifetime = child.stdin.take().expect("piped Bluetooth stdin");

        Ok(Self {
            helper,
            listener,
            listener_process: Mutex::new(child),
            _lifetime: lifetime,
            _directory: directory,
        })
    }
}

#[async_trait::async_trait]
impl Discovery for BluetoothDiscovery {
    fn supports_address(&self, address: &str) -> bool {
        address.starts_with("bt://")
    }

    async fn accept(&self) -> Result<Box<dyn Transport>> {
        let mut process = self.listener_process.lock().await;
        let (stream, _) = tokio::select! {
            result = self.listener.accept() => result?,
            result = process.wait() => {
                return Err(bluetooth_error(format!("Core Bluetooth listener exited ({})", result?)));
            }
        };
        let (mut reader, writer) = stream.into_split();
        ready(&mut reader).await?;
        Ok(Box::new(BluetoothTransport::new(reader, writer, ())))
    }

    async fn connect(&self, address: &str) -> Result<Box<dyn Transport>> {
        let peer = address
            .strip_prefix("bt://")
            .ok_or_else(|| bluetooth_error("expected bt://auto or bt://PERIPHERAL-UUID"))?;
        let mut child = Command::new(&self.helper)
            .arg(CHILD_MODE)
            .arg("connect")
            .arg(peer)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let mut reader = child.stdout.take().expect("piped Bluetooth stdout");
        let writer = child.stdin.take().expect("piped Bluetooth stdin");
        ready(&mut reader).await?;

        Ok(Box::new(BluetoothTransport::new(reader, writer, child)))
    }
}
