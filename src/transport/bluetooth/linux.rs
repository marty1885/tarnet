use std::os::fd::{AsRawFd, BorrowedFd};

use bluer::{
    adv::{Advertisement, AdvertisementHandle},
    l2cap::{Socket, SocketAddr, Stream, StreamListener},
    AddressType,
};

use super::{bluetooth_error, BluetoothTransport, CONNECT_TIMEOUT};
use crate::{
    transport::{Discovery, Transport},
    types::Result,
};

const SERVICE_UUID: &str = "ad089f45-536c-4eb5-8915-60460e9a96d0";
const PSM: u16 = 0x0081;
// Leave room for several LE segments while keeping Pi/Core Bluetooth links stable.
const DEFAULT_RECEIVE_MTU: u16 = 128;
const MIN_RECEIVE_MTU: u16 = 23;

fn configured_receive_mtu() -> Result<u16> {
    const VARIABLE: &str = "TARNET_BLE_RECEIVE_MTU";
    match std::env::var(VARIABLE) {
        Ok(value) => value
            .parse::<u16>()
            .ok()
            .filter(|mtu| *mtu >= MIN_RECEIVE_MTU)
            .ok_or_else(|| {
                bluetooth_error(format!("{VARIABLE} must be between 23 and 65535 bytes"))
            }),
        Err(std::env::VarError::NotPresent) => Ok(DEFAULT_RECEIVE_MTU),
        Err(error) => Err(bluetooth_error(format!("{VARIABLE}: {error}"))),
    }
}

pub struct BluetoothDiscovery {
    listener: StreamListener,
    _advertisement: AdvertisementHandle,
    receive_mtu: u16,
}

impl BluetoothDiscovery {
    pub async fn open() -> Result<Self> {
        let receive_mtu = configured_receive_mtu()?;
        let session = bluer::Session::new().await.map_err(bluetooth_error)?;
        let adapter = session.default_adapter().await.map_err(bluetooth_error)?;
        if !adapter.is_powered().await.map_err(bluetooth_error)? {
            return Err(bluetooth_error("the BlueZ adapter is powered off"));
        }

        let address = adapter.address().await.map_err(bluetooth_error)?;
        let address_type = adapter.address_type().await.map_err(bluetooth_error)?;
        let socket = Socket::<Stream>::new_stream()?;
        socket.bind(SocketAddr::new(address, address_type, PSM))?;
        socket.set_recv_mtu(receive_mtu)?;
        let listener = socket.listen(16)?;
        let advertisement = adapter
            .advertise(Advertisement {
                service_uuids: [SERVICE_UUID.parse().expect("valid Tarnet service UUID")].into(),
                discoverable: Some(true),
                ..Default::default()
            })
            .await
            .map_err(bluetooth_error)?;

        let suffix = if address_type == AddressType::LeRandom {
            "/random"
        } else {
            ""
        };
        log::info!("Bluetooth listening on bt://{address}{suffix} (PSM {PSM:#06x})");

        Ok(Self {
            listener,
            _advertisement: advertisement,
            receive_mtu,
        })
    }
}

fn transport(stream: Stream) -> Result<Box<dyn Transport>> {
    // The stream owns this fd for the duration of the borrow. Keep only a
    // small kernel backlog so socket writes reflect radio backpressure.
    let fd = unsafe { BorrowedFd::borrow_raw(stream.as_raw_fd()) };
    socket2::SockRef::from(&fd).set_send_buffer_size(4 * 1024)?;
    let (reader, writer) = stream.into_split();
    Ok(Box::new(BluetoothTransport::new(reader, writer, ())))
}

async fn connect_stream(address: SocketAddr, receive_mtu: u16) -> std::io::Result<Stream> {
    let socket = Socket::<Stream>::new_stream()?;
    socket.bind(SocketAddr::any_le())?;
    socket.set_recv_mtu(receive_mtu)?;
    let stream = socket.connect(address).await?;
    // A writable Linux L2CAP socket can still be negotiating the channel.
    // The send MTU becomes readable once the channel can carry data.
    loop {
        match stream.as_ref().send_mtu() {
            Ok(_) => return Ok(stream),
            Err(error) if error.raw_os_error() == Some(libc::ENOTCONN) => {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            Err(error) => return Err(error),
        }
    }
}

#[async_trait::async_trait]
impl Discovery for BluetoothDiscovery {
    fn supports_address(&self, address: &str) -> bool {
        address.starts_with("bt://")
    }

    async fn accept(&self) -> Result<Box<dyn Transport>> {
        let (stream, _) = self.listener.accept().await?;
        transport(stream)
    }

    async fn connect(&self, address: &str) -> Result<Box<dyn Transport>> {
        let address = address
            .strip_prefix("bt://")
            .ok_or_else(|| bluetooth_error("expected bt://MAC or bt://MAC/random"))?;
        let mut parts = address.split('/');
        let address = parts.next().expect("split always yields an address");
        let mut port = parts.next();
        let address_type = if port == Some("random") {
            port = parts.next();
            AddressType::LeRandom
        } else {
            AddressType::LePublic
        };
        let psm = match port {
            Some(port) => port
                .strip_prefix("0x")
                .and_then(|hex| u16::from_str_radix(hex, 16).ok())
                .filter(|psm| (0x80..=0xff).contains(psm))
                .ok_or_else(|| bluetooth_error("expected a dynamic LE PSM in hexadecimal"))?,
            None => PSM,
        };
        if parts.next().is_some() {
            return Err(bluetooth_error("expected bt://MAC[/random][/0xPSM]"));
        }
        let address = address.parse().map_err(bluetooth_error)?;
        let stream = tokio::time::timeout(
            CONNECT_TIMEOUT,
            connect_stream(
                SocketAddr::new(address, address_type, psm),
                self.receive_mtu,
            ),
        )
        .await
        .map_err(bluetooth_error)??;
        transport(stream)
    }
}
