//! IPC wire protocol between tarnetd and clients.
//!
//! Frame format: length(u32 BE) + payload
//! Payload format: frame_type(u8) + body
//!
//! Frame types:
//!   0x01 = Request  (client → daemon)
//!   0x02 = Response (daemon → client)
//!   0x03 = Event    (daemon → client, async push)
//!
//! Request body:  request_id(u32 BE) + method(u16 BE) + method_args
//! Response body: request_id(u32 BE) + status(u8) + response_data
//! Event body:    event_type(u16 BE) + event_data

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::error::{ApiError, ApiResult};
use crate::service::{Listener, ListenerOptions, PortMode};
use crate::types::{PeerId, PrivacyLevel, ServiceId};

// ── Frame types ──

const FRAME_REQUEST: u8 = 0x01;
const FRAME_RESPONSE: u8 = 0x02;
const FRAME_EVENT: u8 = 0x03;

// ── Method IDs (request/response) ──

// Basic messaging
pub const METHOD_GET_PEER_ID: u16 = 0x0001;
pub const METHOD_SEND_DATA: u16 = 0x0002;
pub const METHOD_CREATE_TUNNEL: u16 = 0x0003;
pub const METHOD_SEND_TUNNEL_DATA: u16 = 0x0004;

// DHT
pub const METHOD_DHT_PUT_CONTENT: u16 = 0x0005;
pub const METHOD_DHT_GET_CONTENT: u16 = 0x0006;
pub const METHOD_DHT_PUT_SIGNED: u16 = 0x0007;
pub const METHOD_DHT_GET_SIGNED: u16 = 0x0008;
pub const METHOD_LOOKUP_HELLO: u16 = 0x0009;
pub const METHOD_DHT_WATCH: u16 = 0x000A;
pub const METHOD_DHT_UNWATCH: u16 = 0x000B;

// Node info
pub const METHOD_CONNECTED_PEERS: u16 = 0x000C;
pub const METHOD_ROUTING_ENTRIES: u16 = 0x000D;
pub const METHOD_NODE_STATUS: u16 = 0x000E;

// TNS
pub const METHOD_TNS_PUBLISH: u16 = 0x000F;
pub const METHOD_TNS_RESOLVE: u16 = 0x0010;
pub const METHOD_TNS_SET_LABEL: u16 = 0x0011;
pub const METHOD_TNS_GET_LABEL: u16 = 0x0012;
pub const METHOD_TNS_REMOVE_LABEL: u16 = 0x0013;
pub const METHOD_TNS_LIST_LABELS: u16 = 0x0014;
pub const METHOD_TNS_RESOLVE_NAME: u16 = 0x0015;

/// Raw single-label TNS lookup without recursion.
pub const METHOD_TNS_LOOKUP_LABEL: u16 = 0x002E;

// Circuit connections
pub const METHOD_DEFAULT_SERVICE_ID: u16 = 0x0016;
pub const METHOD_CONNECT: u16 = 0x0017;
pub const METHOD_LISTEN: u16 = 0x0018;
pub const METHOD_ACCEPT: u16 = 0x0019;
// 0x001A is reserved (formerly PUBLISH_HIDDEN_SERVICE); do not reuse it.
pub const METHOD_LISTEN_HIDDEN: u16 = 0x001B;
pub const METHOD_CONNECT_TO: u16 = 0x001C;

// Identity
pub const METHOD_CREATE_IDENTITY: u16 = 0x001D;
pub const METHOD_LIST_IDENTITIES: u16 = 0x001E;
pub const METHOD_UPDATE_IDENTITY: u16 = 0x001F;
pub const METHOD_RESOLVE_IDENTITY: u16 = 0x0020;
pub const METHOD_DELETE_IDENTITY: u16 = 0x0021;

// Connection data
/// Send data on an established connection: conn_id(u32) || data
pub const METHOD_CONN_SEND: u16 = 0x0022;
/// Close a connection: conn_id(u32)
pub const METHOD_CONN_CLOSE: u16 = 0x0023;
/// Close a listener: listener_id(u32)
pub const METHOD_LISTENER_CLOSE: u16 = 0x0026;

// Daemon control
/// Reload daemon configuration (equivalent to SIGHUP).
pub const METHOD_RELOAD: u16 = 0x0024;
/// Get the daemon's SOCKS proxy bind addresses.
pub const METHOD_SOCKS_ADDR: u16 = 0x0025;

// ── Resource pools (virtual clusters) ──
pub const METHOD_POOL_JOIN: u16 = 0x0027;
pub const METHOD_POOL_LEAVE: u16 = 0x0028;
pub const METHOD_POOL_LIST: u16 = 0x0029;
pub const METHOD_POOL_REGISTER: u16 = 0x002A;
pub const METHOD_POOL_WITHDRAW: u16 = 0x002B;
pub const METHOD_POOL_RESOLVE: u16 = 0x002C;
pub const METHOD_POOL_CATALOG: u16 = 0x002D;

// ── Identity-bound crypto, scoping (IPC v6) ──
/// Connect as a named source identity (its SID is what the host sees).
pub const METHOD_CONNECT_AS: u16 = 0x0030;
/// Sign as an identity under the application domain.
pub const METHOD_IDENTITY_SIGN: u16 = 0x0031;
/// Check an application signature (no secret involved).
pub const METHOD_IDENTITY_VERIFY: u16 = 0x0032;
/// Decapsulate to an identity's static KEM key, context-bound.
pub const METHOD_IDENTITY_KEM_DECAP: u16 = 0x0033;
/// An identity's static KEM public key.
pub const METHOD_IDENTITY_KEM_PUBKEY: u16 = 0x0034;
/// Signed DHT put as a chosen identity.
pub const METHOD_DHT_PUT_SIGNED_AS: u16 = 0x0035;
/// Opt in to raw overlay events (`Data`, `Tunnel`) on this connection.
pub const METHOD_SUBSCRIBE_RAW: u16 = 0x0036;
/// Create a throwaway identity owned by this connection.
pub const METHOD_CREATE_EPHEMERAL: u16 = 0x0037;
/// Drop a throwaway identity this connection owns.
pub const METHOD_DROP_EPHEMERAL: u16 = 0x0038;
/// Resolve a target like `connect_to` and connect as a source identity.
pub const METHOD_CONNECT_TO_AS: u16 = 0x0039;
/// Create a rooted identity with chosen root and signing algorithms.
pub const METHOD_CREATE_IDENTITY_WITH_KEYS: u16 = 0x003A;
/// The certificate an application signature names, current or replaced.
pub const METHOD_IDENTITY_CERTIFICATE: u16 = 0x003B;
/// Give the daemon a certificate (possibly a replaced one) to check stored
/// application signatures against.
pub const METHOD_IMPORT_CERTIFICATE: u16 = 0x003C;
/// Set an identity's circuit hold time: (label, Option<u32> seconds) → u32.
pub const METHOD_SET_IDENTITY_HOLD: u16 = 0x003D;
/// The daemon's crypto policy: () → `suite::Offer` (hashes, ciphers and KEMs
/// it accepts, best first).
pub const METHOD_CRYPTO_POLICY: u16 = 0x003E;
/// What the daemon is: () → [`DaemonInfo`].
pub const METHOD_DAEMON_INFO: u16 = 0x003F;

// ── Response status codes ──

pub const STATUS_OK: u8 = 0x00;
pub const STATUS_NOT_FOUND: u8 = 0x01;
pub const STATUS_ERROR: u8 = 0x02;
/// The daemon doesn't know the method (it is older than the client): the
/// payload is a message. Clients map it to `ApiError::Unsupported`, so an
/// application can fall back instead of failing.
pub const STATUS_UNSUPPORTED: u8 = 0x03;

/// Who the daemon is, for applications that adapt to its version
/// ([`METHOD_DAEMON_INFO`]). Fields only ever get added.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct DaemonInfo {
    /// The node's release (`tarnet` crate version).
    pub version: String,
    /// Lowest wire version the node speaks.
    pub wire_min: u8,
    /// Highest wire version the node speaks.
    pub wire_max: u8,
    /// Lowest IPC version the daemon accepts.
    pub ipc_min: u16,
    /// Highest IPC version the daemon speaks.
    pub ipc_max: u16,
}

// ── Event types ──

pub const EVENT_DATA: u16 = 0x0001;
pub const EVENT_TUNNEL: u16 = 0x0002;
pub const EVENT_WATCH: u16 = 0x0003;
/// Connection data received: [`ConnDataEvent`].
pub const EVENT_CONN_DATA: u16 = 0x0004;
/// Connection closed by remote: [`ConnEvent`].
pub const EVENT_CONN_CLOSED: u16 = 0x0005;
/// Connection paused while its circuit is repaired: [`ConnEvent`].
pub const EVENT_CONN_SUSPENDED: u16 = 0x0006;
/// Connection's circuit repaired: [`ConnEvent`].
pub const EVENT_CONN_RESUMED: u16 = 0x0007;

// ── Parsed frames ──

#[derive(Debug)]
pub enum IpcFrame {
    Request {
        request_id: u32,
        method: u16,
        payload: Vec<u8>,
    },
    Response {
        request_id: u32,
        status: u8,
        payload: Vec<u8>,
    },
    Event {
        event_type: u16,
        payload: Vec<u8>,
    },
    /// A frame kind a later release added. Frames are length-prefixed, so
    /// the receiver skips it and the session carries on.
    Unknown {
        frame_type: u8,
        body: Vec<u8>,
    },
}

impl IpcFrame {
    pub fn encode(&self) -> Vec<u8> {
        let body = match self {
            IpcFrame::Request {
                request_id,
                method,
                payload,
            } => {
                let mut buf = Vec::with_capacity(1 + 4 + 2 + payload.len());
                buf.push(FRAME_REQUEST);
                buf.extend_from_slice(&request_id.to_be_bytes());
                buf.extend_from_slice(&method.to_be_bytes());
                buf.extend_from_slice(payload);
                buf
            }
            IpcFrame::Response {
                request_id,
                status,
                payload,
            } => {
                let mut buf = Vec::with_capacity(1 + 4 + 1 + payload.len());
                buf.push(FRAME_RESPONSE);
                buf.extend_from_slice(&request_id.to_be_bytes());
                buf.push(*status);
                buf.extend_from_slice(payload);
                buf
            }
            IpcFrame::Event {
                event_type,
                payload,
            } => {
                let mut buf = Vec::with_capacity(1 + 2 + payload.len());
                buf.push(FRAME_EVENT);
                buf.extend_from_slice(&event_type.to_be_bytes());
                buf.extend_from_slice(payload);
                buf
            }
            IpcFrame::Unknown { frame_type, body } => {
                let mut buf = Vec::with_capacity(1 + body.len());
                buf.push(*frame_type);
                buf.extend_from_slice(body);
                buf
            }
        };

        // Length-prefix the body
        let mut frame = Vec::with_capacity(4 + body.len());
        frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
        frame.extend_from_slice(&body);
        frame
    }

    pub fn decode(data: &[u8]) -> ApiResult<Self> {
        if data.is_empty() {
            return Err(ApiError::Protocol("empty frame".into()));
        }

        match data[0] {
            FRAME_REQUEST => {
                if data.len() < 7 {
                    return Err(ApiError::Protocol("request too short".into()));
                }
                let request_id = u32::from_be_bytes([data[1], data[2], data[3], data[4]]);
                let method = u16::from_be_bytes([data[5], data[6]]);
                let payload = data[7..].to_vec();
                Ok(IpcFrame::Request {
                    request_id,
                    method,
                    payload,
                })
            }
            FRAME_RESPONSE => {
                if data.len() < 6 {
                    return Err(ApiError::Protocol("response too short".into()));
                }
                let request_id = u32::from_be_bytes([data[1], data[2], data[3], data[4]]);
                let status = data[5];
                let payload = data[6..].to_vec();
                Ok(IpcFrame::Response {
                    request_id,
                    status,
                    payload,
                })
            }
            FRAME_EVENT => {
                if data.len() < 3 {
                    return Err(ApiError::Protocol("event too short".into()));
                }
                let event_type = u16::from_be_bytes([data[1], data[2]]);
                let payload = data[3..].to_vec();
                Ok(IpcFrame::Event {
                    event_type,
                    payload,
                })
            }
            other => Ok(IpcFrame::Unknown { frame_type: other, body: data[1..].to_vec() }),
        }
    }
}

// ── Framed I/O helpers ──

/// Read one length-prefixed frame from a stream.
pub async fn read_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> ApiResult<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > 16 * 1024 * 1024 {
        return Err(ApiError::Protocol(format!(
            "frame too large: {} bytes",
            len
        )));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(buf)
}

/// Write one length-prefixed frame to a stream.
pub async fn write_frame<W: AsyncWriteExt + Unpin>(writer: &mut W, data: &[u8]) -> ApiResult<()> {
    writer.write_all(&(data.len() as u32).to_be_bytes()).await?;
    writer.write_all(data).await?;
    writer.flush().await?;
    Ok(())
}

/// Send a complete IpcFrame (length-prefixed).
pub async fn send_frame<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    frame: &IpcFrame,
) -> ApiResult<()> {
    let encoded = frame.encode();
    // encode() already includes the length prefix, write it directly
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}

/// Read and decode one IpcFrame.
pub async fn recv_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> ApiResult<IpcFrame> {
    let data = read_frame(reader).await?;
    IpcFrame::decode(&data)
}

// ── Version handshake ──

/// IPC protocol version. Increment when making breaking changes.
pub const IPC_VERSION: u16 = 0;
/// Minimum IPC version we can talk to.
pub const IPC_MIN_VERSION: u16 = 0;
/// Magic for the BLAKE-512 identity network, before the IPC version handshake.
pub const IPC_MAGIC: &[u8; 4] = b"TNB5";

/// Our 8-byte hello: magic, our version, the minimum version we accept.
fn hello_bytes() -> [u8; 8] {
    let mut buf = [0u8; 8];
    buf[..4].copy_from_slice(IPC_MAGIC);
    buf[4..6].copy_from_slice(&IPC_VERSION.to_be_bytes());
    buf[6..8].copy_from_slice(&IPC_MIN_VERSION.to_be_bytes());
    buf
}

/// Check the peer's hello against our version range and return the version
/// to speak. `peer` names the other side ("server" or "client") in errors.
fn check_peer_hello(peer: &str, hello: &[u8; 8]) -> ApiResult<u16> {
    if &hello[..4] != IPC_MAGIC {
        return Err(ApiError::Protocol("invalid IPC magic".into()));
    }
    let peer_version = u16::from_be_bytes([hello[4], hello[5]]);
    let peer_min = u16::from_be_bytes([hello[6], hello[7]]);

    if IPC_VERSION < peer_min {
        return Err(ApiError::Protocol(format!(
            "{peer} requires IPC version >= {peer_min}, we are {IPC_VERSION}"
        )));
    }
    if !(IPC_MIN_VERSION..).contains(&peer_version) {
        return Err(ApiError::Protocol(format!(
            "{peer} IPC version {peer_version} too old, we require >= {IPC_MIN_VERSION}"
        )));
    }
    Ok(peer_version.min(IPC_VERSION))
}

/// Perform version handshake as the client side.
pub async fn handshake_client<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
) -> ApiResult<u16> {
    stream.write_all(&hello_bytes()).await?;
    stream.flush().await?;

    let mut server_buf = [0u8; 8];
    stream.read_exact(&mut server_buf).await?;
    check_peer_hello("server", &server_buf)
}

/// Perform version handshake as the server side.
pub async fn handshake_server<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
) -> ApiResult<u16> {
    let mut client_buf = [0u8; 8];
    stream.read_exact(&mut client_buf).await?;
    // Our hello goes out before the verdict, so a rejected client still
    // learns our version range.
    if &client_buf[..4] == IPC_MAGIC {
        stream.write_all(&hello_bytes()).await?;
        stream.flush().await?;
    }
    check_peer_hello("client", &client_buf)
}

// ── MessagePack payload helpers ──

/// Encode a value as MessagePack bytes for IPC payload. Structs are maps
/// keyed by field name, so a struct can gain fields without breaking the
/// other side: a reader ignores keys it doesn't know, and a field added later
/// must be `#[serde(default)]` so a reader of an older sender fills it in.
/// (Positional tuples, like some request bodies, can't grow: change one by
/// adding a method.)
pub fn encode_payload<T: serde::Serialize + ?Sized>(value: &T) -> Vec<u8> {
    rmp_serde::to_vec_named(value).expect("msgpack encode failed")
}

/// Decode a MessagePack IPC payload.
pub fn decode_payload<'a, T: serde::Deserialize<'a>>(data: &'a [u8]) -> ApiResult<T> {
    rmp_serde::from_slice(data).map_err(|e| ApiError::Protocol(format!("msgpack decode: {}", e)))
}

// ── IPC request/response types (shared between server and client) ──

/// Request to send data or tunnel data: dest + raw bytes.
#[derive(Serialize, Deserialize)]
pub struct SendDataReq {
    pub dest: PeerId,
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
}

/// Request to put signed content in the DHT.
#[derive(Serialize, Deserialize)]
pub struct DhtPutSignedReq {
    pub ttl_secs: u32,
    #[serde(with = "serde_bytes")]
    pub value: Vec<u8>,
}

/// Request to put signed content as a chosen identity.
#[derive(Serialize, Deserialize)]
pub struct DhtPutSignedAsReq {
    pub identity: ServiceId,
    pub ttl_secs: u32,
    #[serde(with = "serde_bytes")]
    pub value: Vec<u8>,
}

/// Connect as `source`.
#[derive(Serialize, Deserialize)]
pub struct ConnectAsReq {
    pub service_id: ServiceId,
    pub mode: PortMode,
    pub port: String,
    pub source: ServiceId,
}

/// `connect_to` as a source identity.
#[derive(Serialize, Deserialize)]
pub struct ConnectToAsReq {
    pub target: String,
    pub mode: PortMode,
    pub port: String,
    pub source: ServiceId,
}

/// Sign `msg` as `identity` under `context`.
#[derive(Serialize, Deserialize)]
pub struct IdentitySignReq {
    pub identity: ServiceId,
    #[serde(with = "serde_bytes")]
    pub context: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub msg: Vec<u8>,
}

/// Check an application signature by `identity`.
#[derive(Serialize, Deserialize)]
pub struct IdentityVerifyReq {
    pub identity: ServiceId,
    #[serde(with = "serde_bytes")]
    pub context: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub msg: Vec<u8>,
    pub signature: crate::service::AppSignature,
}

/// Ask for the certificate `cert_id` of `identity`.
#[derive(Serialize, Deserialize)]
pub struct IdentityCertificateReq {
    pub identity: ServiceId,
    pub cert_id: [u8; 32],
}

/// Decapsulate `ciphertext` to `identity`'s static KEM key.
#[derive(Serialize, Deserialize)]
pub struct IdentityKemDecapReq {
    pub identity: ServiceId,
    /// A KEM registry id (`crate::types::KemAlgo`), raw so an id this side
    /// doesn't know is an error from the daemon, not a decode failure.
    pub kem: u8,
    /// A hash registry id (`crate::suite::HashId`).
    pub hash: u16,
    #[serde(with = "serde_bytes")]
    pub context: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
}

/// Request `identity`'s static public key under KEM `kem` (a raw registry id).
#[derive(Serialize, Deserialize)]
pub struct IdentityKemPubkeyReq {
    pub identity: ServiceId,
    pub kem: u8,
}

/// A signed content entry returned from DHT.
#[derive(Serialize, Deserialize)]
pub struct SignedContentEntry {
    pub signer: PeerId,
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
}

/// Response from CONNECT or ACCEPT.
#[derive(Serialize, Deserialize)]
pub struct ConnectResp {
    pub conn_id: u32,
    pub remote_service_id: ServiceId,
    pub mode: PortMode,
    pub port: String,
}

/// Request to listen on a service/port.
#[derive(Serialize, Deserialize)]
pub struct ListenReq {
    pub service_id: ServiceId,
    pub mode: PortMode,
    pub port: String,
    pub options: ListenerOptions,
}

/// Request to listen and publish a hidden service.
#[derive(Serialize, Deserialize)]
pub struct ListenHiddenReq {
    pub service_id: ServiceId,
    pub mode: PortMode,
    pub port: String,
    pub num_intro_points: u16,
    pub options: ListenerOptions,
}

/// Request to accept on a specific listener.
#[derive(Serialize, Deserialize)]
pub struct AcceptReq {
    pub listener_id: u32,
}

/// Response from LISTEN or LISTEN_HIDDEN.
#[derive(Serialize, Deserialize)]
pub struct ListenResp {
    pub listener: Listener,
}

/// One entry in a list_identities response.
#[derive(Serialize, Deserialize)]
pub struct IdentityEntry {
    pub label: String,
    pub service_id: ServiceId,
    pub privacy: PrivacyLevel,
    pub outbound_hops: u8,
    /// Raw registry ids, not enums: a client that predates an id a newer
    /// daemon reports skips that entry instead of failing the whole list.
    pub scheme: u8,
    pub signing_algo: u8,
    /// KEMs the identity can be reached under, best first. A client drops
    /// ids it doesn't know from the list.
    pub kem_algos: Vec<u8>,
}

/// Event about one connection (closed, suspended, resumed). A named map, so
/// later releases can add fields (a close reason, say).
#[derive(Serialize, Deserialize)]
pub struct ConnEvent {
    pub conn_id: u32,
}

/// Event: connection data received.
#[derive(Serialize, Deserialize)]
pub struct ConnDataEvent {
    pub conn_id: u32,
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
}

/// Request to send data on an established connection.
#[derive(Serialize, Deserialize)]
pub struct ConnSendReq {
    pub conn_id: u32,
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
}

// ── Utility functions ──

/// Default data directory for tarnet persistent files (identity, state DB).
///
/// Uses `$XDG_DATA_HOME/tarnet` (typically `~/.local/share/tarnet`).
pub fn default_data_dir() -> std::path::PathBuf {
    if let Ok(dir) = std::env::var("XDG_DATA_HOME") {
        std::path::PathBuf::from(dir).join("tarnet")
    } else if let Ok(home) = std::env::var("HOME") {
        std::path::PathBuf::from(home).join(".local/share/tarnet")
    } else {
        std::path::PathBuf::from("/var/lib/tarnet")
    }
}

/// Default config directory.
///
/// Uses `$XDG_CONFIG_HOME/tarnet` (typically `~/.config/tarnet`).
pub fn default_config_dir() -> std::path::PathBuf {
    if let Ok(dir) = std::env::var("XDG_CONFIG_HOME") {
        std::path::PathBuf::from(dir).join("tarnet")
    } else if let Ok(home) = std::env::var("HOME") {
        std::path::PathBuf::from(home).join(".config/tarnet")
    } else {
        std::path::PathBuf::from("/etc/tarnet")
    }
}

/// Default daemon socket path (inside the default data dir).
pub fn default_socket_path() -> std::path::PathBuf {
    socket_path_for(&default_data_dir())
}

/// Socket path for a given data directory.
pub fn socket_path_for(data_dir: &std::path::Path) -> std::path::PathBuf {
    data_dir.join("sock")
}

/// Services directory for a given config directory.
pub fn services_dir_for(config_dir: &std::path::Path) -> std::path::PathBuf {
    config_dir.join("services.d")
}

/// Config file path for a given config directory.
pub fn config_path_for(config_dir: &std::path::Path) -> std::path::PathBuf {
    config_dir.join("tarnetd.toml")
}

/// Defaults reference file path for a given config directory.
pub fn defaults_path_for(config_dir: &std::path::Path) -> std::path::PathBuf {
    config_dir.join("tarnetd.defaults.toml")
}

#[cfg(test)]
mod tests {
    #[test]
    fn reset_ipc_negotiates_v0_and_refuses_v7() {
        assert_eq!(super::hello_bytes(), *b"TNB5\0\0\0\0");
        assert_eq!(super::check_peer_hello("peer", &super::hello_bytes()).unwrap(), 0);
        assert!(super::check_peer_hello("peer", b"TNB5\0\x07\0\x07").is_err());
    }


    /// Structs travel as maps: an older reader ignores a field added later,
    /// and a newer reader fills a field an older sender lacks with its default.
    #[test]
    fn ipc_structs_can_gain_fields_both_ways() {
        #[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq, Default)]
        struct Old {
            a: u32,
            b: String,
        }
        #[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq, Default)]
        struct New {
            a: u32,
            b: String,
            #[serde(default)]
            c: Vec<u8>,
        }
        let new = New { a: 1, b: "x".into(), c: vec![9] };
        let old: Old = decode_payload(&encode_payload(&new)).unwrap();
        assert_eq!(old, Old { a: 1, b: "x".into() });
        let back: New = decode_payload(&encode_payload(&old)).unwrap();
        assert_eq!(back, New { a: 1, b: "x".into(), c: vec![] });
        let info: DaemonInfo = decode_payload(&encode_payload(&Old::default())).unwrap();
        assert_eq!(info, DaemonInfo::default());
    }

    use super::*;

    #[test]
    fn frame_request_roundtrip() {
        let frame = IpcFrame::Request {
            request_id: 42,
            method: METHOD_GET_PEER_ID,
            payload: vec![1, 2, 3],
        };
        let encoded = frame.encode();
        let body = &encoded[4..];
        let decoded = IpcFrame::decode(body).unwrap();
        match decoded {
            IpcFrame::Request {
                request_id,
                method,
                payload,
            } => {
                assert_eq!(request_id, 42);
                assert_eq!(method, METHOD_GET_PEER_ID);
                assert_eq!(payload, vec![1, 2, 3]);
            }
            _ => panic!("wrong frame type"),
        }
    }

    #[test]
    fn frame_response_roundtrip() {
        let frame = IpcFrame::Response {
            request_id: 99,
            status: STATUS_OK,
            payload: vec![4, 5, 6],
        };
        let encoded = frame.encode();
        let body = &encoded[4..];
        let decoded = IpcFrame::decode(body).unwrap();
        match decoded {
            IpcFrame::Response {
                request_id,
                status,
                payload,
            } => {
                assert_eq!(request_id, 99);
                assert_eq!(status, STATUS_OK);
                assert_eq!(payload, vec![4, 5, 6]);
            }
            _ => panic!("wrong frame type"),
        }
    }

    #[test]
    fn frame_event_roundtrip() {
        let frame = IpcFrame::Event {
            event_type: EVENT_DATA,
            payload: vec![7, 8, 9],
        };
        let encoded = frame.encode();
        let body = &encoded[4..];
        let decoded = IpcFrame::decode(body).unwrap();
        match decoded {
            IpcFrame::Event {
                event_type,
                payload,
            } => {
                assert_eq!(event_type, EVENT_DATA);
                assert_eq!(payload, vec![7, 8, 9]);
            }
            _ => panic!("wrong frame type"),
        }
    }

    #[test]
    fn msgpack_peer_id_roundtrip() {
        let pid = PeerId([0xAB; 64]);
        let encoded = encode_payload(&pid);
        let decoded: PeerId = decode_payload(&encoded).unwrap();
        assert_eq!(pid, decoded);
    }

    #[test]
    fn msgpack_service_id_roundtrip() {
        let sid = ServiceId::from_signing_pubkey(&[0x42; 32]);
        let encoded = encode_payload(&sid);
        let decoded: ServiceId = decode_payload(&encoded).unwrap();
        assert_eq!(sid, decoded);
    }

    #[test]
    fn msgpack_send_data_req_roundtrip() {
        let req = SendDataReq {
            dest: PeerId([0xCD; 64]),
            data: vec![1, 2, 3, 4, 5],
        };
        let encoded = encode_payload(&req);
        let decoded: SendDataReq = decode_payload(&encoded).unwrap();
        assert_eq!(req.dest, decoded.dest);
        assert_eq!(req.data, decoded.data);
    }
}
