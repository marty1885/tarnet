use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::error::{ApiError, ApiResult};
use crate::types::{ContentHandle, DhtId, PeerId, ServiceId};

/// A single entry returned from a signed DHT get.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhtEntry {
    pub signer: PeerId,
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
}

/// Simplified hello record for the API surface.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelloInfo {
    pub peer_id: PeerId,
    /// Human-readable capabilities (e.g. "relay, tunnel").
    pub capabilities: String,
    /// Transport names (e.g. "TCP/IPv4", "WebRTC").
    pub transports: Vec<String>,
    /// Introducer peer IDs.
    pub introducers: Vec<PeerId>,
    /// Global addresses as connect strings (e.g. "203.0.113.5:7946").
    pub global_addresses: Vec<String>,
}

/// DHT watch notification delivered to subscribers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchEvent {
    pub key: DhtId,
    pub signer: PeerId,
    #[serde(with = "serde_bytes")]
    pub value: Vec<u8>,
}

/// How a node participates in a pool locally. (See memory: resource pool design.)
/// Phase 1 supports `Closed` only; `Open` (Kpub + membership certs) lands in Phase 2.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PoolKind {
    /// Private pool keyed by a shared symmetric key distributed out-of-band.
    /// Membership = possessing the key; the registry is unguessable/unlistable.
    Closed { key: [u8; 32] },
}

/// Handle returned by `pool_register`, used to withdraw the claim later.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolClaim {
    pub pool: String,
    pub service: String,
    pub signer: ServiceId,
}

/// One live endpoint for a pool service (one per distinct owner/signer).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolEndpoint {
    pub owner: ServiceId,
    /// Listener port-name to connect to on the owner.
    pub port: String,
    pub weight: u16,
    #[serde(with = "serde_bytes")]
    pub meta: Vec<u8>,
    /// Routing hint carried from the claim's embedded Peer record, if present.
    pub peer_id: Option<PeerId>,
}

/// Options for advertising a pool endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolRegisterOptions {
    pub weight: u16,
    #[serde(with = "serde_bytes")]
    pub meta: Vec<u8>,
    pub ttl_secs: u32,
}

impl Default for PoolRegisterOptions {
    fn default() -> Self {
        Self {
            weight: 1,
            meta: Vec::new(),
            ttl_secs: 45,
        }
    }
}

/// A TNS resource record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TnsRecord {
    /// Terminal: this name IS this identity (A record).
    Identity(ServiceId),
    /// Non-terminal: subnames delegated to this zone (NS record).
    Zone(ServiceId),
    /// Restart resolution with this name (CNAME).
    Alias(String),
    /// Terminal, singular service endpoint. Stores the serving ServiceId to
    /// connect to. Unlike `Identity` (which asserts "this name IS this entity"
    /// and signs), a VHost names a *connectable endpoint*: the wire port is
    /// derived from the record's canonical label (its position in the home
    /// zone) so knowing the serving SID alone never yields the port. Like
    /// `Zone`, a VHost must be the sole non-supplemental record at its label.
    VHost(ServiceId),
    /// Raw content-addressed DHT reference.
    ContentRef(#[serde(with = "crate::types::serde_byte_array_64")] [u8; 64]),
    /// Arbitrary text (like TXT records).
    Text(String),
    /// Introduction point for hidden services.
    IntroductionPoint {
        relay_peer_id: PeerId,
        kem_algo: u8,
        kem_pubkey: Vec<u8>,
        /// The hashes and ciphers the service accepts, best first; the client
        /// picks its pair for INTRODUCE from these (`docs/spec/agility.md`).
        offer: crate::suite::Offer,
    },
    /// Signed peer record for public service discovery.
    /// Allows resolving ServiceId → PeerId without scanning.
    Peer {
        /// The signing algorithm id of the key bundle.
        signing_algo: u8,
        /// The full signing key bundle (its size depends on the algorithms).
        signing_pubkey: Vec<u8>,
        /// The PeerId hosting this service.
        peer_id: PeerId,
        /// Signature over `"tarnet peer record" || peer_id` using the service's signing key.
        signature: Vec<u8>,
    },
    /// A pool endpoint's offer for a named service ("virtual cluster" member).
    /// Published into a pool zone alongside Identity(owner) + Peer{owner→peer_id},
    /// stored supplementally so every member that owns the service coexists.
    /// Multiplicity of Service records at a label is the load-balancing signal.
    Service {
        /// Listener port-name to connect to on the owner (the service label, by convention).
        port: String,
        /// Weight for weighted round-robin; default 1.
        weight: u16,
        /// Opaque descriptor, e.g. b"llama-3.1-8b".
        #[serde(with = "serde_bytes")]
        meta: Vec<u8>,
    },
}

/// Context for the VHost wire-port derivation key.
const VHOST_LABEL_CTX: &str = "tarnet vhost label v2";
const VHOST_PORT_CTX: &str = "tarnet vhost port v2";

/// Derive the opaque wire port for a VHost endpoint from its canonical label
/// and the connector's supplied port.
///
/// Two-stage MAC chain, each stage consuming exactly one variable-length input,
/// so there is no concatenation boundary to alias: `("ab","c")` and `("a","bc")`
/// derive distinct ports. Stage 1 derives a per-label key; stage 2 keys a hash
/// of the supplied port. The result is a 64-char lowercase hex string used as
/// the circuit demux port — it is one-way (a connection arriving on it cannot be
/// reversed to label or port) and never surfaces to a human.
///
/// Both the connector (deriving where to dial) and the publisher (deciding which
/// derived port to listen on) call this with the same `(canonical_label,
/// supplied_port)` and arrive at the identical wire port. The apex is not
/// special: it uses canonical label `"@"`.
pub fn vhost_wire_port(canonical_label: &str, supplied_port: &str) -> String {
    // A name, so `H` (`docs/spec/agility.md`, "The two roles"):
    // `H("tarnet vhost port v2", H("tarnet vhost label v2", label) || port)`.
    let label = crate::bundle::h(VHOST_LABEL_CTX, &[canonical_label.as_bytes()]);
    let port = crate::bundle::h(VHOST_PORT_CTX, &[&label, supplied_port.as_bytes()]);
    port.iter().map(|b| format!("{b:02x}")).collect()
}

/// The result of a TNS name resolution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TnsResolution {
    /// Terminal records found.
    Records(Vec<TnsRecord>),
    /// A VHost endpoint: the serving identity to connect to, plus the canonical
    /// label (the record's authoritative position in its home zone) from which
    /// the wire port is derived. Surfaced separately from `Records` because the
    /// canonical label is read from resolution position, not from the record.
    VHost {
        serving: ServiceId,
        canonical_label: String,
    },
    /// Name not found.
    NotFound,
    /// Resolution failed with an error.
    Error(String),
}

/// Unified event stream from the daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum NodeEvent {
    /// Incoming overlay data message.
    Data {
        peer: PeerId,
        #[serde(with = "serde_bytes")]
        payload: Vec<u8>,
    },
    /// Incoming tunnel establishment notification.
    Tunnel { peer: PeerId },
    /// DHT watch notification.
    Watch(WatchEvent),
    /// Peer disconnected.
    PeerDisconnected(PeerId),
    /// The circuit under connection `id` ([`Connection::id`]) broke and is
    /// being repaired. The connection stays open; data waits.
    ConnectionSuspended(u32),
    /// Connection `id`'s circuit was repaired; waiting data goes on.
    ConnectionResumed(u32),
}

/// Delivery semantics for a bound Tarnet port.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PortMode {
    ReliableOrdered,
    ReliableUnordered,
    UnreliableUnordered,
}

/// Maximum payload of one connection message (4 MiB), including application envelopes.
/// Larger objects must be transferred as application-defined chunks.
pub const MAX_CONNECTION_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

fn validate_connection_message(data: &[u8]) -> ApiResult<()> {
    if data.len() > MAX_CONNECTION_MESSAGE_BYTES {
        return Err(ApiError::Protocol(format!(
            "connection message too large: {} bytes (maximum {})",
            data.len(), MAX_CONNECTION_MESSAGE_BYTES
        )));
    }
    Ok(())
}

/// A bidirectional connection established via `connect()` or `accept()`.
/// Data is exchanged as whole messages with mode-defined delivery guarantees.
pub struct Connection {
    pub remote_service_id: ServiceId,
    pub mode: PortMode,
    pub port: String,
    /// Unique identifier for this connection (circuit_id internally).
    pub id: u32,
    /// Send data to the remote end.
    tx: mpsc::Sender<Vec<u8>>,
    /// Receive data from the remote end.
    rx: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
}

/// Listener options for inbound service binds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ListenerOptions {
    /// Allow overlapping listeners when all matching listeners also opt in.
    pub reuse_port: bool,
}

/// A listener handle returned from `listen()` or `listen_hidden()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listener {
    /// Opaque listener handle.
    pub id: u32,
    pub service_id: ServiceId,
    pub mode: PortMode,
    pub port: String,
    pub options: ListenerOptions,
}

impl Connection {
    pub fn new(
        remote_service_id: ServiceId,
        mode: PortMode,
        port: String,
        id: u32,
        tx: mpsc::Sender<Vec<u8>>,
        rx: mpsc::Receiver<Vec<u8>>,
    ) -> Self {
        Self {
            remote_service_id,
            mode,
            port,
            id,
            tx,
            rx: tokio::sync::Mutex::new(rx),
        }
    }

    /// Accept one message into the local sending queue.
    /// Success does not acknowledge remote delivery or durable storage.
    /// Rejects payloads larger than [`MAX_CONNECTION_MESSAGE_BYTES`].
    pub async fn send(&self, data: &[u8]) -> ApiResult<()> {
        validate_connection_message(data)?;
        self.tx
            .send(data.to_vec())
            .await
            .map_err(|_| ApiError::NotConnected)
    }

    /// Receive data from the remote end.
    pub async fn recv(&self) -> ApiResult<Vec<u8>> {
        let mut rx = self.rx.lock().await;
        rx.recv().await.ok_or(ApiError::NotConnected)
    }

    /// Split the application endpoints. Dropping the sender half closes the
    /// sending direction after queued data; the receiver can still drain replies.
    /// The raw sender bypasses `send` validation: callers must respect
    /// [`MAX_CONNECTION_MESSAGE_BYTES`]. An oversized raw send closes the
    /// sending task rather than splitting or transmitting the message.
    /// This does not expose circuit, crypto, or transport state.
    pub fn into_split(self) -> (mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>) {
        (self.tx, self.rx.into_inner())
    }
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection")
            .field("remote_service_id", &self.remote_service_id)
            .field("mode", &self.mode)
            .field("port", &self.port)
            .field("id", &self.id)
            .finish()
    }
}

/// Shuttle bytes both ways between a TCP stream and a [`Connection`] until
/// either direction ends.
///
/// Tears down as soon as either direction ends rather than waiting for both.
/// When the TCP side EOFs (upload ends), dropping the download future drops the
/// Connection promptly, which triggers a StreamEnd back to the initiator so it
/// can reset its client. Waiting for both directions would hang until the
/// other side also closed.
pub async fn splice_tcp(mut stream: tokio::net::TcpStream, conn: Connection) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (mut read_half, mut write_half) = stream.split();

    let upload = async {
        let mut buf = vec![0u8; 8192];
        loop {
            match read_half.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if conn.send(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
    };

    let download = async {
        while let Ok(payload) = conn.recv().await {
            if write_half.write_all(&payload).await.is_err() {
                break;
            }
        }
    };

    tokio::select! {
        _ = upload => {}
        _ = download => {}
    }
}

/// The one API. Everyone uses this — daemon internals, IPC clients, tests.
///
/// A signature made by an identity under the application domain: the
/// identity's key bundle and its signature (see `identity_sign`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSignature {
    #[serde(with = "serde_bytes")]
    pub bundle: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

/// Options for a throwaway identity (see `create_ephemeral_identity`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralOptions {
    /// Hidden (the default) or Public.
    pub privacy: crate::types::PrivacyLevel,
    /// Circuit length. Hidden throwaways get at least 3.
    pub outbound_hops: u8,
    /// The identity scheme (see `IdentityScheme`).
    pub scheme: crate::types::IdentityScheme,
}

impl Default for EphemeralOptions {
    fn default() -> Self {
        Self {
            privacy: crate::types::PrivacyLevel::Hidden { intro_points: 3 },
            outbound_hops: 3,
            scheme: crate::types::IdentityScheme::DEFAULT,
        }
    }
}

/// Two implementations exist:
/// - `LocalServiceApi` (in tarnetd): wraps `Node` directly, zero-copy
/// - `IpcServiceApi` (in tarnet-client): serializes over Unix socket
///
/// Built-in services and external apps get the same trait.
/// No privileged access, no API divergence.
#[async_trait]
pub trait ServiceApi: Send + Sync {
    // ── Identity ──

    /// Our peer ID (the hash of the machine's key bundle).
    fn peer_id(&self) -> PeerId;

    /// Our default service ID.
    async fn default_service_id(&self) -> ServiceId;

    /// Resolve an identity label or base32 ServiceId string to a ServiceId.
    /// Returns the default ServiceId if the input is empty or "default".
    async fn resolve_identity(&self, label_or_sid: &str) -> ApiResult<ServiceId>;

    /// Resolve a named local identity for clients that do not own throwaway identities.
    async fn resolve_named_identity(&self, label_or_sid: &str) -> ApiResult<ServiceId> {
        self.resolve_identity(label_or_sid).await
    }

    // ── Circuit connections (onion-routed, tunnel-encrypted) ──

    /// Connect to a remote service. Builds an onion circuit, establishes a tunnel,
    /// and returns a connection handle.
    async fn connect(
        &self,
        service_id: ServiceId,
        mode: PortMode,
        port: &str,
    ) -> ApiResult<Connection>;

    /// Connect as a specific source identity. Uses that identity's outbound hop
    /// count for circuit building. If `source_identity` is None, behaves like `connect()`.
    /// Implementations that cannot honor an explicit identity must return an
    /// error; the default implementation refuses it rather than substituting one.
    async fn connect_as(
        &self,
        service_id: ServiceId,
        mode: PortMode,
        port: &str,
        source_identity: Option<ServiceId>,
    ) -> ApiResult<Connection> {
        if source_identity.is_some() {
            return Err(crate::error::ApiError::Unsupported("source identity selection not supported".into()));
        }
        self.connect(service_id, mode, port).await
    }

    /// Listen for incoming connections on the given ServiceId and port.
    /// Use `ServiceId::ALL` to accept on any managed ServiceId.
    async fn listen(
        &self,
        service_id: ServiceId,
        mode: PortMode,
        port: &str,
        options: ListenerOptions,
    ) -> ApiResult<Listener>;

    /// Accept the next incoming connection for a specific listener.
    /// Blocks until one arrives.
    async fn accept(&self, listener: &Listener) -> ApiResult<Connection>;

    /// Close a listener and release its bind.
    async fn close_listener(&self, listener: &Listener) -> ApiResult<()>;

    /// Combined listen + publish hidden service. Registers the listener and
    /// publishes IntroductionPoint records in a single call.
    async fn listen_hidden(
        &self,
        service_id: ServiceId,
        mode: PortMode,
        port: &str,
        num_intro_points: usize,
        options: ListenerOptions,
    ) -> ApiResult<Listener>;

    // ── DHT: content-addressed (anonymous, self-authenticating) ──

    /// Store content in the DHT. Returns its 64-byte content handle (the
    /// decryption key and the hash of the stored blob; see the DHT spec).
    async fn dht_put(&self, value: &[u8]) -> ApiResult<ContentHandle>;

    /// Retrieve content by its handle. Checks local store first, then queries
    /// the network if `timeout_secs > 0`. Returns None if not found.
    async fn dht_get(&self, handle: &ContentHandle, timeout_secs: u32) -> Option<Vec<u8>>;

    // ── DHT: signed content (publisher-authenticated) ──

    /// Store signed content. Returns its content handle.
    async fn dht_put_signed(&self, value: &[u8], ttl_secs: u32) -> ApiResult<ContentHandle>;

    /// Retrieve signed content by its handle. Returns entries with signer and plaintext.
    /// Checks local store first, queries network if `timeout_secs > 0`.
    async fn dht_get_signed(&self, handle: &ContentHandle, timeout_secs: u32) -> Vec<DhtEntry>;

    // ── DHT: hello records (peer discovery) ──

    /// Look up a peer's hello record. Checks local store first, queries
    /// the network if `timeout_secs > 0`.
    async fn lookup_hello(&self, peer_id: &PeerId, timeout_secs: u32) -> Option<HelloInfo>;

    // ── DHT: watches ──

    /// Watch a DHT key for changes. Notifications arrive on the event stream.
    async fn dht_watch(&self, key: &DhtId, expiration_secs: u32);

    /// Cancel a watch on a DHT key.
    async fn dht_unwatch(&self, key: &DhtId);

    // ── Status ──

    /// List directly connected peers.
    async fn connected_peers(&self) -> Vec<PeerId>;

    /// Dump routing table: (destination, next_hop, cost).
    async fn routing_entries(&self) -> Vec<(PeerId, PeerId, u32)>;

    /// Full node status snapshot (peers, links, DHT, circuits, traffic).
    async fn node_status(&self) -> crate::types::NodeStatus;

    // ── Event stream ──

    /// Subscribe to daemon events. Over IPC a client receives watch events
    /// for the keys it watches, and raw overlay events (`Data`, `Tunnel`)
    /// only once it subscribes; other clients' events never reach it.
    /// Each call creates a new independent subscription.
    async fn subscribe_events(&self) -> ApiResult<mpsc::Receiver<NodeEvent>>;

    // ── Identity-bound crypto (see docs/spec/identity.md, "Application API") ──

    /// Sign `msg` as `identity`. The daemon signs `"tarnet app sig v2" ||
    /// len(context) || context || msg`, never raw bytes, so an application
    /// can't obtain a signature on a daemon message.
    async fn identity_sign(&self, identity: ServiceId, context: &[u8], msg: &[u8]) -> ApiResult<AppSignature> {
        let _ = (identity, context, msg);
        Err(crate::error::ApiError::Unsupported("identity_sign not supported".into()))
    }

    /// Check a signature from [`identity_sign`](Self::identity_sign).
    async fn identity_verify(
        &self,
        identity: ServiceId,
        context: &[u8],
        msg: &[u8],
        signature: &AppSignature,
    ) -> ApiResult<bool> {
        let _ = (identity, context, msg, signature);
        Err(crate::error::ApiError::Unsupported("identity_verify not supported".into()))
    }

    /// The certificate `cert_id` of `identity`, current or replaced, if the
    /// daemon has it (fetching the current one when needed). An application
    /// that keeps signed history keeps these beside it, so the signatures
    /// stay checkable after the identity renews its certificate.
    async fn identity_certificate(&self, identity: ServiceId, cert_id: [u8; 32]) -> ApiResult<Option<Vec<u8>>> {
        let _ = (identity, cert_id);
        Err(crate::error::ApiError::Unsupported("identity_certificate not supported".into()))
    }

    /// Give the daemon a certificate to check application signatures
    /// against, typically a replaced one kept with stored history. It is
    /// checked against its roots, and refused if a newer certificate of the
    /// identity revoked it. Returns the identity it belongs to.
    async fn import_certificate(&self, certificate: &[u8]) -> ApiResult<ServiceId> {
        let _ = certificate;
        Err(crate::error::ApiError::Unsupported("import_certificate not supported".into()))
    }

    /// Decapsulate a hybrid KEM ciphertext to `identity`'s static key under
    /// KEM `kem` (every identity has one static key per KEM). The secret is
    /// returned only after a KDF bound to `kem` and `context`. `hash`
    /// combines the KEM's two secrets and runs that KDF; the encapsulating
    /// side must use the same one, and the daemon refuses a KEM or hash its
    /// policy refuses.
    async fn identity_kem_decap(
        &self,
        identity: ServiceId,
        kem: crate::types::KemAlgo,
        hash: crate::suite::HashId,
        context: &[u8],
        ciphertext: &[u8],
    ) -> ApiResult<[u8; 32]> {
        let _ = (identity, kem, hash, context, ciphertext);
        Err(crate::error::ApiError::Unsupported("identity_kem_decap not supported".into()))
    }

    /// `identity`'s static public key under KEM `kem`.
    async fn identity_kem_pubkey(&self, identity: ServiceId, kem: crate::types::KemAlgo) -> ApiResult<Vec<u8>> {
        let _ = (identity, kem);
        Err(crate::error::ApiError::Unsupported("identity_kem_pubkey not supported".into()))
    }

    /// [`dht_put_signed`](Self::dht_put_signed) signed by `identity`.
    async fn dht_put_signed_as(&self, identity: ServiceId, value: &[u8], ttl_secs: u32) -> ApiResult<ContentHandle> {
        let _ = (identity, value, ttl_secs);
        Err(crate::error::ApiError::Unsupported("dht_put_signed_as not supported".into()))
    }

    // ── Throwaway identities ──

    /// Create a throwaway identity: memory only, owned by the caller (over
    /// IPC, the client connection), gone when dropped, when the owner
    /// disconnects, or when the daemon restarts.
    async fn create_ephemeral_identity(&self, options: EphemeralOptions) -> ApiResult<ServiceId> {
        let _ = options;
        Err(crate::error::ApiError::Unsupported("throwaway identities not supported".into()))
    }

    /// Drop a throwaway identity: its connections and listeners close, its
    /// keys are erased.
    async fn drop_ephemeral_identity(&self, identity: ServiceId) -> ApiResult<()> {
        let _ = identity;
        Err(crate::error::ApiError::Unsupported("throwaway identities not supported".into()))
    }

    // ── TNS: Tarnet Name System ──

    /// Publish a TNS record set for a label in the given identity's zone.
    /// If `identity` is None, uses the default identity.
    /// The string may be an identity label or a base32-encoded ServiceId.
    /// The node keeps it published (it refreshes the zone) until it is
    /// withdrawn, the label is removed, or the publishing client's IPC
    /// connection closes. A name meant to outlive its publisher is a local
    /// label marked published ([`tns_set_label`](Self::tns_set_label)).
    async fn tns_publish(
        &self,
        identity: Option<&str>,
        label: &str,
        records: Vec<TnsRecord>,
    ) -> ApiResult<()>;

    /// Stop publishing a label published with [`tns_publish`](Self::tns_publish),
    /// unless a local label marks it published.
    async fn tns_withdraw(&self, identity: Option<&str>, label: &str) -> ApiResult<()> {
        let _ = (identity, label);
        Ok(())
    }

    /// Resolve a dot-separated name starting from a zone.
    async fn tns_resolve(&self, zone: ServiceId, name: &str) -> ApiResult<TnsResolution>;

    /// Resolve a name relative to the local node's petnames/zone.
    async fn tns_resolve_name(&self, name: &str) -> ApiResult<TnsResolution>;

    /// Fetch one label's raw records in a zone, without following aliases or delegations.
    async fn tns_lookup_label(&self, zone: ServiceId, label: &str) -> ApiResult<Vec<TnsRecord>> {
        let _ = (zone, label);
        Err(crate::error::ApiError::Unsupported("raw TNS lookup is unsupported".into()))
    }

    /// Set a local label with associated records and publish flag.
    /// If `identity` is None, uses the default identity.
    async fn tns_set_label(
        &self,
        identity: Option<&str>,
        label: &str,
        records: Vec<TnsRecord>,
        publish: bool,
    ) -> ApiResult<()>;

    /// Get a local label's records and publish flag.
    /// If `identity` is None, uses the default identity.
    async fn tns_get_label(
        &self,
        identity: Option<&str>,
        label: &str,
    ) -> ApiResult<Option<(Vec<TnsRecord>, bool)>>;

    /// Remove a local label.
    /// If `identity` is None, uses the default identity.
    async fn tns_remove_label(&self, identity: Option<&str>, label: &str) -> ApiResult<()>;

    /// List all local labels with their records and publish flags.
    /// If `identity` is None, uses the default identity.
    async fn tns_list_labels(
        &self,
        identity: Option<&str>,
    ) -> ApiResult<Vec<(String, Vec<TnsRecord>, bool)>>;

    // ── Identity management ──

    /// Create a new named identity with the given privacy level, outbound hop count, and key scheme.
    async fn create_identity(
        &self,
        label: &str,
        privacy: crate::types::PrivacyLevel,
        outbound_hops: u8,
        scheme: crate::types::IdentityScheme,
    ) -> ApiResult<ServiceId>;

    /// Create a rooted identity whose certificate is signed by `roots` and
    /// names one everyday key per `signing` algorithm (ids from
    /// [`crate::bundle::algo`]). Empty lists take the defaults. The daemon
    /// refuses algorithms its trust policy doesn't trust for the role.
    async fn create_identity_with_keys(
        &self,
        label: &str,
        privacy: crate::types::PrivacyLevel,
        outbound_hops: u8,
        roots: &[u32],
        signing: &[u32],
    ) -> ApiResult<ServiceId> {
        if roots.is_empty() && signing.is_empty() {
            return self
                .create_identity(label, privacy, outbound_hops, crate::types::IdentityScheme::Rooted)
                .await;
        }
        Err(crate::error::ApiError::Unsupported("choosing identity algorithms is not supported".into()))
    }

    /// List all identities: (label, service_id, privacy, outbound_hops,
    /// scheme, signing_algo, kems). `kems` are the KEMs the identity can be
    /// reached under (every one the daemon accepts), best first.
    async fn list_identities(
        &self,
    ) -> ApiResult<
        Vec<(
            String,
            ServiceId,
            crate::types::PrivacyLevel,
            u8,
            crate::types::IdentityScheme,
            crate::types::SigningAlgo,
            Vec<crate::types::KemAlgo>,
        )>,
    >;

    /// Delete a named identity. Cannot delete the default identity.
    async fn delete_identity(&self, label: &str) -> ApiResult<()>;

    /// Update an identity's privacy level and outbound hop count.
    /// Returns the previous (privacy, outbound_hops) so callers can detect downgrades.
    async fn update_identity(
        &self,
        label: &str,
        privacy: crate::types::PrivacyLevel,
        outbound_hops: u8,
    ) -> ApiResult<(crate::types::PrivacyLevel, u8)>;

    /// Set how long identity `label`'s circuits ask relays to hold them for
    /// repair after a break, in seconds (`None`: the default, 300; 0: no
    /// repair, connections close when a relay goes). Returns the hold now in
    /// force. Applies to circuits built afterwards.
    async fn set_identity_hold(&self, label: &str, secs: Option<u32>) -> ApiResult<u32> {
        let _ = (label, secs);
        Err(crate::error::ApiError::Unsupported("setting a hold time is unsupported".into()))
    }

    /// The daemon's release and the wire and IPC version ranges it speaks.
    async fn daemon_info(&self) -> ApiResult<crate::ipc::DaemonInfo> {
        Err(crate::error::ApiError::Unsupported("daemon info".into()))
    }

    /// The hashes, ciphers and KEMs the node accepts, best first (its
    /// `[crypto]` policy). An application building its own objects with
    /// `tarnet-crypto` writes with the first of each and refuses what isn't
    /// listed, so it follows the operator's refusals.
    async fn crypto_policy(&self) -> ApiResult<crate::suite::Offer> {
        Err(crate::error::ApiError::Unsupported("reading the crypto policy is unsupported".into()))
    }

    // ── Daemon info ──

    /// Get the daemon's SOCKS proxy bind addresses.
    /// Returns empty vec if SOCKS proxy is disabled.
    async fn socks_addr(&self) -> ApiResult<Vec<std::net::SocketAddr>>;

    // ── Unified connect (string-based target resolution) ──

    /// Connect to a target identified by string. The daemon resolves the target:
    /// - ServiceId (Crockford Base32)
    /// - PeerId (hex) — derives ServiceId via from_signing_pubkey
    /// - TNS name (petname or dotted name)
    /// Then builds a circuit to the resolved ServiceId.
    async fn connect_to(&self, target: &str, mode: PortMode, port: &str) -> ApiResult<Connection>;

    /// [`connect_to`](Self::connect_to) as `source` (its SID is what the
    /// host sees); `None` is the default identity.
    async fn connect_to_as(
        &self,
        target: &str,
        mode: PortMode,
        port: &str,
        source: Option<ServiceId>,
    ) -> ApiResult<Connection> {
        match source {
            None => self.connect_to(target, mode, port).await,
            Some(_) => Err(crate::error::ApiError::Unsupported("connecting as an identity not supported".into())),
        }
    }

    // ── Low-level overlay/tunnel (advanced use only) ──

    /// Send data to a peer through the overlay network (plaintext, routed).
    async fn send_data(&self, dest: &PeerId, payload: &[u8]) -> ApiResult<()>;

    /// Create an encrypted tunnel to a remote peer. Returns peer ID on success.
    async fn create_tunnel(&self, dest: PeerId) -> ApiResult<PeerId>;

    /// Send data through an established tunnel.
    async fn send_tunnel_data(&self, dest: &PeerId, data: &[u8]) -> ApiResult<()>;

    /// Connect to a service, optionally using an explicit PeerId routing hint
    /// (e.g. from a pool endpoint claim) to avoid a public peer-record lookup and
    /// to reach members whose identity is not publicly resolvable.
    /// The default implementation ignores the hint and behaves like `connect_as`;
    /// implementations backed by a local node should thread the hint into routing.
    async fn connect_via(
        &self,
        service_id: ServiceId,
        mode: PortMode,
        port: &str,
        peer_hint: Option<PeerId>,
    ) -> ApiResult<Connection> {
        let _ = peer_hint;
        self.connect_as(service_id, mode, port, None).await
    }

    /// Connect with a routing hint and an optional explicit source identity.
    async fn connect_via_as(
        &self,
        service_id: ServiceId,
        mode: PortMode,
        port: &str,
        peer_hint: Option<PeerId>,
        source: Option<ServiceId>,
    ) -> ApiResult<Connection> {
        match source {
            None => self.connect_via(service_id, mode, port, peer_hint).await,
            Some(_) => self.connect_as(service_id, mode, port, source).await,
        }
    }

    // ── Resource pools (virtual clusters) ──

    /// Import a pool under a local name (out-of-band key material). Returns the pool root.
    async fn pool_join(&self, name: &str, kind: PoolKind) -> ApiResult<ServiceId>;

    /// Forget a joined pool by local name.
    async fn pool_leave(&self, name: &str) -> ApiResult<()>;

    /// List joined pools: (local name, pool root).
    async fn pool_list(&self) -> ApiResult<Vec<(String, ServiceId)>>;

    /// Advertise an endpoint claim for `service` into the pool. The daemon keeps the
    /// lease refreshed until `pool_withdraw`. Returns a withdrawal handle.
    async fn pool_register(
        &self,
        pool: &str,
        service: &str,
        identity: Option<&str>,
        port: &str,
        opts: PoolRegisterOptions,
    ) -> ApiResult<PoolClaim>;

    /// Withdraw a previously registered claim (publishes a tombstone, stops refresh).
    async fn pool_withdraw(&self, claim: PoolClaim) -> ApiResult<()>;

    /// Resolve the live endpoint set for a pool service (one per member).
    async fn pool_resolve(
        &self,
        pool: &str,
        service: &str,
        timeout_secs: u32,
    ) -> ApiResult<Vec<PoolEndpoint>>;

    /// Browse the pool catalog: service names members advertise.
    async fn pool_catalog(&self, pool: &str, timeout_secs: u32) -> ApiResult<Vec<String>>;
}

#[cfg(test)]
mod connection_tests {
    use super::*;

    #[tokio::test]
    async fn oversized_messages_are_rejected_without_queueing_or_closing() {
        let (tx, mut queued) = mpsc::channel(2);
        let (_incoming, rx) = mpsc::channel(1);
        let conn = Connection::new(
            ServiceId([1; 64]),
            PortMode::ReliableOrdered,
            "test".into(),
            1,
            tx,
            rx,
        );
        let oversized = vec![0; MAX_CONNECTION_MESSAGE_BYTES + 1];
        assert!(conn.send(&oversized).await.is_err());
        assert!(matches!(
            queued.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        let maximum = vec![7; MAX_CONNECTION_MESSAGE_BYTES];
        conn.send(&maximum).await.unwrap();
        assert_eq!(queued.recv().await.unwrap(), maximum);
        conn.send(&[]).await.unwrap();
        assert!(queued.recv().await.unwrap().is_empty());
    }
}
