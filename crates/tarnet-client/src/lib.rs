//! Thin IPC client for tarnetd.
//!
//! Implements `ServiceApi` by sending requests over a Unix socket to the daemon.
//! No crypto, no routing, no DHT logic — just serialization.
//!
//! Usage:
//! ```no_run
//! use tarnet_client::IpcServiceApi;
//! use tarnet_api::ServiceApi;
//!
//! # async fn example() {
//! let client = IpcServiceApi::connect_default().await.unwrap();
//! let peer_id = client.peer_id();
//! println!("Connected to daemon: {}", peer_id);
//! # }
//! ```

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use tokio::net::UnixStream;
use tokio::sync::{mpsc, oneshot, Mutex};

use tarnet_api::error::{ApiError, ApiResult};
use tarnet_api::ipc::*;
use tarnet_api::service::{
    Connection, DhtEntry, HelloInfo, Listener, ListenerOptions, NodeEvent, PoolClaim, PoolEndpoint,
    PoolKind, PoolRegisterOptions, PortMode, ServiceApi, TnsRecord, TnsResolution,
};
use tarnet_api::types::{
    ContentHandle, DhtId, IdentityScheme, KemAlgo, PeerId, PrivacyLevel, ServiceId, SigningAlgo,
};

/// How long an ordinary request waits for the daemon's reply.
const DEFAULT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// A connect can spend minutes resolving and authenticating on a slow link.
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

/// Per-connection data channel: conn_id -> sender.
type ConnDataMap = Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>;

/// IPC client that implements ServiceApi by talking to tarnetd over a Unix socket.
pub struct IpcServiceApi {
    writer: Arc<Mutex<tokio::net::unix::OwnedWriteHalf>>,
    next_id: Arc<AtomicU32>,
    pending: Arc<Mutex<HashMap<u32, oneshot::Sender<(u8, Vec<u8>)>>>>,
    /// Cached peer ID (fetched on connect, set exactly once).
    cached_peer_id: OnceLock<PeerId>,
    /// Unified event broadcast channel.
    event_tx: tokio::sync::broadcast::Sender<NodeEvent>,
    /// Fires when the daemon connection is lost.
    disconnect_tx: tokio::sync::broadcast::Sender<()>,
    /// Per-connection data channels for circuit connections.
    conn_data: ConnDataMap,
}

impl IpcServiceApi {
    /// Connect to tarnetd at the default socket path.
    pub async fn connect_default() -> ApiResult<Arc<Self>> {
        Self::connect(&default_socket_path()).await
    }

    /// Connect to tarnetd at a specific socket path.
    pub async fn connect(path: &Path) -> ApiResult<Arc<Self>> {
        let mut stream = UnixStream::connect(path).await?;

        // Version handshake before splitting the stream
        let _negotiated = tarnet_api::ipc::handshake_client(&mut stream).await?;

        let (reader, writer) = stream.into_split();

        let pending: Arc<Mutex<HashMap<u32, oneshot::Sender<(u8, Vec<u8>)>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (event_tx, _) = tokio::sync::broadcast::channel(256);
        let (disconnect_tx, _) = tokio::sync::broadcast::channel(1);
        let conn_data: ConnDataMap = Arc::new(Mutex::new(HashMap::new()));

        // Spawn reader task that dispatches responses and events
        let pending_clone = pending.clone();
        let event_tx_clone = event_tx.clone();
        let conn_data_clone = conn_data.clone();
        let disconnect_tx_clone = disconnect_tx.clone();
        tokio::spawn(async move {
            let mut reader = reader;
            loop {
                match recv_frame(&mut reader).await {
                    Ok(IpcFrame::Response {
                        request_id,
                        status,
                        payload,
                    }) => {
                        let mut pending = pending_clone.lock().await;
                        if let Some(tx) = pending.remove(&request_id) {
                            let _ = tx.send((status, payload));
                        }
                    }
                    Ok(IpcFrame::Event {
                        event_type,
                        payload,
                    }) => match event_type {
                        EVENT_DATA | EVENT_TUNNEL | EVENT_WATCH => {
                            if let Ok(event) = decode_payload::<NodeEvent>(&payload) {
                                let _ = event_tx_clone.send(event);
                            }
                        }
                        EVENT_CONN_DATA => {
                            if let Ok(evt) = decode_payload::<ConnDataEvent>(&payload) {
                                let map = conn_data_clone.lock().await;
                                if let Some(tx) = map.get(&evt.conn_id) {
                                    let _ = tx.send(evt.data).await;
                                }
                            }
                        }
                        EVENT_CONN_CLOSED => {
                            if let Ok(ConnEvent { conn_id, .. }) = decode_payload::<ConnEvent>(&payload) {
                                conn_data_clone.lock().await.remove(&conn_id);
                            }
                        }
                        EVENT_CONN_SUSPENDED | EVENT_CONN_RESUMED => {
                            if let Ok(ConnEvent { conn_id, .. }) = decode_payload::<ConnEvent>(&payload) {
                                let _ = event_tx_clone.send(if event_type == EVENT_CONN_SUSPENDED {
                                    NodeEvent::ConnectionSuspended(conn_id)
                                } else {
                                    NodeEvent::ConnectionResumed(conn_id)
                                });
                            }
                        }
                        _ => {
                            log::debug!("Unknown event type: 0x{:04x}", event_type);
                        }
                    },
                    Ok(_) => {}
                    Err(_) => {
                        // Daemon disconnected — fail all pending requests and connections
                        pending_clone.lock().await.clear();
                        conn_data_clone.lock().await.clear();
                        let _ = disconnect_tx_clone.send(());
                        break;
                    }
                }
            }
        });

        let client = Arc::new(Self {
            writer: Arc::new(Mutex::new(writer)),
            next_id: Arc::new(AtomicU32::new(1)),
            pending,
            cached_peer_id: OnceLock::new(),
            event_tx,
            disconnect_tx,
            conn_data,
        });

        // Fetch peer ID from daemon
        let (status, payload) = client.request(METHOD_GET_PEER_ID, &[]).await?;
        if status != STATUS_OK {
            return Err(ApiError::Protocol(
                "failed to get peer ID from daemon".into(),
            ));
        }
        let peer_id: PeerId = decode_payload(&payload)?;
        let _ = client.cached_peer_id.set(peer_id);

        Ok(client)
    }

    /// Send a request and wait for the response (30s timeout).
    async fn request(&self, method: u16, payload: &[u8]) -> ApiResult<(u8, Vec<u8>)> {
        self.request_with_timeout(method, payload, DEFAULT_TIMEOUT).await
    }

    /// Send a request and wait for the response with a custom timeout.
    async fn request_with_timeout(
        &self,
        method: u16,
        payload: &[u8],
        timeout: std::time::Duration,
    ) -> ApiResult<(u8, Vec<u8>)> {
        let request_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();

        self.pending.lock().await.insert(request_id, tx);

        let frame = IpcFrame::Request {
            request_id,
            method,
            payload: payload.to_vec(),
        };
        {
            let mut writer = self.writer.lock().await;
            send_frame(&mut *writer, &frame).await?;
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(result)) => Ok(result),
            Ok(Err(_)) => Err(ApiError::Service("response channel dropped".into())),
            Err(_) => {
                self.pending.lock().await.remove(&request_id);
                Err(ApiError::Timeout)
            }
        }
    }

    /// Subscribe to daemon disconnect notification.
    /// The returned receiver fires once when the connection to tarnetd is lost.
    pub fn subscribe_disconnect(&self) -> tokio::sync::broadcast::Receiver<()> {
        self.disconnect_tx.subscribe()
    }

    /// Create a Connection backed by IPC: sends go via METHOD_CONN_SEND,
    /// receives come from EVENT_CONN_DATA dispatched by the reader task.
    async fn make_ipc_connection(
        &self,
        conn_id: u32,
        remote_service_id: ServiceId,
        mode: PortMode,
        port: String,
    ) -> ApiResult<Connection> {
        let (data_tx, data_rx) = mpsc::channel(256);
        self.conn_data.lock().await.insert(conn_id, data_tx);

        // Create a sender that forwards to IPC METHOD_CONN_SEND.
        // Sends are fire-and-forget: we don't await a response, so we don't
        // touch the `pending` map. The reader silently drops the daemon's
        // response when no pending entry matches the id.
        let (app_tx, mut app_rx) = mpsc::channel::<Vec<u8>>(256);
        let writer = self.writer.clone();
        let next_id = self.next_id.clone();
        let conn_data = self.conn_data.clone();
        tokio::spawn(async move {
            while let Some(data) = app_rx.recv().await {
                if data.len() > tarnet_api::service::MAX_CONNECTION_MESSAGE_BYTES {
                    break;
                }
                let payload = encode_payload(&ConnSendReq { conn_id, data });
                let request_id = next_id.fetch_add(1, Ordering::Relaxed);
                let frame = IpcFrame::Request {
                    request_id,
                    method: METHOD_CONN_SEND,
                    payload,
                };
                let mut w = writer.lock().await;
                if send_frame(&mut *w, &frame).await.is_err() {
                    return;
                }
            }
            // app_rx closed => the app dropped its Connection (e.g. pipe_tcp saw
            // the backend EOF). Tell the daemon to close the endpoint side so a
            // StreamEnd propagates to the remote and the stale stream is reset.
            let request_id = next_id.fetch_add(1, Ordering::Relaxed);
            let frame = IpcFrame::Request {
                request_id,
                method: METHOD_CONN_CLOSE,
                payload: encode_payload(&conn_id),
            };
            {
                let mut w = writer.lock().await;
                let _ = send_frame(&mut *w, &frame).await;
            }
            // Every frame before the close is now written, in order. The
            // daemon closes both directions on CONN_CLOSE, so end our receive
            // side too: an app waiting for it knows its data has gone out.
            conn_data.lock().await.remove(&conn_id);
        });

        Ok(Connection::new(
            remote_service_id,
            mode,
            port,
            conn_id,
            app_tx,
            data_rx,
        ))
    }

    /// Ask the daemon to reload its configuration.
    pub async fn reload(&self) -> ApiResult<()> {
        self.call_raw(METHOD_RELOAD, &[], DEFAULT_TIMEOUT).await?;
        Ok(())
    }

    /// Send a raw payload and return the response payload of an OK reply.
    /// A not-found or error status becomes the matching `ApiError`.
    async fn call_raw(
        &self,
        method: u16,
        payload: &[u8],
        timeout: std::time::Duration,
    ) -> ApiResult<Vec<u8>> {
        let (status, resp) = self.request_with_timeout(method, payload, timeout).await?;
        Self::check_status(status, &resp)?;
        Ok(resp)
    }

    /// Encode `req`, call `method`, decode the reply.
    async fn call<Q: serde::Serialize + ?Sized, R: serde::de::DeserializeOwned>(
        &self,
        method: u16,
        req: &Q,
    ) -> ApiResult<R> {
        self.call_with_timeout(method, req, DEFAULT_TIMEOUT).await
    }

    async fn call_with_timeout<Q: serde::Serialize + ?Sized, R: serde::de::DeserializeOwned>(
        &self,
        method: u16,
        req: &Q,
        timeout: std::time::Duration,
    ) -> ApiResult<R> {
        decode_payload(&self.call_raw(method, &encode_payload(req), timeout).await?)
    }

    /// Like `call`, for a reply with no payload to decode.
    async fn call_unit<Q: serde::Serialize + ?Sized>(&self, method: u16, req: &Q) -> ApiResult<()> {
        self.call_raw(method, &encode_payload(req), DEFAULT_TIMEOUT).await?;
        Ok(())
    }

    /// Call a method that takes no request payload and decode the reply.
    async fn query<R: serde::de::DeserializeOwned>(&self, method: u16) -> ApiResult<R> {
        decode_payload(&self.call_raw(method, &[], DEFAULT_TIMEOUT).await?)
    }

    /// A lookup that waits `wait_secs` on the daemon: any failure (transport,
    /// status, decode) reads as "nothing found".
    async fn call_or_none<Q: serde::Serialize + ?Sized, R: serde::de::DeserializeOwned>(
        &self,
        method: u16,
        req: &Q,
        wait_secs: u32,
    ) -> Option<R> {
        let timeout = std::time::Duration::from_secs(wait_secs as u64 + 5);
        self.call_with_timeout(method, req, timeout).await.ok()
    }

    /// Call a method that answers with a `ConnectResp` and wrap it as a `Connection`.
    async fn open_connection<Q: serde::Serialize + ?Sized>(
        &self,
        method: u16,
        req: &Q,
        timeout: std::time::Duration,
    ) -> ApiResult<Connection> {
        let r: ConnectResp = self.call_with_timeout(method, req, timeout).await?;
        self.make_ipc_connection(r.conn_id, r.remote_service_id, r.mode, r.port)
            .await
    }

    fn check_status(status: u8, payload: &[u8]) -> ApiResult<()> {
        match status {
            STATUS_OK => Ok(()),
            STATUS_NOT_FOUND => Err(ApiError::NotFound),
            STATUS_ERROR => {
                let msg = String::from_utf8_lossy(payload).to_string();
                Err(ApiError::Service(msg))
            }
            STATUS_UNSUPPORTED => Err(ApiError::Unsupported(String::from_utf8_lossy(payload).to_string())),
            _ => Err(ApiError::Protocol(format!("unknown status: {}", status))),
        }
    }
}

#[async_trait]
impl ServiceApi for IpcServiceApi {
    fn peer_id(&self) -> PeerId {
        *self
            .cached_peer_id
            .get()
            .expect("peer_id called before connect completed")
    }

    async fn default_service_id(&self) -> ServiceId {
        match self.query(METHOD_DEFAULT_SERVICE_ID).await {
            Ok(sid) => sid,
            Err(_) => {
                log::error!("Failed to get default ServiceId from daemon");
                ServiceId::LOCAL
            }
        }
    }

    async fn resolve_identity(&self, label_or_sid: &str) -> ApiResult<ServiceId> {
        self.call(METHOD_RESOLVE_IDENTITY, &label_or_sid.to_string()).await
    }

    // ── Circuit connections ──

    async fn connect(
        &self,
        service_id: ServiceId,
        mode: PortMode,
        port: &str,
    ) -> ApiResult<Connection> {
        self.open_connection(
            METHOD_CONNECT,
            &(service_id, mode, port.to_string()),
            CONNECT_TIMEOUT,
        )
        .await
    }

    async fn listen(
        &self,
        service_id: ServiceId,
        mode: PortMode,
        port: &str,
        options: ListenerOptions,
    ) -> ApiResult<Listener> {
        let req = ListenReq {
            service_id,
            mode,
            port: port.to_string(),
            options,
        };
        Ok(self.call::<_, ListenResp>(METHOD_LISTEN, &req).await?.listener)
    }

    async fn accept(&self, listener: &Listener) -> ApiResult<Connection> {
        // Accept blocks until a connection arrives — use a very long timeout
        // so we don't time out waiting for incoming connections.
        self.open_connection(
            METHOD_ACCEPT,
            &AcceptReq {
                listener_id: listener.id,
            },
            std::time::Duration::from_secs(3600),
        )
        .await
    }

    async fn close_listener(&self, listener: &Listener) -> ApiResult<()> {
        self.call_unit(METHOD_LISTENER_CLOSE, &listener.id).await
    }

    async fn listen_hidden(
        &self,
        service_id: ServiceId,
        mode: PortMode,
        port: &str,
        num_intro_points: usize,
        options: ListenerOptions,
    ) -> ApiResult<Listener> {
        let req = ListenHiddenReq {
            service_id,
            mode,
            port: port.to_string(),
            num_intro_points: num_intro_points as u16,
            options,
        };
        Ok(self.call::<_, ListenResp>(METHOD_LISTEN_HIDDEN, &req).await?.listener)
    }

    // ── DHT: content-addressed ──

    async fn dht_put(&self, value: &[u8]) -> ApiResult<ContentHandle> {
        self.call(METHOD_DHT_PUT_CONTENT, &serde_bytes::ByteBuf::from(value.to_vec()))
            .await
    }

    async fn dht_get(&self, key: &ContentHandle, timeout_secs: u32) -> Option<Vec<u8>> {
        let data: serde_bytes::ByteBuf = self
            .call_or_none(METHOD_DHT_GET_CONTENT, &(*key, timeout_secs), timeout_secs)
            .await?;
        Some(data.into_vec())
    }

    // ── DHT: signed content ──

    async fn dht_put_signed(&self, value: &[u8], ttl_secs: u32) -> ApiResult<ContentHandle> {
        let req = DhtPutSignedReq {
            ttl_secs,
            value: value.to_vec(),
        };
        self.call(METHOD_DHT_PUT_SIGNED, &req).await
    }

    async fn dht_put_signed_as(&self, identity: ServiceId, value: &[u8], ttl_secs: u32) -> ApiResult<ContentHandle> {
        let req = DhtPutSignedAsReq {
            identity,
            ttl_secs,
            value: value.to_vec(),
        };
        self.call(METHOD_DHT_PUT_SIGNED_AS, &req).await
    }

    async fn connect_as(
        &self,
        service_id: ServiceId,
        mode: PortMode,
        port: &str,
        source_identity: Option<ServiceId>,
    ) -> ApiResult<Connection> {
        let Some(source) = source_identity else {
            return self.connect(service_id, mode, port).await;
        };
        let req = ConnectAsReq {
            service_id,
            mode,
            port: port.to_string(),
            source,
        };
        self.open_connection(METHOD_CONNECT_AS, &req, CONNECT_TIMEOUT).await
    }

    async fn identity_sign(
        &self,
        identity: ServiceId,
        context: &[u8],
        msg: &[u8],
    ) -> ApiResult<tarnet_api::service::AppSignature> {
        let req = IdentitySignReq {
            identity,
            context: context.to_vec(),
            msg: msg.to_vec(),
        };
        self.call(METHOD_IDENTITY_SIGN, &req).await
    }

    async fn identity_verify(
        &self,
        identity: ServiceId,
        context: &[u8],
        msg: &[u8],
        signature: &tarnet_api::service::AppSignature,
    ) -> ApiResult<bool> {
        let req = IdentityVerifyReq {
            identity,
            context: context.to_vec(),
            msg: msg.to_vec(),
            signature: signature.clone(),
        };
        self.call(METHOD_IDENTITY_VERIFY, &req).await
    }

    async fn identity_certificate(&self, identity: ServiceId, cert_id: [u8; 32]) -> ApiResult<Option<Vec<u8>>> {
        let req = IdentityCertificateReq { identity, cert_id };
        match self.call::<_, serde_bytes::ByteBuf>(METHOD_IDENTITY_CERTIFICATE, &req).await {
            Ok(bytes) => Ok(Some(bytes.into_vec())),
            Err(ApiError::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn import_certificate(&self, certificate: &[u8]) -> ApiResult<ServiceId> {
        self.call(METHOD_IMPORT_CERTIFICATE, serde_bytes::Bytes::new(certificate))
            .await
    }

    async fn identity_kem_decap(
        &self,
        identity: ServiceId,
        kem: tarnet_api::types::KemAlgo,
        hash: tarnet_api::suite::HashId,
        context: &[u8],
        ciphertext: &[u8],
    ) -> ApiResult<[u8; 32]> {
        let req = IdentityKemDecapReq {
            identity,
            kem: kem.as_u8(),
            hash: hash.as_u16(),
            context: context.to_vec(),
            ciphertext: ciphertext.to_vec(),
        };
        self.call(METHOD_IDENTITY_KEM_DECAP, &req).await
    }

    async fn identity_kem_pubkey(&self, identity: ServiceId, kem: tarnet_api::types::KemAlgo) -> ApiResult<Vec<u8>> {
        let req = IdentityKemPubkeyReq { identity, kem: kem.as_u8() };
        let pk: serde_bytes::ByteBuf = self.call(METHOD_IDENTITY_KEM_PUBKEY, &req).await?;
        Ok(pk.into_vec())
    }

    async fn daemon_info(&self) -> ApiResult<DaemonInfo> {
        self.query(METHOD_DAEMON_INFO).await
    }

    async fn crypto_policy(&self) -> ApiResult<tarnet_api::suite::Offer> {
        self.query(METHOD_CRYPTO_POLICY).await
    }

    async fn create_ephemeral_identity(&self, options: tarnet_api::service::EphemeralOptions) -> ApiResult<ServiceId> {
        self.call_with_timeout(METHOD_CREATE_EPHEMERAL, &options, std::time::Duration::from_secs(30))
            .await
    }

    async fn drop_ephemeral_identity(&self, identity: ServiceId) -> ApiResult<()> {
        self.call_unit(METHOD_DROP_EPHEMERAL, &identity).await
    }

    async fn dht_get_signed(&self, key: &ContentHandle, timeout_secs: u32) -> Vec<DhtEntry> {
        let entries: Vec<SignedContentEntry> = self
            .call_or_none(METHOD_DHT_GET_SIGNED, &(*key, timeout_secs), timeout_secs)
            .await
            .unwrap_or_default();
        entries
            .into_iter()
            .map(|e| DhtEntry {
                signer: e.signer,
                data: e.data,
            })
            .collect()
    }

    // ── DHT: hello records ──

    async fn lookup_hello(&self, peer_id: &PeerId, timeout_secs: u32) -> Option<HelloInfo> {
        self.call_or_none(METHOD_LOOKUP_HELLO, &(*peer_id, timeout_secs), timeout_secs)
            .await
    }

    // ── DHT: watches ──

    async fn dht_watch(&self, key: &DhtId, expiration_secs: u32) {
        let _ = self.call_unit(METHOD_DHT_WATCH, &(*key, expiration_secs)).await;
    }

    async fn dht_unwatch(&self, key: &DhtId) {
        let _ = self.call_unit(METHOD_DHT_UNWATCH, key).await;
    }

    // ── Status ──

    async fn connected_peers(&self) -> Vec<PeerId> {
        self.query(METHOD_CONNECTED_PEERS).await.unwrap_or_default()
    }

    async fn routing_entries(&self) -> Vec<(PeerId, PeerId, u32)> {
        self.query(METHOD_ROUTING_ENTRIES).await.unwrap_or_default()
    }

    async fn node_status(&self) -> tarnet_api::types::NodeStatus {
        self.query(METHOD_NODE_STATUS).await.unwrap_or_default()
    }

    // ── Event stream ──

    async fn subscribe_events(&self) -> ApiResult<mpsc::Receiver<NodeEvent>> {
        // The daemon sends raw overlay events only to clients that ask.
        self.call_raw(METHOD_SUBSCRIBE_RAW, &[], DEFAULT_TIMEOUT).await?;
        let mut rx = self.event_tx.subscribe();
        let (tx, out_rx) = mpsc::channel(256);
        tokio::spawn(async move {
            while let Ok(event) = rx.recv().await {
                if tx.send(event).await.is_err() {
                    break;
                }
            }
        });
        Ok(out_rx)
    }

    // ── TNS ──

    async fn tns_publish(
        &self,
        identity: Option<&str>,
        label: &str,
        records: Vec<TnsRecord>,
    ) -> ApiResult<()> {
        let id_str: Option<String> = identity.map(|s| s.to_string());
        self.call_unit(METHOD_TNS_PUBLISH, &(id_str, label.to_string(), records))
            .await
    }

    async fn tns_resolve(&self, zone: ServiceId, name: &str) -> ApiResult<TnsResolution> {
        self.call(METHOD_TNS_RESOLVE, &(zone, name.to_string())).await
    }

    async fn tns_lookup_label(&self, zone: ServiceId, name: &str) -> ApiResult<Vec<TnsRecord>> {
        self.call(METHOD_TNS_LOOKUP_LABEL, &(zone, name.to_string())).await
    }

    async fn tns_resolve_name(&self, name: &str) -> ApiResult<TnsResolution> {
        self.call(METHOD_TNS_RESOLVE_NAME, &name.to_string()).await
    }

    async fn tns_set_label(
        &self,
        identity: Option<&str>,
        label: &str,
        records: Vec<TnsRecord>,
        publish: bool,
    ) -> ApiResult<()> {
        let id_str: Option<String> = identity.map(|s| s.to_string());
        self.call_unit(METHOD_TNS_SET_LABEL, &(id_str, label.to_string(), records, publish))
            .await
    }

    async fn tns_get_label(
        &self,
        identity: Option<&str>,
        label: &str,
    ) -> ApiResult<Option<(Vec<TnsRecord>, bool)>> {
        let id_str: Option<String> = identity.map(|s| s.to_string());
        match self.call(METHOD_TNS_GET_LABEL, &(id_str, label.to_string())).await {
            Ok(found) => Ok(found),
            Err(ApiError::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn tns_remove_label(&self, identity: Option<&str>, label: &str) -> ApiResult<()> {
        let id_str: Option<String> = identity.map(|s| s.to_string());
        self.call_unit(METHOD_TNS_REMOVE_LABEL, &(id_str, label.to_string()))
            .await
    }

    async fn tns_list_labels(
        &self,
        identity: Option<&str>,
    ) -> ApiResult<Vec<(String, Vec<TnsRecord>, bool)>> {
        let id_str: Option<String> = identity.map(|s| s.to_string());
        self.call(METHOD_TNS_LIST_LABELS, &id_str).await
    }

    // ── Identity management ──

    async fn create_identity(
        &self,
        label: &str,
        privacy: PrivacyLevel,
        outbound_hops: u8,
        scheme: IdentityScheme,
    ) -> ApiResult<ServiceId> {
        self.call(
            METHOD_CREATE_IDENTITY,
            &(label.to_string(), privacy, outbound_hops, scheme as u8),
        )
        .await
    }

    async fn create_identity_with_keys(
        &self,
        label: &str,
        privacy: PrivacyLevel,
        outbound_hops: u8,
        roots: &[u32],
        signing: &[u32],
    ) -> ApiResult<ServiceId> {
        self.call(
            METHOD_CREATE_IDENTITY_WITH_KEYS,
            &(label.to_string(), privacy, outbound_hops, roots.to_vec(), signing.to_vec()),
        )
        .await
    }

    async fn list_identities(
        &self,
    ) -> ApiResult<
        Vec<(
            String,
            ServiceId,
            PrivacyLevel,
            u8,
            IdentityScheme,
            SigningAlgo,
            Vec<KemAlgo>,
        )>,
    > {
        let entries: Vec<IdentityEntry> = self.query(METHOD_LIST_IDENTITIES).await?;
        // An entry naming an id this client doesn't know is left out.
        Ok(entries
            .into_iter()
            .filter_map(|e| {
                Some((
                    e.label,
                    e.service_id,
                    e.privacy,
                    e.outbound_hops,
                    IdentityScheme::from_u8(e.scheme).ok()?,
                    SigningAlgo::from_u8(e.signing_algo).ok()?,
                    e.kem_algos.iter().filter_map(|k| KemAlgo::from_u8(*k).ok()).collect(),
                ))
            })
            .collect())
    }

    async fn delete_identity(&self, label: &str) -> ApiResult<()> {
        self.call_unit(METHOD_DELETE_IDENTITY, &label.to_string()).await
    }

    async fn update_identity(
        &self,
        label: &str,
        privacy: PrivacyLevel,
        outbound_hops: u8,
    ) -> ApiResult<(PrivacyLevel, u8)> {
        self.call(METHOD_UPDATE_IDENTITY, &(label.to_string(), privacy, outbound_hops))
            .await
    }

    async fn set_identity_hold(&self, label: &str, secs: Option<u32>) -> ApiResult<u32> {
        self.call(METHOD_SET_IDENTITY_HOLD, &(label.to_string(), secs)).await
    }

    // ── Daemon info ──

    async fn socks_addr(&self) -> ApiResult<Vec<std::net::SocketAddr>> {
        self.query(METHOD_SOCKS_ADDR).await
    }

    // ── Unified connect ──

    async fn connect_to_as(
        &self,
        target: &str,
        mode: PortMode,
        port: &str,
        source: Option<ServiceId>,
    ) -> ApiResult<Connection> {
        let Some(source) = source else {
            return self.connect_to(target, mode, port).await;
        };
        let req = ConnectToAsReq {
            target: target.to_string(),
            mode,
            port: port.to_string(),
            source,
        };
        self.open_connection(METHOD_CONNECT_TO_AS, &req, CONNECT_TIMEOUT).await
    }

    async fn connect_to(&self, target: &str, mode: PortMode, port: &str) -> ApiResult<Connection> {
        self.open_connection(
            METHOD_CONNECT_TO,
            &(target.to_string(), mode, port.to_string()),
            CONNECT_TIMEOUT,
        )
        .await
    }

    // ── Low-level overlay/tunnel ──

    async fn send_data(&self, dest: &PeerId, data: &[u8]) -> ApiResult<()> {
        let req = SendDataReq {
            dest: *dest,
            data: data.to_vec(),
        };
        self.call_unit(METHOD_SEND_DATA, &req).await
    }

    async fn create_tunnel(&self, dest: PeerId) -> ApiResult<PeerId> {
        self.call(METHOD_CREATE_TUNNEL, &dest).await
    }

    async fn send_tunnel_data(&self, dest: &PeerId, data: &[u8]) -> ApiResult<()> {
        let req = SendDataReq {
            dest: *dest,
            data: data.to_vec(),
        };
        self.call_unit(METHOD_SEND_TUNNEL_DATA, &req).await
    }

    // ── Resource pools ──

    async fn pool_join(&self, name: &str, kind: PoolKind) -> ApiResult<ServiceId> {
        self.call(METHOD_POOL_JOIN, &(name.to_string(), kind)).await
    }

    async fn pool_leave(&self, name: &str) -> ApiResult<()> {
        self.call_unit(METHOD_POOL_LEAVE, &name.to_string()).await
    }

    async fn pool_list(&self) -> ApiResult<Vec<(String, ServiceId)>> {
        self.query(METHOD_POOL_LIST).await
    }

    async fn pool_register(
        &self,
        pool: &str,
        service: &str,
        identity: Option<&str>,
        port: &str,
        opts: PoolRegisterOptions,
    ) -> ApiResult<PoolClaim> {
        let id_str: Option<String> = identity.map(|s| s.to_string());
        self.call(
            METHOD_POOL_REGISTER,
            &(pool.to_string(), service.to_string(), id_str, port.to_string(), opts),
        )
        .await
    }

    async fn pool_withdraw(&self, claim: PoolClaim) -> ApiResult<()> {
        self.call_unit(METHOD_POOL_WITHDRAW, &claim).await
    }

    async fn pool_resolve(
        &self,
        pool: &str,
        service: &str,
        timeout_secs: u32,
    ) -> ApiResult<Vec<PoolEndpoint>> {
        self.call(
            METHOD_POOL_RESOLVE,
            &(pool.to_string(), service.to_string(), timeout_secs),
        )
        .await
    }

    async fn pool_catalog(&self, pool: &str, timeout_secs: u32) -> ApiResult<Vec<String>> {
        self.call(METHOD_POOL_CATALOG, &(pool.to_string(), timeout_secs)).await
    }
}

#[cfg(test)]
mod tests {
    /// Regression guard for the tunnel-restart bug. An IPC-backed Connection's
    /// send-forwarding task must, once the app drops the Connection (its
    /// `app_rx` closes), send METHOD_CONN_CLOSE to the daemon. That is the only
    /// signal that tells the daemon to tear down the endpoint side so a
    /// StreamEnd propagates to the remote. Without it, dropping a Connection
    /// (e.g. `pipe_tcp` after a backend EOF) is silent and the stale stream
    /// lingers until timeout — the reported "tunnel unavailable for a while
    /// after the backend restarts" symptom.
    ///
    /// A behavioural test needs a full daemon + Unix socket harness; this
    /// structural check guards the exact line that fixes the regression.
    #[test]
    fn ipc_connection_sends_conn_close_on_drop() {
        let src = include_str!("lib.rs");
        let start = src
            .find("async fn make_ipc_connection")
            .expect("make_ipc_connection must exist");
        // Scope to the forwarding task: from the function start to the
        // Connection::new construction that ends it.
        let end = src[start..]
            .find("Connection::new")
            .expect("make_ipc_connection builds a Connection");
        let body = &src[start..start + end];
        assert!(
            body.contains("METHOD_CONN_CLOSE"),
            "make_ipc_connection's send-forwarding task must send \
             METHOD_CONN_CLOSE when app_rx closes (the app dropped its \
             Connection), so the daemon tears down the endpoint and a StreamEnd \
             reaches the remote. Body:\n{}",
            body
        );
    }
}
