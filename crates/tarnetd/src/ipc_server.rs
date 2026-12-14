//! IPC server: accepts Unix socket connections from clients and dispatches
//! requests to the ServiceApi. Each client gets its own task with auto-subscribed events.

use std::collections::HashMap;
use std::sync::{Arc, Weak};

use rand::Rng;
use tokio::net::unix::OwnedWriteHalf;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};

use tarnet_api::error::{ApiError, ApiResult};
use tarnet_api::ipc::*;
use tarnet_api::service::{Connection, Listener, NodeEvent, PortMode, ServiceApi};
use tarnet_api::types::{ContentHandle, DhtId, IdentityScheme, PeerId, PrivacyLevel, ServiceId};

/// Shared across all IPC sessions belonging to one local process.
const MAX_CONNECTIONS_PER_APPLICATION: usize = 1024;

#[derive(Default)]
struct ApplicationQuotas {
    processes: HashMap<(u32, Option<i32>), Weak<Semaphore>>,
}

impl ApplicationQuotas {
    fn for_process(&mut self, uid: u32, pid: Option<i32>) -> Arc<Semaphore> {
        self.processes.retain(|_, quota| quota.strong_count() > 0);
        let key = (uid, pid);
        if let Some(quota) = self.processes.get(&key).and_then(Weak::upgrade) {
            return quota;
        }
        // Platforms without peer PIDs conservatively share a quota per UID.
        let quota = Arc::new(Semaphore::new(MAX_CONNECTIONS_PER_APPLICATION));
        self.processes.insert(key, Arc::downgrade(&quota));
        quota
    }
}

/// A registered IPC connection plus the abort handle of its recv-relay task.
/// Holding the relay handle lets `METHOD_CONN_CLOSE` stop the relay so the last
/// `Arc<Connection>` drops — which fires the endpoint's StreamEnd teardown.
struct ConnEntry {
    conn: Arc<Connection>,
    /// We opened it (its id is one of our circuit ids); accepted
    /// connections are named by ids their initiator chose.
    outbound: bool,
    relay: tokio::task::AbortHandle,
    _permit: OwnedSemaphorePermit,
}

/// Per-client connection table: maps conn_id -> ConnEntry.
/// Shared between the dispatch task and event-pushing tasks.
type ConnTable = Arc<Mutex<HashMap<u32, ConnEntry>>>;
type ListenerTable = Arc<Mutex<HashMap<u32, Listener>>>;
/// Labels a client published with `tns_publish`: withdrawn when it goes, so
/// a name doesn't outlive the process that serves it.
type PublishedTable = Arc<Mutex<Vec<(Option<String>, String)>>>;

/// State shared by every IPC client of the daemon.
#[derive(Default)]
struct Shared {
    /// How many clients watch each DHT key: the node-wide watch is dropped
    /// only when the last one lets go.
    watch_counts: std::sync::Mutex<HashMap<DhtId, usize>>,
    /// Throwaway identities by owning client.
    ephemeral_owner: std::sync::Mutex<HashMap<ServiceId, u64>>,
    next_client: std::sync::atomic::AtomicU64,
}

/// One IPC client's view: the events meant for it and what it owns.
struct ClientState {
    id: u64,
    /// Opted in to raw overlay events (`Data`, `Tunnel`).
    raw: std::sync::atomic::AtomicBool,
    /// DHT keys this client watches; it hears only their notifications.
    watched: std::sync::Mutex<std::collections::HashSet<DhtId>>,
    /// Throwaway identities this client created.
    ephemerals: std::sync::Mutex<std::collections::HashSet<ServiceId>>,
    /// The IPC version agreed with this client: what a later release checks
    /// before sending it a value (event, record type) an older client can't
    /// decode.
    #[allow(dead_code)]
    ipc_version: std::sync::atomic::AtomicU16,
}

impl ClientState {
    /// Whether this client may act as `sid`: any identity but another
    /// client's throwaway.
    fn may_use(&self, shared: &Shared, sid: &ServiceId) -> bool {
        shared
            .ephemeral_owner
            .lock()
            .unwrap()
            .get(sid)
            .map_or(true, |owner| *owner == self.id)
    }

    /// Whether `event` is meant for this client.
    fn wants(&self, event: &NodeEvent) -> bool {
        match event {
            NodeEvent::Data { .. } | NodeEvent::Tunnel { .. } => {
                self.raw.load(std::sync::atomic::Ordering::Relaxed)
            }
            NodeEvent::Watch(w) => self.watched.lock().unwrap().contains(&w.key),
            NodeEvent::PeerDisconnected(_) => false,
            // Filtered by connection ownership where they are relayed.
            NodeEvent::ConnectionSuspended(_) | NodeEvent::ConnectionResumed(_) => true,
        }
    }
}

/// Allocate an opaque client-local handle ID for a connection.
/// The handle space is scoped to a single Unix socket connection.
fn allocate_client_conn_id<V>(conns: &HashMap<u32, V>) -> u32 {
    let mut rng = rand::thread_rng();
    loop {
        let conn_id = rng.gen::<u32>();
        if conn_id != 0 && !conns.contains_key(&conn_id) {
            return conn_id;
        }
    }
}

fn allocate_client_listener_id(listeners: &HashMap<u32, Listener>) -> u32 {
    let mut rng = rand::thread_rng();
    loop {
        let listener_id = rng.gen::<u32>();
        if listener_id != 0 && !listeners.contains_key(&listener_id) {
            return listener_id;
        }
    }
}

async fn register_connection(
    conns: &ConnTable,
    conn: Connection,
    permit: OwnedSemaphorePermit,
    writer: &Arc<Mutex<OwnedWriteHalf>>,
    outbound: bool,
) -> ConnectResp {
    let internal_conn_id = conn.id;
    let remote_service_id = conn.remote_service_id;
    let mode = conn.mode;
    let port = conn.port.clone();
    let conn = Arc::new(conn);

    // Allocate the id, spawn the recv-relay, and insert the entry under one lock
    // so the abort handle is in place before the client can ever close it.
    let client_conn_id = {
        let mut guard = conns.lock().await;
        let client_conn_id = allocate_client_conn_id(&*guard);
        let relay =
            spawn_conn_recv_relay(client_conn_id, conn.clone(), writer.clone(), conns.clone());
        guard.insert(
            client_conn_id,
            ConnEntry {
                conn: conn.clone(),
                outbound,
                relay,
                _permit: permit,
            },
        );
        client_conn_id
    };

    log::debug!(
        "IPC connection registered: client_conn_id={} internal_conn_id={}",
        client_conn_id,
        internal_conn_id
    );

    ConnectResp {
        conn_id: client_conn_id,
        remote_service_id,
        mode,
        port,
    }
}

async fn register_listener(listeners: &ListenerTable, listener: Listener) -> ListenResp {
    let client_listener_id = {
        let mut guard = listeners.lock().await;
        let client_listener_id = allocate_client_listener_id(&guard);
        guard.insert(client_listener_id, listener.clone());
        client_listener_id
    };

    ListenResp {
        listener: Listener {
            id: client_listener_id,
            service_id: listener.service_id,
            mode: listener.mode,
            port: listener.port,
            options: listener.options,
        },
    }
}

async fn close_client_listeners(api: &dyn ServiceApi, listeners: &ListenerTable) {
    let listeners: Vec<Listener> = listeners
        .lock()
        .await
        .drain()
        .map(|(_, listener)| listener)
        .collect();
    for listener in listeners {
        if let Err(e) = api.close_listener(&listener).await {
            log::debug!("Failed to close IPC listener {}: {}", listener.id, e);
        }
    }
}

/// Run the IPC server on the given Unix socket path.
/// Accepts client connections and dispatches requests to the service API.
/// `expose_reload_tx` sends reload requests to the expose service with error feedback.
pub async fn run_ipc_server(
    socket_path: std::path::PathBuf,
    api: Arc<dyn ServiceApi>,
    reload_notify: Arc<tokio::sync::Notify>,
    expose_reload_tx: Option<tarnet_expose::expose::ReloadSender>,
) -> ApiResult<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    // The socket's directory and the socket are the daemon user's alone.
    if let Some(parent) = socket_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }
    }

    // Remove stale socket
    let _ = std::fs::remove_file(&socket_path);

    let listener = UnixListener::bind(&socket_path)?;
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;
    // We just created the socket, so its owner is the daemon's uid.
    let daemon_uid = std::fs::metadata(&socket_path)?.uid();
    log::info!("IPC listening on {}", socket_path.display());
    let shared = Arc::new(Shared::default());

    let mut quotas = ApplicationQuotas::default();
    loop {
        match listener.accept().await {
            Ok((stream, _addr)) => {
                let credentials = match stream.peer_cred() {
                    Ok(credentials) => credentials,
                    Err(e) => {
                        log::warn!("Cannot identify IPC client: {}", e);
                        continue;
                    }
                };
                // Only processes of the daemon's own user may connect.
                // This is no boundary against a hostile process of that user.
                if credentials.uid() != daemon_uid {
                    log::warn!("IPC connection from uid {} refused", credentials.uid());
                    continue;
                }
                let quota = quotas.for_process(credentials.uid(), credentials.pid());
                let client_api = api.clone();
                let client_reload = reload_notify.clone();
                let client_expose_reload = expose_reload_tx.clone();
                let shared = shared.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_client(
                        stream,
                        client_api,
                        client_reload,
                        client_expose_reload,
                        shared,
                        quota,
                    )
                    .await
                    {
                        log::debug!("IPC client disconnected: {}", e);
                    }
                });
            }
            Err(e) => {
                log::error!("IPC accept error: {}", e);
            }
        }
    }
}

/// Handle a single IPC client connection.
/// Auto-subscribes to all events and starts relaying them immediately.
async fn handle_client(
    mut stream: UnixStream,
    api: Arc<dyn ServiceApi>,
    reload_notify: Arc<tokio::sync::Notify>,
    expose_reload_tx: Option<tarnet_expose::expose::ReloadSender>,
    shared: Arc<Shared>,
    quota: Arc<Semaphore>,
) -> ApiResult<()> {
    let client = Arc::new(ClientState {
        id: shared
            .next_client
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        raw: Default::default(),
        watched: Default::default(),
        ephemerals: Default::default(),
        ipc_version: Default::default(),
    });
    // Version handshake before splitting the stream
    let negotiated = tarnet_api::ipc::handshake_server(&mut stream).await?;
    client.ipc_version.store(negotiated, std::sync::atomic::Ordering::Relaxed);

    let (mut reader, writer) = stream.into_split();
    let writer = Arc::new(Mutex::new(writer));
    let conns: ConnTable = Arc::new(Mutex::new(HashMap::new()));
    let listeners: ListenerTable = Arc::new(Mutex::new(HashMap::new()));
    let published: PublishedTable = Arc::new(Mutex::new(Vec::new()));

    // Relay the events meant for this client: watch notifications for keys
    // it watches, raw overlay events once it opts in. Nothing else.
    if let Ok(mut rx) = api.subscribe_events().await {
        let w = writer.clone();
        let client = client.clone();
        let conns = conns.clone();
        tokio::spawn(async move {
            while let Some(event) = rx.recv().await {
                if !client.wants(&event) {
                    continue;
                }
                let (event_type, payload) = match &event {
                    NodeEvent::Data { .. } => (EVENT_DATA, encode_payload(&event)),
                    NodeEvent::Tunnel { .. } => (EVENT_TUNNEL, encode_payload(&event)),
                    NodeEvent::Watch(..) => (EVENT_WATCH, encode_payload(&event)),
                    NodeEvent::PeerDisconnected(_) => {
                        // Not relayed to IPC clients.
                        continue;
                    }
                    NodeEvent::ConnectionSuspended(id) | NodeEvent::ConnectionResumed(id) => {
                        // Only to the client holding the connection, under
                        // its own handle for it.
                        let handle = conns
                            .lock()
                            .await
                            .iter()
                            .find(|(_, e)| e.outbound && e.conn.id == *id)
                            .map(|(h, _)| *h);
                        let Some(handle) = handle else { continue };
                        let kind = if matches!(event, NodeEvent::ConnectionSuspended(_)) {
                            EVENT_CONN_SUSPENDED
                        } else {
                            EVENT_CONN_RESUMED
                        };
                        (kind, encode_payload(&ConnEvent { conn_id: handle }))
                    }
                };
                let frame = IpcFrame::Event {
                    event_type,
                    payload,
                };
                let mut w = w.lock().await;
                if send_frame(&mut *w, &frame).await.is_err() {
                    break;
                }
            }
        });
    }

    let mut requests = tokio::task::JoinSet::new();
    let result: ApiResult<()> = loop {
        while requests.try_join_next().is_some() {}
        let frame = match recv_frame(&mut reader).await {
            Ok(frame) => frame,
            Err(e) => break Err(e),
        };

        match frame {
            IpcFrame::Request {
                request_id,
                method,
                payload,
            } => {
                match method {
                    // Connection data send: handled inline (needs conn table).
                    METHOD_CONN_SEND => {
                        let req: ConnSendReq = match decode_payload(&payload) {
                            Ok(v) => v,
                            Err(e) => {
                                let mut w = writer.lock().await;
                                let _ =
                                    send_frame(&mut *w, &err_response(request_id, &e.to_string()))
                                        .await;
                                continue;
                            }
                        };
                        // MUST stay inline. Spawning per frame lets two sends
                        // on the same connection race on conns.lock + conn.send,
                        // reordering bytes on a single stream. Inline preserves
                        // per-client ordering and gives natural backpressure.
                        // Regression guard: tests::conn_send_handler_stays_inline.
                        let response = {
                            let guard = conns.lock().await;
                            if let Some(entry) = guard.get(&req.conn_id) {
                                reply_unit(request_id, entry.conn.send(&req.data).await)
                            } else {
                                err_response(request_id, "unknown connection id")
                            }
                        };
                        let mut w = writer.lock().await;
                        let _ = send_frame(&mut *w, &response).await;
                    }
                    METHOD_RELOAD => {
                        log::info!("Reload requested via IPC");
                        // Always notify generic reload listeners (bandwidth, etc.)
                        reload_notify.notify_waiters();
                        // Send reload request to expose with error feedback.
                        let response = if let Some(ref tx) = expose_reload_tx {
                            let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
                            if tx.send(reply_tx).await.is_ok() {
                                match tokio::time::timeout(
                                    std::time::Duration::from_secs(10),
                                    reply_rx,
                                )
                                .await
                                {
                                    Ok(Ok(Ok(()))) => ok_response(request_id, &[]),
                                    Ok(Ok(Err(e))) => err_response(request_id, &e),
                                    Ok(Err(_)) => {
                                        err_response(request_id, "expose reload cancelled")
                                    }
                                    Err(_) => err_response(request_id, "expose reload timed out"),
                                }
                            } else {
                                err_response(request_id, "expose service not running")
                            }
                        } else {
                            ok_response(request_id, &[])
                        };
                        let mut w = writer.lock().await;
                        let _ = send_frame(&mut *w, &response).await;
                    }
                    METHOD_CONN_CLOSE => {
                        let conn_id: u32 = match decode_payload(&payload) {
                            Ok(v) => v,
                            Err(_) => {
                                let mut w = writer.lock().await;
                                let _ = send_frame(&mut *w, &ok_response(request_id, &[])).await;
                                continue;
                            }
                        };
                        // Abort the recv-relay so its Arc<Connection> drops. Once
                        // both this table entry and the relay release the Arc, the
                        // endpoint Connection drops, ending its backward task, which
                        // sends StreamEnd upstream so the initiator resets its client.
                        if let Some(entry) = conns.lock().await.remove(&conn_id) {
                            entry.relay.abort();
                        }
                        let mut w = writer.lock().await;
                        let _ = send_frame(&mut *w, &ok_response(request_id, &[])).await;
                    }
                    METHOD_LISTENER_CLOSE => {
                        let client_listener_id: u32 = match decode_payload(&payload) {
                            Ok(v) => v,
                            Err(_) => {
                                let mut w = writer.lock().await;
                                let _ = send_frame(&mut *w, &ok_response(request_id, &[])).await;
                                continue;
                            }
                        };
                        let listener = listeners.lock().await.remove(&client_listener_id);
                        let response = match listener {
                            Some(listener) => reply_unit(request_id, api.close_listener(&listener).await),
                            None => err_response(request_id, "unknown listener id"),
                        };
                        let mut w = writer.lock().await;
                        let _ = send_frame(&mut *w, &response).await;
                    }
                    _ => {
                        let api = api.clone();
                        let writer = writer.clone();
                        let conns = conns.clone();
                        let listeners = listeners.clone();
                        let published = published.clone();
                        let client = client.clone();
                        let shared = shared.clone();
                        // Handle each request concurrently so one slow DHT lookup
                        // doesn't block quick peer_id queries.
                        let quota = quota.clone();
                        requests.spawn(async move {
                            let response = dispatch_request(
                                &*api, method, &payload, request_id, &writer, &conns, &listeners,
                                &published, &client, &shared, &quota,
                            )
                            .await;
                            let mut w = writer.lock().await;
                            if let Err(e) = send_frame(&mut *w, &response).await {
                                log::debug!("Failed to send IPC response: {}", e);
                            }
                        });
                    }
                }
            }
            _ => {
                log::warn!("Unexpected frame type from client");
            }
        }
    };

    requests.abort_all();
    while requests.join_next().await.is_some() {}
    for (_, entry) in conns.lock().await.drain() {
        entry.relay.abort();
    }
    close_client_listeners(&*api, &listeners).await;
    // Its watches: the node-wide watch goes with the last watcher.
    let watched: Vec<DhtId> = client.watched.lock().unwrap().drain().collect();
    for key in watched {
        if release_watch(&shared, &key) {
            api.dht_unwatch(&key).await;
        }
    }
    // Its throwaway identities die with it.
    let owned: Vec<ServiceId> = client.ephemerals.lock().unwrap().drain().collect();
    for sid in owned {
        shared.ephemeral_owner.lock().unwrap().remove(&sid);
        if let Err(e) = api.drop_ephemeral_identity(sid).await {
            log::debug!(
                "Failed to drop a throwaway identity after its client left: {}",
                e
            );
        }
    }
    for (identity, label) in published.lock().await.drain(..) {
        if let Err(e) = api.tns_withdraw(identity.as_deref(), &label).await {
            log::debug!(
                "Failed to withdraw '{}' after its client left: {}",
                label,
                e
            );
        }
    }
    result
}

/// One watcher fewer for `key`; true when it was the last.
fn release_watch(shared: &Shared, key: &DhtId) -> bool {
    let mut counts = shared.watch_counts.lock().unwrap();
    match counts.get_mut(key) {
        Some(n) if *n > 1 => {
            *n -= 1;
            false
        }
        Some(_) => {
            counts.remove(key);
            true
        }
        None => false,
    }
}

/// Spawn a task that relays conn.recv() -> EVENT_CONN_DATA / EVENT_CONN_CLOSED to the client.
fn spawn_conn_recv_relay(
    conn_id: u32,
    conn: Arc<Connection>,
    writer: Arc<Mutex<OwnedWriteHalf>>,
    conns: ConnTable,
) -> tokio::task::AbortHandle {
    tokio::spawn(async move {
        loop {
            match conn.recv().await {
                Ok(data) => {
                    let payload = encode_payload(&ConnDataEvent { conn_id, data });
                    let frame = IpcFrame::Event {
                        event_type: EVENT_CONN_DATA,
                        payload,
                    };
                    let mut w = writer.lock().await;
                    if send_frame(&mut *w, &frame).await.is_err() {
                        break;
                    }
                }
                Err(_) => {
                    conns.lock().await.remove(&conn_id);
                    let frame = IpcFrame::Event {
                        event_type: EVENT_CONN_CLOSED,
                        payload: encode_payload(&ConnEvent { conn_id }),
                    };
                    let mut w = writer.lock().await;
                    let _ = send_frame(&mut *w, &frame).await;
                    break;
                }
            }
        }
        conns.lock().await.remove(&conn_id);
    })
    .abort_handle()
}

/// Dispatch a request to the appropriate ServiceApi method and build a response.
async fn dispatch_request(
    api: &dyn ServiceApi,
    method: u16,
    payload: &[u8],
    request_id: u32,
    writer: &Arc<Mutex<OwnedWriteHalf>>,
    conns: &ConnTable,
    listeners: &ListenerTable,
    published: &PublishedTable,
    client: &ClientState,
    shared: &Shared,
    quota: &Arc<Semaphore>,
) -> IpcFrame {
    // Decode the request payload, or answer with the decode error.
    macro_rules! decode {
        () => {
            match decode_payload(payload) {
                Ok(v) => v,
                // An argument this build can't read (a newer option or
                // enum value, say): clients see `Unsupported` and can fall back.
                Err(e) => return unsupported_response(request_id, &e.to_string()),
            }
        };
    }
    // Another client's throwaway identity can't be used here.
    macro_rules! owned_or_refuse {
        ($sid:expr) => {
            if !client.may_use(shared, &$sid) {
                return err_response(request_id, "identity not found");
            }
        };
    }
    // The same for an identity named by label or SID (None: the default
    // identity, never another client's).
    macro_rules! label_owned_or_refuse {
        ($label:expr) => {
            if let Some(label) = $label {
                if let Ok(sid) = api.resolve_identity(label).await {
                    owned_or_refuse!(sid);
                }
            }
        };
    }
    let permit = if matches!(
        method,
        METHOD_CONNECT
            | METHOD_CONNECT_TO
            | METHOD_CONNECT_AS
            | METHOD_CONNECT_TO_AS
            | METHOD_ACCEPT
    ) {
        match quota.clone().try_acquire_owned() {
            Ok(permit) => Some(permit),
            Err(_) => {
                return err_response(request_id, "application connection quota exceeded (1024)")
            }
        }
    } else {
        None
    };
    match method {
        METHOD_GET_PEER_ID => {
            let pid = api.peer_id();
            ok_response(request_id, &encode_payload(&pid))
        }

        METHOD_SEND_DATA => {
            let req: SendDataReq = decode!();
            reply_unit(request_id, api.send_data(&req.dest, &req.data).await)
        }

        METHOD_CREATE_TUNNEL => {
            let dest: PeerId = decode!();
            reply(request_id, api.create_tunnel(dest).await)
        }

        METHOD_SEND_TUNNEL_DATA => {
            let req: SendDataReq = decode!();
            reply_unit(request_id, api.send_tunnel_data(&req.dest, &req.data).await)
        }

        METHOD_DHT_PUT_CONTENT => {
            let value: serde_bytes::ByteBuf = decode!();
            reply(request_id, api.dht_put(&value).await)
        }

        METHOD_DHT_GET_CONTENT => {
            let (hash, timeout_secs): (ContentHandle, u32) = decode!();
            match api.dht_get(&hash, timeout_secs).await {
                Some(data) => ok_response(
                    request_id,
                    &encode_payload(&serde_bytes::ByteBuf::from(data)),
                ),
                None => not_found_response(request_id),
            }
        }

        METHOD_DHT_PUT_SIGNED => {
            let req: DhtPutSignedReq = decode!();
            reply(request_id, api.dht_put_signed(&req.value, req.ttl_secs).await)
        }

        METHOD_DHT_GET_SIGNED => {
            let (hash, timeout_secs): (ContentHandle, u32) = decode!();
            let results = api.dht_get_signed(&hash, timeout_secs).await;
            let entries: Vec<SignedContentEntry> = results
                .into_iter()
                .map(|e| SignedContentEntry {
                    signer: e.signer,
                    data: e.data,
                })
                .collect();
            ok_response(request_id, &encode_payload(&entries))
        }

        METHOD_LOOKUP_HELLO => {
            let (pid, timeout_secs): (PeerId, u32) = decode!();
            match api.lookup_hello(&pid, timeout_secs).await {
                Some(info) => ok_response(request_id, &encode_payload(&info)),
                None => not_found_response(request_id),
            }
        }

        METHOD_DHT_WATCH => {
            let (key, expiry): (DhtId, u32) = decode!();
            if client.watched.lock().unwrap().insert(key) {
                *shared.watch_counts.lock().unwrap().entry(key).or_insert(0) += 1;
            }
            api.dht_watch(&key, expiry).await;
            ok_response(request_id, &[])
        }

        METHOD_DHT_UNWATCH => {
            let key: DhtId = decode!();
            // Only this client's interest goes; others watching keep theirs.
            if client.watched.lock().unwrap().remove(&key) && release_watch(shared, &key) {
                api.dht_unwatch(&key).await;
            }
            ok_response(request_id, &[])
        }

        METHOD_SUBSCRIBE_RAW => {
            client.raw.store(true, std::sync::atomic::Ordering::Relaxed);
            ok_response(request_id, &[])
        }

        METHOD_CONNECT_AS => {
            let req: ConnectAsReq = decode!();
            owned_or_refuse!(req.source);
            match api
                .connect_as(req.service_id, req.mode, &req.port, Some(req.source))
                .await
            {
                Ok(conn) => {
                    let resp = encode_payload(
                        &register_connection(conns, conn, permit.unwrap(), writer, true).await,
                    );
                    ok_response(request_id, &resp)
                }
                Err(e) => err_response(request_id, &e.to_string()),
            }
        }

        METHOD_CONNECT_TO_AS => {
            let req: ConnectToAsReq = decode!();
            owned_or_refuse!(req.source);
            match api
                .connect_to_as(&req.target, req.mode, &req.port, Some(req.source))
                .await
            {
                Ok(conn) => {
                    let resp = encode_payload(
                        &register_connection(conns, conn, permit.unwrap(), writer, true).await,
                    );
                    ok_response(request_id, &resp)
                }
                Err(e) => err_response(request_id, &e.to_string()),
            }
        }

        METHOD_IDENTITY_SIGN => {
            let req: IdentitySignReq = decode!();
            owned_or_refuse!(req.identity);
            reply(request_id, api
                .identity_sign(req.identity, &req.context, &req.msg)
                .await
           )
        }

        METHOD_IDENTITY_VERIFY => {
            let req: IdentityVerifyReq = decode!();
            reply(request_id, api
                .identity_verify(req.identity, &req.context, &req.msg, &req.signature)
                .await
           )
        }

        METHOD_IDENTITY_CERTIFICATE => {
            let req: IdentityCertificateReq = decode!();
            match api.identity_certificate(req.identity, req.cert_id).await {
                Ok(Some(bytes)) => ok_response(request_id, &encode_payload(&serde_bytes::ByteBuf::from(bytes))),
                Ok(None) => not_found_response(request_id),
                Err(e) => err_response(request_id, &e.to_string()),
            }
        }

        METHOD_IMPORT_CERTIFICATE => {
            let bytes: serde_bytes::ByteBuf = decode!();
            reply(request_id, api.import_certificate(&bytes).await)
        }

        METHOD_IDENTITY_KEM_DECAP => {
            let req: IdentityKemDecapReq = decode!();
            owned_or_refuse!(req.identity);
            let Some(hash) = tarnet_api::suite::HashId::from_u16(req.hash) else {
                return err_response(request_id, &format!("unknown hash {:#06x}", req.hash));
            };
            let Ok(kem) = tarnet_api::types::KemAlgo::from_u8(req.kem) else {
                return err_response(request_id, &format!("unknown KEM {:#04x}", req.kem));
            };
            reply(request_id, api
                .identity_kem_decap(req.identity, kem, hash, &req.context, &req.ciphertext)
                .await
           )
        }

        METHOD_IDENTITY_KEM_PUBKEY => {
            let req: IdentityKemPubkeyReq = decode!();
            owned_or_refuse!(req.identity);
            let Ok(kem) = tarnet_api::types::KemAlgo::from_u8(req.kem) else {
                return err_response(request_id, &format!("unknown KEM {:#04x}", req.kem));
            };
            match api.identity_kem_pubkey(req.identity, kem).await {
                Ok(pk) => ok_response(request_id, &encode_payload(&serde_bytes::ByteBuf::from(pk))),
                Err(e) => err_response(request_id, &e.to_string()),
            }
        }

        METHOD_CRYPTO_POLICY => reply(request_id, api.crypto_policy().await),
        METHOD_DAEMON_INFO => reply(request_id, api.daemon_info().await),

        METHOD_DHT_PUT_SIGNED_AS => {
            let req: DhtPutSignedAsReq = decode!();
            owned_or_refuse!(req.identity);
            reply(request_id, api
                .dht_put_signed_as(req.identity, &req.value, req.ttl_secs)
                .await
           )
        }

        METHOD_CREATE_EPHEMERAL => {
            let options: tarnet_api::service::EphemeralOptions = decode!();
            match api.create_ephemeral_identity(options).await {
                Ok(sid) => {
                    shared
                        .ephemeral_owner
                        .lock()
                        .unwrap()
                        .insert(sid, client.id);
                    client.ephemerals.lock().unwrap().insert(sid);
                    ok_response(request_id, &encode_payload(&sid))
                }
                Err(e) => err_response(request_id, &e.to_string()),
            }
        }

        METHOD_DROP_EPHEMERAL => {
            let sid: ServiceId = decode!();
            if !client.ephemerals.lock().unwrap().remove(&sid) {
                return err_response(request_id, "not a throwaway identity of this client");
            }
            shared.ephemeral_owner.lock().unwrap().remove(&sid);
            reply_unit(request_id, api.drop_ephemeral_identity(sid).await)
        }

        METHOD_CONNECTED_PEERS => {
            let peers = api.connected_peers().await;
            ok_response(request_id, &encode_payload(&peers))
        }

        METHOD_ROUTING_ENTRIES => {
            let entries = api.routing_entries().await;
            ok_response(request_id, &encode_payload(&entries))
        }

        METHOD_NODE_STATUS => {
            let status = api.node_status().await;
            ok_response(request_id, &encode_payload(&status))
        }

        METHOD_TNS_PUBLISH => {
            let (identity, label, records): (
                Option<String>,
                String,
                Vec<tarnet_api::service::TnsRecord>,
            ) = decode!();
            label_owned_or_refuse!(identity.as_deref());
            match api.tns_publish(identity.as_deref(), &label, records).await {
                Ok(()) => {
                    let mut published = published.lock().await;
                    let entry = (identity, label);
                    if !published.contains(&entry) {
                        published.push(entry);
                    }
                    ok_response(request_id, &[])
                }
                Err(e) => err_response(request_id, &e.to_string()),
            }
        }

        METHOD_TNS_RESOLVE => {
            let (zone, name): (ServiceId, String) = decode!();
            reply(request_id, api.tns_resolve(zone, &name).await)
        }

        METHOD_TNS_SET_LABEL => {
            let (identity, label, records, publish): (
                Option<String>,
                String,
                Vec<tarnet_api::service::TnsRecord>,
                bool,
            ) = decode!();
            label_owned_or_refuse!(identity.as_deref());
            reply_unit(request_id, api
                .tns_set_label(identity.as_deref(), &label, records, publish)
                .await
           )
        }

        METHOD_TNS_GET_LABEL => {
            let (identity, label): (Option<String>, String) = decode!();
            label_owned_or_refuse!(identity.as_deref());
            match api.tns_get_label(identity.as_deref(), &label).await {
                Ok(Some((records, publish))) => {
                    ok_response(request_id, &encode_payload(&(records, publish)))
                }
                Ok(None) => not_found_response(request_id),
                Err(e) => err_response(request_id, &e.to_string()),
            }
        }

        METHOD_TNS_REMOVE_LABEL => {
            let (identity, label): (Option<String>, String) = decode!();
            label_owned_or_refuse!(identity.as_deref());
            reply_unit(request_id, api.tns_remove_label(identity.as_deref(), &label).await)
        }

        METHOD_TNS_LIST_LABELS => {
            let identity: Option<String> = decode!();
            label_owned_or_refuse!(identity.as_deref());
            reply(request_id, api.tns_list_labels(identity.as_deref()).await)
        }

        METHOD_TNS_LOOKUP_LABEL => {
            let (zone, name): (ServiceId, String) = decode!();
            reply(request_id, api.tns_lookup_label(zone, &name).await)
        }

        METHOD_TNS_RESOLVE_NAME => {
            let name: String = decode!();
            reply(request_id, api.tns_resolve_name(&name).await)
        }

        METHOD_DEFAULT_SERVICE_ID => {
            let sid = api.default_service_id().await;
            ok_response(request_id, &encode_payload(&sid))
        }

        METHOD_LISTEN => {
            let req: ListenReq = decode!();
            owned_or_refuse!(req.service_id);
            match api
                .listen(req.service_id, req.mode, &req.port, req.options)
                .await
            {
                Ok(listener) => {
                    let resp = encode_payload(&register_listener(listeners, listener).await);
                    ok_response(request_id, &resp)
                }
                Err(e) => err_response(request_id, &e.to_string()),
            }
        }

        METHOD_CONNECT => {
            let (sid, mode, port): (ServiceId, PortMode, String) = decode!();
            match api.connect(sid, mode, &port).await {
                Ok(conn) => {
                    let resp = encode_payload(
                        &register_connection(conns, conn, permit.unwrap(), writer, true).await,
                    );
                    ok_response(request_id, &resp)
                }
                Err(e) => err_response(request_id, &e.to_string()),
            }
        }

        METHOD_ACCEPT => {
            let req: AcceptReq = decode!();
            let listener = {
                let guard = listeners.lock().await;
                guard.get(&req.listener_id).cloned()
            };
            let listener = match listener {
                Some(listener) => listener,
                None => return err_response(request_id, "unknown listener id"),
            };
            match api.accept(&listener).await {
                Ok(conn) => {
                    let resp = encode_payload(
                        &register_connection(conns, conn, permit.unwrap(), writer, false).await,
                    );
                    ok_response(request_id, &resp)
                }
                Err(e) => err_response(request_id, &e.to_string()),
            }
        }

        METHOD_LISTEN_HIDDEN => {
            let req: ListenHiddenReq = decode!();
            owned_or_refuse!(req.service_id);
            match api
                .listen_hidden(
                    req.service_id,
                    req.mode,
                    &req.port,
                    req.num_intro_points as usize,
                    req.options,
                )
                .await
            {
                Ok(listener) => {
                    let resp = encode_payload(&register_listener(listeners, listener).await);
                    ok_response(request_id, &resp)
                }
                Err(e) => err_response(request_id, &e.to_string()),
            }
        }

        METHOD_RESOLVE_IDENTITY => {
            let name: String = decode!();
            reply(request_id, api.resolve_identity(&name).await)
        }

        METHOD_CREATE_IDENTITY => {
            let (label, privacy, outbound_hops, scheme): (String, PrivacyLevel, u8, u8) = decode!();
            let Ok(scheme) = IdentityScheme::from_u8(scheme) else {
                return err_response(request_id, &format!("unknown identity scheme {scheme:#04x}"));
            };
            reply(request_id, api
                .create_identity(&label, privacy, outbound_hops, scheme)
                .await
           )
        }

        METHOD_CREATE_IDENTITY_WITH_KEYS => {
            let (label, privacy, outbound_hops, roots, signing): (String, PrivacyLevel, u8, Vec<u32>, Vec<u32>) =
                decode!();
            reply(request_id, api
                .create_identity_with_keys(&label, privacy, outbound_hops, &roots, &signing)
                .await
           )
        }

        METHOD_LIST_IDENTITIES => match api.list_identities().await {
            Ok(entries) => {
                // Other clients' throwaway identities are invisible.
                let ipc_entries: Vec<IdentityEntry> = entries
                    .into_iter()
                    .filter(|e| client.may_use(shared, &e.1))
                    .map(
                        |(
                            label,
                            service_id,
                            privacy,
                            outbound_hops,
                            scheme,
                            signing_algo,
                            kems,
                        )| IdentityEntry {
                            label,
                            service_id,
                            privacy,
                            outbound_hops,
                            scheme: scheme as u8,
                            signing_algo: signing_algo as u8,
                            kem_algos: kems.iter().map(|k| k.as_u8()).collect(),
                        },
                    )
                    .collect();
                ok_response(request_id, &encode_payload(&ipc_entries))
            }
            Err(e) => err_response(request_id, &e.to_string()),
        },

        METHOD_DELETE_IDENTITY => {
            let label: String = decode!();
            reply_unit(request_id, api.delete_identity(&label).await)
        }

        METHOD_UPDATE_IDENTITY => {
            let (label, privacy, outbound_hops): (String, PrivacyLevel, u8) =
                decode!();
            match api.update_identity(&label, privacy, outbound_hops).await {
                Ok((old_privacy, old_hops)) => {
                    ok_response(request_id, &encode_payload(&(old_privacy, old_hops)))
                }
                Err(e) => err_response(request_id, &e.to_string()),
            }
        }

        METHOD_SET_IDENTITY_HOLD => {
            let (label, secs): (String, Option<u32>) = decode!();
            reply(request_id, api.set_identity_hold(&label, secs).await)
        }

        METHOD_SOCKS_ADDR => reply(request_id, api.socks_addr().await),

        METHOD_CONNECT_TO => {
            let (target, mode, port): (String, PortMode, String) = decode!();
            match api.connect_to(&target, mode, &port).await {
                Ok(conn) => {
                    let resp = encode_payload(
                        &register_connection(conns, conn, permit.unwrap(), writer, true).await,
                    );
                    ok_response(request_id, &resp)
                }
                Err(e) => err_response(request_id, &e.to_string()),
            }
        }

        METHOD_POOL_JOIN => {
            let (name, kind): (String, tarnet_api::service::PoolKind) =
                decode!();
            reply(request_id, api.pool_join(&name, kind).await)
        }

        METHOD_POOL_LEAVE => {
            let name: String = decode!();
            reply_unit(request_id, api.pool_leave(&name).await)
        }

        METHOD_POOL_LIST => reply(request_id, api.pool_list().await),

        METHOD_POOL_REGISTER => {
            let (pool, service, identity, port, opts): (
                String,
                String,
                Option<String>,
                String,
                tarnet_api::service::PoolRegisterOptions,
            ) = decode!();
            label_owned_or_refuse!(identity.as_deref());
            reply(request_id, api
                .pool_register(&pool, &service, identity.as_deref(), &port, opts)
                .await
           )
        }

        METHOD_POOL_WITHDRAW => {
            let claim: tarnet_api::service::PoolClaim = decode!();
            reply_unit(request_id, api.pool_withdraw(claim).await)
        }

        METHOD_POOL_RESOLVE => {
            let (pool, service, timeout): (String, String, u32) = decode!();
            reply(request_id, api.pool_resolve(&pool, &service, timeout).await)
        }

        METHOD_POOL_CATALOG => {
            let (pool, timeout): (String, u32) = decode!();
            reply(request_id, api.pool_catalog(&pool, timeout).await)
        }

        _ => unsupported_response(request_id, &format!("unknown method 0x{method:04x}")),
    }
}

/// The daemon doesn't offer this (an unknown method, or one this build
/// lacks): clients see `ApiError::Unsupported`.
fn unsupported_response(request_id: u32, what: &str) -> IpcFrame {
    IpcFrame::Response {
        request_id,
        status: STATUS_UNSUPPORTED,
        payload: what.as_bytes().to_vec(),
    }
}

fn ok_response(request_id: u32, payload: &[u8]) -> IpcFrame {
    IpcFrame::Response {
        request_id,
        status: STATUS_OK,
        payload: payload.to_vec(),
    }
}

/// Answer with the encoded value, or the error text.
fn reply<T: serde::Serialize>(request_id: u32, result: ApiResult<T>) -> IpcFrame {
    match result {
        Ok(v) => ok_response(request_id, &encode_payload(&v)),
        Err(ApiError::Unsupported(m)) => unsupported_response(request_id, &m),
        Err(e) => err_response(request_id, &e.to_string()),
    }
}

/// Answer with an empty OK, or the error text.
fn reply_unit(request_id: u32, result: ApiResult<()>) -> IpcFrame {
    match result {
        Ok(()) => ok_response(request_id, &[]),
        Err(ApiError::Unsupported(m)) => unsupported_response(request_id, &m),
        Err(e) => err_response(request_id, &e.to_string()),
    }
}

fn not_found_response(request_id: u32) -> IpcFrame {
    IpcFrame::Response {
        request_id,
        status: STATUS_NOT_FOUND,
        payload: Vec::new(),
    }
}

fn err_response(request_id: u32, msg: &str) -> IpcFrame {
    IpcFrame::Response {
        request_id,
        status: STATUS_ERROR,
        payload: msg.as_bytes().to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tarnet_api::service::ListenerOptions;

    fn client(id: u64) -> ClientState {
        ClientState {
            id,
            raw: Default::default(),
            watched: Default::default(),
            ephemerals: Default::default(),
            ipc_version: Default::default(),
        }
    }

    #[test]
    fn clients_hear_only_their_own_events() {
        let a = client(1);
        let b = client(2);
        let key = DhtId([7; 64]);
        a.watched.lock().unwrap().insert(key);
        let watch = NodeEvent::Watch(tarnet_api::service::WatchEvent {
            key,
            signer: PeerId([0; 64]),
            value: Vec::new(),
        });
        assert!(a.wants(&watch));
        assert!(!b.wants(&watch));
        let data = NodeEvent::Data {
            peer: PeerId([0; 64]),
            payload: Vec::new(),
        };
        assert!(!a.wants(&data), "raw events are opt-in");
        a.raw.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(a.wants(&data));
        assert!(!b.wants(&data));
    }

    #[test]
    fn a_watch_is_dropped_only_by_its_last_watcher() {
        let shared = Shared::default();
        let key = DhtId([9; 64]);
        *shared.watch_counts.lock().unwrap().entry(key).or_insert(0) += 2;
        assert!(
            !release_watch(&shared, &key),
            "another client still watches"
        );
        assert!(release_watch(&shared, &key));
        assert!(!release_watch(&shared, &key), "nothing left to release");
    }

    #[test]
    fn another_clients_throwaway_is_off_limits() {
        let shared = Shared::default();
        let sid = ServiceId([3; 64]);
        shared.ephemeral_owner.lock().unwrap().insert(sid, 1);
        assert!(client(1).may_use(&shared, &sid));
        assert!(!client(2).may_use(&shared, &sid));
        assert!(
            client(2).may_use(&shared, &ServiceId([4; 64])),
            "ordinary identities are shared"
        );
    }

    #[tokio::test]
    async fn application_quota_is_shared_and_released() {
        let mut quotas = ApplicationQuotas::default();
        let first_session = quotas.for_process(1000, Some(42));
        let second_session = quotas.for_process(1000, Some(42));
        let other_process = quotas.for_process(1000, Some(43));
        let mut permits = Vec::new();
        for _ in 0..MAX_CONNECTIONS_PER_APPLICATION {
            permits.push(first_session.clone().try_acquire_owned().unwrap());
        }
        assert!(second_session.clone().try_acquire_owned().is_err());
        assert!(other_process.clone().try_acquire_owned().is_ok());
        permits.pop();
        let permit = second_session.clone().try_acquire_owned().unwrap();

        // A real registered connection owns the slot until close/EOF cleanup.
        let (server, _client) = UnixStream::pair().unwrap();
        let (_, writer) = server.into_split();
        let writer = Arc::new(Mutex::new(writer));
        let conns = Arc::new(Mutex::new(HashMap::new()));
        let (incoming_tx, incoming_rx) = tokio::sync::mpsc::channel(1);
        let conn = Connection::new(
            ServiceId::LOCAL,
            PortMode::ReliableOrdered,
            "test".into(),
            1,
            tokio::sync::mpsc::channel(1).0,
            incoming_rx,
        );
        let response = register_connection(&conns, conn, permit, &writer, true).await;
        assert!(second_session.clone().try_acquire_owned().is_err());
        let entry = conns.lock().await.remove(&response.conn_id).unwrap();
        entry.relay.abort();
        drop(entry);
        assert!(second_session.clone().try_acquire_owned().is_ok());
        drop(incoming_tx);
        drop(permits);
        assert_eq!(
            first_session.available_permits(),
            MAX_CONNECTIONS_PER_APPLICATION
        );
    }

    #[tokio::test]
    async fn concurrent_sessions_cannot_overrun_application_quota() {
        let quota = ApplicationQuotas::default().for_process(1000, Some(42));
        let mut requests = tokio::task::JoinSet::new();
        for _ in 0..1100 {
            let quota = quota.clone();
            requests.spawn(async move { quota.try_acquire_owned().ok() });
        }
        let mut permits = Vec::new();
        while let Some(result) = requests.join_next().await {
            if let Some(permit) = result.unwrap() {
                permits.push(permit);
            }
        }
        assert_eq!(permits.len(), MAX_CONNECTIONS_PER_APPLICATION);
        drop(permits);
        assert_eq!(quota.available_permits(), MAX_CONNECTIONS_PER_APPLICATION);
    }

    #[test]
    fn allocated_client_conn_ids_are_nonzero_and_unique() {
        let mut conns = HashMap::new();
        for _ in 0..512 {
            let conn_id = allocate_client_conn_id(&conns);
            assert_ne!(conn_id, 0);
            assert!(!conns.contains_key(&conn_id));
            conns.insert(
                conn_id,
                Arc::new(Connection::new(
                    ServiceId::LOCAL,
                    PortMode::ReliableOrdered,
                    "test".to_string(),
                    conn_id,
                    tokio::sync::mpsc::channel(1).0,
                    tokio::sync::mpsc::channel(1).1,
                )),
            );
        }
    }

    /// Regression guard for a real bug: the per-IPC-client reader loop must
    /// process METHOD_CONN_SEND frames sequentially. Spawning a task per frame
    /// races them on `conns.lock()` + `conn.send().await`, reordering bytes on
    /// a single circuit connection (e.g. a WS upload). This bug shipped from
    /// the initial commit and stayed hidden because expose runs in-process and
    /// never crosses METHOD_CONN_SEND; only IPC consumers (tunnel/tarify/socks)
    /// exercise it.
    ///
    /// A behavioural test would need a ~200-line ServiceApi mock plus a Unix
    /// socket harness; this structural check is the highest-leverage guard for
    /// the exact class — any future spawn inside this handler trips it.
    #[test]
    fn conn_send_handler_stays_inline() {
        let src = include_str!("ipc_server.rs");
        let start = src
            .find("METHOD_CONN_SEND =>")
            .expect("METHOD_CONN_SEND arm must exist");
        let after = &src[start + "METHOD_CONN_SEND =>".len()..];
        // The arm ends at the next `METHOD_` match in this dispatch block.
        let end = after
            .find("METHOD_")
            .expect("there should be a sibling arm after METHOD_CONN_SEND");
        let arm = &after[..end];
        assert!(
            !arm.contains("tokio::spawn"),
            "METHOD_CONN_SEND must be handled inline to preserve per-stream \
             send ordering. Spawning a task per frame races on the conn lock \
             and reorders bytes. Arm text:\n{}",
            arm
        );
    }

    /// Regression guard for the tunnel-restart bug: when a client (tunnel CLI,
    /// tarify, socks) drops its Connection — e.g. `pipe_tcp` sees the backend
    /// EOF after a server restart — it sends METHOD_CONN_CLOSE. The daemon must
    /// then drop the endpoint `Connection` so its backward task fires StreamEnd
    /// upstream and the initiator resets its client socket. Removing the conn
    /// from the table is NOT enough: the recv-relay task holds a second
    /// `Arc<Connection>` blocked in `recv()`, so the handler must also abort the
    /// relay. Without the abort, the stale stream lingers and a reused
    /// connection hangs until timeout (the reported symptom).
    ///
    /// A behavioural test would need a ServiceApi mock plus a Unix socket
    /// harness; this structural check guards the exact regression.
    #[test]
    fn conn_close_handler_aborts_recv_relay() {
        let src = include_str!("ipc_server.rs");
        let start = src
            .find("METHOD_CONN_CLOSE =>")
            .expect("METHOD_CONN_CLOSE arm must exist");
        let after = &src[start + "METHOD_CONN_CLOSE =>".len()..];
        let end = after
            .find("METHOD_")
            .expect("there should be a sibling arm after METHOD_CONN_CLOSE");
        let arm = &after[..end];
        assert!(
            arm.contains(".relay.abort()"),
            "METHOD_CONN_CLOSE must abort the recv-relay so the endpoint \
             Connection drops and StreamEnd propagates. Just removing the conn \
             from the table leaves the relay holding an Arc, so the stream never \
             tears down and a reused connection hangs. Arm text:\n{}",
            arm
        );
    }

    /// The recv-relay's abort handle must be stored when the connection is
    /// registered, otherwise `conn_close_handler_aborts_recv_relay` has nothing
    /// to abort. Guards the `register_connection` -> `ConnEntry { relay }` wiring.
    #[test]
    fn register_connection_stores_relay_handle() {
        let src = include_str!("ipc_server.rs");
        let start = src
            .find("async fn register_connection")
            .expect("register_connection must exist");
        let body = &src[start..start + 1200.min(src.len() - start)];
        assert!(
            body.contains("spawn_conn_recv_relay") && body.contains("relay"),
            "register_connection must capture the recv-relay abort handle into \
             the ConnEntry so METHOD_CONN_CLOSE can stop it. Body:\n{}",
            body
        );
    }

    #[test]
    fn allocated_client_listener_ids_are_nonzero_and_unique() {
        let mut listeners = HashMap::new();
        for _ in 0..512 {
            let listener_id = allocate_client_listener_id(&listeners);
            assert_ne!(listener_id, 0);
            assert!(!listeners.contains_key(&listener_id));
            listeners.insert(
                listener_id,
                Listener {
                    id: listener_id,
                    service_id: ServiceId::LOCAL,
                    mode: PortMode::ReliableOrdered,
                    port: "80".to_string(),
                    options: ListenerOptions::default(),
                },
            );
        }
    }
}
