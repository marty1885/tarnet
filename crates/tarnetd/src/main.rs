mod config;
mod ipc_server;
mod local_api;
mod mdns;
mod qos;
mod stun;

use std::path::PathBuf;
use std::sync::Arc;

use tarnet::identity::Keypair;
use tarnet::node::Node;
use tarnet::state::{StateDb, StorageLimits};
use tarnet::transport::tcp::TcpDiscovery;
use tarnet::transport::MultiDiscovery;
use tarnet::types::ScopedAddress;
use tarnet_api::service::ServiceApi;
use tokio::sync::{mpsc, Notify};

use config::{CliOverrides, ResolvedConfig};

/// mDNS dials in progress, by peer and interface: the addresses still to try
/// and those already tried. mDNS often reports a peer's addresses over
/// several resolutions in quick succession; one that arrives while a dial
/// is running joins its queue rather than being dropped or opening a
/// second link.
#[derive(Default)]
struct MdnsDials(std::sync::Mutex<std::collections::HashMap<String, MdnsDial>>);

#[derive(Default)]
struct MdnsDial {
    queue: std::collections::VecDeque<std::net::SocketAddr>,
    tried: std::collections::HashSet<std::net::SocketAddr>,
}

impl MdnsDials {
    /// Queue `addrs` for `key`. True if no dial was running: the caller
    /// starts one.
    fn offer(&self, key: &str, addrs: &[std::net::SocketAddr]) -> bool {
        let mut map = self.0.lock().unwrap();
        let fresh = !map.contains_key(key);
        let dial = map.entry(key.to_string()).or_default();
        for addr in addrs {
            if !dial.tried.contains(addr) && !dial.queue.contains(addr) {
                dial.queue.push_back(*addr);
            }
        }
        fresh
    }

    /// The next address to try, or none (and the dial is over) when the
    /// queue is empty. Ending under the lock means an address offered at
    /// the same moment starts a new dial instead of being lost.
    fn next(&self, key: &str) -> Option<std::net::SocketAddr> {
        let mut map = self.0.lock().unwrap();
        let dial = map.get_mut(key)?;
        match dial.queue.pop_front() {
            Some(addr) => {
                dial.tried.insert(addr);
                Some(addr)
            }
            None => {
                map.remove(key);
                None
            }
        }
    }

    fn finish(&self, key: &str) {
        self.0.lock().unwrap().remove(key);
    }
}

/// How long one mDNS address gets to accept a TCP connection.
const MDNS_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

fn main() {
    #[cfg(all(target_os = "macos", feature = "bluetooth"))]
    {
        use std::ffi::{c_char, CString};
        use std::os::unix::ffi::OsStrExt;

        extern "C" {
            fn tarnet_bluetooth_main(mode: *const c_char, value: *const c_char);
        }

        let mut args = std::env::args_os().skip(1);
        if args.next().as_deref() == Some(tarnet::transport::bluetooth::CHILD_MODE.as_ref()) {
            let Some((mode, value)) = args.next().zip(args.next()) else {
                std::process::exit(2);
            };
            let mode = CString::new(mode.as_bytes()).expect("OS argument contains no NUL");
            let value = CString::new(value.as_bytes()).expect("OS argument contains no NUL");
            // Both C strings remain valid for the Swift entry point's lifetime.
            unsafe { tarnet_bluetooth_main(mode.as_ptr(), value.as_ptr()) };
            return;
        }
    }
    run();
}

/// Build the runtime (as `#[tokio::main]` would) with every thread raised
/// to a responsive scheduling class, and run the daemon on it.
fn run() {
    qos::prefer_responsiveness();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .on_thread_start(qos::prefer_responsiveness)
        .build()
        .expect("failed to start the async runtime")
        .block_on(daemon());
}

async fn daemon() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let args: Vec<String> = std::env::args().collect();
    let (data_dir, config_dir, cli) = parse_cli(&args[1..]);

    let data_dir = data_dir.unwrap_or_else(tarnet_api::ipc::default_data_dir);
    let config_dir = config_dir.unwrap_or_else(tarnet_api::ipc::default_config_dir);

    // Ensure directories exist
    std::fs::create_dir_all(&data_dir).unwrap_or_else(|e| {
        eprintln!("Failed to create data dir {}: {}", data_dir.display(), e);
        std::process::exit(1);
    });
    // The data directory holds every identity's seed (state.redb) and the
    // machine key: only this user may enter it.
    private_dir(&data_dir);
    tarnet::state::warn_retired_state(&data_dir);
    std::fs::create_dir_all(&config_dir).unwrap_or_else(|e| {
        eprintln!(
            "Failed to create config dir {}: {}",
            config_dir.display(),
            e
        );
        std::process::exit(1);
    });
    let services_dir = tarnet_api::ipc::services_dir_for(&config_dir);
    std::fs::create_dir_all(&services_dir).ok();

    // Write defaults reference file
    config::write_defaults_file(&config_dir);

    // Load config file
    let config_path = tarnet_api::ipc::config_path_for(&config_dir);
    let config_found = config_path.exists();
    let cfg = match config::load_config(&config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{}", e);
            std::process::exit(1);
        }
    };

    // Signature algorithms first: identity defaults are checked against the
    // trust lists that remain.
    let suite_refuse = tarnet::identity::policy::set_refused(&cfg.crypto.refuse).unwrap_or_else(|error| {
        eprintln!("Invalid [crypto] section: {error}");
        std::process::exit(1);
    });
    let identity_defaults = tarnet::identity::policy::RootedDefaults::from_names(
        cfg.identity.default_roots.as_deref(),
        cfg.identity.default_signing.as_deref(),
    ).unwrap_or_else(|error| {
        eprintln!("Invalid identity defaults: {error}");
        std::process::exit(1);
    });
    tarnet::identity::policy::set_defaults(identity_defaults.clone());
    let suite_policy = tarnet::suite::SuitePolicy::refusing(&suite_refuse).unwrap_or_else(|error| {
        eprintln!("Invalid [crypto] section: {error}");
        std::process::exit(1);
    });
    // Always say what is in force, so an emergency refusal is visibly in
    // effect (or visibly not).
    let names = |l: Vec<u32>| l.into_iter().map(tarnet_api::bundle::name).collect::<Vec<_>>();
    let msg = format!(
        "crypto policy: hashes {:?}, ciphers {:?}, KEMs {:?}; signatures: roots {:?}, everyday {:?}, machine {:?}, direct {:?}",
        suite_policy.hashes(),
        suite_policy.ciphers(),
        suite_policy.kems(),
        names(tarnet::identity::policy::roots()),
        names(tarnet::identity::policy::signing()),
        names(tarnet::identity::policy::machine()),
        names(tarnet::identity::policy::direct()),
    );
    if cfg.crypto.refuse.is_empty() {
        log::info!("{msg}");
    } else {
        log::warn!("refusing {:?}; {msg}", cfg.crypto.refuse);
    }
    tarnet::suite::set_policy(suite_policy);
    let opts = config::resolve(&data_dir, &config_dir, cfg, cli);

    let identity = load_or_generate_identity(&opts.identity_path);
    let db = Arc::new(StateDb::open(&opts.state_path).unwrap_or_else(|e| {
        eprintln!(
            "Failed to open state DB at {}: {}",
            opts.state_path.display(),
            e
        );
        std::process::exit(1);
    }));
    let peer_id = identity.peer_id();

    #[allow(unused_mut)]
    let mut node = Node::with_db_and_identity_defaults(
        identity,
        db.clone(),
        StorageLimits::default(),
        identity_defaults,
    );
    let firewall_path = config_dir.join("firewall.conf");
    if let Err(e) = config::load_firewall(&node, &firewall_path).await {
        eprintln!("Failed to load firewall: {e}");
        std::process::exit(1);
    }
    node.set_link_limits(opts.max_inbound, opts.max_outbound);
    node.set_link_floor(opts.link_floor);
    node.set_bandwidth_limits(opts.upload_limit, opts.download_limit);
    node.set_dht_store(opts.dht_store);
    node.set_record_ttl(opts.record_ttl);
    node.set_client_only(opts.client_only);
    node.set_landmark_config(tarnet::node::LandmarkConfig {
        mode: opts.landmark,
        ..Default::default()
    })
    .await;
    if opts.route_budget != tarnet::routing::B_MIN {
        log::warn!(
            "Routing table budget {} differs from the network-wide {}",
            opts.route_budget,
            tarnet::routing::B_MIN
        );
    }
    node.set_route_budget(opts.route_budget).await;
    if opts.landmark == tarnet::node::LandmarkMode::Always && (!opts.dht_store || opts.client_only) {
        log::warn!("landmark = \"always\" on a node that doesn't qualify by default");
    }

    let tcp_discovery = if opts.listen_addrs.is_empty() {
        None
    } else {
        Some(
            TcpDiscovery::bind(&opts.listen_addrs)
                .await
                .expect("Failed to bind TCP"),
        )
    };
    let local_addrs = tcp_discovery
        .as_ref()
        .map(|discovery| discovery.local_addrs())
        .unwrap_or_default()
        .to_vec();

    // Enable mainline DHT bootstrap announcing if requested
    #[cfg(feature = "mainline-bootstrap")]
    if opts.mainline {
        if let Some(first) = local_addrs.first() {
            node.enable_mainline(first.port());
        }
    }

    // Enable WebRTC if configured
    if opts.webrtc_enabled && !opts.webrtc_stun.is_empty() {
        match node.enable_webrtc(opts.webrtc_stun.clone()) {
            Ok(()) => log::info!(
                "WebRTC enabled with {} STUN servers",
                opts.webrtc_stun.len()
            ),
            Err(e) => log::warn!("Failed to enable WebRTC: {}", e),
        }
    }

    let node = Arc::new(node);

    // Create the service API BEFORE starting the node (takes receivers)
    let socks_addrs = if opts.socks_enabled {
        opts.socks_bind.clone()
    } else {
        Vec::new()
    };
    let api = Arc::new(local_api::LocalServiceApi::with_db(node.clone(), db, socks_addrs).await);

    // Build hello addresses: only advertise TCP if explicitly opted in.
    // Loopback, link-local, and private addresses never go in hello records —
    // mDNS handles LAN discovery, and the handshake verifies identity.
    let mut global_addrs = Vec::new();
    let mut public_display = "not advertised".to_string();

    if opts.tcp_advertise {
        if let Some(ref public) = opts.tcp_public_addr {
            let addr: std::net::SocketAddr = public.parse().unwrap_or_else(|e| {
                eprintln!("Invalid public_addr '{}': {}", public, e);
                std::process::exit(1);
            });
            global_addrs.push(ScopedAddress::global_from_socket_addr(addr));
            public_display = format!("{} (explicit)", public);
        } else if !opts.tcp_stun.is_empty() {
            let port = local_addrs[0].port();
            match stun::query_public_addr(&opts.tcp_stun, port).await {
                Some(public) => {
                    log::info!("STUN detected public address: {}", public);
                    global_addrs.push(ScopedAddress::global_from_socket_addr(public));
                    public_display = format!("{} (via STUN)", public);
                }
                None => {
                    log::warn!("STUN query failed, no TCP address advertised");
                    public_display = "STUN failed, not advertised".to_string();
                }
            }
        }
    }

    // Add WebSocket public URL to hello addresses if configured
    if let Some(ref ws_url) = opts.ws_public_url {
        global_addrs.push(ScopedAddress::from_ws_url(ws_url));
    }

    node.set_global_addrs(global_addrs).await;

    let address = tarnet_api::types::encode_base32(&node.default_service_address().await);

    // Startup banner
    print_banner(
        &opts,
        &address,
        &peer_id,
        &local_addrs,
        &config_path,
        config_found,
        &public_display,
    );

    #[cfg(feature = "mainline-bootstrap")]
    if opts.mainline {
        let mainline_addr = tarnet::bootstrap::format_mainline_addr(&peer_id);
        eprintln!();
        eprintln!("  Bootstrap this node from anywhere with internet access:");
        eprintln!("    tarnetd --bootstrap {}", mainline_addr);
    }
    eprintln!();

    // Shared reload notifier: triggered by IPC reload command or SIGHUP.
    let reload_notify = Arc::new(Notify::new());

    // Forward SIGHUP into the reload notifier.
    {
        let notify = reload_notify.clone();
        tokio::spawn(async move {
            let mut sig =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).unwrap();
            loop {
                sig.recv().await;
                notify.notify_waiters();
            }
        });
    }

    // Create expose reload channel (IPC → expose with error feedback).
    let (expose_reload_tx, expose_reload_rx) = tokio::sync::mpsc::channel(4);

    // Start the IPC server
    let ipc_api = api.clone() as Arc<dyn tarnet_api::service::ServiceApi>;
    let socket_path = opts.socket_path.clone();
    let ipc_reload = reload_notify.clone();
    let ipc_expose_tx = if opts.expose_enabled {
        Some(expose_reload_tx.clone())
    } else {
        None
    };
    tokio::spawn(async move {
        if let Err(e) =
            ipc_server::run_ipc_server(socket_path, ipc_api, ipc_reload, ipc_expose_tx).await
        {
            log::error!("IPC server error: {}", e);
        }
    });

    // Start SOCKS5 proxy
    let _socks_shutdown = if opts.socks_enabled {
        let socks_api = api.clone();
        let (shutdown_tx, shutdown_rx) = mpsc::channel(1);
        let bind_addrs = opts.socks_bind.clone();
        let allow_clearnet = opts.socks_allow_clearnet;
        tokio::spawn(async move {
            match tarnet_socks::proxy::run_proxy(
                socks_api,
                &bind_addrs,
                allow_clearnet,
                shutdown_rx,
            )
            .await
            {
                Ok(addrs) => {
                    for addr in &addrs {
                        log::info!("SOCKS5 proxy running on {}", addr);
                    }
                }
                Err(e) => log::error!("Failed to start SOCKS5 proxy: {}", e),
            }
        });
        Some(shutdown_tx)
    } else {
        None
    };

    // Start expose service
    if opts.expose_enabled {
        let expose_api = api.clone();
        let expose_dir = opts.expose_dir.clone();
        tokio::spawn(async move {
            tarnet_expose::expose::run_expose(expose_api, expose_dir, expose_reload_rx).await;
        });
    }

    // Reload the firewall and bandwidth limits on SIGHUP / IPC reload.
    {
        let reload = reload_notify.clone();
        let config_path = opts.config_dir.join("tarnetd.toml");
        let node_ref = node.clone();
        tokio::spawn(async move {
            loop {
                reload.notified().await;
                if let Err(e) = config::load_firewall(&node_ref, &firewall_path).await {
                    log::warn!("Failed to reload firewall, keeping active rules: {e}");
                }
                match config::load_config(&config_path) {
                    Ok(cfg) => {
                        let ul =
                            tarnet::bandwidth::parse_bandwidth(&cfg.core.upload_limit).unwrap_or(0);
                        let dl = tarnet::bandwidth::parse_bandwidth(&cfg.core.download_limit)
                            .unwrap_or(0);
                        node_ref.update_bandwidth_limits(ul, dl).await;
                        log::info!(
                            "Bandwidth limits reloaded: upload={} B/s, download={} B/s (0=unlimited)",
                            ul,
                            dl,
                        );
                    }
                    Err(e) => {
                        log::warn!("Failed to reload config for bandwidth limits: {}", e);
                    }
                }
            }
        });
    }

    // Start mDNS discovery
    let _mdns_handle = if opts.mdns {
        let peer_hex = format!("{}", peer_id);
        match mdns::start(&peer_hex, &local_addrs) {
            Ok((mut rx, handle)) => {
                let event_tx = node.event_sender();
                let identity_for_mdns = node.identity_clone();
                let mdns_node = node.clone();
                // Coalesce repeated resolutions for a peer on the same interface.
                let dials = Arc::new(MdnsDials::default());
                tokio::spawn(async move {
                    while let Some((peer_prefix, addrs)) = rx.recv().await {
                        let mut by_scope = std::collections::BTreeMap::<u32, Vec<_>>::new();
                        for addr in addrs {
                            let scope = match addr {
                                std::net::SocketAddr::V6(v6) if v6.ip().is_unicast_link_local() => {
                                    if mdns_node.has_link_local_tcp(&peer_prefix, v6).await {
                                        continue;
                                    }
                                    v6.scope_id()
                                }
                                _ => 0,
                            };
                            by_scope.entry(scope).or_default().push(addr);
                        }
                        for (scope, addrs) in by_scope {
                            // A Bluetooth or WebRTC link does not replace the
                            // LAN TCP link advertised by mDNS.
                            let mut missing = Vec::new();
                            for addr in addrs {
                                if !mdns_node.has_tcp_peer_addr(&peer_prefix, addr).await {
                                    missing.push(addr);
                                }
                            }
                            if missing.is_empty() { continue; }
                            // A separate queue per IPv6 interface lets a wired link
                            // be discovered alongside existing links to the peer.
                            let key = if peer_prefix.is_empty() {
                                missing[0].to_string()
                            } else {
                                format!("{peer_prefix}%{scope}")
                            };
                            if !dials.offer(&key, &missing) {
                                continue;
                            }
                            let peer_prefix = peer_prefix.clone();
                            let tx = event_tx.clone();
                            let id = identity_for_mdns.clone();
                            let dials = dials.clone();
                            tokio::spawn(async move {
                                while let Some(addr) = dials.next(&key) {
                                    log::info!("mDNS: connecting to discovered peer at {}", addr);
                                    let stream = match tokio::time::timeout(
                                        MDNS_CONNECT_TIMEOUT,
                                        tokio::net::TcpStream::connect(addr),
                                    )
                                    .await
                                    {
                                        Ok(Ok(stream)) => stream,
                                        Ok(Err(e)) => {
                                            log::info!("mDNS: could not connect to {}: {}", addr, e);
                                            continue;
                                        }
                                        Err(_) => {
                                            log::info!("mDNS: connecting to {} timed out", addr);
                                            continue;
                                        }
                                    };
                                    let _ = stream.set_nodelay(true);
                                    let transport: Box<dyn tarnet::transport::Transport> =
                                        Box::new(tarnet::transport::tcp::TcpTransport::new(stream));
                                    match tarnet::link::PeerLink::initiator(transport, &id, None).await {
                                        Ok(link) if peer_prefix.is_empty()
                                            || link.remote_peer().to_string().starts_with(&peer_prefix) => {
                                            let link = Arc::new(link);
                                            log::info!("mDNS: connected to {:?} at {}", link.remote_peer(), addr);
                                            let _ = tx
                                                .send(tarnet::node::NodeEvent::LinkUp(link.remote_peer(), link))
                                                .await;
                                        }
                                        Ok(_) => {
                                            log::warn!("mDNS: peer at {} did not match {}", addr, peer_prefix);
                                            continue;
                                        }
                                        // The peer answered: its other addresses
                                        // reach the same node and would fail alike.
                                        Err(e) => log::warn!("mDNS: handshake with {} failed: {}", addr, e),
                                    }
                                    dials.finish(&key);
                                    break;
                                }
                            });
                        }
                    }
                });
                Some(handle)
            }
            Err(e) => {
                log::warn!("Failed to start mDNS: {}", e);
                None
            }
        }
    } else {
        None
    };

    // Periodic status logging
    let status_api = api.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
        interval.tick().await;
        loop {
            interval.tick().await;
            let peers = status_api.connected_peers().await;
            let routes = status_api.routing_entries().await;
            log::info!(
                "Status: {} direct peers, {} known routes",
                peers.len(),
                routes.len()
            );
        }
    });

    let mut discoveries: Vec<Box<dyn tarnet::transport::Discovery>> = Vec::new();
    if opts.ws_enabled {
        let ws_discovery =
            tarnet::transport::ws::WsDiscovery::bind(&opts.ws_listen, opts.ws_path.clone())
                .await
                .expect("Failed to bind WebSocket");
        log::info!(
            "WebSocket listening on {} (path: {})",
            ws_discovery.local_addr(),
            ws_discovery.path(),
        );
        discoveries.push(Box::new(ws_discovery));
    } else if opts.ws_connector {
        discoveries.push(Box::new(tarnet::transport::ws::WsConnector::new()));
    }
    if let Some(tcp_discovery) = tcp_discovery {
        discoveries.push(Box::new(tcp_discovery));
    }
    let discovery = MultiDiscovery::new(discoveries);
    if opts.bluetooth {
        #[cfg(all(feature = "bluetooth", any(target_os = "linux", target_os = "macos")))]
        discovery.add_when_ready(async {
            match tarnet::transport::bluetooth::BluetoothDiscovery::open().await {
                Ok(bluetooth) => {
                    log::info!("Bluetooth listener ready");
                    Some(Box::new(bluetooth) as Box<dyn tarnet::transport::Discovery>)
                }
                Err(error) => {
                    log::warn!("Bluetooth unavailable: {error}");
                    None
                }
            }
        });
        #[cfg(not(all(feature = "bluetooth", any(target_os = "linux", target_os = "macos"))))]
        log::warn!("Bluetooth requires a macOS or Linux build with the bluetooth feature");
    }

    // Run the overlay node (blocking)
    if let Err(e) = node.run(Box::new(discovery), opts.bootstrap, opts.discovery).await {
        log::error!("Node error: {}", e);
        std::process::exit(1);
    }
}

fn print_banner(
    opts: &ResolvedConfig,
    address: &str,
    peer_id: &tarnet_api::types::PeerId,
    local_addrs: &[std::net::SocketAddr],
    config_path: &std::path::Path,
    config_found: bool,
    public_display: &str,
) {
    eprintln!("=== tarnetd ===");
    eprintln!("  Address:   {}", address);
    eprintln!("  PeerId:    {}", peer_id);
    eprintln!("  Data:      {}", opts.data_dir.display());
    let config_status = if config_found {
        ""
    } else {
        " (not found, using defaults)"
    };
    eprintln!("  Config:    {}{}", config_path.display(), config_status);
    for addr in local_addrs {
        eprintln!("  TCP:       {}", addr);
    }
    eprintln!("  Public:    {}", public_display);
    if opts.webrtc_enabled {
        eprintln!(
            "  WebRTC:    enabled ({} STUN servers)",
            opts.webrtc_stun.len()
        );
    } else {
        eprintln!("  WebRTC:    disabled");
    }
    if opts.ws_enabled {
        match &opts.ws_public_url {
            Some(url) => eprintln!(
                "  WS:        {} (path: {}, public: {})",
                opts.ws_listen, opts.ws_path, url
            ),
            None => eprintln!(
                "  WS:        {} (path: {}, not advertised)",
                opts.ws_listen, opts.ws_path
            ),
        }
    }
    let inbound_str = if opts.max_inbound == 0 {
        "unlimited".to_string()
    } else {
        opts.max_inbound.to_string()
    };
    let outbound_str = if opts.max_outbound == 0 {
        "unlimited".to_string()
    } else {
        opts.max_outbound.to_string()
    };
    eprintln!(
        "  Links:     max {} inbound, {} outbound",
        inbound_str, outbound_str
    );
    let ul_str = if opts.upload_limit == 0 {
        "unlimited".to_string()
    } else {
        format_bandwidth(opts.upload_limit)
    };
    let dl_str = if opts.download_limit == 0 {
        "unlimited".to_string()
    } else {
        format_bandwidth(opts.download_limit)
    };
    eprintln!("  Bandwidth: up {} / down {}", ul_str, dl_str);
    eprintln!(
        "  mDNS:      {}",
        if opts.mdns { "enabled" } else { "disabled" }
    );
    eprintln!("  IPC:       {}", opts.socket_path.display());
    if opts.socks_enabled {
        let addrs: Vec<String> = opts.socks_bind.iter().map(|a| a.to_string()).collect();
        eprintln!("  SOCKS5:    {}", addrs.join(", "));
    }
    if opts.expose_enabled {
        eprintln!("  Expose:    {}", opts.expose_dir.display());
    }
    if !opts.bootstrap.is_empty() {
        eprintln!("  Bootstrap: {:?}", opts.bootstrap);
    }
    if !opts.discovery.is_empty() {
        eprintln!("  Discovery: {:?}", opts.discovery);
    }
}

/// Format bytes/sec as a human-readable string.
fn format_bandwidth(bytes_per_sec: u64) -> String {
    let bits = bytes_per_sec * 8;
    if bits >= 1_000_000_000 {
        format!("{:.1} Gbps", bits as f64 / 1_000_000_000.0)
    } else if bits >= 1_000_000 {
        format!("{:.1} Mbps", bits as f64 / 1_000_000.0)
    } else if bits >= 1_000 {
        format!("{:.1} kbps", bits as f64 / 1_000.0)
    } else {
        format!("{} bps", bits)
    }
}

/// Parse CLI into (data_dir, config_dir, CliOverrides).
fn parse_cli(args: &[String]) -> (Option<PathBuf>, Option<PathBuf>, CliOverrides) {
    let mut data_dir: Option<PathBuf> = None;
    let mut config_dir: Option<PathBuf> = None;
    let mut cli = CliOverrides::default();
    let mut listen_addrs = Vec::new();
    let mut bootstrap = Vec::new();
    let mut discovery: Vec<String> = Vec::new();
    let mut stun_servers = Vec::new();

    let next_arg = |i: usize, flag: &str| -> &String {
        args.get(i).unwrap_or_else(|| {
            eprintln!("Missing value for {}", flag);
            std::process::exit(1);
        })
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--data-dir" => {
                i += 1;
                data_dir = Some(PathBuf::from(next_arg(i, "--data-dir")));
            }
            "--config-dir" => {
                i += 1;
                config_dir = Some(PathBuf::from(next_arg(i, "--config-dir")));
            }
            "--listen" => {
                i += 1;
                listen_addrs.push(next_arg(i, "--listen").clone());
            }
            "--no-tcp" => {
                cli.no_tcp = true;
            }
            "--bluetooth" => {
                cli.bluetooth = Some(true);
            }
            "--no-bluetooth" => {
                cli.bluetooth = Some(false);
            }
            "--identity" => {
                i += 1;
                cli.identity = Some(PathBuf::from(next_arg(i, "--identity")));
            }
            "--connect" | "--bootstrap" => {
                i += 1;
                bootstrap.push(next_arg(i, "--bootstrap").clone());
            }
            "--discovery" => {
                i += 1;
                discovery.push(next_arg(i, "--discovery").clone());
            }
            "--mainline" => {
                cli.mainline = Some(true);
            }
            "--no-mainline" => {
                cli.mainline = Some(false);
            }
            "--stun" => {
                i += 1;
                stun_servers.push(next_arg(i, "--stun").clone());
            }
            "--public-addr" => {
                i += 1;
                cli.public_addr = Some(next_arg(i, "--public-addr").clone());
            }
            "--advertise-tcp" => {
                cli.advertise_tcp = true;
            }
            "--no-webrtc" => {
                cli.no_webrtc = true;
            }
            "--ws" => {
                cli.ws_enabled = Some(true);
            }
            "--ws-listen" => {
                i += 1;
                cli.ws_listen = Some(next_arg(i, "--ws-listen").clone());
                cli.ws_enabled = Some(true);
            }
            "--ws-path" => {
                i += 1;
                cli.ws_path = Some(next_arg(i, "--ws-path").clone());
                cli.ws_enabled = Some(true);
            }
            "--ws-public-url" => {
                i += 1;
                cli.ws_public_url = Some(next_arg(i, "--ws-public-url").clone());
                cli.ws_enabled = Some(true);
            }
            "--no-ws" => {
                cli.ws_enabled = Some(false);
            }
            "--no-mdns" => {
                cli.no_mdns = true;
            }
            "--state" => {
                i += 1;
                cli.state = Some(PathBuf::from(next_arg(i, "--state")));
            }
            "--socket" => {
                i += 1;
                cli.socket = Some(PathBuf::from(next_arg(i, "--socket")));
            }
            "--socks" => {
                i += 1;
                let val = next_arg(i, "--socks");
                let addr: std::net::SocketAddr = val.parse().unwrap_or_else(|e| {
                    eprintln!("Invalid SOCKS address '{}': {}", val, e);
                    std::process::exit(1);
                });
                cli.socks_bind = Some(vec![addr]);
            }
            "--socks-allow-clearnet" => {
                cli.socks_allow_clearnet = Some(true);
            }
            "--no-socks" => {
                cli.no_socks = true;
            }
            "--expose-dir" => {
                i += 1;
                cli.expose_dir = Some(PathBuf::from(next_arg(i, "--expose-dir")));
            }
            "--no-expose" => {
                cli.no_expose = true;
            }
            "--max-inbound-links" => {
                i += 1;
                let val = next_arg(i, "--max-inbound-links");
                cli.max_inbound = Some(val.parse().unwrap_or_else(|e| {
                    eprintln!("Invalid --max-inbound-links '{}': {}", val, e);
                    std::process::exit(1);
                }));
            }
            "--max-outbound-links" => {
                i += 1;
                let val = next_arg(i, "--max-outbound-links");
                cli.max_outbound = Some(val.parse().unwrap_or_else(|e| {
                    eprintln!("Invalid --max-outbound-links '{}': {}", val, e);
                    std::process::exit(1);
                }));
            }
            "--upload-limit" => {
                i += 1;
                cli.upload_limit = Some(next_arg(i, "--upload-limit").clone());
            }
            "--download-limit" => {
                i += 1;
                cli.download_limit = Some(next_arg(i, "--download-limit").clone());
            }
            "--help" | "-h" => {
                print_usage();
                std::process::exit(0);
            }
            other => {
                eprintln!("Unknown option: {}", other);
                print_usage();
                std::process::exit(1);
            }
        }
        i += 1;
    }

    if !listen_addrs.is_empty() {
        cli.listen = Some(listen_addrs);
    }
    if !bootstrap.is_empty() {
        cli.bootstrap = Some(bootstrap);
    }
    if !discovery.is_empty() {
        cli.discovery = Some(discovery);
    }
    if !stun_servers.is_empty() {
        cli.stun = Some(stun_servers);
    }

    (data_dir, config_dir, cli)
}

fn print_usage() {
    eprintln!("Usage: tarnetd [options]");
    eprintln!();
    eprintln!("Options:");
    eprintln!("  --data-dir <dir>        Data directory (default: $XDG_DATA_HOME/tarnet)");
    eprintln!("  --config-dir <dir>      Config directory (default: $XDG_CONFIG_HOME/tarnet)");
    eprintln!("  --listen <addr>         TCP listen address (repeatable; default: 0.0.0.0:7946)");
    eprintln!("  --no-tcp                Disable direct TCP peer links");
    eprintln!("  --bluetooth             Enable Bluetooth LE peer links (default on macOS and Linux)");
    eprintln!("  --no-bluetooth          Disable Bluetooth LE peer links");
    eprintln!("  --identity <file>       Identity key file (default: <data-dir>/identity-blake512.key)");
    eprintln!(
        "  --state <file>          Persistent state database (default: <data-dir>/state-blake512.redb)"
    );
    eprintln!("  --bootstrap <uri>       Bootstrap peer transport URI (repeatable):");
    eprintln!(
        "                            tcp://host:port  wss://host/path  ws://host/path  bt://MAC"
    );
    eprintln!("  --discovery <uri>       Discover peers via resolution protocol (repeatable):");
    eprintln!("                            mainline:<hex>");
    eprintln!("  --mainline              Announce on BitTorrent mainline DHT for remote bootstrap");
    eprintln!("  --no-mainline           Disable BitTorrent mainline DHT announcements");
    eprintln!("  --advertise-tcp         Advertise TCP address in hello records (default: off)");
    eprintln!(
        "  --stun <url>            Override STUN server (repeatable; applies to TCP and WebRTC)"
    );
    eprintln!("  --public-addr <addr>    Explicit public address (implies --advertise-tcp)");
    eprintln!("  --no-webrtc             Disable WebRTC transport");
    eprintln!("  --ws                    Enable WebSocket transport");
    eprintln!(
        "  --ws-listen <addr>      WebSocket listen address (default: 0.0.0.0:8080; implies --ws)"
    );
    eprintln!("  --ws-path <path>        WebSocket upgrade path (default: /tarnet; implies --ws)");
    eprintln!(
        "  --ws-public-url <url>   Advertise WS URL in hello (e.g. wss://host; appends --ws-path; implies --ws)"
    );
    eprintln!("  --no-ws                 Disable WebSocket transport");
    eprintln!("  --no-mdns               Disable mDNS LAN discovery");
    eprintln!("  --socket <path>         IPC socket path (default: <data-dir>/sock)");
    eprintln!("  --socks <addr>          Override SOCKS5 bind address");
    eprintln!("  --socks-allow-clearnet  Allow SOCKS proxy to connect to non-tarnet destinations");
    eprintln!("  --no-socks              Disable SOCKS5 proxy");
    eprintln!("  --expose-dir <path>     Override service config directory");
    eprintln!("  --no-expose             Disable service exposure");
    eprintln!("  --max-inbound-links <n> Maximum inbound links (default: 128, 0 = unlimited)");
    eprintln!("  --max-outbound-links <n> Maximum outbound links (default: 48, 0 = unlimited)");
    eprintln!(
        "  --upload-limit <rate>   Upload bandwidth limit (e.g. 10Mbps, 1MB/s; 0 = unlimited)"
    );
    eprintln!(
        "  --download-limit <rate> Download bandwidth limit (e.g. 50Mbps, 5MB/s; 0 = unlimited)"
    );
}

fn load_or_generate_identity(path: &PathBuf) -> Keypair {
    ensure_parent_dir(path);
    if path.exists() {
        let bytes = std::fs::read(path).expect("Failed to read identity file");
        if bytes.is_empty() {
            eprintln!("Identity file is empty");
            std::process::exit(1);
        }
        // Only identity v5 machine keys load; anything else is fatal rather
        // than silently becoming a weaker or different node.
        let kp = match Keypair::from_full_bytes(&bytes) {
            Ok(k) if k.identity.signing_algo() == tarnet_api::types::SigningAlgo::Machine => k,
            Ok(_) => {
                eprintln!("Identity file {} doesn't hold machine keys.", path.display());
                std::process::exit(1);
            }
            Err(e) => {
                eprintln!("Failed to load identity {}: {}", path.display(), e);
                eprintln!(
                    "Keys from before wire v12 can't be used. Move the data directory \
                     aside to start as a new node (a new PeerId, identities and TNS labels)."
                );
                std::process::exit(1);
            }
        };
        log::info!("Loaded identity from {}", path.display());
        kp
    } else {
        let kp = Keypair::generate();
        write_private(path, &kp.to_full_bytes()).expect("Failed to write identity file");
        log::info!("Generated new identity at {}", path.display());
        kp
    }
}

fn ensure_parent_dir(path: &PathBuf) {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).expect("Failed to create parent directory");
        }
    }
}

/// Write a secret file: created 0600 under a temporary name, synced, then
/// renamed into place, so it is never readable by others nor left
/// half-written.
fn write_private(path: &PathBuf, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)?;
    // The rename itself must reach the disk, or a power cut right after the
    // first start loses the new machine key (and with it the PeerId).
    #[cfg(unix)]
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

#[cfg(unix)]
fn private_dir(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)) {
        log::warn!("Failed to restrict {} to this user: {}", path.display(), e);
    }
}

#[cfg(not(unix))]
fn private_dir(_path: &std::path::Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_found_during_a_dial_join_it_and_none_are_retried() {
        let dials = MdnsDials::default();
        let v6_only: std::net::SocketAddr = "[2407:4b00::1]:7946".parse().unwrap();
        let v4: std::net::SocketAddr = "192.168.100.160:7946".parse().unwrap();
        // First resolution starts a dial.
        assert!(dials.offer("969f7e2e", &[v6_only]));
        assert_eq!(dials.next("969f7e2e"), Some(v6_only));
        // The next resolution arrives mid-dial: it joins, no second dial.
        assert!(!dials.offer("969f7e2e", &[v4, v6_only]));
        assert_eq!(dials.next("969f7e2e"), Some(v4), "the new address is tried");
        assert_eq!(dials.next("969f7e2e"), None, "the failed one is not retried");
        // The dial ended: a later resolution starts afresh.
        assert!(dials.offer("969f7e2e", &[v4]));
        dials.finish("969f7e2e");
        assert!(dials.0.lock().unwrap().is_empty());
    }
}
