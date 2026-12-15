use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

/// Daemon configuration loaded from `tarnetd.toml`.
/// All fields use `#[serde(default)]` so the file can be sparse —
/// only settings the user wants to override need to be present.
#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct Config {
    pub transport: TransportConfig,
    pub bootstrap: BootstrapConfig,
    pub socks: SocksConfig,
    pub core: CoreConfig,
    pub identity: IdentityConfig,
    pub crypto: CryptoConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            transport: TransportConfig::default(),
            bootstrap: BootstrapConfig::default(),
            socks: SocksConfig::default(),
            core: CoreConfig::default(),
            identity: IdentityConfig::default(),
            crypto: CryptoConfig::default(),
        }
    }
}

/// `[crypto]`: hashes, ciphers, KEMs and signature algorithms this node
/// refuses (`docs/spec/agility.md`, "Trust policy"). An emergency lever: no
/// rebuild needed to stop trusting a broken primitive.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CryptoConfig {
    /// Names: "blake2b-256", "shake256", "chacha", "aes", "serpent",
    /// "mlkem1024_p521", "hqc256_p521", and signature algorithms by their
    /// bundle names ("ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "falcon-512",
    /// "slh-dsa-shake-128f", "slh-dsa-shake-256s", "slh-dsa-sha2-256s",
    /// "p-521").
    pub refuse: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IdentityConfig {
    pub default_roots: Option<Vec<String>>,
    pub default_signing: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct TransportConfig {
    pub tcp: TcpConfig,
    pub webrtc: WebRtcConfig,
    pub ws: WsConfig,
    pub bluetooth: BluetoothConfig,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            tcp: TcpConfig::default(),
            webrtc: WebRtcConfig::default(),
            ws: WsConfig::default(),
            bluetooth: BluetoothConfig::default(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct BluetoothConfig {
    pub enabled: bool,
}

impl Default for BluetoothConfig {
    fn default() -> Self {
        Self {
            enabled: cfg!(all(feature = "bluetooth", any(target_os = "linux", target_os = "macos"))),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct TcpConfig {
    pub listen: Vec<String>,
    pub stun: Vec<String>,
    pub public_addr: Option<String>,
    /// Advertise TCP addresses in hello records. When false (default),
    /// the node is reachable only via overlay routing / WebRTC / introducers.
    pub advertise: bool,
}

impl Default for TcpConfig {
    fn default() -> Self {
        Self {
            listen: vec!["0.0.0.0:7946".into()],
            stun: vec!["stun:stun.l.google.com:19302".into()],
            public_addr: None,
            advertise: false,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct WebRtcConfig {
    pub enabled: bool,
    pub stun: Vec<String>,
}

impl Default for WebRtcConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            stun: vec!["stun:stun.l.google.com:19302".into()],
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct WsConfig {
    pub enabled: bool,
    pub listen: String,
    pub path: String,
    /// Public URL to advertise in hello records. An origin-only URL uses
    /// `path`; an explicit URL path is kept for reverse-proxy rewrites.
    /// Without this, WS accepts incoming connections but is not advertised.
    pub public_url: Option<String>,
}

impl Default for WsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: "0.0.0.0:8080".into(),
            path: "/tarnet".into(),
            public_url: None,
        }
    }
}

/// An origin-only public URL uses the listener path. Keep an explicit path:
/// a reverse proxy may expose a different path from the local listener.
fn advertised_ws_url(url: String, path: &str) -> String {
    let authority_and_path = url.strip_prefix("ws://").or_else(|| url.strip_prefix("wss://"));
    let origin_only = authority_and_path.is_some_and(|rest| {
        !rest.is_empty() && rest.find('/').is_none_or(|i| rest[i..].bytes().all(|b| b == b'/'))
    });
    if origin_only {
        format!("{}{path}", url.trim_end_matches('/'))
    } else {
        url
    }
}

#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct BootstrapConfig {
    pub peers: Vec<String>,
    /// Discovery URIs (e.g. `mainline:<hex>`, future: `nostr:<id>`, `opendht:<key>`)
    pub discovery: Vec<String>,
    pub mainline: bool,
    pub mdns: bool,
}

impl Default for BootstrapConfig {
    fn default() -> Self {
        Self {
            peers: Vec::new(),
            discovery: Vec::new(),
            mainline: false,
            mdns: true,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct SocksConfig {
    pub enabled: bool,
    pub bind: Vec<SocketAddr>,
    pub allow_clearnet: bool,
}

impl Default for SocksConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bind: vec![
                "127.0.0.1:1080".parse().unwrap(),
                "[::1]:1080".parse().unwrap(),
            ],
            allow_clearnet: false,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct CoreConfig {
    /// Maximum number of inbound (responder) links. 0 = unlimited.
    pub max_inbound: usize,
    /// Maximum number of outbound (initiator) links. 0 = unlimited.
    pub max_outbound: usize,
    /// Keep links to only this many peers, linking to others for sessions.
    /// 0 = link to every peer there is room for.
    pub link_floor: usize,
    /// Upload bandwidth limit (e.g. "10Mbps", "1MB/s"). Empty or "0" = unlimited.
    pub upload_limit: String,
    /// Download bandwidth limit (e.g. "50Mbps", "5MB/s"). Empty or "0" = unlimited.
    pub download_limit: String,
    /// Store DHT records for other nodes. `false` makes this node relay-only.
    pub dht_store: bool,
    /// Lifetime in seconds of the records this node publishes about itself.
    pub record_ttl: u32,
    /// Publish no address and never become a landmark: replies reach this
    /// node only over circuits it builds (roaming laptops).
    pub client_only: bool,
    /// Landmark role: "auto", "never" or "always".
    pub landmark: String,
    /// Destinations the routing table keeps (`B_MIN`). A network-wide
    /// assumption: don't lower it outside tests.
    pub route_budget: usize,
}

impl Default for CoreConfig {
    fn default() -> Self {
        Self {
            max_inbound: tarnet::node::DEFAULT_MAX_INBOUND,
            max_outbound: tarnet::node::DEFAULT_MAX_OUTBOUND,
            link_floor: 0,
            upload_limit: String::new(),
            download_limit: String::new(),
            dht_store: true,
            record_ttl: tarnet::tns::ZONE_ROOT_TTL,
            client_only: false,
            landmark: "auto".into(),
            route_budget: tarnet::routing::B_MIN,
        }
    }
}

/// Load config from a TOML file.
/// Returns `Config::default()` if the file does not exist.
/// Returns an error if the file exists but cannot be parsed.
pub fn load_config(path: &Path) -> Result<Config, String> {
    match std::fs::read_to_string(path) {
        Ok(content) => toml::from_str(&content)
            .map_err(|e| format!("Failed to parse {}: {}", path.display(), e)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
        Err(e) => Err(format!("Failed to read {}: {}", path.display(), e)),
    }
}

/// CLI flag overrides. `None` means "not specified, use config/default".
#[derive(Debug, Default)]
pub struct CliOverrides {
    pub bluetooth: Option<bool>,
    pub no_tcp: bool,
    pub listen: Option<Vec<String>>,
    pub bootstrap: Option<Vec<String>>,
    pub discovery: Option<Vec<String>>,
    pub mainline: Option<bool>,
    pub no_webrtc: bool,
    pub ws_enabled: Option<bool>,
    pub ws_listen: Option<String>,
    pub ws_path: Option<String>,
    pub ws_public_url: Option<String>,
    pub stun: Option<Vec<String>>,
    pub public_addr: Option<String>,
    pub advertise_tcp: bool,
    pub no_mdns: bool,
    pub socks_bind: Option<Vec<SocketAddr>>,
    pub socks_allow_clearnet: Option<bool>,
    pub no_socks: bool,
    pub expose_dir: Option<PathBuf>,
    pub no_expose: bool,
    pub socket: Option<PathBuf>,
    pub identity: Option<PathBuf>,
    pub state: Option<PathBuf>,
    pub max_inbound: Option<usize>,
    pub max_outbound: Option<usize>,
    pub upload_limit: Option<String>,
    pub download_limit: Option<String>,
}

/// Fully resolved configuration — no Option fields.
#[derive(Debug)]
#[allow(dead_code)]
pub struct ResolvedConfig {
    pub bluetooth: bool,
    pub ws_connector: bool,
    pub listen_addrs: Vec<String>,
    pub bootstrap: Vec<String>,
    pub discovery: Vec<String>,
    pub mainline: bool,
    pub webrtc_enabled: bool,
    pub webrtc_stun: Vec<String>,
    pub tcp_stun: Vec<String>,
    pub tcp_public_addr: Option<String>,
    pub tcp_advertise: bool,
    pub ws_enabled: bool,
    pub ws_listen: String,
    pub ws_path: String,
    pub ws_public_url: Option<String>,
    pub mdns: bool,
    pub socks_enabled: bool,
    pub socks_bind: Vec<SocketAddr>,
    pub socks_allow_clearnet: bool,
    pub expose_enabled: bool,
    pub expose_dir: PathBuf,
    pub max_inbound: usize,
    pub max_outbound: usize,
    /// Peers to keep links to and no more (0 = no floor).
    pub link_floor: usize,
    /// Upload bandwidth limit in bytes/sec. 0 = unlimited.
    pub upload_limit: u64,
    /// Download bandwidth limit in bytes/sec. 0 = unlimited.
    pub download_limit: u64,
    /// Store DHT records for other nodes (false = relay-only).
    pub dht_store: bool,
    /// Lifetime of the records this node publishes about itself.
    pub record_ttl: std::time::Duration,
    pub client_only: bool,
    pub landmark: tarnet::node::LandmarkMode,
    pub route_budget: usize,
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub identity_path: PathBuf,
    pub state_path: PathBuf,
    pub socket_path: PathBuf,
}

const IDENTITY_FILENAME: &str = "identity-blake512.key";
const STATE_FILENAME: &str = "state-blake512.redb";

/// Merge defaults, config file, and CLI overrides into a final resolved config.
pub fn resolve(
    data_dir: &Path,
    config_dir: &Path,
    config: Config,
    cli: CliOverrides,
) -> ResolvedConfig {
    let expose_dir = cli
        .expose_dir
        .unwrap_or_else(|| tarnet_api::ipc::services_dir_for(config_dir));

    // If --stun was given, override both tcp and webrtc stun lists
    let tcp_stun = cli.stun.clone().unwrap_or(config.transport.tcp.stun);
    let webrtc_stun = cli.stun.unwrap_or(config.transport.webrtc.stun);

    let tcp_advertise = cli.advertise_tcp
        || cli.public_addr.is_some()
        || config.transport.tcp.public_addr.is_some()
        || config.transport.tcp.advertise;
    let tcp_public_addr = cli.public_addr.or(config.transport.tcp.public_addr);

    let ws_enabled = cli.ws_enabled.unwrap_or(config.transport.ws.enabled);
    let ws_listen = cli.ws_listen.unwrap_or(config.transport.ws.listen);
    let ws_path = cli.ws_path.unwrap_or(config.transport.ws.path);
    let ws_public_url = cli.ws_public_url.or(config.transport.ws.public_url)
        .map(|url| advertised_ws_url(url, &ws_path));

    let max_inbound = cli.max_inbound.unwrap_or(config.core.max_inbound);
    let max_outbound = cli.max_outbound.unwrap_or(config.core.max_outbound);

    let record_ttl = {
        use tarnet::tns::{ZONE_MAX_TTL as MAX_TTL, ZONE_MIN_TTL as MIN_TTL};
        let secs = config.core.record_ttl;
        if !(MIN_TTL..=MAX_TTL).contains(&secs) {
            eprintln!("Invalid record_ttl: {secs} (seconds; {MIN_TTL} to {MAX_TTL})");
            std::process::exit(1);
        }
        std::time::Duration::from_secs(secs as u64)
    };

    let upload_limit = tarnet::bandwidth::parse_bandwidth(
        cli.upload_limit
            .as_deref()
            .unwrap_or(&config.core.upload_limit),
    )
    .unwrap_or_else(|e| {
        eprintln!("Invalid upload_limit: {}", e);
        std::process::exit(1);
    });
    let download_limit = tarnet::bandwidth::parse_bandwidth(
        cli.download_limit
            .as_deref()
            .unwrap_or(&config.core.download_limit),
    )
    .unwrap_or_else(|e| {
        eprintln!("Invalid download_limit: {}", e);
        std::process::exit(1);
    });

    ResolvedConfig {
        bluetooth: cli.bluetooth.unwrap_or(config.transport.bluetooth.enabled),
        ws_connector: cli.ws_enabled != Some(false),
        listen_addrs: if cli.no_tcp {
            Vec::new()
        } else {
            cli.listen.unwrap_or(config.transport.tcp.listen)
        },
        bootstrap: cli.bootstrap.unwrap_or(config.bootstrap.peers),
        discovery: cli.discovery.unwrap_or(config.bootstrap.discovery),
        mainline: cli.mainline.unwrap_or(config.bootstrap.mainline),
        webrtc_enabled: !cli.no_webrtc && config.transport.webrtc.enabled,
        webrtc_stun,
        tcp_stun,
        tcp_advertise: !cli.no_tcp && tcp_advertise,
        tcp_public_addr,
        ws_enabled,
        ws_listen,
        ws_path,
        ws_public_url: if cli.ws_enabled == Some(false) { None } else { ws_public_url },
        mdns: !cli.no_tcp && !cli.no_mdns && config.bootstrap.mdns,
        socks_enabled: !cli.no_socks && config.socks.enabled,
        socks_bind: cli.socks_bind.unwrap_or(config.socks.bind),
        socks_allow_clearnet: cli
            .socks_allow_clearnet
            .unwrap_or(config.socks.allow_clearnet),
        expose_enabled: !cli.no_expose,
        expose_dir,
        max_inbound,
        max_outbound,
        link_floor: config.core.link_floor,
        upload_limit,
        download_limit,
        dht_store: config.core.dht_store,
        record_ttl,
        client_only: config.core.client_only,
        landmark: match config.core.landmark.as_str() {
            "auto" | "" => tarnet::node::LandmarkMode::Auto,
            "never" => tarnet::node::LandmarkMode::Never,
            "always" => tarnet::node::LandmarkMode::Always,
            other => {
                eprintln!("core.landmark: unknown mode {:?} (auto, never, always)", other);
                std::process::exit(1);
            }
        },
        route_budget: config.core.route_budget.max(1),
        config_dir: config_dir.to_path_buf(),
        data_dir: data_dir.to_path_buf(),
        identity_path: cli
            .identity
            .unwrap_or_else(|| data_dir.join(IDENTITY_FILENAME)),
        state_path: cli.state.unwrap_or_else(|| data_dir.join(STATE_FILENAME)),
        socket_path: cli
            .socket
            .unwrap_or_else(|| tarnet_api::ipc::socket_path_for(data_dir)),
    }
}

/// Write the embedded defaults reference file to the config directory.
pub fn write_defaults_file(config_dir: &Path) {
    let references = [
        (
            tarnet_api::ipc::defaults_path_for(config_dir),
            include_str!("tarnetd.defaults.toml"),
        ),
        (
            config_dir.join("firewall.example.conf"),
            include_str!("firewall.example.conf"),
        ),
    ];
    for (path, contents) in references {
        if let Err(e) = std::fs::write(&path, contents) {
            log::warn!(
                "Failed to write config reference to {}: {}",
                path.display(),
                e
            );
        }
    }
}

pub async fn load_firewall(node: &tarnet::node::Node, path: &Path) -> Result<(), String> {
    let input = match std::fs::read_to_string(path) {
        Ok(input) => input,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    node.configure_firewall(&input)
        .await
        .map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_public_origin_uses_listener_path() {
        let path = Path::new("/tmp");
        for url in ["wss://relay.example", "wss://relay.example/"] {
            let config: Config = toml::from_str(&format!(
                "[transport.ws]\npath = '/tarnet'\npublic_url = '{url}'"
            )).unwrap();
            assert_eq!(
                resolve(path, path, config, CliOverrides::default()).ws_public_url.as_deref(),
                Some("wss://relay.example/tarnet"),
            );
        }
    }

    #[test]
    fn ws_public_explicit_path_is_preserved() {
        let path = Path::new("/tmp");
        let config: Config = toml::from_str(
            "[transport.ws]\npath = '/tarnet'\npublic_url = 'wss://relay.example/proxy-path'"
        ).unwrap();
        assert_eq!(
            resolve(path, path, config, CliOverrides::default()).ws_public_url.as_deref(),
            Some("wss://relay.example/proxy-path"),
        );
    }

    #[test]
    fn identity_defaults_are_optional_and_reject_untrusted_algorithms() {
        use tarnet::identity::policy::{RootedDefaults, DEFAULT_ROOTS, DEFAULT_SIGNING};

        let config: Config = toml::from_str(include_str!("tarnetd.defaults.toml")).unwrap();
        let defaults = RootedDefaults::from_names(
            config.identity.default_roots.as_deref(),
            config.identity.default_signing.as_deref(),
        ).unwrap();
        assert_eq!(defaults.roots(), DEFAULT_ROOTS);
        assert_eq!(defaults.signing(), DEFAULT_SIGNING);

        for value in [r#"["falcon-512"]"#, "[]", r#"["ml-dsa-87", "ml-dsa-87"]"#] {
            let config: Config =
                toml::from_str(&format!("[identity]\ndefault_roots = {value}")).unwrap();
            assert!(RootedDefaults::from_names(config.identity.default_roots.as_deref(), None).is_err());
        }
    }

    #[test]
    fn bluetooth_can_be_disabled_in_config_and_overridden_on_the_command_line() {
        let path = Path::new("/tmp");
        let config = || toml::from_str("[transport.bluetooth]\nenabled = false").unwrap();
        assert!(!resolve(path, path, config(), CliOverrides::default()).bluetooth);
        assert!(
            resolve(
                path,
                path,
                config(),
                CliOverrides {
                    bluetooth: Some(true),
                    ..Default::default()
                },
            )
            .bluetooth
        );
    }
}
