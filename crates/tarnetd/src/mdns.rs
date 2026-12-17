use mdns_sd::{IfKind, ScopedIp, ServiceDaemon, ServiceEvent, ServiceInfo};
use std::net::{SocketAddr, SocketAddrV6};
use std::sync::Arc;
use tokio::sync::mpsc;

const SERVICE_TYPE: &str = "_tarnet._tcp.local.";
const INSTANCE_PREFIX: &str = "tarnet-";

/// Interface name prefixes that should never be used for mDNS.
/// These are tunnels / VPNs where multicast doesn't work or isn't wanted.
const EXCLUDED_IFACE_PREFIXES: &[&str] = &["wg", "tun", "tap", "veth", "docker", "br-", "virbr"];

/// Start mDNS service registration and discovery.
/// Returns a channel that yields `(peer_id_prefix, addresses)` for discovered
/// peers, the addresses best first (see [`candidate_addrs`]), where `peer_id_prefix` is the 16-hex-char prefix advertised in the
/// mDNS instance name (empty if it couldn't be parsed). The prefix lets the
/// dialer skip peers it's already connected to — mDNS re-resolves the same
/// peer continuously, so dialing unconditionally piles up duplicate links.
/// The returned handle keeps the daemon alive; drop it to stop.
pub fn start(
    peer_id_hex: &str,
    listeners: &[SocketAddr],
) -> Result<
    (
        mpsc::UnboundedReceiver<(String, Vec<SocketAddr>)>,
        MdnsHandle,
    ),
    String,
> {
    let tcp_port = listeners
        .first()
        .ok_or("mDNS requires a TCP listener")?
        .port();
    let mdns = ServiceDaemon::new().map_err(|e| format!("mDNS daemon: {}", e))?;

    // Disable tunnel/VPN/virtual interfaces where multicast doesn't work
    for iface in net_interfaces_to_exclude() {
        let _ = mdns.disable_interface(IfKind::Name(iface));
    }

    // Register our service
    let instance_name = format!("{}{}", INSTANCE_PREFIX, &peer_id_hex[..16]);
    let host = format!("{}.local.", instance_name);
    let mut info = ServiceInfo::new(
        SERVICE_TYPE,
        &instance_name,
        &host,
        "", // auto-detect IPs
        tcp_port,
        None, // no TXT properties needed; peer_id is in the instance name
    )
    .map_err(|e| format!("mDNS service info: {}", e))?
    .enable_addr_auto();

    // Advertise only addresses served by the listener at the advertised port.
    info.set_interfaces(
        listeners
            .iter()
            .filter(|addr| addr.port() == tcp_port)
            .map(|addr| match addr {
                SocketAddr::V4(v4) if v4.ip().is_unspecified() => IfKind::IPv4,
                SocketAddr::V6(v6) if v6.ip().is_unspecified() => IfKind::All,
                _ => IfKind::Addr(addr.ip()),
            })
            .collect(),
    );

    mdns.register(info)
        .map_err(|e| format!("mDNS register: {}", e))?;
    log::info!("mDNS: registered as {}", instance_name);

    // Browse for other tarnet services
    let receiver = mdns
        .browse(SERVICE_TYPE)
        .map_err(|e| format!("mDNS browse: {}", e))?;

    let (tx, rx) = mpsc::unbounded_channel();
    let our_instance = instance_name.clone();

    std::thread::spawn(move || {
        let mut resolved = std::collections::HashMap::<String, (String, Vec<SocketAddr>)>::new();
        let retry_every = std::time::Duration::from_secs(30);
        let mut retry_at = std::time::Instant::now() + retry_every;
        loop {
            let event = match receiver.recv_deadline(retry_at) {
                Ok(event) => event,
                Err(_) if !receiver.is_disconnected() => {
                    // Reoffer cached addresses so a LAN link that fell back
                    // to Bluetooth can recover without another mDNS answer.
                    for (prefix, addrs) in resolved.values() {
                        if tx.send((prefix.clone(), addrs.clone())).is_err() { return; }
                    }
                    retry_at = std::time::Instant::now() + retry_every;
                    continue;
                }
                Err(_) => return,
            };
            match event {
                ServiceEvent::ServiceResolved(info) => {
                    let name = info.get_fullname();
                    // Skip our own registration
                    if name.split('.').next() == Some(our_instance.as_str()) {
                        continue;
                    }
                    // The instance name is `tarnet-<16hex>._tarnet._tcp.local.`;
                    // pull the 16-hex peer-id prefix so the dialer can dedup
                    // against links it already holds.
                    let peer_prefix = name
                        .strip_prefix(INSTANCE_PREFIX)
                        .and_then(|s| s.split('.').next())
                        .filter(|id| id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit()))
                        .unwrap_or("")
                        .to_string();
                    let addrs = info.get_addresses();
                    let candidates = candidate_addrs(addrs.iter().filter_map(|ip| match ip {
                        ScopedIp::V4(v4) => {
                            Some(SocketAddr::new((*v4.addr()).into(), info.get_port()))
                        }
                        ScopedIp::V6(v6) => Some(SocketAddr::V6(SocketAddrV6::new(
                            *v6.addr(),
                            info.get_port(),
                            0,
                            v6.scope_id().index,
                        ))),
                        _ => None,
                    }));
                    match candidates.first() {
                        Some(best) => {
                            log::info!(
                                "mDNS: discovered peer at {} ({} usable of {} addrs)",
                                best,
                                candidates.len(),
                                addrs.len()
                            );
                            resolved.insert(name.to_string(), (peer_prefix.clone(), candidates.clone()));
                            if tx.send((peer_prefix, candidates)).is_err() { return; }
                        }
                        None => {
                            log::debug!("mDNS: {} has no usable address yet ({:?})", name, addrs)
                        }
                    }
                }
                ServiceEvent::ServiceRemoved(_, name) => { resolved.remove(&name); }
                _ => {}
            }
        }
    });

    Ok((
        rx,
        MdnsHandle {
            _daemon: Arc::new(mdns),
        },
    ))
}

/// Keeps the mDNS daemon alive. Drop to unregister and stop.
pub struct MdnsHandle {
    _daemon: Arc<ServiceDaemon>,
}

/// Keep the receiving interface on IPv6 link-local addresses. Scope IDs are
/// local to the receiver and are unnecessary on routable addresses.
fn candidate_addrs(addrs: impl IntoIterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    let mut ranked: Vec<_> = addrs
        .into_iter()
        .filter_map(|addr| match addr {
            SocketAddr::V6(v6) if v6.ip().is_unicast_link_local() => {
                (v6.scope_id() != 0).then_some((0, addr))
            }
            SocketAddr::V4(v4) if v4.ip().is_link_local() => Some((3, addr)),
            SocketAddr::V4(_) => Some((1, addr)),
            SocketAddr::V6(v6) => Some((2, SocketAddr::new((*v6.ip()).into(), v6.port()))),
        })
        .collect();
    ranked.sort_unstable();
    ranked.dedup();
    ranked.into_iter().map(|(_, addr)| addr).collect()
}

/// Returns interface names that match our exclusion prefixes.
fn net_interfaces_to_exclude() -> Vec<String> {
    let mut excluded = Vec::new();
    let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
        return excluded;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if EXCLUDED_IFACE_PREFIXES.iter().any(|p| name.starts_with(p)) {
            log::debug!("mDNS: excluding interface {}", name);
            excluded.push(name);
        }
    }
    excluded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidates_preserve_link_local_scopes() {
        let addrs = [
            "[fe80::1%2]:7946",
            "[fe80::1%3]:7946",
            "[fe80::1%3]:7946",
            "[fe80::1]:7946",
            "[2001:db8::1%2]:7946",
            "169.254.3.4:7946",
            "192.168.100.160:7946",
        ]
        .map(|addr| addr.parse().unwrap());
        let got: Vec<_> = candidate_addrs(addrs)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            got,
            [
                "[fe80::1%2]:7946",
                "[fe80::1%3]:7946",
                "192.168.100.160:7946",
                "[2001:db8::1]:7946",
                "169.254.3.4:7946",
            ]
        );
    }
}
