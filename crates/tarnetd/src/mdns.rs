use mdns_sd::{IfKind, ServiceDaemon, ServiceEvent, ServiceInfo};
use std::net::{IpAddr, SocketAddr};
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
    tcp_port: u16,
) -> Result<(mpsc::UnboundedReceiver<(String, Vec<SocketAddr>)>, MdnsHandle), String> {
    let mdns = ServiceDaemon::new().map_err(|e| format!("mDNS daemon: {}", e))?;

    // Disable tunnel/VPN/virtual interfaces where multicast doesn't work
    for iface in net_interfaces_to_exclude() {
        let _ = mdns.disable_interface(IfKind::Name(iface));
    }

    // Register our service
    let instance_name = format!("{}{}", INSTANCE_PREFIX, &peer_id_hex[..16]);
    let host = format!("{}.local.", instance_name);
    let info = ServiceInfo::new(
        SERVICE_TYPE,
        &instance_name,
        &host,
        "", // auto-detect IPs
        tcp_port,
        None, // no TXT properties needed; peer_id is in the instance name
    )
    .map_err(|e| format!("mDNS service info: {}", e))?
    .enable_addr_auto();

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
        while let Ok(event) = receiver.recv() {
            match event {
                ServiceEvent::ServiceResolved(info) => {
                    let name = info.get_fullname().to_string();
                    // Skip our own registration
                    if name.contains(&our_instance) {
                        continue;
                    }
                    // The instance name is `tarnet-<16hex>._tarnet._tcp.local.`;
                    // pull the 16-hex peer-id prefix so the dialer can dedup
                    // against links it already holds.
                    let peer_prefix = name
                        .strip_prefix(INSTANCE_PREFIX)
                        .and_then(|s| s.get(..16))
                        .unwrap_or("")
                        .to_string();
                    let addrs: Vec<IpAddr> = info.get_addresses().iter().copied().collect();
                    let candidates = candidate_addrs(&addrs, info.get_port());
                    match candidates.first() {
                        Some(best) => {
                            log::info!(
                                "mDNS: discovered peer at {} ({} usable of {} addrs)",
                                best,
                                candidates.len(),
                                addrs.len()
                            );
                            let _ = tx.send((peer_prefix, candidates));
                        }
                        // Only IPv6 link-local so far: a later resolution
                        // usually adds a routable address.
                        None => log::debug!("mDNS: {} has no usable address yet ({:?})", name, addrs),
                    }
                }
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

/// The addresses worth dialing for a peer, best first: routable IPv4, then
/// routable IPv6, then IPv4 link-local. One link per peer is enough (they
/// all usually cross the same NIC), so the dialer stops at the first that
/// connects. IPv6 link-local addresses are left out: they can't be dialed
/// without the interface they were seen on, which mDNS doesn't report.
pub(crate) fn candidate_addrs(addrs: &[IpAddr], port: u16) -> Vec<SocketAddr> {
    let rank = |a: &IpAddr| match a {
        IpAddr::V4(v4) if v4.is_link_local() => Some(2),
        IpAddr::V4(_) => Some(0),
        IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80 => None,
        IpAddr::V6(_) => Some(1),
    };
    let mut ranked: Vec<(u8, IpAddr)> = addrs.iter().filter_map(|a| Some((rank(a)?, *a))).collect();
    ranked.sort_by_key(|(r, _)| *r);
    ranked.dedup_by_key(|(_, a)| *a);
    ranked.into_iter().map(|(_, a)| SocketAddr::new(a, port)).collect()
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
    fn candidates_skip_ipv6_link_local_and_format_as_socket_addresses() {
        let addrs: Vec<IpAddr> = [
            "fe80::12ff:e0ff:fe3d:ade1",
            "2407:4b00:4c09:8138:12ff:e0ff:fe3d:ade1",
            "169.254.3.4",
            "192.168.100.160",
        ]
        .iter()
        .map(|a| a.parse().unwrap())
        .collect();
        let got: Vec<String> = candidate_addrs(&addrs, 7946).iter().map(|a| a.to_string()).collect();
        assert_eq!(
            got,
            [
                "192.168.100.160:7946",
                "[2407:4b00:4c09:8138:12ff:e0ff:fe3d:ade1]:7946",
                "169.254.3.4:7946",
            ]
        );
        // Only link-local IPv6: nothing dialable yet.
        assert!(candidate_addrs(&addrs[..1], 7946).is_empty());
    }
}
