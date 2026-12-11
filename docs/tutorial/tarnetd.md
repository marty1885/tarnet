# tarnetd

`tarnetd` is the daemon that runs the tarnet node. It manages peer links, routing, the DHT, name resolution, and all identities. The CLI and other tools communicate with it over a Unix socket.

## Starting

```plaintext
tarnetd
```

Optional flags:

```plaintext
tarnetd --data-dir <path>    # default: $XDG_DATA_HOME/tarnet
tarnetd --config-dir <path>  # default: $XDG_CONFIG_HOME/tarnet
```

## Configuration

The config file is at `~/.config/tarnet/tarnetd.toml`. It is created with defaults on first run.

**Transports:**

```toml
[transport.tcp]
listen = ["0.0.0.0:7946"]

[transport.webrtc]
enabled = true   # NAT traversal via WebRTC

[transport.ws]
enabled = false  # WebSocket (useful behind reverse proxies)

[transport.bluetooth]
enabled = true   # Bluetooth LE alongside other transports (macOS and Linux)
```

On Linux, set `TARNET_BLE_RECEIVE_MTU` in the daemon's environment to test a
different L2CAP receive MTU. It applies to incoming and outgoing BLE channels.
The default is 128 bytes. The range is 23 through 65,535 bytes. Set 64 bytes for
peers that need the previous default. The controller and kernel determine
the maximum size of each segment sent over the link.

**Identity creation defaults**

Omit `[identity]` settings to use the defaults from the running release.
Operators can pin a suite during a staged rollout by setting
`identity.default_roots` and `identity.default_signing` to lists of algorithm
names. For example, this pins the current suite.

```toml
[identity]
default_roots = ["ml-dsa-87", "slh-dsa-shake-256s"]
default_signing = ["ml-dsa-65"]
```

These settings apply to new rooted identities, including the default zone on a
fresh daemon. Identity creation commands can still choose algorithms explicitly.
For a suite migration, deploy verification support to peers before changing
creation defaults. Existing zone IDs commit to their root keys and require a
new zone ID and a signed successor certificate to migrate.

**Bootstrap:**

```toml
[bootstrap]
peers = [
  "tcp://relay.example.com:7946",
]
mdns = true      # LAN peer discovery
mainline = false # Announce on BitTorrent DHT
```

Bootstrap peers can also be passed on the command line. A single known address is enough - the routing algorithm discovers the rest. IPv6 link-local addresses with interface scope are supported.

```plaintext
tarnetd --bootstrap tcp://192.168.1.50:7946
tarnetd --bootstrap tcp://[fe80::1%eth0]:7946
```

On a direct Ethernet cable, mDNS can discover a peer over IPv6 link-local without a bootstrap entry. Both interfaces need IPv6 link-local addresses, and at least one daemon needs a TCP listener on its link-local address. To add a listener while retaining the IPv4 listener, set `transport.tcp.listen` as follows, substituting the local address and interface:

```toml
[transport.tcp]
listen = ["0.0.0.0:7946", "[fe80::1%eth0]:7946"]
```

Tarnet does not require the internet. The distance-vector routing handles arbitrary topologies. If two separate networks gain a node in common, routes and the DHT merge automatically. Private and link-local addresses are never advertised beyond the local network.

**Bandwidth limits:**

```toml
[core]
upload_limit = "10Mbps"
download_limit = ""     # empty = unlimited
```

**SOCKS proxy:**

```toml
[socks]
enabled = true
bind = ["127.0.0.1:1080"]
allow_clearnet = false
```

The SOCKS proxy resolves names through TNS first. If TNS finds an identity record, the connection is routed over tarnet. If TNS resolution fails, `allow_clearnet` controls what happens next: when `false` (the default), the connection is refused. When `true`, unresolved names fall through to regular DNS and are connected over the internet. See [Tarify and SOCKS](tarify.md) for details.

## Firewall

At startup, tarnetd writes `firewall.example.conf` in its config directory.
Copy it to `firewall.conf`, fill in the ServiceIds, and uncomment the rules
you need. The example includes a default-reject identity with a caller
allowlist and a separate node-wide wire filter.

An identity input chain checks the authenticated caller, destination port
name, and channel mode. The first match wins. A redirect connects to
another Tarnet ServiceId using the receiving identity as the caller. It
preserves the channel mode and uses the same port unless the rule specifies
a replacement. Regular identity publication and discovery apply.

The daemon loads `firewall.conf` at startup and on reload. A bad reload keeps
the previous rules. An empty or absent file disables configured filtering.

## Reloading

To apply config changes without restarting:

```plaintext
tarnet reload
```

## Logs

Set `RUST_LOG` to control log verbosity:

```plaintext
RUST_LOG=info tarnetd
RUST_LOG=debug tarnetd
```
