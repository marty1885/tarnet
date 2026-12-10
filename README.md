# tarnet

A peer-to-peer overlay network that doesn't assume the internet exists.

Early, experimental software. Not audited.

## What you get

- **Cryptographic identities** - flat address space derived from public keys, decoupled from machine or network identity
- **Onion-routed circuits** - configurable privacy per identity, from direct connections to multi-hop hidden services
- **Name system (TNS)** - decentralised name resolution with zone delegation, private by default
- **Message-based channels** - four delivery modes (reliable ordered, reliable unordered, unreliable unordered, sequenced datagram) with multipath failover
- **Service exposure** - reverse proxy local TCP/UDP services onto the network
- **Tarify** - route any application through tarnet transparently (like torify)
- **NAT traversal** - WebRTC and STUN support
- **Works offline** - runs on a LAN, air-gapped network, or the internet. If two separate networks gain a node in common, they merge

## Building

```bash
cargo build --release
```

Produces `tarnetd` (daemon) and `tarnet` (CLI) in `target/release/`.

## Application connection quota

`tarnetd` allows each local IPC application process up to 1,024 Tarnet
connections, shared across all its IPC sessions. Outgoing and accepted
connections count toward the same quota; pending connect and accept requests
reserve slots. Requests beyond the quota fail with
`application connection quota exceeded (1024)`. Closing a connection or
disconnecting its IPC session releases its slots.

Applications are identified by the Unix socket peer UID and PID. On platforms
without peer PID support, sessions from the same UID share the quota. This
quota applies to IPC clients; it does not attribute SOCKS proxy traffic to
individual application processes. Listener handles are not counted.

## Quick start

Start a node:

```bash
tarnetd
```

On first run it generates a default identity, listens on `0.0.0.0:7946`, and starts a SOCKS5 proxy on `127.0.0.1:1080`.

```plaintext
$ tarnet status
tarnetd up 40m0s peer b34a658630bb740f
  name      privacy  hops   address
  default   public   1      6D36JJHJ...KFP0

  -> f73300e9f2e8d6f8  ws      -  idle 27s
  -> 6ed62053e1f5bb6d  webrtc  -  idle 5s

  f73300e9f2e8d6f8  direct                cost 1
  6ed62053e1f5bb6d  direct                cost 1

  dht 18 records / 18 keys  kbucket 2  watches none  nse ~16
  circuits none

            total       5m       1h       1d
       ↑     2.9K     2.9K     2.9K     2.9K
       ↓     1.4M   152.6K     1.4M     1.4M
    pkt↑       10       10       10       10
    pkt↓      626       68      626      626
```

The ServiceId is your address on the network. Listen on it, connect to it. Ports are arbitrary strings.

```plaintext
$ tarnet listen default
Listening on Y5W91FTBT93YMEZ7ZNKZ4AKCJQPSCHDJPV6CQ7K8XJGMJBBK21X0 port 'tarnet-echo'.
Waiting for connections... (Ctrl-C to quit)
[+] Connection from 6D36JJHJ9W3W0CYSZB8ME7RG1C12V78G9255AJMXBYFJ2KMTKFP0
```

```plaintext
$ tarnet connect Y5W91FTBT93YMEZ7ZNKZ4AKCJQPSCHDJPV6CQ7K8XJGMJBBK21X0
Connecting to Y5W91FTBT93YMEZ7ZNKZ4AKCJQPSCHDJPV6CQ7K8XJGMJBBK21X0 port 'tarnet-echo'...
Connected. Type to send, Ctrl-C to quit.
```

Or use TNS names and existing applications:

```plaintext
$ tarnet tns set alice zone <alice-service-id>
$ tarnet tarify ssh alice
```

See the [tutorial](docs/tutorial/) for the full guide.

## Bluetooth LE

macOS and Linux builds enable Bluetooth LE by default. Install with
`cargo install --path crates/tarnetd --locked`. On macOS, the build uses
the Swift compiler from the Xcode command-line tools. Core Bluetooth is
linked into `tarnetd`, and the daemon runs its Bluetooth workers by
relaunching itself. Linux uses BlueZ to advertise and kernel L2CAP sockets
for peer traffic.

Use `--no-bluetooth` or set `enabled = false` under `[transport.bluetooth]`
to turn it off. Bluetooth runs alongside the other peer transports. Either
node can advertise and accept links while initiating outbound links from
its configured bootstrap addresses.

- **Dial from Linux.** Use `bt://AA:BB:CC:DD:EE:FF` for a peer's public LE
  address, or append `/random` for a random address. Append `/0xPSM` to specify
  the channel, for example `bt://AA:BB:CC:DD:EE:FF/random/0xc0`.
  Linux listeners use `0x81` by default. macOS logs its assigned PSM at
  startup and includes it in the advertised name, such as `TN-c0`.
- **Dial from macOS.** Use `bt://auto` for the first nearby Tarnet
  advertisement or `bt://PERIPHERAL-UUID` to select the Core Bluetooth
  UUID logged during discovery. Append `/0xPSM` if specifying the channel
  manually. macOS may ask for Bluetooth permission.

For an isolated radio test, start both daemons with fresh configuration
directories and add `--no-tcp --no-ws --no-webrtc --no-mdns --no-mainline`.
Check that `tarnet status` shows an active `bluetooth` link. Use
`tarnet listen --port radio-test` on one peer and
`tarnet connect <service-id> --port radio-test` on the other to exchange messages.

## Interactive dashboard

Run `tarnet tui` on a machine with a running `tarnetd`. The interface uses Ratatui with Crossterm for terminal input. It shows the node's identities, local service configuration files, TNS labels, and live name resolution in one terminal. Use `--socket` or `--data-dir` for a nondefault daemon socket and `--services-dir` if the daemon uses a custom exposure directory.

Use `<1>`–`<4>` to switch views, `<j>`/`<k>` or `<up>`/`<down>` to select, `<pgup>`/`<pgdn>` to scroll details, `<i>` to change the active identity zone, `</>` to resolve a name, and `<r>` to refresh. In Services, `<enter>` compares the configured target with the live TNS answer, `<e>` opens the selected TOML file in `$EDITOR`, and `<R>` requests a daemon reload. In TNS, `<a>` sets a record and `<d>` removes the selected record. Use `<q>` to quit.

Service files are read from the local filesystem. The Services view reports the configured target and the daemon's current TNS answer; it cannot show a remote machine's deployment file unless that file is available locally. The selected service directory must match the one passed to `tarnetd --expose-dir` when that override is used.

## Local identity access

The daemon socket is restricted to its owning user. IPC clients of that user
share access to persistent identities, including signing and decapsulation.
Throwaway identities are instead owned by the IPC session that created them.
The socket is not a security boundary against hostile processes running as the
same user. Services requiring separate application credentials should own those
credentials and expose a dedicated application API.
