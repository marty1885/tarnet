# Circuit repair and multipath (draft)

Status: **phases 1–3 implemented for wire v13** (`src/node/repair.rs`,
the reattach and detach code in `src/circuit.rs` and `src/node/circuit.rs`;
tests in `tests/repair.rs`). Phases 4–5 are design only. Every node has
repair from the start, so no capability bit is needed. Relays between waypoints need no change at all: a reattach travels
as an ordinary CREATE.

## Goal

A relay will go down. An open connection should survive as long as some
physical path still exists between its two ends, including on a network with
no internet where machines are wired hop by hop. Speed is a secondary goal:
the standby leg (below) can later carry traffic too.

What survives:

| Failure | Today | With this design |
|---|---|---|
| Relay between waypoints dies, link cut, relay reboots | connection closes | segment repaired, streams stall then continue |
| Non-final waypoint dies or reboots | connection closes | waypoint replaced, streams continue |
| Final waypoint (the destination node) dies | connection closes | same; the other end is gone |
| Hidden service: the rendezvous point dies | connection closes | re-rendezvous; streams continue (phase 5) |
| Network partitioned, then healed | connection closes | survives if healed within the hold time |
| Relay hangs without dropping its link | dead after 90 s of silence | detected by probes within seconds |

## Why it's possible: only waypoints hold state that matters

A circuit is a few waypoints joined by routed segments. The relays inside a
segment are keyless forwarders: a circuit id on each link and nothing else.
All crypto state (onion layer keys, counters, replay windows) and stream state
(`Channel` sequence numbers, unacked data) live at the initiator and at the
waypoints. So when a forwarder or a link dies, nothing irreplaceable is lost.
Only the chain of circuit ids is lost, and a new routed segment between the
same two waypoints can replace it.

Today the circuit gets torn down anyway. The node next to the dead link sends
DESTROY both ways (`cleanup_peer_circuits`), every waypoint frees its layer,
and the streams close.

## Worked example

A default (1-hop) circuit from A to D, which the routing table sent along
A → R1 → R2 → R3 → D. A and D hold the circuit's keys and stream state. R1,
R2 and R3 hold one forwarding line each way ("from A on id 7 → R2 as id 12").
R2 dies.

**Detection.**

* *Visible death* (TCP reset, carrier loss, link keepalive timeout): R1 and
  R3 each send DESTROY toward their end, as today. D detaches instead of
  freeing. A knows segment 0 broke.
* *Silent hang:* if A's stream has data outstanding, A notices no ACK
  progress; if it's idle, the keepalive echo goes missing. Either way, A
  pings D and gets no echo.

**Repair.** A routes a reattach CREATE toward D, say via R5 and R6, which
install forwarding lines as for any CREATE. D finds its detached layer by
`attach_id`, checks the tag, moves the layer and streams onto the new
upstream leg, and answers with a reattach reply in `CircuitCreated`. A checks `ack_tag`, switches
its first leg, and its stream retransmits what wasn't acknowledged.

**More waypoints** (A → W1 → W2 → D, with a forwarder between W1 and W2
dying): W1 sends `LegLost` to A, and W2 detaches. A sends `Extend` to W1
(now the circuit's end again) with a reattach for W2, which A computed
with W2's `k_attach`, so W1 can't forge it. W1 routes the reattach to W2, which swaps legs. If W2 itself died,
A extends W1 → W2' instead and reattaches D behind W2'.

## The mechanism: reattach

One primitive covers every repair. **Reattach** replaces the upstream leg of
a waypoint's layer with a new routed segment, while the layer keys,
counters and streams carry on unchanged.

### Keys

At layer setup both the initiator and the waypoint derive one more key, from
the same `secret || transcript` as the other layer keys ("Layer keys" in
[routing](routing.md)):

```
k_attach = hash("tarnet reattach key v1", secret || transcript, 32)
```

Every attempt carries a counter `s` (`u32`, starting at 1, kept by the
initiator per layer, one higher on every attempt). It names the layer with
`attach_id(e)`, where `e` counts the reattaches of that layer the waypoint
has accepted (below).

The waypoint indexes its layer by the current name and the previous one. It
accepts an attempt under either if `s` is higher than every counter it has
accepted. An attempt under the current name moves the names on by one; one
under the previous name comes from an initiator whose last acknowledgement
was lost, and leaves them. Names change per repair rather than per attempt,
so attempts that never arrive use up no names, while relays on two repair
paths still can't tell that both repairs belong to the same circuit.
`k_attach` is derived again whenever the layer is rekeyed, from the new
secret and transcript, so a key stolen before a rekey can't reattach the
circuit after it.

Proofs use the layer's cipher AEAD, as the end-layer cell tag does
([agility](agility.md)), so a broken hash alone can't forge a reattach:

```
tag     = cipher.aead(hash("tarnet reattach request v1", k_attach), nonce = 0⁴ || s(u64),
                      aad = the body before tag, empty)
ack_tag = cipher.aead(hash("tarnet reattach ack v1", k_attach), nonce = 0⁴ || s(u64),
                      aad = attach_id(e), empty)
```

`attach_id(e) = hash("tarnet reattach name v1", k_id || e(u32 BE))[..16]`, where
`k_id = hash("tarnet reattach id v1", secret || transcript)` from the
layer's setup and is kept across rekeys, while `k_attach` follows them.

### Messages

A reattach rides in the existing CREATE and CREATED messages, so relays
forward it with the code they already run for builds (forwarding rule,
hints, loop check, half-open timeout, resend handling). To a relay it differs
from a build only in size.

* **Reattach body.** A `CircuitCreate` whose body starts with version byte
  `0x80` instead of the cell-crypto version:
  `0x80 || attach_id(16) || seq(u32) || flags(u8) || ext || tag(16)`.
  `tag` covers every byte before it, extensions included. Flags are sent as 0. Bits 0-3 are
  required: a node that doesn't know a set one refuses the body (bit 0 is
  reserved for standby legs). Bits 4-7 are advisory and ignored. A node that can't read the body answers DESTROY, as for any
  CREATE it refuses.
* **Reattach reply.** The `CircuitCreated` payload is `ack_tag(16) || ext`.
  A destination that doesn't know `attach_id`, or rejects the tag or a stale
  `seq`, answers DESTROY, so to a relay an unknown id looks the same as a
  refusal.
* **Middle segments** use the existing relay cells. The initiator sends
  `Truncate` to waypoint k, which drops its old downstream leg (DESTROY down
  it) and becomes the circuit's end again. It then sends `Extend` with a
  reattach body toward waypoint k+1. Waypoint k forwards the body unread, as
  for any EXTEND, and returns the reply in `Extended`. A waypoint whose
  downstream leg died is already the end (see below), so it needs only the
  `Extend`.
* **Relay cell `LegLost` (`0x1C`, waypoint to initiator, empty):** "my
  downstream leg died". It gets to the initiator quickly, without waiting
  for a probe.
* **Relay cell `Close` (`0x1D`, initiator to any hop, empty):** deliberate
  teardown, authenticated by the hop's layer. The hop frees its state at
  once. The initiator sends it to every hop, innermost first, before
  DESTROY.
* **Probes:** `Padding` addressed to any hop is echoed by that hop, with
  the first 16 bytes of its data. A probe carries an 8-byte random nonce
  and counts only an echo of that nonce, so a late echo of an earlier probe
  or of keepalive padding can't make a dead hop look alive. An
  initiator takes `Extended`, `Truncated`, `Padding`, `LegLost` and `Repair`
  from inner hops, reassembled per hop (an `Extended` carrying a signed
  CREATED reply spans several cells); anything else from an inner hop is
  refused.
* **Hold time:** CREATE body extension `0x0001` carries the requested
  `hold_secs(u32)`. CREATED extension `0x0001` carries the granted value.
  Both are non-critical, so a hop that ignores them simply grants no hold.

### At the waypoint

On a valid reattach the waypoint moves its layer (keys, counters, replay
window, repair cache, streams) from the old upstream `(circuit_id, peer)` to
the new one. If the old leg still exists, it sends DESTROY up it.
`seq` must be higher than the last accepted value, so a replayed reattach
is refused.

**Detach, don't free.** When a waypoint loses its upstream leg, by link
death or by any DESTROY from upstream, it keeps the layer as *detached* for
the hold time, instead of freeing it. DESTROY isn't authenticated, so a
forged one can now only trigger a repair. Today a forged DESTROY kills the
circuit. A layer is freed only:

* on an authenticated close from the initiator: `StreamEnd`, or the new
  relay cell `Close`, sent before DESTROY on deliberate teardown;
* when the hold time expires;
* when the detached count goes over its cap (1,024 per node, 64 per
  upstream neighbour). The oldest detached layer goes first.

While its upstream leg is detached, a waypoint drops cells coming back from
downstream. Streams retransmit them after the repair.

**Downstream loss at a waypoint.** When a waypoint's downstream leg dies, by
link death or DESTROY from downstream, it does what it does on `Truncate`:
drops the downstream entry and becomes the circuit's end again. It then
sends `LegLost` to the initiator and does not pass DESTROY upstream.

Keyless relays need no change: they still send DESTROY both ways when a link
dies.

**Ids at reattached nodes.** Everything a node keeps about a circuit stays
under the circuit's first `(circuit id, neighbour)` key. A reattach records
the new leg as an alias. Cells and DESTROYs arriving on the live leg are
translated to the first key, and cells sent upstream go out on the live leg.

### At the initiator

The initiator works from a stable circuit handle, not from
`first_hop_circuit_id`, since segment 0's id changes on repair.

1. **Learn which segment broke.** Any of these:
   * DESTROY on its own first leg means segment 0;
   * a `LegLost` from waypoint k means segment k;
   * a stall: the stream has data outstanding and no ACK progress for
     `max(2·RTO, 3 s)`, or the circuit is idle and the keepalive echo is
     overdue. Then it probes every waypoint at once. The first waypoint
     that doesn't answer within its link-aware timeout ends the broken
     segment.
2. **Repair the first broken segment** with a reattach from its upstream
   end (segment 0: the initiator sends the reattach CREATE itself; later
   segments: `Truncate`, then `Extend`), reusing the waypoint's stored hints, or a fresh address lookup if
   they fail. Its routes come from the distance-vector table, which keeps up
   to 3 feasible routes per destination, so a route around the failure is
   often already there.
3. **If the downstream waypoint doesn't answer** a reattach twice in a row,
   and it isn't the final one, **replace it**: EXTEND from waypoint k to a
   new waypoint k' (for the first waypoint, a fresh CREATE from the
   initiator over a new first leg), then `Extend` with a reattach body from
   k' to waypoint k+1. The new relay is drawn under the identity's usual
   relay policy. A circuit replaces at most 4 waypoints over its life, a
   Hidden one at most 2.
   An EXTEND that goes unanswered may still have succeeded at the waypoint,
   which is then no longer the end; the initiator truncates there again
   before its next EXTEND.
4. **Keep trying** with backoff (1 s doubling to 16 s, link-aware) until
   the hold time runs out. Each successful step repairs the next broken
   segment.

Streams don't close while a repair is pending: their death timeout becomes
the circuit's granted hold time instead of 60 s. They stall like TCP during an
outage: writes fill the send window, then block. Lost cells come back through
the existing `Channel` retransmission and multi-cell `Repair`. Counters keep
running, so a cell sent before the break and one sent after can't collide
under the same nonce.

### Hold time

The initiator asks for one in a CREATE extension (`hold_secs`). The waypoint
grants `min(requested, local maximum)` in CREATED's extension, and the
initiator keeps trying for the smallest hold any of its layers granted.

The request comes from the identity the circuit is built for: each identity
has a hold setting, 300 s by default, from 0 (no repair: connections close
with their relay, as before) to 3,600 (`tarnet identity update <label>
--hold <secs|default>`, or `set_identity_hold` in the API; kept in
`state.redb`). A Hidden identity always asks for the default: the request is
in every CREATE, readable by each hop, so a custom value would mark its
circuits. Each node grants at most 900 s; this is fixed in this release,
and a local setting can come later without a wire change. These must exceed
a Pi's reboot plus routing reconvergence, and the `RELAY_IDLE_TIMEOUT`
(10 min) for detached layers is replaced by the hold time.

Applications get `NodeEvent::ConnectionSuspended(id)` and
`ConnectionResumed(id)` (IPC events `0x0006` and `0x0007`, carrying the
client's connection handle). TCP sessions through SOCKS or `expose` stay open
on the local side and see only a pause.

## Relay and route selection (local policy)

Repair turns a dead forwarder into a stall. These reduce how often a node's
failure touches a circuit at all, and how many circuits it touches. None of
them changes the wire.

Today:

* Default (Public) identities use 1 hop: the destination is the only
  waypoint, and the routing table picks every relay.
* Hidden identities use 3 hops: `pick_relays` picks 2 waypoints uniformly,
  from the table while it's a complete view and otherwise from random-walk
  samples.
* `plan_circuit_path` tries up to 3 first hops from `lookup_multi`.
* Nothing remembers failures. Link costs are fixed per link class, and every
  circuit takes the same best route.

Changes:

1. **Measured link cost.** Derive each link's metric from its measured loss,
   ETX-style as in Babel: `cost = class_cost · 1/(delivery ratio)`, from
   keepalive and frame-ack loss over a sliding window. Announce a new metric
   only when it moves by more than 25%, and a new route must beat the current
   one by that margin, so routes don't flap. Flaky links then lose their
   traffic before they fail outright.
2. **Failure cooldown.** A relay that failed a reattach or a probe is
   skipped as a waypoint for 5 min, doubling up to 30 min for repeat
   failures. The list holds at most 32 entries, at most 4 relays are newly
   added per 10 min, and a pick that would exclude more than a quarter of
   the candidates ignores the cooldown. A relay on the path can make the
   next one look dead, so a short, slowly growing list is what keeps this
   from steering circuits onto an attacker's relays.
3. **Spread across equal routes.** When forwarding a CREATE or a reattach,
   choose among the feasible routes whose metric is within 10% of the best,
   at random per circuit. Everything still goes by distance vector. A busy
   relay then carries a share of circuits rather than all of them, so its
   failure touches fewer of them.
4. **Stability for Public waypoints.** When a Public identity asks for more
   than 1 hop, weight waypoint picks by how long the candidate has stayed
   continuously in the table or pool (capped at 24 h, so newcomers still get
   picked). **Hidden identities stay uniform:** weighting by proximity or
   age would undo the sybil defence of uniform sampling.
5. **Active-link silence** (see "Detection budget").

On a chain, or behind a node every path must cross (a cut vertex), none of
this helps; only waiting for the node to come back does, which is what the
hold time is for.

## Standby legs (phase 4, optional)

Repair takes about one round trip to the break plus one reattach. For
connections that can't stall even that long, the initiator can keep a
**standby leg**: a second, already-built path to the final waypoint, attached
with flag bit 0.

* The final waypoint keeps up to 2 upstream legs for a layer. It sends
  backward cells on the primary and switches to the standby the moment the
  primary detaches. The initiator does the same in the forward direction.
* Duplicates and reordering are already harmless: the end layer's replay
  window (2048 counters) drops a cell seen twice, and streams reorder.
* The standby leg uses different waypoints from the primary and, where the
  routing table allows (`lookup_multi`), a different first hop. Segments
  follow distance-vector routes the initiator doesn't choose, so the last
  few hops before the final waypoint are usually shared. On a chain there's
  only one path anyway, and repair still helps there.
* Cost: a second circuit's worth of keepalive and state. It's opt-in per
  stream or identity, and off by default on slow links.
* Later this can **stripe** traffic over both legs for throughput. That needs
  scheduler work, but no new wire format.

## Hidden services (phase 5)

Client and service each own their circuit to the rendezvous point (RP), and
each repairs its own circuit with reattach. The RP is the final waypoint of
both circuits. The end-to-end layer and the streams live only at client and
service, so they survive anything except an end dying.

If the RP itself dies, the client picks a new one and sends a new INTRODUCE
through an intro point. It carries `resume = attach_id || tag` as a critical ext entry, so an
old service drops the INTRODUCE instead of silently starting a fresh
session; the key is
derived from the end-to-end secret the same way as `k_attach`. The service
checks it, joins the new RP and reattaches the end-to-end layer, and the
streams carry on. Doing this costs about as much as a new connection, but the
connection itself survives.

## Detection budget

Detection dominates the outage, not the repair:

* **Link death the transport reports** (TCP RST, serial carrier loss): the
  neighbour's DESTROY reaches the waypoint, and `LegLost` reaches the
  initiator, within one-way delay. Repair then takes one round trip to the
  break plus one reattach.
* **A host that goes silent**: link keepalives only declare it dead after
  `KEEPALIVE_DEAD_TIMEOUT` (180 s). For active streams the end-to-end stall
  probe catches it: no ACK progress for `max(2·RTO, 3 s)` and the
  initiator probes every hop. An idle repairable circuit whose keepalive
  echo is 60 s overdue is probed the same way, instead of being destroyed
  after 90 s.
* **Rerouting around a silent host.** Until its neighbours declare the
  links dead, routes still point through it, so a reattach can go into the
  same hole. A reattach of the first segment tries the other first hops
  before the one it used, and **active-link silence** (local policy,
  "Link-aware timing" in [routing](routing.md)) closes the rest of the gap:
  a link that sent frames carrying more than keepalives and has heard
  nothing since for `srtt + 4·rttvar` (at least 15 s on tcp, ws and webrtc,
  2 s on other transports or four frame airtimes on slow ones, at most
  90 s) sends a keepalive at once. With no answer within the same bound,
  it's declared dead, its routes are retracted, and DESTROY goes out as for
  any link death. The probe goes ahead of queued data and waits for room
  rather than being dropped, so a busy link isn't declared dead for a probe
  that never left. Idle links keep the long timeout, so this costs nothing
  when there's no traffic. On Linux and Android, TCP sockets also set
  `TCP_USER_TIMEOUT` to 20 s. That one also applies to idle TCP links whose
  peer stops answering keepalives: they go down in about 20 s, not 180 s.
* **Known limit:** any received frame ends the wait, including the peer's
  own keepalives. A link that still delivers one way but black-holes the
  other is caught by `TCP_USER_TIMEOUT` on TCP, but on WebRTC and Bluetooth
  only by the end-to-end stall probes.

## Internet links and onion routing

### Keeping the policies safe on internet links

On a wire, silence almost always means death. On the internet it's often
congestion, bufferbloat, a Wi-Fi roam or a NAT hiccup, and the underlying
network reroutes by itself. A false "dead" costs more than a slow one: it
sends every circuit on the link into repair, while the stall probe already
shields users from slow detection. So:

* **Active-link silence** takes its bound from measured jitter, not from a
  fixed RTT multiple: `srtt + 4 · rttvar`, as TCP's RTO does. The floor is 2 s
  on wire, serial and radio links, and 15 s on internet links. TCP links
  leave the decision to the kernel: `TCP_USER_TIMEOUT` fires only when data
  stays unacknowledged, so a slow link that still makes progress is never
  declared dead. Only transports that can't report death themselves
  (serial, radio) get the aggressive bound.
* **Measured link cost** applies only to datagram transports (radio, WebRTC
  unreliable, a future UDP transport). TCP hides loss behind
  retransmission, so TCP links keep their class cost. Where it applies, the
  cost:
  * comes from loss on keepalive and probe traffic only, never from load,
    because load-dependent metrics oscillate;
  * is averaged over minutes, rounded to 4 levels and capped at 4× the class
    cost;
  * changes at most once a minute per link.
* **Failure cooldown** records a failure only if something else succeeded in
  the same window. If everything fails, the problem is our own uplink, and
  recording it would fill the list with honest relays. It blames only the
  waypoint that stopped answering while the one before it still answered,
  never a forwarder or a whole circuit.
* **Repair storms** after a busy relay dies: the first attempt waits a random
  0–1 s, then backs off as usual. Relays rate-limit reattaches in their own
  bucket per neighbour (2/s, burst 100), separate from CREATE's (20/min,
  burst 20), because a reattach costs no key exchange. Both share the
  per-neighbour circuit cap, and a reattached layer counts against the
  neighbour its live leg is on.
* **Detached state** on busy endpoints stays bounded by the detached cap,
  which counts against the existing relay state limits.

### Onion routing

Public identities aren't anonymous by design: forwarders see the destination
in CREATE. What follows protects Hidden identities.

* **Segment repair** keeps every waypoint and changes only forwarders. The
  initiator never chooses forwarders, and they see only onion-encrypted
  cells, so forcing repairs gains an attacker new forwarder positions, never
  a waypoint.
* **Waypoint replacement** is a fresh random draw, and an attacker who kills
  honest waypoints gets repeated draws: the selective denial-of-service
  attack known from Tor. For Hidden identities:
  * at most 2 waypoint replacements per circuit, after which the connection
    closes rather than drawing again;
  * draws stay uniform, never weighted by uptime or by the cooldown's
    history;
  * a waypoint through which builds and repairs fail unusually often is
    logged (as in Tor's path-bias detection).
* **Nothing advertised may depend on traffic.** Route metrics reach every
  neighbour, and a load-driven metric would let them match a circuit's
  bursts to metric changes. That's why the measured cost uses only probe
  loss, rounded to 4 levels and changed at most once a minute.
* **Standby legs** carry only keepalive padding until promoted, because
  identical cells on two paths at once would correlate them perfectly. They
  are off by default for Hidden identities, since a second set of waypoints
  sees the circuit.
* **Probes and repairs** are visible events, and an observer at both ends
  could match a stall to a reattach. That observer can already correlate
  traffic timing. Probes are ordinary onion cells to forwarders, and
  `attach_id`s can't be linked across attempts.
* **Hold time** lets a circuit continue across a gap, including an
  initiator that changed networks, so its waypoints see one circuit before
  and after. For Hidden identities only the first waypoint sees the change,
  and only as new forwarders, never the initiator.

The rule behind all of this:

* reliability measures may choose which forwarders carry a circuit;
* for Hidden identities they never bias which waypoints are trusted, and
  never grant more than a few fresh draws;
* nothing announced to other nodes depends on traffic.

## Privacy: what repair adds

Beyond the points under "Onion routing" above:

* **Repairs look different from builds.** A reattach is a smaller message
  than a CREATE. That's accepted: repairs follow link failures that every
  neighbour already saw.
* **Waypoints learn that a circuit moved,** but nothing new about the
  initiator. Waypoint k+1 sees a new predecessor; the final waypoint sees the
  same layer arrive by another path.
* **Path steering.** An adversary that keeps killing links could push repairs
  through its own relays, the path-bias problem Tor also has. Mitigations:
  * segment repair keeps the waypoints, so only keyless forwarders change;
  * waypoints are replaced only when unreachable;
  * repairs are capped per circuit (local policy: 8 per 10 min), after which
    the circuit closes;
  * Hidden identities draw replacement waypoints under their usual relay
    policy, and replace at most 2.

## Phases

1. **Segment repair:** reattach, `LegLost`, detach-not-free, hold time,
   `Close`, suspended and resumed events. Covers every
   failure of a non-waypoint relay or a link.
2. **Waypoint replacement.**
3. **Fast detection:** stall probes, per-waypoint `Padding` echo, and
   active-link silence. Alongside this, the rest of "Relay and route
   selection".
4. **Standby legs.**
5. **Hidden-service RP replacement.**

Phases 1–3 are the reliability core. 4 and 5 build on the same primitive.

## Test plan

Covered in `tests/repair.rs` and the `reattach_tests` unit tests: a relay
killed mid-transfer and a hung relay on a diamond, a chain relay restarted
within the hold time, hold 0 closing as before, the first and a middle
waypoint replaced on a mesh, a forged DESTROY from a relay on the path, a
waypoint rebooted with no state (replaced), a chain down past the hold time
(both ends close), replayed and wrongly tagged reattaches, lost
acknowledgements, and the detached-layer caps. Not yet covered: the
flaky-link case (measured link cost is not implemented: every transport
today is reliable), and standby legs (phase 4).

* A line of 6 nodes with a second path. Kill a keyless relay mid-transfer:
  the stream finishes intact without reopening, and the waypoint layers
  are the same objects.
* The same with link loss reported (TCP close) and with silent loss (drop
  everything): the second must be detected by probe, not after 90 or 180 s.
* Kill a non-final waypoint; reboot a waypoint so it comes back with no
  state. Both continue.
* A pure chain, with a relay restarted mid-stream: the stream resumes once
  the relay is back, within the hold time. After the hold time it closes
  cleanly at both ends.
* A forged DESTROY injected mid-path causes a repair, not a close.
* A replayed reattach (old `seq`) is refused, and so are a wrong
  tag and an unknown id, all with the same DESTROY.
* Detached-layer cap: flooding detached circuits evicts the oldest and
  stays within limits.
* A hung relay (links up, forwarding nothing) on a mesh: active-link silence
  retracts its routes within seconds, and the reattach goes around it.
* Flaky link (30% loss) next to a clean one of the same class: routes move to
  the clean one, and don't flap back and forth.
* Standby leg: kill the primary under load with no visible stall beyond one
  RTT, and no duplicate delivery.
