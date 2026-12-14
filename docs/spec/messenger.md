# Messenger v1

Status: **draft (2026-10-20), not implemented.** Nothing here is frozen
yet. Once implemented, everything outside "Local policy" is the wire
contract, and rule changes ship as a new room version (see "Versions").

**Stale, to be revised (2026-12-12).** This draft predates identity v3 and
[agility](agility.md). Its primitives (ML-KEM-768 + X25519, Ed25519
generation keys), sizes and padding buckets are out of date. Decided for
the revision:

* Events are signed with hash-based one-time keys (WOTS+), chained along
  each author's self-parent line and anchored by the identity signature in
  JOIN and GEN, so authentication rests on no elliptic curve.
* Each author's chain names its hash and cipher; history (event ids, parent
  links, one-time signatures) uses a history hash that is SHAKE256 behind a
  registry id, and authors attest their own lines under a new history hash
  when it changes.
* Members are rooted identities, one pseudonym per room by default;
  certificates travel in sync, by `cert_id`.

A room is a shared, append-only message bus, roughly GNUnet's
gnunet-messenger. It runs as an application on top of tarnet: members
connect to each other's SIDs, and nothing here is part of the daemon except
the prerequisites listed at the end.

## Goals and non-goals

* **No authority.** No owner, admin, vote or quorum. Holding the room secret
  makes you a member.
* **No conflicts.** Every piece of shared state has exactly one writer or only
  grows. There is no state resolution, and nothing that arrives later can
  invalidate an event already accepted.
* **Clock-free.** No timestamps on the wire. Causality comes from hash links.
  Timers are local and monotonic.
* **PQ now.** Confidentiality is hybrid everywhere. See "Signatures" for the
  one place where authentication is classical, and why.
* **Survives churn, partitions and dishonest members.** Gossip only makes
  delivery fast. Reconciliation guarantees it.
* **Not goals:** moderation, removing members, protection against members
  (who can read and leak everything), hiding traffic patterns, multiple
  devices per member, files.

## What a room promises

| Against | Promised | Not promised |
|---|---|---|
| Non-members (relays, DHT, network) | Content, membership and authorship stay confidential. Nobody can forge or inject events. Authors look like forwarders (see "Traffic analysis"). | Hiding traffic timing or volume, beyond what other traffic and jitter blur. |
| Store-capability holders ("keepers") | Content stays confidential. Keepers can't forge or inject member events. | Hiding headers (author SIDs, DAG shape, sizes). |
| A later theft of a member's device | Messages it had received and decrypted before the theft stay confidential (forward secrecy). | Messages after the theft: the device holds the room secret and can rejoin. Writing as that member: the thief holds its identity. |
| Members | Authorship is authenticated. Equivocation can be proven. | Confidentiality, moderation, removal. |

**The room secret is a capability.** Anyone who holds it can join, read
everything from then on, and write. It can't be revoked. Leaving is
voluntary. The only way to exclude someone is to **fork**: create a new
room and invite the people you want individually (see "Forking").

## Primitives

The same as `docs/spec/identity.md`: BLAKE2b-256 (unkeyed and keyed modes),
XChaCha20-Poly1305, the hybrid KEM (ML-KEM-768 + X25519, pk 1216, ct
1120), Ed25519, and hybrid identity signatures through `identity_sign`.
`H(x)` is BLAKE2b-256. Integers are big-endian.

## Room secret and capabilities

```
S            32 random bytes, made by the room's creator
mode         0x01 private | 0x02 open
room_id      = derive_key("tarnet messenger room v1",  mode || S)
store_key    = derive_key("tarnet messenger store v1", mode || S)
join_key     = derive_key("tarnet messenger join v1",  mode || S)
rdv_seed     = derive_key("tarnet messenger rdv v1",   mode || S)
open_key     = derive_key("tarnet messenger open v1",  mode || S)   open mode only
```

`mode` is part of every derivation, so a room can't be presented in another
mode.

| Capability | Contents | Can |
|---|---|---|
| **Invite** | version, mode, `S`, `genesis_id`, up to 4 member SIDs | everything: join, read, write, replicate |
| **Store** | version, mode, `room_id`, `store_key`, `genesis_id`, up to 4 member SIDs | connect to members, sync, store and forward events, verify headers. Can't join or read. |

* Whoever sees an invite can join, so send it only over an end-to-end
  channel.
* A store capability is for keepers: always-on nodes that improve
  availability without reading. It is one-way, so a store capability can't
  produce an invite.
* `genesis_id` pins the room to one root. Events that don't descend from
  it are refused (see "Validity"), so a capability holder can't start a
  second history under the same `room_id`.

### Modes

* **Private:** content is encrypted under per-author chains (see "Keys"),
  giving forward secrecy. Target size: up to about 200 members, because
  chain rotation costs one KEM per member.
* **Open:** content is encrypted under `open_key` only. There is no forward
  secrecy and nothing is shared at join. For large rooms, and rooms whose
  secret is published, for example in TNS. The secret is the only access
  control either way. Open mode simply stops paying for forward secrecy,
  which a published secret makes meaningless.

## Events

A room is a DAG of events. Each event names its parents by id.

```
Event
  version(u8) = 1 || kind(u8) || author(32, SID) || seq(u32)
  || generation(u32) || index(u32)
  || n_parents(u8) || parents(32 × n_parents)
  || body_len(u32) || body
  || sig_len(u16) || sig

header = everything before sig
id     = H("tarnet messenger event v1" || room_id || header || sig)
signed = "tarnet messenger sig v1" || room_id || header
```

* `room_id` is never on the wire, but is bound into the id and the
  signature, so an event can't be replayed into another room.
* **`seq`** counts the author's events, starting at 0 with its JOIN.
* **The self-parent rule:** every event except JOIN has `parents[0]` = the
  author's event with `seq − 1`. Each author's events therefore form one
  line, and two events with the same `(author, seq)` prove equivocation.
* **`generation` / `index`:** the author's key generation, and for MSG the
  position in that generation's chain. Zero where unused.
* `1 ≤ n_parents ≤ 8`. The genesis event (the creator's JOIN) is the only
  event with no parents. Other parents are the author's current heads.
* **`depth`** is computed, not sent: `0` for genesis, otherwise
  `1 + max(depth(parents))`. It can't be forged, because it is computed from
  events the receiver holds.
* **Padding:** the encoded event is padded to 512, 4096 or 32768 bytes (the
  body carries the padding). Events larger than 32768 bytes are invalid.

### Kinds

| Kind | Signed with | Body |
|---|---|---|
| `JOIN` 0x01 | hybrid identity signature | identity bundle, `sig_pk` (Ed25519, generation 0), `prekey` (hybrid KEM pk), `join_mac = keyed_H(join_key, room_id ‖ author ‖ sig_pk ‖ prekey)` |
| `GEN` 0x02 | hybrid identity signature | new `sig_pk`, new `prekey`, `final_index` of the previous generation |
| `SHARE` 0x03 | generation key | up to 28 × (recipient SID, `H(recipient prekey)`, KEM ct, sealed `chain_key ‖ start_index`) |
| `MSG` 0x04 | generation key | AEAD ciphertext (see "Content") |
| `LEAVE` 0x05 | generation key | empty |

* **The generation key** is the Ed25519 `sig_pk` from the author's latest
  JOIN or GEN, certified there by the hybrid identity signature.
* **The identity bundle** is sent once, in JOIN. Later hybrid signatures
  refer to it by the author's SID.
* **Sizes** (approximate):

  | Event | Size | Bucket |
  |---|---|---|
  | JOIN | 3.2 KB | 4096 |
  | GEN | 2 KB | 4096 |
  | SHARE to 20 recipients | 23 KB | 32768 |
  | Short MSG | ~200 B | 512 |

### Validity

An event is **accepted** when all of the following hold:

1. It parses, its size is a valid bucket, and its kind is known.
2. Every parent has been accepted already, or lies below the local floor
   (see "Retention"). Events with missing parents wait in a bounded pending
   buffer.
3. It descends from `genesis_id`, or from events below the floor.
4. The self-parent rule holds.
5. The author has an accepted JOIN that is an ancestor of this event (the
   self-parent line guarantees this), and no LEAVE before it.
6. The signature verifies. For JOIN, the identity bundle hashes to the
   author SID.

**Members also check:** JOIN's `join_mac`. MSG must decrypt, otherwise the
event is accepted as a header but its content is reported as undecryptable.

**Keepers** check 1–6 but can't check `join_mac`, because they don't hold
`join_key`. A keeper can therefore store fake JOINs, but members drop them.
Only store-capability holders can connect at all.

**Validity depends only on the event and its ancestors**, so accepting an
event is final. Nothing that arrives later changes it.

## Membership

* **Members** = the authors with an accepted JOIN whose `join_mac` verifies,
  minus those with an accepted LEAVE. Each member writes only its own
  JOIN and LEAVE, so the set needs no ordering and can't conflict.
* **LEAVE is final** for that SID in this room. Rejoining needs a new SID.
* **Joining:**
  1. The newcomer connects to a member SID from the invite and syncs
     headers.
  2. It writes JOIN with parents = the current heads.
  3. Joining needs nobody's approval. Holding the secret is the approval.
* **There is no display order the room agrees on, and none is needed.**
  Clients show events in local arrival order, with parents always before
  children. Nothing about shared state depends on order.

## Keys (private mode)

Each member has its own **sending chain** per generation. Only the author
writes to it, so there's nothing to agree on.

```
ck_0      = 32 random bytes, at the start of each generation
mk_i      = derive_key("tarnet messenger msg v1",   ck_i)
ck_{i+1}  = derive_key("tarnet messenger chain v1", ck_i)
```

* **Sending MSG i:** encrypt with `mk_i`, then delete `mk_i` and `ck_i`.
* **Distribution:** a SHARE seals `ck_i ‖ i` to a recipient's latest known
  `prekey` with the hybrid KEM. The AAD is `room_id ‖ author ‖ generation ‖
  recipient`. The SHARE key comes from
  `derive_key("tarnet messenger share v1", kem_ss ‖ H(ct))`.
* **When a member shares:**
  * when it learns of a new member's valid JOIN: share its *current* chain
    position with that member;
  * when it starts a generation: share `ck_0` with every current member.
* **A newcomer reads each author from the point that author shared with it.**
  Messages concurrent with its JOIN, sent before the share, stay unreadable
  to it. History before joining is never readable.
* **Receiving:** derive forward along the chain. Keep the keys for skipped
  messages, at most 2000 per (author, generation) (local policy), and delete
  each key once it has been used.
* **Ending a generation:** the author's GEN carries `final_index`. Receivers
  then keep only the keys for gaps below `final_index` and delete the old
  chain key. No timeouts and no requests are involved.
* **There are no key requests.** A key is never sent because someone asked
  for it. Every SHARE is an event and is synced like any other. This avoids
  GNUnet's issue #11535.
* **Prekeys:** a new prekey comes with every GEN. A member keeps the private
  keys of its current and previous prekey only. A SHARE sealed to an older
  prekey fails, and that author becomes readable again at its next
  generation.
* **Generation signing keys:** the author deletes the private half of `sig_pk`
  when it starts the next generation, so a stolen device can't forge
  messages into past generations.

**What the keys achieve:**

* **Forward secrecy:** a stolen device exposes only messages that member
  hadn't received yet, or whose keys it was still holding for gaps.
* **Silent readers have to show themselves.** A thief who copied a device
  has its chain keys and its current prekey. It keeps reading until the
  victim starts a new generation (with a new prekey) **and** each author
  then starts one, sealing to that new prekey. After that, the thief has to
  JOIN under the stolen secret, which every member sees. If the victim
  never comes back online, its prekey never changes and the thief keeps
  reading.
* **No exclusion.** Anyone with the secret can JOIN again. Generations limit
  silent reading. They don't remove anyone.

### Open mode

MSG is encrypted under `open_key` with a random nonce. There are no chains,
SHAREs or prekeys. GEN only rotates `sig_pk`.

## Signatures

* **JOIN and GEN** carry a hybrid identity signature (Ed25519 + Falcon),
  made through `identity_sign` with context `"tarnet messenger v1"`.
* **Every other event** carries an Ed25519 signature by the author's
  generation key, which the hybrid signature certifies.
  * A full hybrid signature on every message would cost about 730 B,
    roughly 3 ESP-NOW frames per message.
* **Classical exposure, accepted on purpose:**
  * **Quantum insider:** a member with a quantum computer could forge
    another author's events within that author's *current* generation.
  * **Quantum outsider:** an attacker without the chain keys can forge a
    signature but not an AEAD ciphertext. Members drop such an event.
    Keepers can't tell, so they could be flooded.
* Signatures sit outside encryption, so keepers can verify them without
  reading.

## Content

```
MSG plaintext = content_type(u8) || content || padding
nonce         = 24 random bytes, sent in front of the ciphertext
AAD           = "tarnet messenger msg v1" || room_id || header
```

| Content type | Meaning |
|---|---|
| `0x01` text | UTF-8 text |
| `0x02` delete | event ids written by the same author. Receivers drop that content and keep the header. |
| `0x03` name | the author's display name. Each author writes only its own. |
| `0x04` reaction | target event id, UTF-8 reaction |

* The content type is inside the ciphertext, so keepers see only "MSG".
* Unknown content types are kept and shown as unsupported, never refused.
* **Deleting:** an author can delete only its own messages. Everything else
  is "hide locally". Deletion is a request that honest clients carry out.
  It can't be enforced.
* **Blocking is local:** a client hides chosen authors. Nothing about it is
  shared.

## Transport

### Connections

* **Port:** `"tarnet-messenger/1/" || hex(room_id[0..16])`, in
  `ReliableOrdered` mode.
* A member listens on the room's port under its member SID if it wants to be
  reachable. Not listening is allowed.
* **Privacy is a property of the member's identity**, not the room: a Public
  SID costs less and reveals the host, a Hidden one doesn't.
* tarnet authenticates both SIDs. A connection then proves both sides
  hold `store_key`:

  ```
  HELLO  nonce(32) || floor_depth(u32)                    both directions
  PROOF  keyed_H(store_key, "tarnet messenger proof v1" || role(u8)
                 || nonce_i || nonce_r || sid_i || sid_r || room_id)
  ```

  Each side sends its PROOF after receiving the other's HELLO. A wrong
  PROOF closes the connection.

### Frames after the proof

| Frame | Contents |
|---|---|
| `HAVE` | ids of newly accepted events |
| `WANT` | ids requested |
| `EVENT` | one encoded event |
| `RECON` | a range-based set reconciliation message over the keys `(depth, id)` above `max(floor_a, floor_b)` (Negentropy, as in Nostr NIP-77) |
| `PEERS` | up to 16 member SIDs the sender has seen staying reachable |

### Delivery

* **Gossip (fast path):** when an event is accepted, send `HAVE(id)` on
  every other connection. The receiver sends `WANT` if it lacks the event.
  Each node then fetches each event once.
* **Reconciliation (correctness):** run `RECON` on every new connection,
  and every 60–120 s with one random connected member.
* **Rule:** an event reaches you as long as, over time, you can reach some
  honest member or keeper who holds it. No particular path or tree is
  needed.
* Duplicate events are harmless, because ids are content hashes.

### Finding members (local policy except the rendezvous record)

* **Address book:** all member SIDs from JOINs, plus `PEERS` hints, scored
  by the member's own observations: dial success, how long connections
  lasted, who served sync.
* **Coming back online:**
  1. Dial the top-scored SIDs.
  2. Then the rest, in score order.
  3. Then look up the rendezvous record.
  4. Otherwise ask for a new invite out of band.
* **Rendezvous record (opt-in):**
  * A member may publish its SID at locations derived from `rdv_seed`.
    Admission works like TNS labels: a `TnsLabel` record whose blinded
    P-521 key is derived from `rdv_seed` ([dht](dht.md), "Limits and new
    record types"), plus a hash puzzle.
  * Storage nodes see the location but can't write there, and can't read
    the content.
  * Inside the encryption, the member's identity signature proves who
    published it.
  * Members spread over 4 bucket labels `H(SID) mod 4`, keeping under the
    DHT's 16 records per key.
  * TTL 600 s; republished while online.
  * Members who want no DHT footprint don't publish.
* **A room needs at least one listening member or keeper online to be
  reachable.** Clients warn when their address book shows none.

### Retention

* Each node keeps events at or above its **floor**, a depth it picks
  locally, and drops what's below. Reconciliation runs only above
  `max(floor_a, floor_b)`, so pruned events are never offered back.
* A newcomer chooses its starting floor.
* An event whose parents are below the floor is treated as having known
  parents.
* **Backdating is useless:** an event with very old parents has a low
  depth. Below the floor it is never synced, and above it, accepting it
  changes nothing else, because validity depends only on ancestors.

## Misbehaviour

| Attack | Handling |
|---|---|
| Equivocation: two events with the same `(author, seq)` | Keep both and flag the author. The two signed headers are the proof, and members forward them. |
| Flooding by a member | Per-author rate and byte limits at every forwarder (local policy). Events over the limit aren't forwarded for a while. |
| Withholding | Reconcile with random members. Fetch any announced id from whoever holds it. Lower the score of members who announce but don't serve. |
| DAG abuse | At most 8 parents. The pending buffer is bounded per connection. Missing parents are fetched up to a depth budget. |
| A member writing JOINs for many fake SIDs | Harmless: there's no voting. It costs others one SHARE entry per fake member (private mode). Clients can rate-limit JOINs. |
| Leaked secret, compromised device, unwanted member | Fork. |

### Forking

Any member can create a new room and send its invite **sealed to each
chosen member's prekey individually**, never as a message in the old room,
where the intruder would see it. Clients offer this as one action ("move
room"). The old room stays readable to whoever holds its secret.

## Traffic analysis

There is no link cover traffic: it would spend bandwidth all the time for a
gain only to some users. Like gap (Bennett & Grothoff, PET 2003, the
anonymity protocol of the original gnet), the messenger hides its traffic
among other people's real traffic, and pays for that in latency.

* **What each layer can see.**
  * Relays and links see only layered, fixed-size cells and frames
    (`docs/spec/routing.md`, "Records"). Only the endpoint, which is a
    member, sees content.
  * *When* cells flow is visible at every layer. Gossip has a timing
    pattern: one event causes `HAVE`/`WANT`/`EVENT` exchanges on every
    member's connections.
* **The author looks like a forwarder.** Every member forwards every event.
  An author treats its own events exactly as it treats received ones: the
  same delay, the same batching, the same `HAVE` pattern, and no fast path.
  An observer who can't read events can't tell whether a member wrote the
  event it is sending or is passing one on. This is what gap's source
  rewriting achieved, and gossip gets it for free.
* **Jitter (local policy).** Each `HAVE` goes out after a random exponential
  delay (mean ~1 s). `HAVE`s that fall due together go out as one batch.
  This costs about 1 s of latency per gossip hop.
* **Link layer.** Relay delay and the origin budget live in tarnet, and
  every application gets them (`docs/spec/routing.md`, "Origin hiding
  without cover traffic"). A member opts in through its identity's
  settings. Only the "author looks like a forwarder" rule needs the
  messenger itself, because only the messenger knows which events it is
  forwarding.
* **Sizes:** the padding buckets should be whole multiples of the relay cell
  payload (475 B).
* **Limits:**
  * A small or quiet network has no other traffic to hide in. Without paying
    bandwidth, nothing hides a member there.
  * Bursts that follow each other (A sends, then B, C and D within about a
    second) still hint that those members share a room. Jitter, batching
    and other rooms' traffic blur this, but don't remove it.

## Versions

* An invite carries a protocol version. A rule change ships as a new room
  version, and existing rooms move to it by forking.
* Inside one version, unknown kinds and content types are rejected or
  ignored as specified above. Nothing is negotiated.

## Local policy (not part of the wire contract)

| Parameter | Default |
|---|---|
| Outbound connections | `min(5, reachable members)` |
| Inbound connections | 16 |
| Replacing an outbound connection | one every ~10 min |
| Random reconciliation | every 60–120 s |
| Skipped keys per (author, generation) | 2000 |
| Starting a new generation | after a LEAVE, every 1000 MSG, every hour while active, or by hand |
| Pending buffer | 1024 events per connection |
| Floor | keep everything (configurable) |
| JOINs accepted per connection | rate-limited |

## Costs

* **Per message:** about 512 B per member, plus a 32 B `HAVE` per
  connection.
* **Per generation in private mode:** one SHARE of about 1.1 KB per member.
  A 20-member room costs about 23 KB per author per generation.
* **Per join in private mode:** each member writes one SHARE entry.
* **Operational requirement:** members and keepers need **persistent
  storage** for history and keys, limited by the floor. No clock sync is
  needed. Relay-only nodes are unaffected.

## Prerequisites in tarnet

1. **Done (2026-12-13):** `crates/tarnet-crypto` holds the hash and cipher
   registries (KDF, MAC, AEAD) and the hybrid KEMs with app-owned keys, the
   same code the node runs. A messenger depends on it directly;
   `tarnet-client` stays crypto-free. `ServiceApi::crypto_policy` tells an
   application which hashes, ciphers and KEMs the operator accepts.
   Identity signatures are made and checked through the daemon
   (`identity_sign`, `identity_verify`). Still missing: WOTS+, which the
   messenger can carry itself, since it is hashing only.
2. **A multi-writer zone keyed by a shared secret,** with TNS admission (a
   blinded P-521 key derived from the secret, as a `TnsLabel` record, plus a hash puzzle). The rendezvous
   record needs it. Closed pools need the same fix: today they write with
   disposable keys at a location storage nodes can see, so anyone who sees
   the key can squat it (`src/pool.rs`, `publish_record_set`).

## Open

* **Fake JOIN headers flooding keepers:** keepers can't verify `join_mac`.
  The options are to accept it, or to give keepers a public JOIN-verification
  key, which would be classical.
* **A SHARE sealed to a prekey the recipient has deleted:** today that
  author stays unreadable until its next generation. An alternative is a
  re-share triggered when the recipient's GEN is seen, which costs another
  SHARE but no request.
* **Multiple devices, files, ephemeral streams** (GNUnet's TALK/SUBSCRIBE):
  v2.
* **The display order** of concurrent messages is local, so two members can
  see a different interleaving.
