# DHT protocol (v0 messages over wire v0)

Status: wire format frozen with this revision. Everything under "Local policy"
may change between releases without a compatibility break.

## Model

tarnet is a routing protocol with a DHT. The DHT follows R5N: each DHT hop is
one overlay link, so it works in graphs that are not fully connected (e.g.
machines joined only through relay boxes) and never pays a multi-link path for
a single DHT hop.

* **DHT neighbours** are the node's direct links. Each neighbour's DHT id is
  `dht_id_from_peer_id(peer)`; distance is XOR against the 64-byte key.
  From wire v13 it is `H("tarnet dht id v1", peer, 64)`, and every DHT
  location is derived with `H` ([agility](agility.md); v12 used BLAKE3).
* **Storing vs relay-only nodes.** A node either stores DHT records for others
  (default) or is relay-only (`store = false`, e.g. a Pi Zero). A relay-only
  node forwards DHT messages but never stores, verifies or caches records for
  others: it doesn't notify other nodes' watchers of PUTs passing through
  (the storing end of the walk does). It still keeps its own published
  records, and checks records for its own lookups and watches.
* **Leaf nodes.** A node may ask to be left out of other nodes' walks
  (`NO_TRANSIT`, e.g. a phone on metered data: a node on a walk carries the
  whole record, and walks pass every node many times an hour). Its neighbours
  then treat it as absent for everything below: it is not a first hop, not a
  random hop, not a closer node and not a `DELIVER` target, and it does not
  count towards their degree. Its own walks leave through its neighbours as
  any other node's do. A leaf is offered nothing, so it is relay-only as well.
* **Placement.** A record lives at the *ends of walks*: a storing node that is
  closer to the key than every one of its neighbours (a local minimum). Nodes on
  the way only forward. This bounds each node's share of the key space.

## Walks

Every PUT, GET and WATCH travels as one or more independent *walks*. A walk has
two phases.

1. **Random phase** (`WALKING` flag set). The originator always sends with
   `WALKING`. Every node receiving a walking message ends the random phase with
   probability *q*; otherwise it forwards to a uniformly random neighbour other
   than the sender, keeping `WALKING`. A node whose only neighbour is the sender
   always ends the random phase. A node that ends the random phase clears
   `WALKING`, sets the greedy budget, and continues in the greedy phase from
   itself.
2. **Greedy phase.** At node *X* with distance *dX* to the key:
   * If `DELIVER` is set: a storing *X* is the end of the walk. A relay-only *X*
     inserts itself into the bloom and forwards (keeping `DELIVER`) to its
     closest neighbour that is believed to store and is not in the bloom, else
     to its closest neighbour not in the bloom, else drops.
   * Otherwise, if some neighbour is strictly closer than *dX*: forward to the
     closest one.
   * Otherwise *X* is a local minimum. A storing *X* is the end of the walk. A
     relay-only *X* inserts itself into the bloom, sets `DELIVER`, and forwards
     to its closest neighbour believed to store (else its closest neighbour).
   * Every greedy forward decrements `greedy_budget`; a message arriving with
     budget 0 ends where it is (stored there if that node stores, else dropped).

Greedy steps strictly decrease distance, so they cannot loop. The bloom is only
needed for the `DELIVER` detour around relay-only nodes, and only those nodes
are ever inserted. No originator, random-walk node, or greedy node appears in it.

## What each message does at the end of a walk

* **PUT**: the end node verifies and stores the record. Nodes on the way do not
  verify, store or deduplicate; each hop forwards to exactly one neighbour.
* **GET**: every node on the walk that holds records for the key answers along
  the reverse path (`query_token` → previous hop, as before). The walk continues
  to its end regardless, also when it passes a node a second time (in its
  random phase, or right after it): that visit is not answered again, and
  responses keep following the first visit's previous hop, so they travel a
  tree rooted at the originator and can't loop. A node forwards at most a few
  visits of one walk. Each walk has its own `query_token`. Every node on the
  walk keeps the key with the token and drops a `DhtGetResponse` whose key
  differs, or that doesn't come from a neighbour the walk was passed to.
  Results go to the lookup that asked; no node stores what it fetched (the
  store holds what PUT walks placed there, and the node's own records).
* **GET cancel**: when a search ends, with its answer or at its deadline,
  the originator sends `DhtGetCancel` for each walk to the first hop. A node
  accepts it only from the walk's previous hop and for the walk's key, marks
  the token cancelled, and passes the cancel to every hop it forwarded the
  walk to. A cancelled token is kept until it expires: its responses are
  dropped and revisits are neither answered nor forwarded, so replies still
  on their way stop where they are instead of crossing more links. A lost
  cancel costs only those replies.
* **WATCH**: every node on the walk registers `(key, query_token, previous hop,
  expiry)`; a node that already holds the token drops the duplicate visit. When
  such a node stores, publishes or forwards a PUT for the key it sends
  `DhtWatchNotify` to the previous hop, which relays it back hop by hop using its
  own registration for that token. Relays of a notification do not verify it;
  the watcher does. The node that originates a notification verifies the PUT
  first: it notifies each watcher only of news (a record version it hasn't
  told that watcher of), and a forged PUT claiming someone's signer with a
  huge sequence would otherwise mark their real records as already told. A
  record version is identified by its signer and sequence.

## Wire format

All multi-byte integers are big-endian.

Walk header, shared by PUT, GET and WATCH:

```
dht_version(u8) = 0
flags(u8)            bit0 WALKING, bit1 DELIVER; other bits reserved:
                     sent as 0, ignored on receipt
greedy_budget(u8)    meaningful only once WALKING is clear
detour?              bloom_salt(u32) || bloom(256), present only with DELIVER
ext                  extension block (routing.md, "Encoding rules").
                     Forwarders pass it on unchanged, unknown entries included.
```

The node that starts a detour chooses the salt. The Bloom filter has 2048
bits and four indices. Index `i` is the big-endian u16 at bytes `2i..2i+2`
of `H("tarnet dht bloom v2", salt || peer)`, modulo 2048. Bit `idx` is
`1 << (idx % 8)` in byte `idx / 8`. Ordinary walks omit all 260 detour bytes.

Messages:

```
DhtPut         (0x0200)  walk_header || record
DhtGet         (0x0201)  walk_header || key(64) || query_token(32)
DhtGetResponse (0x0202)  query_token(32) || key(64) || count(u16) || records || ext   (v13; ext passed on unchanged)
DhtWatch       (0x0203)  walk_header || key(64) || query_token(32) || expiration_secs(u32)
DhtWatchNotify (0x0204)  query_token(32) || record                 (DhtPut record without the walk header)
DhtNeighbor    (0x0205)  dht_version(u8) || flags(u8)   bit0 STORES, bit1 NO_TRANSIT; sent on link-up by relay-only and leaf nodes
DhtGetCancel   (0x0206)  key(64) || query_token(32) || ext   (v13; ext passed on unchanged)
CertRequest    (0x0600)  sid(64) || cert_id(32) || offset(u32) || ext   (v13)
CertChunk      (0x0601)  sid(64) || cert_id(32) || total(u32) || offset(u32) || ext || data   (v13; readers take any chunk a message holds; nodes send 4 KiB)
```

`CertRequest`/`CertChunk` fetch a certificate from a neighbour, piece by
piece (see [identity v3](identity.md)): a node verifying a record whose
rooted signer's certificate it lacks asks the neighbour the record came from,
then falls back to the identity's `ZoneKey` descriptor in the DHT, which
carries the certificate. A neighbour serves any certificate it holds, at most
4 KiB per chunk; `total = 0` means it has none. Each chunk is awaited for
10 s, so a certificate crosses links down to about 400 B/s. Circuits carry
the same exchange as relay commands `CertRequest`/`CertData` (0x19/0x1A).

`record` is the signed record encoding: `key(64) || record_type(u8) ||
sequence(u64) || signer(64) || ttl(u32) || ext || value_len(u32) || value ||
sig_len(u32) || signature || signer_algo(u8) || pk_len(u32) || signer_pubkey`.
`ttl` is the lifetime left, in seconds; it is not signed (see below).
`ext` (wire v13) is an extension block inside the signature, stored and
served as received, so record-level fields (a signed expiry, a second
signer) can be added without a new signature label. Walk hops pass a
record with a critical entry they don't know; the node that stores or uses
it refuses it. Walk flag bits a node doesn't know are passed on unchanged.
Every node a walk visits acts on its header, so each refuses an unknown
critical entry in the walk header's own ext. Unsigned `Content` records
carry no ext (nothing would authenticate it). A node that remembers a TNS
candidate as checked keys the memo on the record's ext too.
The layout is the same since wire v10, but `signer_pubkey` holds an identity
key bundle (or a rooted reference) and `signature` holds a signature container
checked under the trust policy; see [identity v2](identity.md).

Messages with an unknown `dht_version` are dropped. There is no hop counter,
originator-set hop limit, or replication count on the wire: a neighbour cannot
tell from a walking message whether the sender started it.

A neighbour that sends no `DhtNeighbor` message is assumed to store and to
carry walks. A false claim to store only sends a `DELIVER` detour one hop
further. Unknown flag bits are ignored, so a node that predates `NO_TRANSIT`
keeps routing through a leaf; a leaf therefore still forwards any walk that
reaches it, and never drops one.

Watch notifications carry the publisher's signed record, including its
extension block.

`NO_TRANSIT` trades the leaf's own cover for its bandwidth: its neighbours
know that every walk arriving from it is one it started, where otherwise "a
neighbour cannot tell from a walking message whether the sender started it".
They learn which keys it publishes and looks up, not what is in them.

Unknown record types are signature-checked generically (signer key, algorithm,
signature over `"tarnet dht record v2" || key || type || sequence || ext ||
value_len(u32) || value`) and kept newest-per-signer
under the usual per-key and global caps, so future record types pass through
older storing nodes. Only `Content` is unsigned, and it is self-certifying
instead (below).

There is deliberately no opaque or unsigned range for future types: an
unauthenticated lane older nodes must store is a free way to fill them. A
later kind of record is either signed (and passes the generic check while
its signer's algorithm is trusted) or is carried inside `Content`, whose key
is the hash of its blob. A kind that needs a different admission rule, as
`TnsLabel` does, is a break for the storage nodes that must enforce it;
older nodes then refuse it, which costs only replication.

### Content: content-hash keys

Unsigned content uses content-hash keys, as Freenet's CHKs do. The plaintext
is encrypted under a key derived from it, giving a blob that is a pure
function of the plaintext. The reader's 64-byte **handle** is
`enc_key(32) || chk(32)`, and the DHT key is derived from `chk`. Wire v13
names the hashes and cipher in the blob and derives `enc_key` and `chk`
under two unrelated hashes; see "Content, wire v13" below. (v12 used BLAKE3
for both.)

A storing node sees only the blob, but recomputes its key from it, and drops a
content record stored anywhere else. Exactly one blob is valid per key, so
there are no competing candidates for junk to crowd out, and content needs no
special case in eviction: it is kept, deduplicated and expired like any other
record, one version per (key, signer), its signer being zero. A reader checks
`chk` against the blob, decrypts with `enc_key`, and checks `enc_key` against
the plaintext. The same plaintext always gives the same handle (convergent),
so honest copies from different publishers are identical. Incoming unsigned
content must use canonical metadata: sequence 0, zero signer and algorithm,
and empty public key and signature. Those fields cannot claim a signed
record's identity or version.

`SignedContent` at a content key wraps the same blob, encrypted under the DHT
key and signed; different signers keep separate records.
Resource-pool claims are `SignedContent` records at a pool label's location,
signed by a disposable key; see [pool](pool.md).

**Wire v13** changes content and signed values ([agility](agility.md),
"Stored objects"):

```
blob    = hash(u16) || cipher(u16) || cipher.aead(enc_key, 0, hash || cipher, plaintext)
enc_key = hash("tarnet content v4 key", hash || cipher || plaintext, 32)
chk     = H("tarnet content chk v3", blob, 32)
handle  = enc_key(32) || chk(32)
key     = H("tarnet content key v3", chk, 64)
```

* `hash` and `cipher` are the publisher's preferred pair; a reader refuses a
  blob naming a refused one. `chk` and the location use `H`, so a handle
  under the BLAKE2b-256 entry rests on two unrelated hashes.
* Signed and hello record values are no longer encrypted under a key derived
  from the DHT key. That was obfuscation only (anyone holding the record
  holds its key), and `SignedContent` now wraps the blob as is.

Lifetimes are clock-free (see "Clock-free" in the routing spec): every hop
carries the TTL left, clamped to the type's cap, and each node counts it down
on its own monotonic clock. The TTL can't be signed, so the store guards the
lifetime instead:

* A record arriving with the sequence already held (a republish, or anyone
  replaying it) changes nothing: the copy held keeps its deadline. Only a
  higher sequence, which only the owner can sign, brings a new lifetime.
  If the same type, value and extensions arrive under a different valid
  signature (the owner re-signed under a new certificate, which keeps the
  sequence), the node takes the new signature and keeps the deadline.
* A record that expired at a node is not stored there again unless its
  sequence is higher. The node remembers this for the TTL cap after the
  latest such expiry, the longest any copy could claim to live, in a table
  bounded like the store. Unsigned content is the exception: it has no
  sequence its owner could raise, so remembering it would refuse its
  republish, and a replay can only bring back the one immutable blob its key
  admits.

For a rooted `ZoneKey`, storage compares the root-signed certificate
sequence before the record's publication sequence. Within the same
certificate, the normal publication and replay rules apply. A descriptor may
carry a retired certificate so readers can learn the retirement. Its envelope
still has to verify under the keys named by that certificate, and the retired
certificate cannot authenticate ordinary records.

A replay can still seed a node that never held the record, for at most the
type's cap. Owners end a record early by publishing a higher sequence.

A node that persists records keeps its database a mirror of the store: the
store writes every change to it itself, in the same step, so a record is
written only while the store holds it, together with who handed it over (this
node, or which link peer), records the caps evict or that expire lose their
rows, and on start-up rows the caps no longer admit are deleted. A node's own
records are never evicted for others' (nothing would put them back), and a
relay-only node drops the replicas it held when it was storing. New local
publications are refused when pinned records leave insufficient capacity.
Publishing an already held replica acquires local ownership without extending
its deadline; later replicas cannot remove that ownership. The store caps
therefore bound the database too, and a restarted node republishes only the
records it published itself, never replicas it held for others. The table is
a cache owners refill: a layout change drops it rather than migrating it.

The byte caps count each record's full wire encoding (signer key and
signature included) plus a fixed bookkeeping overhead, computed once when the
record is stored.

### Limits and new record types

* **16 records and 256 KiB per key** at a storage node (`StorageLimits`
  defaults in `src/state.rs`) are protocol constants in practice: a node
  holding fewer refuses what a writer assumed would be stored. A design that
  puts many writers at one key must stay under both.
* A new record type whose admission differs from today's rules must have
  that admission enforced by storage nodes before anything depends on it. A
  PUT ends at one local-minimum node, and an old node refuses what it can't
  verify, so a record only newer nodes admit is stored only if the walk ends
  at one of them.
* **Planned: a shared-secret multi-writer location** (pools, the messenger's
  rendezvous record). It is a `TnsLabel` record whose blinded P-521 key is
  derived from the shared secret, which every node already admits
  (`verify_envelope_v5`, `src/tns/publication.rs`). It needs no new admission
  rule. Until it exists, pools write at locations storage nodes can see
  ([pool](pool.md)).

### Admission

Every DHT message pays its sender's budget at one gate before its handler
runs: `DhtGet` and `DhtWatch` (cancellations included) a query, `DhtPut`,
`DhtWatchNotify` and `DhtGetResponse` their records and bytes, `DhtNeighbor`
nothing. A DHT message type without a declared charge is refused.

Reverse-path state (one entry per GET walk passing through or leaving a node,
30 s) is capped at 65,536 entries for relayed and locally launched GETs
alike; the table refuses entries past the cap itself. A lookup launched while
it is full sends only the walks that fit, possibly none.

`DhtNeighbor` is a link message rather than a handshake field so the handshake
transcript is untouched; it travels on the already-authenticated link.

TNS uses an identity-signed `ZoneKey` descriptor (type 4), containing a fixed
protocol marker for a direct identity or the certificate for a rooted one
(inline when the record fits in one message, else a certificate pointer;
see [TNS](tns.md), "Identity key discovery"),
and independent encrypted `TnsLabel` candidates (type 5). Legacy zone roots (type 3) are rejected.
A rooted identity also publishes, with its descriptor after rotation, a `CertArchive`
record (type 6) for each certificate it replaced (its newest 8), so
signatures made under them can still be checked ([identity](identity.md),
"Replaced certificates"). It lives at
`H64("tarnet replaced cert v1", sid || cert_id)`, which storage nodes check
against the signer's SID and the certificate the value names (inline, or a
certificate pointer to `Content` chunks; an inline certificate must be the
signer's own). A storage node holds at most 32 per signer
(`STORE_MAX_ARCHIVED_CERTS`, four times the 8 an owner publishes, so a later
release can keep more history and today's nodes store it); it is signed by the identity
under its current certificate, mutable by sequence like the descriptor,
and capped at the maximum TNS lifetime. The publisher gives archives at
least 30 minutes to live and renews them on the first descriptor publication
after a third of that lifetime. A label has four separately
addressed lanes and the TTL its publisher chose (10 minutes by default, 1 minute to 6 hours). Its outer sequence is zero and its signer
slot identifies immutable ciphertext, not an identity. The admission gate checks
the blinded ECC key's location, candidate digest, size-weighted hash puzzle,
and blinded P-521 ECDSA signature. Readers check the encrypted identity
signature.
Each label lane uses half the ordinary originator PUT/GET walks, rounded up;
the four independent lanes preserve the aggregate meeting exponent in the R5N
model. Multiple candidates coexist; storage never chooses a winner by an unverified
version. Identical replays do not renew a deadline. See [TNS](tns.md).

Local TNS publications preflight the complete descriptor/lane batch against
pinned storage capacity before admitting or sending any edit. Local replacement
keeps one current candidate per lane; replicas keep bounded history. Generic
records at a label location cannot evict its candidates under the per-key cap.
An expiring incumbent is retained when the cap permits, with source fairness
among the remaining candidates. Global capacity remains bounded by the ordinary
fair-share policy; neither ECC admission nor work removes Sybil or censorship
risks.

A content handle (`ContentHandle`) is a reader's capability, not a DHT
location: its location is derived from it (`content_key`), and its first half
is a secret, so it is never logged.

## Local policy (not part of the wire contract)

| Parameter | Value |
|---|---|
| Random-phase end probability *q* | 1/3 |
| Greedy budget | 32 |
| Walks per PUT and per GET round, ρ | `max(2, ceil(sqrt(3 · N / (d + 1))))`, capped at 32 |
| N (network size) | routing-table destinations + 1 while the table is a complete view, else landmarks × budget (see the routing spec) |
| d | number of direct links |
| GET rounds | a search launches ρ fresh walks every 1.5 s, 3 rounds in total (keys can hold several records); dropping the search stops it and cancels its walks |
| Slow replies | past its deadline, a search keeps waiting in 2 s steps while a link its walks left through is receiving a message that has been arriving for at least 1 s and got a new fragment within 2 s; it launches no more rounds then, and stops 30 s (the token lifetime) after it began. On a fast link messages finish within 1 s, so this never fires there |
| Originator walks | spread over distinct random neighbours, cycling if ρ > d |
| Republish | owners republish their own records: hello every 5 min; a zone's descriptor and independent label candidates every 4 min for a Public identity, with each intro refresh (every 200–300 s) for a Hidden one; other records signed by the node's own key, and signed content of its persistent Public identities, every 30 min (Hidden and throwaway identities republish their own). TNS records are republished only by their identity timers, including the node identity's zone. Hello + other own records republished and watches relaunched 1–3 s after links come or go, at most once per 60 s: changes inside that window are folded into one republish at its end |
| Watches | the watcher relaunches its watch walks every 60 s until the requested expiry, each walk registering for 120 s; unwatch only drops local state, registrations along old walks expire. The app hears of each record version once, and never of one older than it was told |
| Store caps | 4096 records / 16 MB (full encoded size), fair-share eviction by source, TTL caps |
| DHT budget | per link: 256 queries (GET, WATCH) per window, plus the phase 1 ingest budget for records |
| Record checks | run as jobs off the sending link's control lane, at most 64 waiting or running (8 per link); past that, or past the link's CPU share, the records are dropped. Each link's CPU budget refills at half the machine's cores and holds up to 4 CPU-seconds per core; each check is charged its measured time, so a slow node admits fewer checks per link without configuration |
| Signature cache | checks that passed are remembered by digest (16,384, oldest forgotten first), so a copy already checked costs a hash. Failures are not remembered. Whether a certificate is still current is looked up on every check |
| Expired-record memory | per (key, signer), for that record type's TTL cap after its latest expiry (6 h for TNS, 1 h for hellos, 24 h otherwise), in a table of twice the record cap |

ρ follows R5N: with about N/(d+1) local minima per key, ρ PUT walks and ρ GET
walks meet with probability ≈ 1 − e^(−ρ²(d+1)/N). The factor 3 targets ≈ 95%
per round; relaunches make misses independent.

Removed relative to the previous protocol: flooding (fan-out 20), storing at
every hop, the 5-minute replication sweep, the full-store sync on link-up, the
L2NSE estimate from the k-bucket, and `hop_count`/`hop_limit`.

## Privacy notes

* A walking message carries nothing tied to its originator. A neighbour still
  sees timing and volume (ρ walks for one key leaving one node together).
* Each hop knows its predecessor and successor. Hidden identities need DHT
  operations carried over a circuit (planned; no change to this format).
* Only relay-only nodes on a `DELIVER` detour enter the bloom.

### Request and watch lifetime policy

Local directory lookups, route searches and path traces reserve bounded request
registrations owned by the requesting future. Completion, timeout and cancellation
release the registration. Responses must match the registered target; directory
and trace replies also match the expected first hop.

Watch tokens are retained until their actual registration deadline, at most
128 live tokens per key. Relaunches are at least 30 s apart while an existing
round covers the next refresh; short subscriptions may be extended sooner.
A full application notification queue drops the notification without marking it
delivered, so a later copy may retry.
Application backpressure never blocks a peer's routing control lane.
