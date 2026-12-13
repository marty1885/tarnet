# Resource pools

A pool is a shared, multi-writer zone: machines that hold the pool's secret
each publish a claim for the services they offer, and consumers read every
member's claim at a label and spread connections over them. Pools use the
TNS record-set encoding ([TNS](tns.md), "Record sets") and its four lanes,
each at its own location, but not its envelope: the writer is any member,
not one owner.

Only closed pools exist: membership is knowing a 32-byte symmetric key `K`
distributed out of band. The pool is unlistable and unreadable without it.

## Names

`H` is the identity hash ([identity](identity.md), "Encoding").

```
pool_root     = H("tarnet pool root v2", K, 32)              used as a ServiceId
location(label, lane) = H("tarnet pool location v2",
                          pool_root || len(label)(u16) || label || lane(u8), 64)
```

`lane` is 0 to 3, the TNS lanes ([TNS](tns.md), "Envelope layout").

`label` is UTF-8. The label `_catalog` is reserved: its records are `Text`
records, one per service name the member offers. Any other label is a
service name, and its claim holds the three records
`Identity(owner) || Peer{owner -> peer} || Service{port, weight, meta}` in
that order (tags 0x00, 0x07 and 0x08 of TNS "Record kinds"). `owner` is the
member's identity (its ServiceId), `peer` the node serving it.

## One published value

A member publishes the same claim on each of the four lanes, sealed under
that lane's (hash, cipher) pair ([TNS](tns.md), "Envelope layout"), so a
member whose policy refuses any one hash and any one cipher can still read
it. All four lanes are written even when the policy's lists make two lanes
share a pair, so no lane a reader searches is empty.

```
bundle = version(u8) = 2 || algo(u8) || pk_len(u32) || author_bundle ||
         sequence(u64) || expires_at(u64) || recs_len(u32) || records || ext ||
         sig_len(u32) || signature
signed = "tarnet tns record v2" || pool_root(32) || len(label)(u16) || label ||
         sequence(u64) || expires_at(u64) || recs_len(u32) || records || ext
```

`expires_at` (Unix seconds) is the publication's TTL from now. The DHT TTL
isn't signed, so without it a storage node could keep re-storing an old
claim, or one already withdrawn, forever. A reader refuses a bundle once
`now > expires_at + 300` (the TNS clock-skew allowance).

* `algo` is the author's signer kind (2 direct, 3 rooted), `author_bundle`
  its signer encoding, `records` the TNS record-set serialization (an empty
  set, `count = 0`, withdraws the claim; a withdraw is published with the
  longest record TTL, 24 h, so a storage node the withdraw missed can't
  revive the claim after the tombstone expired elsewhere), `ext` an extension block (none
  defined). `signature` is the author's identity signature over `signed`.
  The author is the ServiceId the bundle hashes to; it need not be
  `pool_root` (any member signs its own claim), but a reader checks that it
  is the identity named by the claim ("Reading").
* `sequence` is the node's next signed-content sequence (never below
  the wall-clock seconds, persisted), the same on every copy.

Each copy is sealed:

```
blob     = hash(u16) || cipher(u16) || salt(32) || aead
name_key = hash("tarnet pool encryption v2",
                pool_root || len(label)(u16) || label || lane(u8), 32)
key      = hash("tarnet pool seal v2", name_key || salt, 32)
aead     = cipher.aead(key, nonce = 0¹², AAD, bundle)       ciphertext || tag(16)
AAD      = location(label, lane)(64) || hash(u16) || cipher(u16)
```

`salt` is 32 fresh random bytes, so each key is used once. Anyone who knows
`pool_root` and the label derives `key`; the seal hides the claim from
storage nodes, it does not authenticate it.

Each copy goes into the DHT as a `SignedContent` record (type 1,
[dht](dht.md), "Wire format") at `key = location(label, lane)` with the
shared `sequence`, signed by a **disposable key**: a direct identity with one
post-quantum algorithm (the first direct algorithm the policy trusts other
than P-521, ML-DSA-44 if none), derived from the member's own seed per pool,
label and lane:

```
seed = H("tarnet disposable key v1", member_seed || item("pool")
         || item(pool_root) || item(label) || item(lane(u8)), 32)
item(x) = len(x) (u16 BE) || x
```

A service name (the label) is 1 to 255 bytes.

`value` is `blob`. The disposable key signs the DHT record only; the member's
real identity appears only inside the sealed bundle, so storage nodes never
see it, and keys for different pools, labels or lanes can't be linked. A
refresh signs with the same key and the member's next `sequence`, so storage
(newest record per signer at a key) replaces the member's copy: a location
holds one record per member, not one per publication. Storage nodes can tell
that two publications came from the same writer, which they could guess
from timing anyway.

A DHT key holds at most 16 records ([dht](dht.md), "Limits and new record
types"), so **a pool label serves at most 16 members.** A claim is about
8 KB, well under the 256 KiB a key holds. A later release can add more
locations per label (shards) for larger pools; a reader that doesn't know
them still sees the members at these four.

## Reading

A reader searches all four `location(label, lane)` at once and takes every
`SignedContent` record returned, noting its lane. Once the first record has
arrived, the search continues as long again as that took (at least 1 s),
then stops with what has arrived; this bounds the wait when a lane is slow
or empty. Certificates for rooted authors are fetched after that, all at
once.

1. For each, `unseal`: parse `hash || cipher || salt || aead`, refuse a pair
   its policy refuses, derive `key` as above, open the AEAD with `AAD`.
2. Parse the bundle (version must be 2) and verify `signature` over `signed`
   with the author's key; a rooted author's certificate is fetched first if
   unknown. No owner check: any author verifies.
3. **Deduplicate by author:** for each author ServiceId keep only the set
   with the highest `sequence`. Copies of one publication (several lanes)
   and older publications still alive at storage nodes thus count once.
4. Turn each author's set into an endpoint. The set must contain `Identity(o)`
   with `o` equal to the author, and a `Service`; otherwise it is not an
   endpoint. Its `Peer` record gives the serving node only if its signature
   verifies for the author (`"tarnet peer record" || peer`); otherwise the
   endpoint has no peer. A member cannot publish an endpoint under another
   member's identity.

The result is one endpoint per member, `(owner, port, weight, meta, peer)`.
Consumers connect to `port` on `owner` (at `peer` when given), weighting by
`weight`. A catalog read does steps 1 to 3 on `_catalog` and returns the
union of the members' `Text` names.

## What this does not give

Writers are mutually trusted with the pool key: any member can publish
junk at any label, and a withdrawn claim leaves ciphertext in the network
until its TTL ends. A member's identity is revealed to all other members.
The pool's confidentiality rests on `K` being secret.

Closed pools write with disposable keys at a location storage nodes can see,
so anyone who sees the key can squat it. The planned fix is a `TnsLabel`
record whose blinded P-521 key is derived from the shared secret, which every
node already admits ([dht](dht.md), "Limits and new record types").
