# Resource pools

A pool is a shared, multi-writer zone: machines that hold the pool's secret
each publish a claim for the services they offer, and consumers read every
member's claim at a label and spread connections over them. Pools use the
TNS record-set encoding ([TNS](tns.md), "Record sets") but not its lane
envelope: there is one location per label, and the writer is any member, not
one owner.

Only closed pools exist: membership is knowing a 32-byte symmetric key `K`
distributed out of band. The pool is unlistable and unreadable without it.

## Names

`H` is the identity hash ([identity](identity.md), "Encoding").

```
pool_root     = H("tarnet pool root v2", K, 32)              used as a ServiceId
location(label) = H("tarnet pool location v1",
                    pool_root || len(label)(u16) || label, 64)
```

`label` is UTF-8. The label `_catalog` is reserved: its records are `Text`
records, one per service name the member offers. Any other label is a
service name, and its claim holds the three records
`Identity(owner) || Peer{owner -> peer} || Service{port, weight, meta}` in
that order (tags 0x00, 0x07 and 0x08 of TNS "Record kinds"). `owner` is the
member's identity (its ServiceId), `peer` the node serving it.

## One published value

A member publishes the same claim under each distinct (hash, cipher) pair of
the four TNS lane pairs ([TNS](tns.md), "Envelope layout"), so a member whose
policy refuses any one hash and any one cipher can still read it. With the
default lists the four lane pairs are all different and there are four
copies; fewer if the policy's lists make pairs coincide.

```
bundle = version(u8) = 2 || algo(u8) || pk_len(u16) || author_bundle ||
         sequence(u64) || recs_len(u32) || records || ext ||
         sig_len(u16) || signature
signed = "tarnet tns record v2" || pool_root(32) || len(label)(u16) || label ||
         sequence(u64) || recs_len(u32) || records || ext
```

* `algo` is the author's signer kind (2 direct, 3 rooted), `author_bundle`
  its signer encoding, `records` the TNS record-set serialization (an empty
  set, `count = 0`, withdraws the claim), `ext` an extension block (none
  defined). `signature` is the author's identity signature over `signed`.
  The author is the ServiceId the bundle hashes to; it need not be
  `pool_root` (any member signs its own claim), but a reader checks that it
  is the identity named by the claim ("Reading").
* `sequence` is the node's next signed-content sequence (never below
  the wall-clock seconds, persisted), the same on every copy.

Each copy is sealed:

```
blob     = hash(u16) || cipher(u16) || salt(32) || aead
name_key = hash("tarnet pool encryption v1",
                pool_root || len(label)(u16) || label, 32)
key      = hash("tarnet pool seal v1", name_key || salt, 32)
aead     = cipher.aead(key, nonce = 0¹², AAD, bundle)       ciphertext || tag(16)
AAD      = location(label)(64) || hash(u16) || cipher(u16)
```

`salt` is 32 fresh random bytes, so each key is used once. Anyone who knows
`pool_root` and the label derives `key`; the seal hides the claim from
storage nodes, it does not authenticate it.

Each copy goes into the DHT as a `SignedContent` record (type 1,
[dht](dht.md), "Wire format") at `key = location(label)` with the shared
`sequence`, signed by a fresh **disposable key** per copy and per
publication: a direct identity with one post-quantum algorithm (the first
direct algorithm the policy trusts other than P-521, ML-DSA-44 if none).
`value` is `blob`. The disposable key signs the DHT record only; the member's
real identity appears only inside the sealed bundle, so storage nodes never
see it. Records are refreshed under a new disposable key and the member's
next `sequence`.

## Reading

A reader searches `location(label)` and takes every `SignedContent` record
returned.

1. For each, `unseal`: parse `hash || cipher || salt || aead`, refuse a pair
   its policy refuses, derive `key` as above, open the AEAD with `AAD`.
2. Parse the bundle (version must be 2) and verify `signature` over `signed`
   with the author's key; a rooted author's certificate is fetched first if
   unknown. No owner check: any author verifies.
3. **Deduplicate by author:** for each author ServiceId keep only the set
   with the highest `sequence`. Copies of one publication (several pairs)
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
