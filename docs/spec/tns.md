# TNS opaque label records

TNS keeps `label.SID`, local petnames, aliases, delegation, and the existing
identity algorithms. Each published label has its own encrypted record sets
at four independent DHT locations. Storage checks a blinded P-521 ECDSA
envelope and a hash puzzle. Readers decrypt and authenticate the complete
record set with the zone's post-quantum identity signature (ML-DSA, or
Falcon-512 for identities that chose it; see [Identity v3](identity.md)).

The zone identity public key and authoritative version are absent from label
envelopes. Knowledge of a SID still permits targeted label guessing. Storage
admission has classical security; reader authentication retains the identity's
full security. Opacity, work, candidate retention, and independent placements
limit attacks on availability without promising post-quantum write exclusion.

## Identity key discovery

An identity-signed `ZoneKey` descriptor at `zone_key(SID)` bootstraps the
original public key. The location is
`zone_key(SID) = H64("tarnet tns zone-key v3", SID)`, where `H64` is the
frozen 64-byte hash `SHAKE256(len(label)(u8) || label || data)` of
[identity](identity.md). A direct identity's value is the fixed marker
`"tarnet tns public key v3"` (ASCII, no terminator), compared byte for
byte, so future fields go in the DHT record's signed `ext`, never in the
value; a
rooted identity's value is its certificate, which carries the P-521 blind key
and is the certificate's home in the DHT (other nodes verifying that
identity's signatures fetch it from here). It has no label directory, record
values, or label references. The reader verifies the complete public key
against the requested SID and verifies its identity signature; verifying a
rooted descriptor accepts its certificate.

A certificate is 9 to 35 KB with the default roots, but one with every
trusted root is about 70 KB, more than a DHT message holds. Such a
descriptor carries a **certificate pointer** instead:
`"tarnetCP" || cert_id(32) || cert_seq(u64) || len(u32) || n(u8) ||
handle(64) × n || ext`, naming `n` (1–8 written, up to 32 read) `Content`
chunks of 48 KiB that are published with it. Storage nodes check the
descriptor's signature under the certificate they hold, or fetch it from
the sender (`NeedCert`) as for any rooted signer, and refuse a pointer
whose `cert_seq` isn't that certificate's sequence. `cert_seq` orders
descriptors at storage nodes, as an inline certificate's own sequence does
(read through the certificate's version, not a fixed offset). A reader
lacking the certificate fetches the chunks; each is checked by its handle,
the whole by `cert_id` and its roots by the certificate store. Validated public keys are cached
independently of mutable label data, so a repeat lookup fetches no
descriptor while its key and certificate are cached.

A publisher sends its descriptor with a label publication only if it has not
sent the same certificate within the last half of the descriptor's TTL; the
timer refresh publishes it on the same rule. Signed content records are
preceded by their signer's descriptor for the same reason: the storing node
must be able to verify them.

This lookup exposes the SID to its storage nodes. Those nodes can perform the
targeted guessing allowed to any SID holder. Label-storage nodes do not receive
this descriptor as part of a label publication. Traffic analysis, ciphertext
sizes, and collecting descriptors can still link identities and names.

## Label locations and signatures

Labels retain their existing exact UTF-8 interpretation. All variable-length
inputs use explicit big-endian lengths.

Label rules (the current rule; changing one moves every label's location):

* A label is hashed as its exact bytes. There is no case folding and no
  Unicode normalisation, so `Www` and `www` are different labels.
* A label contains no `.`: a name is split on `.` and each part is one label.
  A label is non-empty and at most 65535 bytes.
* `@` names the apex of a zone.
* A non-terminal label that parses as a ServiceId (exactly 52 Crockford
  base32 characters, case-insensitive, hyphens ignored, the last
  character's 4 padding bits zero) is taken as that zone and never looked up. A
  label that happens to parse as one can therefore not be used as a
  delegation name. The last label is always looked up. Domains are distinct from pool records,
identity signatures, content keys, and the previous zone-root protocol.

For each lane `i` in `0..4`, derive a P-521 scalar from a domain-separated
hash over the SID, the identity's P-521 blind public key, the label, and the
lane. Multiply the blind public point by this scalar to obtain the lane's
blinded public key. Binding the SID prevents identities sharing a blind key
from sharing a namespace. Reject zero scalars and invalid public points.

The DHT location is a domain-separated 64-byte hash of the blinded public key.
The publisher signs with its blind secret scalar multiplied by the factor:
ECDSA over P-521 with SHA-512, a hedged nonce (fresh randomness mixed into
the deterministic derivation) and low-S normalisation. Storage verifies the
signature and checks that the location hashes from that exact key.

The four lanes have distinct keys and independently randomized encryption.
Each lane uses `ceil(rho / 2)` originator walks for both PUT and GET, where
`rho` is the ordinary R5N walk count. Across four independent locations this
preserves the aggregate `rho^2` meeting exponent used by the existing model,
with approximately twice the total publication and lookup traffic instead of
four times. This is a probabilistic model, not a delivery guarantee.

Observing one location does not disclose the other three. A SID holder can
derive all four after fetching the original public key.

## Record sets

A label's records are serialized as
`count(u16) || (tag(u8) || len(u32) || body)*`. The record count is `u16`;
every length inside a record body and every record frame `len` is `u32`.
The frame lets a reader skip a record kind it doesn't know and ignore bytes
a newer writer appended to a body it does know, so new record kinds and
fields are not a break. One record set is one label (one name), not a zone:
a zone is many labels, each published and resolved on its own. An empty set
(`count = 0`) is a tombstone.

Decoding rules, in the order a reader applies them to each record:

* A known tag whose body parses: the record is used. Bytes left over inside
  its frame are ignored. A known kind gains fields only by appending inside
  its frame; a different meaning takes a new tag.
* A known tag whose body fails to parse (too short for its fields, reads
  past its frame, a string that isn't UTF-8): the whole set is refused.
  Skipping, say, a Zone would change what the label means.
* An unknown tag with bit 7 clear (non-critical): the record is skipped.
* An unknown tag with bit 7 set (critical): the whole set is refused. No
  kind is critical today.

The set is also refused if it has bytes after its last record or a count the
bytes can't hold. The set has no extension block of its own: fields are
added to a record body (ignored by old readers) or in the bundle's `ext`
(below).

### Record kinds

`body` is what follows `tag` and `len`. `sid` is a 32-byte ServiceId, `peer`
a 32-byte PeerId; every `len` below is big-endian.

| Tag | Name | Body |
|---|---|---|
| `0x00` | Identity | `sid(32)`: this name is this identity (terminal) |
| `0x01` | Zone | `sid(32)`: subnames are delegated to this zone (non-terminal) |
| `0x02` | ContentRef | `handle(64)`: a content-addressed DHT reference ([dht](dht.md), "Content") |
| `0x03` | Text | `len(u32) \|\| utf8` |
| `0x04` | Alias | `len(u32) \|\| utf8`: restart resolution with this name |
| `0x05` | (reserved) | never assign: an old kind's tag. A reader skips it like any unknown tag |
| `0x06` | IntroductionPoint | `relay(32) \|\| kem_algo(u8) \|\| pk_len(u32) \|\| kem_pubkey \|\| offer` |
| `0x07` | Peer | `signing_algo(u8) \|\| pk_len(u32) \|\| signing_pubkey \|\| peer(32) \|\| sig_len(u32) \|\| signature` |
| `0x08` | Service | `port_len(u32) \|\| port(utf8) \|\| weight(u16) \|\| meta_len(u32) \|\| meta` |
| `0x09` | VHost | `sid(32)`: a connectable endpoint (terminal); its wire port is derived from the record's label |

* **IntroductionPoint.** `kem_algo` is the KEM id (`0x04` or `0x05`,
  [agility](agility.md)) the service's static key `kem_pubkey` is under
  (1635 B or 7304 B). `offer` is the encoding of agility.md's "Live
  exchanges" (hashes, ciphers, KEMs the service accepts); a client picks
  its INTRODUCE pair from it.
* **Peer.** `signing_pubkey` is the identity's key bundle and `signing_algo`
  its signer kind (2 direct, 3 rooted); the signature is the identity's
  over `"tarnet peer record" || peer(32)`, so a reader checks that the
  bundle hashes to the zone's SID and the signature before using `peer`.
* **Service** (pools): `port` is the listener's port name, `weight` a
  round-robin weight, `meta` an opaque descriptor.
* **VHost wire port.** A VHost record's connection port is
  `hex(H("tarnet vhost port v2", H("tarnet vhost label v2", canonical_label)
  || supplied_port)`, 64 lowercase hex characters, where `canonical_label`
  is the label the record sits at (`"@"` for the apex).
* **Publisher rules** (not part of the encoding): a published set is
  non-empty (a withdrawal is the empty tombstone) and has at most 65535
  records (the `u16` count). `validate_records` caps every field inside a
  record, and the serialized set, at `wire::MAX_PAYLOAD` (256 KiB). The
  write cap is tighter: a published value is at most `MAX_VALUE_BYTES`
  (60 KiB). Storage nodes and readers accept values up to
  `READ_MAX_VALUE_BYTES` (160 KiB), so a later release can write more. Zone
  and VHost must be the only non-supplemental record at their label (Text
  and ContentRef are supplemental).

## Encrypted publications

Each lane encrypts an owner-signed bundle under the cipher its envelope names
(v12: XChaCha20-Poly1305 with a fresh 24-byte nonce; v13: see "Wire v13"
below, no random nonces). Key derivation binds the SID, exact label, and lane. Associated
data binds the protocol and lookup location. The identity signature binds the
SID, label, lane, authoritative sequence, expiry, and complete serialized
record set. The expiry is Unix seconds, set to the publication TTL
after signing; readers refuse a bundle more than 300 s (clock skew) past
it and cache an answer no longer than that. Anyone can re-publish a
candidate they have seen, so the signed expiry is what bounds how long an
old version can be passed off as current.

The publication TTL is the publisher's choice, per node (`record_ttl`): 600 s
by default, 60 s to 6 h. It covers the node's hello (at most 1 h), its
identities' key descriptors and every label of their zones. Storing and
forwarding nodes clamp the unsigned DHT TTL of zone records to the 6 h
maximum, not to the default, so the choice survives the walk. A publisher
refreshes a zone once a third of the TTL has passed since a refresh that left
the node (one made without a link is repeated at the next check), a hello at
half its TTL and on link changes, and a certificate-bearing descriptor at
half the TTL. A long TTL is for publishers that should rarely transmit; it
lengthens, by the same factor, how long a superseded or withdrawn label can be
answered from a cache or a replay, and how long the records of a node that
left stay in the network.
The identity public key and signature remain inside encryption. An empty record
set is an authenticated tombstone.

The outer DHT sequence is always zero. Its signer slot is a domain-separated
digest of the location and encrypted blob, rather than the blinded key's peer
identifier. This identifies immutable candidates for deduplication and permits
several versions to coexist. The trust gate explicitly checks this digest;
ordinary peer-bound signatures retain their existing rules.

Neither an outer sequence nor a newly arriving candidate supersedes an existing
candidate. Only readers interpret authoritative versions, after checking the
complete identity signature and namespace binding. A malformed higher version
cannot invalidate a cached answer or advance its verified version floor.

## Envelope layout (version 5)

Everything below is byte-exact for wire v13. `H(label, data, n)` is the
identity hash of [identity](identity.md), "Encoding"; `hash(...)` and
`cipher` are the lane's negotiated entries ([agility](agility.md)). `sid` is
the zone's 32-byte ServiceId, `label` its UTF-8 bytes (1 to 65535 of them),
`lane` one byte in `0..4`.

**Lane key and location.**

```
b        = H("tarnet tns blinding factor v3",
             sid || blind_pk(67) || len(label)(u16) || label || lane, 66)
scalar   = b with its top 7 bits cleared (b[0] &= 0x01), reduced mod n; zero is refused
blinded  = scalar · blind_pk                 SEC1 compressed, 67 B
location = H("tarnet tns label location v4", blinded, 64)
```

`blind_pk` is the zone's P-521 blind key: the certificate's `blind-key` for a
rooted identity, its own P-521 key for a throwaway. The publisher signs
with its blind secret multiplied by `scalar` (ECDSA P-521, SHA-512, hedged
nonce, low-S). Lane `i` always uses the lane index `i` in `b`; a reader
derives all four lanes from `sid`, `blind_pk` and `label`.

**DHT record.** One immutable candidate per lane, a DHT record
([dht](dht.md), "Wire format") with

```
key           = location
record_type   = 5 (TnsLabel)
sequence      = 0
signer        = H("tarnet tns candidate identity v3", location || blob, 32)
ext           = empty
value         = version(u8) = 5 || work_nonce(u64) || blob
signature     = ECDSA over record_signable(location, 5, 0, ext, value) by `blinded`
signer_algo   = 2 (direct)
signer_pubkey = blinded (67 B, the bare key, not a bundle)
```

`record_signable` is `"tarnet dht record v2" || key(64) || type(u8) ||
sequence(u64) || ext || value_len(u32) || value`. `blob` is the value after
the 9-byte header. A storage node refuses a candidate whose version is not 5,
whose `value` is over 163840 bytes (160 KiB) or whose `blob` is under 52 bytes, whose
`location` does not hash from `signer_pubkey`, whose `signer` is not the
digest above, whose work is short, or whose signature fails. Nothing is
decrypted.

**Blob and sealing.**

```
blob     = hash(u16) || cipher(u16) || salt(32) || aead
lane_key = hash("tarnet tns label encryption v3",
                sid || len(label)(u16) || label || lane, 32)
key      = hash("tarnet tns lane seal v1", lane_key || salt, 32)
aead     = cipher.aead(key, nonce = 0¹², AAD, plaintext)         ciphertext || tag(16)
AAD      = "tarnet tns envelope v5" || location(64) || hash(u16) || cipher(u16)
```

The salt is fresh random per seal, so each key is used once and the nonce is
zero. A reader refuses a blob naming a pair its policy refuses. Lane `i`
seals under the publisher's ranked pair `(hash rank, cipher rank)` =
`(0,0)`, `(1,1)`, `(0,2)`, `(1,0)` for lanes 0 to 3, indexes taken modulo the
length of the publisher's lists (hashes: BLAKE3, SHAKE256; ciphers: ChaCha,
AES, Serpent, by default).

**Plaintext** (what `aead` seals):

```
version(u8) = 6 || signer_kind(u8) || pk_len(u32) || signer_bundle ||
sequence(u64) || expires_at(u64) || set_len(u32) || record_set || ext ||
sig_len(u32) || signature
```

`signer_bundle` is the zone's signer encoding ([identity](identity.md),
"Identifiers"; 2 direct or 3 rooted in `signer_kind`); its hash must be `sid`.
`expires_at` is Unix seconds. `signature` is the zone's identity signature
(post-quantum for rooted zones) over

```
"tarnet tns label records v6\0" || sid(32) || len(label)(u16) || label ||
lane(u8) || sequence(u64) || expires_at(u64) || set_len(u32) || record_set || ext
```

`record_set` is the serialization of "Record sets". `ext` is the block of
[routing](routing.md), "Encoding rules"; none is defined, readers ignore
unknown entries and refuse unknown critical ones. A reader refuses trailing
bytes after `signature`, and a bundle whose `expires_at` plus 300 s has
passed.

**Work puzzle.** A candidate pays work bound to its location and blob:

```
prefix = H("tarnet tns candidate blob v1", location || blob, 32)
w      = first 8 bytes of H("tarnet tns candidate work v3", prefix || nonce(u64), 8),
         read as a big-endian u64
valid  = leading_zero_bits(w) >= 14 + ceil(log2(max(1, ceil(len(blob) / 4096))))
```

`nonce` is the `work_nonce` in `value`. A blob up to 4096 bytes costs 14
bits, up to 8192 bytes 15, and so on. The nonce is not part of the signer
digest, so a different solution for the same ciphertext is the same
candidate. A publisher counts nonces up from 0.

**Reading.** A reader fetches the four locations, drops any record whose
`key`, `signer_pubkey` or envelope check disagrees with what it derived for
the lane, opens the blob under the pair it names, verifies the zone
signature ([identity](identity.md), "Signatures and trust policy"; a rooted
zone's certificate must be known, else it is fetched), checks `expires_at`,
and takes the authenticated candidate with the greatest `sequence`.

## Work and storage policy

Every distinct encrypted blob pays a hash puzzle bound to its location and
blob (see "Envelope layout"). Verification hashes the bounded blob and one
fixed-size work input: `14 + ceil(log2(ceil(n / 4096)))` leading zero bits
for a blob of `n` bytes (v12: BLAKE3; v13: `H`). Values are capped at 60 KiB
when written; storage nodes and readers accept up to 160 KiB, so a later
release can write more. Work scales with value size.
The work nonce is excluded from the candidate identifier, so solving a different
puzzle for identical ciphertext does not buy another slot. Ordinary replay does
not renew an existing deadline. Nodes remember expired candidate identifiers
under the bounded replay policy.

Storage uses bounded candidates and byte limits, with fair-share eviction by
forwarding source. Generic signed junk cannot evict label candidates merely by
choosing the same lookup address. Within a label bucket, preserve an incumbent
when capacity permits and rotate the remaining candidates fairly; the incumbent
has no permanent ownership and expires normally. Locally published replacements
replace the previous local candidate rather than accumulating pinned history.

Admission, candidate caps, global capacity, and response-size limits remain
enforced even for valid envelopes. A source can create its own valid addresses;
ECC admission is not a substitute for network and storage budgets. A quantum
attacker able to forge a blinded signature can inject candidates but still
cannot create a reader-valid publication without the identity's
post-quantum signing key. Retention and independent
lanes mitigate crowding; they do not make it impossible.

## Publication and resolution

Changing a label republishes its descriptor and that label's four candidates.
Timer refreshes enumerate the owner's local working set and refresh each label;
no zone map is uploaded. Preflight all candidates for one label before admitting
or sending them, so capacity or size rejection does not partially publish an
edit. Refreshes produce fresh ciphertext and a higher signed inner sequence.

Withdrawals publish signed tombstones and retain their intent across restarts.
Publishers refresh a withdrawal for the maximum label lifetime plus the
clock-skew allowance. The saved withdrawal still suppresses the previously
published label after that window.
Petnames that have never been published remain local. Hidden identities refresh
on their existing intro timer; link changes must not expose their publications.

A reader obtains the public key descriptor and derives all four locations.
It searches one lane, chosen at random, first: any lane carries the whole
answer, and asking all four at once means receiving up to four copies. The
other three are searched after 1 s, or at once if the first lane's search
ends empty; the second step waits while a large reply is still arriving
slowly (see [DHT](dht.md), "Slow replies"). After the first acceptable
authenticated answer it allows 150 ms for lanes already searched and does
not start the rest. Each search has the 10 s step deadline, extended while a
reply is still arriving; a whole resolution is capped at 60 s. It verifies envelopes,
decrypts matching candidates, and verifies their complete identity signatures.
The greatest authenticated sequence determines the answer, including tombstones.
Cached version floors prevent a known newer answer from being replaced by an
older publication while that bounded state is retained; restart or bounded
eviction can forget it. Fresh readers still cannot prove that a storage node
supplied the latest version, but a superseded one stops opening once its
signed expiry passes plus 5 minutes of clock skew (`CLOCK_SKEW` = 300 s).
The signed lifetime is the publisher's choice between `MIN_TTL` (60 s) and
`MAX_TTL` (6 hours), default 10 minutes, so the bound is at most 6 hours 5
minutes after it was signed. Answering
from the first lane trades a little of this freshness for traffic: the
publisher writes every lane with the same sequence, so lanes differ only
while a publication spreads, and the version floor still refuses anything
older than an answer already seen.

Absent labels have no signed absence proof and can require the normal lookup
timeout. Delegation and alias processing are unchanged. Private label data has
no fallback to the old SID-encrypted whole-zone root.

## Wire v13: hashes and ciphers

[Agility](agility.md) splits this protocol's hashing in two:

* **Everything storage nodes and readers must derive alike uses `H`**
  (SHAKE256, [identity](identity.md)): the lane scalar, the DHT location of
  a blinded key, the candidate identifier and the work puzzle. Labels move
  to `v4`: `"tarnet tns label location v4"`, `"tarnet tns candidate identity
  v3"`, `"tarnet tns candidate work v3"`. The 14-bit base difficulty stays;
  SHAKE256 costs more per attempt than BLAKE3, which raises the price of
  work for honest publishers and attackers alike.
* **The envelope names its hash and cipher.** The envelope version becomes
  5, followed by `hash(u16) || cipher(u16)`, then a 32-byte random `salt`
  in place of the 24-byte nonce. Lanes 0–3 use the publisher's (hash,
  cipher) ranks (0,0), (1,1), (0,2), (1,0); by default BLAKE3 + ChaCha,
  SHAKE256 + AES, BLAKE3 + Serpent, SHAKE256 + ChaCha. A reader takes any
  lane it can open, so one that refuses any one hash together with any one
  cipher still resolves the label:

  ```
  lane_key = hash("tarnet tns label encryption v3", sid || len(label)(u16) || label || lane, 32)
  key      = hash("tarnet tns lane seal v1", lane_key || salt, 32)
  blob     = hash || cipher || salt || cipher.aead(key, 0, AAD = "tarnet tns envelope v5" || location || hash || cipher, bundle)
  ```

  Readers refuse an envelope naming a refused entry. Storage nodes don't
  decrypt and need neither entry.
* **`IntroductionPoint` records** gain the hashes and ciphers the service
  accepts, in the `offer` encoding, after `kem_pubkey`. Clients pick from it
  for INTRODUCE.
* **Pools** follow the same rules: one location per label and lane,
  `H("tarnet pool location v2", zone || len(label)(u16) || label || lane, 64)`,
  and pool record sets are sealed like envelopes; see [pool](pool.md).
* **Signed bundles.** Version 6 labels and version 3 pools carry the 32-bit
  record framing and field lengths. The signatures cover the record-set
  length, the records, and the following extension block. Label storage
  nodes still admit the outer version 5 envelope.
* Publishers republish every label under the new locations on start; nothing
  is re-entered by hand.

## Changing the blinding scheme

Storage nodes admit a candidate only if it is signed under a blinded key
they can check, and today that is P-521. If P-521 falls:

* A new envelope version carries the new scheme; storage nodes dispatch on
  the version byte (`verify_envelope`) and refuse versions they don't know.
* The identity certificate carries the new scheme's blind key as another
  `BLIND_KEY` field under its own algorithm id. Certificates may hold one
  blind key per algorithm; a release that doesn't know an algorithm skips
  that key.
* Publishers write both the old and new lanes while old resolvers remain;
  new resolvers try the new lanes first. Storage of the new lanes grows as
  nodes upgrade. Nothing breaks on the way, so it is a rollout, not a flag
  day.
* Until then, a broken P-521 only lets anyone write candidates at a label's
  location (still paying the work puzzle). The records inside stay
  authenticated by the identity's own signature.

## Compatibility

The new admission and immutable-candidate semantics require a wire revision.
Old zone-root publications are rejected and removed from the DHT cache on load;
local identity keys and label configuration are retained for republication.
Resource
pools retain their separate shared-secret, multi-writer protocol
([pool](pool.md)).
No zero-knowledge proof backend enters the production dependency graph.
