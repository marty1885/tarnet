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
original public key. A direct identity's value is a fixed protocol marker; a
rooted identity's value is its certificate, which carries the P-521 blind key
and is the certificate's home in the DHT (other nodes verifying that
identity's signatures fetch it from here). It has no label directory, record
values, or label references. The reader verifies the complete public key
against the requested SID and verifies its identity signature; verifying a
rooted descriptor accepts its certificate.

A certificate is 9 to 35 KB with the default roots, but one with every
trusted root is about 70 KB, more than a DHT message holds. Such a
descriptor carries a **certificate pointer** instead:
`"tarnetCP" || cert_id(32) || len(u32) || n(u8) || handle(64) × n`, naming
`n` (1–8) `Content` chunks of 48 KiB that are published with it. Storage
nodes check the descriptor's signature under the certificate they hold, or
fetch it from the sender (`NeedCert`) as for any rooted signer. A reader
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
inputs use explicit big-endian lengths. Domains are distinct from pool records,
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
`count(u16) || (tag(u8) || len(u16) || body)*`. The length lets a reader
skip a record kind it doesn't know and ignore fields a newer writer
appended to a body it does know, so new record kinds and fields are not a
break. A tag with bit 7 set is critical: a reader that doesn't know it
refuses the whole set rather than use it partially. One record set is one
label (one name), not a zone: a zone is many labels, each published and
resolved on its own.

## Encrypted publications

Each lane encrypts an owner-signed bundle with XChaCha20-Poly1305 and a fresh
24-byte nonce. Key derivation binds the SID, exact label, and lane. Associated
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

## Work and storage policy

Every distinct encrypted blob pays a hash puzzle bound to its location and blob
digest. Verification hashes the bounded encrypted blob and one fixed-size work
input.
For encrypted-blob length `n`, require `14 + ceil(log2(ceil(n / 4096)))` leading
zero bits in BLAKE3 over the work domain, lookup address, blob digest, and a
big-endian 64-bit nonce. Values are capped at 60 KiB. Work scales with value size.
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
signed expiry passes (at most 15 minutes after it was signed). Answering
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
  5, followed by `hash(u16) || cipher(u16)` from the publisher's preferred
  pair, then a 32-byte random `salt` in place of the 24-byte nonce:

  ```
  lane_key = hash("tarnet tns label encryption v3", sid || len(label)(u16) || label || lane, 32)
  key      = hash("tarnet tns lane seal v1", lane_key || salt, 32)
  blob     = cipher.aead(key, 0, AAD = protocol || location || hash || cipher, bundle)
  ```

  Readers refuse an envelope naming a refused entry. Storage nodes don't
  decrypt and need neither entry.
* **`IntroductionPoint` records** gain the hashes and ciphers the service
  accepts, in the `offer` encoding, after `kem_pubkey`. Clients pick from it
  for INTRODUCE.
* **Pools** follow the same rules: `tns_dht_key` becomes `H("tarnet pool
  location v1", zone || len(label)(u16) || label, 64)`, and pool record sets
  are sealed like envelopes.
* **Extensions.** The sealed label bundle gains an extension block after the
  record set, inside the zone's signature (`"tarnet tns label records
  v5\0"`), and so does the pool bundle (version 2, signed over `"tarnet tns
  record v2" || ... || recs_len(u32) || records || ext`; the records gained
  a length prefix so the split between them and `ext` is signed).
* Publishers republish every label under the new locations on start; nothing
  is re-entered by hand.

## Compatibility

The new admission and immutable-candidate semantics require a wire revision.
Old zone-root publications are rejected and removed from the DHT cache on load;
local identity keys and label configuration are retained for republication.
Resource
pools retain their separate shared-secret, multi-writer protocol.
No zero-knowledge proof backend enters the production dependency graph.
