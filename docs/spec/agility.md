# Hash, cipher and KEM agility (wire v13)

Status: **implemented (2026-12-13), wire v13.** Wire v12 hard-wires BLAKE3
and XChaCha20 into every handshake, cell, record and name. v13 makes every
hash, cipher and KEM that can be replaced replaceable, so that losing any
one of them, or one of each together, is a configuration change on running
nodes, not a protocol break.

v13 is a wire break, **not an identity reset**: keys, certificates, SIDs,
PeerIds and petnames carry over unchanged (see "Rollout").

## Goals

* **Losing one hash or one cipher is never a break.** Every build ships at
  least two of each, from unrelated families, and uses either. A broken
  entry is refused by policy; nodes keep talking over what's left.
* **No downgrade, even while a hash is broken.** A negotiation is protected
  by signatures over its raw bytes, never by a digest computed with the
  hash being negotiated.
* **No retrofitting.** Every live exchange negotiates, and every stored
  object names its algorithms. A new entry is a registry row and its code.
* **Two hash roles, nothing in between.** A value all nodes must compute alike
  without talking (an address, a DHT location, a port id) uses the
  identity hash `H`. Everything else uses a negotiated or named hash.

## The two roles

| Role | Hash | Changes by |
|---|---|---|
| **Names**: addresses and values every node derives alike with no exchange: DHT ids and record locations, directory placement, port ids, TNS lane locations and admission, work puzzles | `H`, SHAKE256, as in [identity v3](identity.md), "Encoding" | an identity migration (see "Changing `H`") |
| **Everything else**: KDFs, transcripts, MACs, AEADs, cell crypto, the KEM combiner, content encryption | a hash and a cipher from the registries below, negotiated live or named in the object | a policy change |

Names can't be negotiated: a publisher and a reader that never meet must
land on the same location. They share `H` with addresses, which already
can't change without a migration, so names add no second thing to migrate.

## Registries

Three registries: hashes and ciphers with `u16` ids, KEMs with `u8` ids
(the byte every KEM-carrying message already had). Ids are never reused.
Each is chosen independently, so any surviving hash pairs with any
surviving cipher and KEM.

### Hashes

Every hash entry provides two operations. Labels are ASCII constants.

```
hash(label, data, n)      unkeyed digest, or a KDF when data starts with a secret
mac(key, label, data, n)  keyed MAC, key 32 B
```

| Id | Name | `hash` | `mac` |
|---|---|---|---|
| `0x0001` | BLAKE3 | BLAKE3 `derive_key` mode, context = label, over `data`, XOF to `n` | BLAKE3 keyed, over `len(label)(u8) ‖ label ‖ data`, XOF to `n` |
| `0x0002` | SHAKE256 | `H(label, data, n)`: SHAKE256(`len(label)(u8) ‖ label ‖ data`)`[..n]` | KMAC256(K = key, X = data, L = 8n, S = label) |

* The families are unrelated: an ARX compression function in a tree, and
  the Keccak sponge.
* `hash` 0x0002 is `H` itself, so the SHAKE256 entry and the names share one
  implementation.
* Using `hash` as a KDF needs only PRF security on a secret input, the
  weakest property a hash can be asked for.

### Ciphers

Every cipher entry provides three operations, with keys of 32 B:

```
aead(key, nonce(12), aad, pt)    AEAD, tag 16 B
stream(key, nonce(16), len)      keystream
prp(key, block(16)), prp⁻¹       a permutation on 128-bit blocks
```

| Id | Name | `aead` | `stream` | `prp` |
|---|---|---|---|---|
| `0x0001` | ChaCha | ChaCha20-Poly1305 (RFC 8439) | XChaCha20, nonce = `nonce ‖ 0⁸` | 8-round Feistel on 64-bit halves, round `i`: `R ⊕= ChaCha20(k_i, nonce = L ‖ 0⁴)[..8]`, then swap; `k_i = stream(key, i(u8) ‖ 0¹⁵, 32)` |
| `0x0002` | AES | AES-256-GCM | AES-256-CTR, first counter block `AES-256(key, nonce)` | AES-256 |
| `0x0003` | Serpent | Serpent-256-GCM | Serpent-256-CTR, first counter block `Serpent-256(key, nonce)` | Serpent-256 |

* Each entry is self-contained: no operation of one cipher uses another, or
  the hash registry. (v12's cell trailer used AES under XChaCha20; that
  coupling is gone.)
* ChaCha is an ARX stream cipher; AES and Serpent are
  substitution–permutation block ciphers with unrelated S-boxes and linear
  layers. Serpent has the widest margin of the three (32 rounds, published
  attacks reach 12). It hedges an attack on AES itself; ChaCha hedges one on
  substitution–permutation ciphers as a class.
* **Serpent-256-GCM** is GCM (NIST SP 800-38D) with Serpent-256 as the block
  cipher: 96-bit nonce, 128-bit tag. GCM is defined for any 128-bit block
  cipher and its security rests only on the cipher being a PRP, so this pairs
  an audited mode with Serpent rather than inventing one. Encrypt-then-MAC
  with a registry hash was rejected: a broken hash would then break Serpent's
  AEAD too. The pairing has no published test vectors; ours are
  cross-checked against Botan's `Serpent/GCM`.
* **Sizes the cipher interface assumes today:** a 12-byte nonce, a 16-byte
  tag and a 32-byte key (`crates/tarnet-crypto/src/suite.rs`; `TAG_SIZE` in
  `src/link.rs`). This is not a freeze. A cipher is used only between nodes
  that both know it, so a later cipher with other sizes needs code in the
  release that adds it (frame overhead taken from the cipher instead of a
  constant), and never a change that old nodes see.
* **Nonces are never random.** Every AEAD key is used either once, with a
  zero nonce, or with a counter nonce `0⁴ ‖ seq(u64)`. A use that wants a
  random nonce instead draws a 32-byte random `salt`, sends it, and uses the
  single-use key `hash(label, key ‖ salt, 32)`. This keeps 96-bit nonces
  safe and lets every cipher sit behind the same interface.
* The AES stream starts its counter at a pseudo-random block, so the plain
  counters a circuit end uses as nonces can't make two keystreams overlap.
  For `q` cells under one key the chance of any overlap within their 31-block
  regions is about `q² · 2⁵ / 2¹²⁸`: 2⁻⁵⁹ even at 2³² cells.
* The ChaCha `prp` exists because ChaCha has no block cipher, and the cell
  trailer needs a length-preserving, nonce-free, invertible, non-linear
  map: XOR with a per-hop pad would leave `t ⊕ K` linkable across hops.
  Borrowing AES here would tie the ChaCha entry to the cipher class it
  hedges against.
* The ChaCha `prp` is a Luby–Rackoff network. Four rounds would be a strong
  permutation only up to about 2³² blocks, the birthday bound of its 64-bit
  halves; eight rounds take it well past that (Patarin). It only ever sees
  cell trailers, and a trailer key never ratchets, so a long-lived circuit
  could approach the four-round bound.

### KEMs

| Id | Name | Key share / ciphertext |
|---|---|---|
| `0x04` | ML-KEM-1024 (FIPS 203) + ECDH P-521, combined under the context's hash (`tarnet kem v4`) | 1635 B / 1635 B |
| `0x05` | HQC-256 (draft FIPS 207) + ECDH P-521, combined under the context's hash (`tarnet kem hqc256 p521 v1`, which also binds the HQC ciphertext) | 7304 B / 14488 B |

* The KEM is **named and negotiated everywhere**: offers list KEM ids, and
  every message carrying a KEM key or ciphertext names its id (link Hello
  and rekey, CREATE, layer rekey, tunnel exchange, intro records, and
  INTRODUCE's sealed payload, which names which of the service's static
  keys it is sealed to). A further KEM is a registry row and its code, never a wire
  break.
* **The two come from different families.** ML-KEM is a module lattice;
  HQC is code-based, NIST's 2025 pick as the non-lattice backup. P-521 is
  in both only as a hedge (`tarnet-crypto-assumptions`). HQC is the
  younger, less-studied scheme, so it is accepted, not preferred: its job
  is to make a lattice break a `refuse` setting.
* HQC comes from RustCrypto's `hqc-kem` (0.1.0-rc.2), which passes the
  reference implementation's known-answer vectors for all three levels.
  It is a release candidate and unaudited; that matters little while HQC
  only runs when ML-KEM is refused or a peer prefers it.
* Rejected: FrodoKEM-1344 (unstructured LWE, about 21.5 KB each; survives
  attacks on lattice structure but not on LWE, so it hedges less than a
  code-based KEM) and Classic McEliece (0.5–1 MB public keys, unusable for
  per-connection keys).
* **Sizes stay bounded.** The link handshake buffer (`HS_BUF`) and relay
  messages are capped at 256 KiB, the wire's message limit. HQC alone fits in
  about 20 KB, but a handshake can also carry a hash-based backup machine
  key and signature, and a later algorithm must not need a flag day to fit.
  The cap is what a node *accepts*; what it sends is the size of the
  algorithms negotiated. HQC handshakes run only when a node's policy asks
  for them, so the default handshake stays at about 1.6 KB of KEM material
  each way.
* **Identity keys stay on ML-KEM-1024 + P-521.** Hidden services encrypt
  INTRODUCE to the service's static key, so they depend on ML-KEM until
  identities can carry an HQC key (see "Open").
* A KEM refused by policy is refused everywhere: a node never encapsulates
  to it and never answers a key share under it.

### Trust policy

A table in code (`src/identity/policy.rs`, beside the signature policy),
changed by release:

| State | Offered and chosen | Objects naming it |
|---|---|---|
| **preferred** | yes, ranked first | written and read |
| **accepted** | yes, ranked after preferred | read; written only if a peer chose it |
| **refused** | never | refused |

**Operators can refuse without a release.** A config setting
(`[crypto] refuse = ["aes"]`) moves entries to refused. It can only remove;
it can't enable anything the build doesn't trust. A node that would be left
without a hash, a cipher or a KEM refuses to start. KEM names:
`mlkem1024_p521`, `hqc256_p521`. The same list takes signature algorithm
names (`"ml-dsa-44"`, `"slh-dsa-shake-128f"`, …), which come off the
signature trust lists ([identity](identity.md), "Signatures and trust
policy"); a machine whose signing key is refused moves to its committed
backup with the same PeerId, and a stored rooted identity none of whose
everyday keys is still trusted is recertified at startup onto the
creation defaults' everyday algorithms (`identity.default_signing`; same
roots, same SID), and saved. If that setting is unset and the refusal
removes the release default (ML-DSA-65), the next trusted everyday
algorithm (ML-DSA-87, then Falcon-512, then SLH-DSA-SHAKE-128f) takes its
place with a warning: the refusal alone is enough. The identity's own signed content stored
under the replaced certificate is re-signed under the new one on load
(same key, value, sequence and remaining lifetime); its descriptors and
TNS lanes are republished as usual. Each algorithm size is its own name: refusing
all of ML-DSA means `"ml-dsa-44"`, `"ml-dsa-65"` and `"ml-dsa-87"`; the
bare `"ml-dsa"` stops startup as a typo. Names match loosely (case, `-`, `_` and `+`
are ignored, so `"ML-KEM-1024+P-521"` works). A name that matches nothing
but looks like a family the build has (`"ml-dsa-66"`, `"aes-128"`) stops
startup as a likely typo; any other unknown name is ignored with a
warning, so a release that drops an algorithm doesn't stop nodes whose
config still refuses it. The daemon logs the effective policy at startup. The config is refused if it leaves no root,
everyday, machine or post-quantum direct signature algorithm, or no
default for new identities. Refusing P-521 makes throwaway identities
unavailable (they are P-521 only). Refusing the default machine algorithm
cuts the node off from nodes still signing only with it.

**Policy at wire v13:**

| Registry | Preferred | Accepted |
|---|---|---|
| Hash | BLAKE3 | SHAKE256 |
| Cipher | ChaCha | AES, Serpent |
| KEM | ML-KEM-1024 + P-521 | HQC-256 + P-521 |

Both accepted entries ship fully implemented and are exercised in every
test run (see "Testing"), so switching to them is a policy change, never
new code written under pressure.

## Live exchanges

Every exchange between two parties that are both present negotiates.

```
offer  = n_hash(u8) || hash ids(u16 × n_hash) || n_cipher(u8) || cipher ids(u16 × n_cipher)
         || n_kem(u8) || kem ids(u8 × n_kem)
choice = hash(u16) || cipher(u16)
```

The KEM isn't part of `choice`: the message carrying the key share names
it, since the key share is generated under one KEM before the other side
answers.

* The offerer lists every entry it doesn't refuse, preferred first. At most
  8 of each.
* The chooser takes, for each registry, the first entry in **its own**
  ranking that the offer contains and it doesn't refuse. Nothing in common:
  the exchange fails.
* **Signatures cover raw bytes.** The signature that authenticates an
  exchange covers the offer and the choice as sent, together with the rest
  of the handshake messages, never a digest of them made with the
  negotiated hash. Each side checks that what was signed is what it sent.
  An attacker who could break the hash in real time still can't remove a
  strong entry from the offer, because it would have to forge an ML-DSA (or
  SLH-DSA) signature, whose own hashing is outside this registry.
* **Transcripts and bindings are digests under `H`.** Wherever a digest of
  the exchange is kept, signed or reused (the CREATE, rendezvous, layer
  rekey and tunnel transcripts, the client-auth binding), it is taken with
  `H`, not the negotiated hash. Only key derivation uses the negotiated
  hash's `kdf`. A break of the negotiated hash then reaches keys, which the
  KEM already protects, and never what a signature vouches for. The link
  handshake's running transcript (`th1`–`th3`) and its rekey binding are
  the exception: they use the negotiated hash, because they are only KDF
  input and AAD; the link signatures cover the raw messages.

| Exchange | Offer in | Choice in | Signed raw by | Spec |
|---|---|---|---|---|
| Link handshake | Hello | responder's Auth (KEM: Hello's share, after at most one retry) | both sides' `sig_r`, `sig_i` | [identity](identity.md), "Link" |
| Link rekey | — (keeps the link's, KEM included) | — | — | identity, "Link rekey" |
| Circuit hop | the hop's hello record | CREATE | CREATED | [routing](routing.md), "Waypoint authentication" |
| Tunnel | TunnelKeyExchange | TunnelKeyResponse | both signatures | identity, "Tunnels" |
| Hidden service | the service's intro record | INTRODUCE (in clear, bound as AAD) | the intro record; the client's choice is bound by AEAD | identity, "Hidden services" |

* **Circuit hops.** The initiator chooses for each waypoint from the
  waypoint's signed hello, or its own preferred pair and KEM without one.
  A hello can be hours old, so the waypoint may refuse what it advertised.
  A failed EXTEND is retried with the next candidate: combinations from
  the initiator's own lists that differ from the first in every primitive
  it has a second of, so one refused primitive is skipped. A failure also
  makes the next build through that waypoint start at the next candidate
  (remembered for 30 minutes; a later success records the candidate that
  worked). Anyone on the path can fake a failure, which is why the memory
  is short. A forged failure can only move
  the choice to another entry the initiator itself accepts.
* **Cell-crypto versions.** CREATE names one cell-crypto version (2 at
  wire v13). A later version (a different tag length, or a wide-block
  construction) is advertised in the hello record's extension block, which
  old nodes ignore; an initiator uses it only toward waypoints that
  advertise it, and the retry above falls back to version 2.
* **Hidden services.** There is no round trip to negotiate in, so the client
  picks from the service's signed intro record and names its pick in
  INTRODUCE. An intro point that rewrites the pick breaks the AEAD, and the
  service drops the message. A service publishes one intro record per KEM
  it accepts, each with its static key under that KEM; the client takes
  the records under the KEM it ranks highest. The client's ephemeral key
  uses its first choice from the service's offer.

**KEM in the link handshake.** The initiator's Hello carries one key share,
under its preferred KEM, and names that KEM. The responder uses it only if
it is its own first choice from the Hello's offer, so an unauthenticated
peer can't make it run a costlier KEM it merely accepts (HQC: a 7.3 KB
share in, a 14.5 KB ciphertext out). Otherwise it answers `HandshakeRetry(kem || ext)`, naming its first
choice from the Hello's offer, and the initiator sends a new Hello with a
share under that KEM and an extension (`0x0001`, one byte) naming the KEM
it replaces. One retry at most. The retry itself is unauthenticated, so the
responder checks the second Hello against what it actually did: it must
have sent a retry, the replaced KEM must be the one it turned down, and the
new KEM must be its first choice from the second Hello's offer, which the
signatures cover. A forged or rewritten retry therefore fails the
handshake; it can't steer it.

**KEM elsewhere.** CREATE and the tunnel exchange use the initiator's first
choice from the peer's signed hello record, or its preferred KEM without
one; a peer that refuses it answers DESTROY or drops the exchange, and
circuit setup retries with another candidate (above). A tunnel exchange
that gets no answer for its whole retry window makes the next one to that
destination use the initiator's next KEM (remembered for 10 minutes, for
the same reason). Layer rekeys use the
KEM the layer's peer took at setup and name it; the answer must name the
same one. Link rekeys keep the handshake's KEM.

## Stored objects

Every object written now and read later names its algorithms in a header
the reader parses before anything else:

```
object = hash(u16) || cipher(u16) || ...
```

* Writers use their preferred pair. Readers refuse an object naming a
  refused entry.
* The header is bound into the object's AEAD as AAD, or covered by its
  signature.

| Object | Notes | Spec |
|---|---|---|
| Content blob | see "Content" below | [DHT](dht.md), "Content" |
| TNS label envelope | lane encryption and its salt; admission and work stay on `H` | [TNS](tns.md) |
| Pool record sets | as TNS | — |
| Messenger events | per chain, when the messenger is built | [messenger](messenger.md) |

**Signed-record obfuscation is removed.** v12 encrypted signed and hello
record values under a key derived from the record's DHT key, "obfuscation,
not confidentiality": anyone who sees the record sees its key. It protected
nothing, and in v13 it would be one more site to version. Values are stored
as signed.

### Content

```
blob    = hash(u16) || cipher(u16) || aead(enc_key, 0, hash || cipher, plaintext)
enc_key = hash("tarnet content v4 key", hash || cipher || plaintext, 32)       the blob's hash
chk     = H("tarnet content chk v3", blob, 32)
handle  = enc_key(32) || chk(32)
DHT key = H("tarnet content key v3", chk, 64)
```

* A reader fetches by `chk`, checks `H(blob)`, refuses a blob naming a
  refused entry, decrypts, and checks `enc_key` against the plaintext.
* **Two checks on two hashes.** With the blob's hash BLAKE3, substituting
  content under an existing handle needs a SHAKE256 second preimage of the
  blob *and* a BLAKE3 one of the plaintext, together.
* Content stays convergent per (hash, cipher): the same plaintext under the
  same pair is the same blob.
* Handles keep their 64 bytes. Handles made under an entry that is later
  refused stop opening; their content must be published again and the new
  handle shared.

## Sites

Every hash and cipher use in v12, and what it becomes. "Link", "hop",
"tunnel", "chosen" and "object" mean the negotiated or named pair of that
context.

| Site | v12 | v13 | Code |
|---|---|---|---|
| Link handshake th1–th3, hs, session, confirm | BLAKE3 | link | `src/link.rs` |
| Link signatures | over `th ‖ BLAKE3(bundle)` | over raw messages and bundles | `src/link.rs` (`verify_rekey`, link auth) |
| Link frames, handshake seals | XChaCha20-Poly1305, nonce `0¹⁶ ‖ seq` | link `aead`, nonce `0⁴ ‖ seq` | `src/link.rs` |
| Link rekey binding and chain | BLAKE3 | link; signature over raw bytes | `src/link.rs` (`rekey_secret`, `rekey_tag`) |
| Epoch ratchet | BLAKE3 | context's hash | `src/crypto.rs` (`ratchet_step`, `message_key`) |
| Route digest | BLAKE3 | `H` (both ends compute it alike) | `src/wire.rs` (`RouteDigestMsg::of`, `of_with_degree`) |
| CREATE transcript, hop keys | BLAKE3 | transcript digest `H`, keys hop; CREATED signs raw | `src/circuit.rs` (`raw_transcript`, `transcript_hash`) |
| Cell keystream, tag, trailer | XChaCha20, keyed BLAKE3, AES-256 | hop `stream`, end-layer `aead`, hop `prp` | `src/onion.rs`, `src/circuit.rs` |
| Relay message id | BLAKE3 | `H` (`"tarnet relay message id v2"`) | `src/circuit.rs` (`message_id`) |
| Layer rekey transcript | BLAKE3 | transcript `H`, keys hop | `src/circuit.rs` (`layer_rekey_keys`) |
| Rendezvous transcript, secret, confirm | BLAKE3 | transcript `H`; secret and confirm chosen | `src/circuit.rs` (`rendezvous_keys`) |
| INTRODUCE seal | XChaCha20-Poly1305 | chosen | `src/circuit.rs` (`build_introduce_payload`, `parse_introduce_payload`) |
| Client auth binding | a transcript digest | a transcript digest under `H` | `src/circuit.rs` (`client_auth_signed`) |
| Tunnel transcript, session, frames | BLAKE3, XChaCha20-Poly1305 | transcript `H`; session and frames tunnel | `src/tunnel.rs` (`kex_transcript`, `Tunnel::encrypt`, `Tunnel::decrypt`) |
| KEM combiner | BLAKE3, fixed in KEM id `0x100` | context's hash | `src/identity/mod.rs` (KEM combiner) |
| App KEM decapsulation | BLAKE3 | hash named by the caller | `src/node/identity_mgmt.rs` (`identity_kem_decap`) |
| DHT id of a peer | BLAKE3 XOF | `H("tarnet dht id v1", peer, 64)` | `src/identity/mod.rs` (`dht_id_from_peer_id`) |
| DHT bloom index | BLAKE3 | `H` | `src/dht.rs` |
| Content key, `chk`, `enc_key` | BLAKE3 | `H`, `H`, object | `src/dht.rs` (`content_address_put_with`, `content_chk`, `content_key`) |
| `zone_key` | BLAKE3 | `H` | `src/dht.rs` (`zone_key`) |
| Signed-record obfuscation | BLAKE3 + XChaCha20 | removed | `src/dht.rs` (signed-record obfuscation) |
| Other 64-byte DHT keys (`hash_64`) | BLAKE3 | `H` | `src/dht.rs` (`h64`) |
| TNS lane location, lane scalar, candidate id, work | BLAKE3 | `H` | `src/tns/publication.rs` |
| TNS lane encryption | BLAKE3 + XChaCha20, random nonce | object, salt | `src/tns/publication.rs` (`seal`, `seal_lane`) |
| Pool location, seal | BLAKE3 + XChaCha20 | `H`, object | `src/pool.rs` (`pool_location`, `with_pool_domain`) |
| Directory placement, landmark tie | BLAKE3 | `H` | `src/directory.rs` (`placement_key`, `landmark_key`), `src/node/directory.rs` (landmark tie) |
| Port id, vhost port, WebRTC signaling port | BLAKE3 | `H("tarnet port v1", name)`; `H("tarnet vhost port v2", H("tarnet vhost label v2", label) ‖ port)`; `H("tarnet webrtc signaling port v2", secret)` | `src/wire.rs` (`hash_port_name`), `crates/tarnet-api/src/service.rs` (`vhost_wire_port`), `src/node/webrtc.rs` (`signaling_port_hash`) |
| Local digests: `check_id`, dedup and replay sets, test keys | BLAKE3 | unchanged; local | `src/identity/certs.rs` (`check_id`), `src/node/dht.rs`, `src/node/hidden_service.rs`, `src/node/circuit.rs`, `src/circuit.rs` |
| Addresses, bundles, certificates, signatures | SHAKE256 and the signature algorithms | unchanged | `crates/tarnet-api/src/bundle.rs` |

`crypto::kdf`, `crypto::mac_16` and the direct `blake3::` calls become calls
through a `Hash` value; `XChaCha20Poly1305` and the cell keystream through a
`Cipher` value. Names call `H` directly.

## Switching

**Planned** (an entry weakens, or a better one arrives):

1. A release ships the new entry as accepted.
2. A later release prefers it. New exchanges and objects move to it as nodes
   upgrade; old and new nodes still meet on what they share.
3. A later release refuses the old entry, if it should go.

**Emergency** (an entry is broken):

1. Operators set `refuse` at once, without waiting for a build. A release
   follows that refuses it by default.
2. Every exchange with an updated node avoids the entry from then on. The
   raw-byte signatures mean no attacker can push an updated node back onto
   it, so old and new nodes can coexist through the rollout: they meet on
   what both still trust.
3. Stored objects are republished by their owners under the preferred pair:
   records and TNS labels on their timers, within the record TTL (at most
   6 h). Content must be published again by whoever has it, and its new
   handle shared.

**What no design can save:**

* Traffic recorded under a cipher that is later broken for confidentiality.
* Content blobs and messenger history written under it, for whoever already
  holds them.
* Nodes that are never updated keep using the entry among themselves.

## Changing `H`

`H` names addresses, so it changes only by an identity migration. It's
planned here so that it never has to be improvised:

* Each `H` has its own bundle version (SHAKE256 is version 3). A new SID is
  the new `H` over the **same root keys**; nothing is regenerated.
* The old certificate's `successor` field (`0x0004`) names the new SID and is
  signed by the same roots. Clients follow it as a verified redirect: the
  roots hash to the old SID under the old `H` and sign the new one.
* Collisions in `H` don't threaten addresses; second preimages do. The
  migration is done while the old `H` still resists second preimages, which
  historically lasts years after collisions are found (MD5 and SHA-1 have
  practical collisions and no practical second preimages). Shared old
  addresses keep working through the redirect until then.
* PeerIds, names and DHT locations are recomputed by every node; that part
  is a network flag day, but no one re-shares an address. Two things are
  derived from secrets only their holders have, so nodes can't recompute
  them: content handles (`chk` is under `H`) must be published again and
  re-shared, and pools (their root is `H` of the shared key) move to the
  new root when their members next publish.
* It is more than swapping the hash: the 32- and 64-byte id sizes, the
  algorithm ids and the bundle layout belong to the same address format,
  so a new `H` comes with a new bundle version.

## Rollout

**Wire version 13, a hard network break, no identity reset.** It is the
last planned break before real use, so it also adds an extension block to
every long-lived message and record ([routing](routing.md), "Encoding
rules"). Fields that later releases need then arrive as extensions, not as
breaks.

* `WIRE_VERSION_MIN = WIRE_VERSION_MAX = 13`. Every node needs the new
  build, relays included.
* **Kept:** the machine key file (`identity.key`), so the PeerId stays.
* **Not carried over:** the v12 SQLite state (`state.sqlite3`). v13 keeps its
  state in `state.redb` (pure Rust, no C library) and starts it empty:
  service identities, petnames, TNS labels and pool memberships are made
  again. The old file is left in place, untouched, with a warning on start,
  since it still holds the old identity seeds.
* **Recomputed automatically:** DHT ids, record locations, TNS lanes and pool
  locations (republished from local state on start), directory placement,
  port ids.
* **Dropped on upgrade:** stored DHT records (every location moved; owners
  republish).
* **Users re-share** only content handles.

## Application API

* `tarnet-api` exports `HashId`, `CipherId` and `KemAlgo` (with names).
* `identity_kem_decap(sid, kem, hash, context, ct)` and
  `identity_kem_pubkey(sid, kem)` name the KEM (each identity has a static
  key per KEM) and the hash to combine under; refused ones are an error.
* Applications that encrypt or hash their own data follow the same rules:
  live exchanges negotiate, stored objects carry `hash || cipher`. The
  messenger is the first such application.

## Testing

What exists (wire v13):

* Known-answer and cross-implementation tests for every registry entry
  (`crates/tarnet-crypto/src/suite.rs`): AEADs, streams and block permutations against
  independent implementations (Serpent against Botan), the ChaCha Feistel
  `prp` against a frozen vector, both hashes against their definitions,
  policy ranking and refusal.
* `tests/kem_fallback.rs`: with ML-KEM refused on every node, links,
  circuits through three relays and layer rekeys run on HQC; with HQC
  preferred, a hidden-service connection works end to end.
* Unit tests for the fallback logic (circuit candidates, machine backup
  keys, replaced and revoked certificates, intro records per KEM).

Not yet (the policy is process-wide, so these need separate processes or a
per-node policy):

* The whole suite under other policies (SHAKE256 + AES, SHAKE256 +
  Serpent preferred).
* A mixed `tarnet-topsim` network where nodes prefer different entries.
* Refusal runs for BLAKE3, AES, ChaCha + AES, and BLAKE3 + AES.
* A man-in-the-middle test that strips offer entries.

## Open

* **Outside the registries.** These don't follow `[crypto] refuse`:
  * `wss://` links (rustls) and the WebRTC transport (DTLS). Both only
    wrap the link, which seals its own frames under the negotiated cipher.
  * The P-521 signer's hedged nonce: ChaCha20 seeded with SHA-512 over the
    key, the message and fresh randomness. Local, and P-521 is the hedge.
  * The mainline-DHT bootstrap infohash: SHA-1 of `"tarnet-v1" || PeerId`.
    Only a rendezvous hint; the link handshake authenticates the peer.
* **Content handles with BLAKE3 refused.** `chk` is SHAKE256, and a blob
  written under the SHAKE256 entry derives its key with SHAKE256 too, so
  its handle rests on one family. Handles written under BLAKE3 keep two.
* **Writers pick one pair or key for some stored objects.** Content blobs
  and pool records are sealed under the writer's preferred pair, pool
  records signed by one disposable key, and a default identity has one
  everyday key (ML-DSA-65). A reader that refuses the pair or algorithm
  can't use them until the writer republishes under another, or the
  identity recertifies. TNS lanes are spread across pairs (see
  [tns](tns.md)).
* **TNS blinding is a versioned scheme, not a registry entry.** Storage
  admission of TNS labels uses P-521 blinded keys, and refusing `p-521`
  in config does not stop it (there is no second scheme to fall back to;
  P-521 there only gates admission, readers authenticate with the
  identity signature inside). Replacing it is the envelope-version path in
  [tns](tns.md), "Changing the blinding scheme": certificates may carry
  one blind key per scheme. Throwaway identities are P-521 only; refusing
  P-521 turns them off.
* **Certificate chunks use the writer's preferred pair.** A certificate
  too large for one record (three roots) travels as `Content` chunks sealed
  under the publisher's first hash and cipher; a reader that refuses that
  pair can't fetch it until the publisher's policy changes. The pointer's
  extension block leaves room for a second set of handles under another
  pair without a break.
* **IPC carries algorithm ids raw.** `list_identities` reports scheme,
  signer kind and KEM as integers; a client skips an entry naming an id it
  doesn't know instead of failing the whole list, and reports every KEM an
  identity can be reached under (each derives from its seed).
* **Static KEM key rotation.** `kem_generation` is stored and feeds the
  derivation, but nothing bumps it yet; a compromised static key has no
  rotation path. Adding one is a release (intro records carry the key).
* **Message size.** Message and field lengths are u32 (wire v13), with
  receivers capping a message at 256 KiB. Today's largest handshake (HQC
  plus an SLH-DSA signature) is under 50 KB, so algorithms several times
  larger fit; raising the cap is a release, not a format change, once
  enough nodes accept the larger size.
  Below that, the receive-side caps sit above what this release writes so
  later releases have room: DHT storage admits values up to 160 KiB
  (this release writes at most 60 KiB) and certificates up to 1 MiB (today's
  are about 40 KB; larger ones travel as chunks behind a pointer).

* **A third hash family** for the day both shipped ones are in doubt. A
  standardized design unrelated to both, if one appears; SHA-512 is
  Merkle–Damgård, but its compression function adds, rotates and XORs like
  the ARX family, so it would not hedge an ARX break.
* **Dropping `prp`** if cell crypto moves to a wide-block construction
  (routing, "Cell crypto", Tor's CGO), which would take the trailer
  permutation with it.
