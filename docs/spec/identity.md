# Identity and cryptography v3

Status: **in progress (2026-12)**. This is the spec for the identity reset at
wire version 12. It replaces v2 (Ed25519 + Falcon-512 with committed
backups), whose identities are refused.

v2 tried to survive algorithm changes by committing each identity to four
fixed backup keys. Two of the four were spent within two months: Curve25519 is
now considered weak, and Falcon's lattice family is under pressure. v3 makes
the identity independent of every algorithm it signs with day to day, so this
is the last identity reset.

## Goals

* **This is the last identity reset.** Everything an address depends on is
  frozen here (see "What is frozen"). Everything else can change in a
  versioned release, rolled out gradually through the handshake's version
  range.
* **Addresses rest only on hash functions and on root keys that almost never
  sign.** Roots certify the keys used day to day, so day-to-day algorithms
  are replaced by a new certificate, not a new address.
* **Survive the loss of a whole family.** A root set spans several families
  (hash-based and lattice), and a certificate needs every root the code still
  trusts. Dropping a broken family is a release.
* **Post-quantum everywhere it matters.** Confidentiality is always hybrid
  (ML-KEM-1024 + P-521). Authentication is post-quantum for every node and
  every persistent identity. Only throwaways may authenticate classically.
* **No negotiation, no fallback.** A verifier accepts exactly the algorithms
  its trust policy lists. Anything else is refused, never downgraded.
* **Fast enough for small boards.** Nodes sign and verify with ML-DSA-44.
  Root signatures (about 1 s) happen only when an identity rotates its keys.

## Model

* **A PeerId is a MAC address.** It names a node's location: the hash of the
  node's machine keys. Link neighbours see it, and so does anyone the node
  reaches over a 1-hop circuit or who resolves a Public identity's `peer`
  record.
* **A ServiceId (SID) is an IP address.** Applications talk to SIDs. Every
  connection carries the client's authenticated SID.
* **Three kinds of key holder:**
  * **Machine** (PeerId): one per node, stored in `identity.key`. Signs link
    handshakes, rekeys, circuit hops, hello and directory records.
  * **Rooted identity** (persistent SIDs: the default identity, named
    identities, pseudonyms): its SID commits to root keys; a certificate
    signed by the roots names the keys it signs with.
  * **Direct identity** (throwaways, disposable record keys): its SID is the
    hash of the keys it signs with. No roots, no certificate, nothing to
    rotate.
* **A client is anonymous only with both of:** a SID that leads back to
  nobody (a throwaway), and enough hops that the host can't see the client's
  PeerId (Hidden with `outbound_hops ≥ 3`).

## What is frozen

Changing any of these needs another identity reset. Everything not listed is
wire format or local policy and can change by release.

| Frozen | Section |
|---|---|
| The hash function `H` and its labels | "Encoding" |
| Algorithm ids (`u32`, never reused) | "Algorithm registry" |
| How PeerIds and SIDs are computed from keys | "Identifiers" |
| Root and machine key derivation from the seed | "Key derivation" |
| The certificate format and its signed message | "Certificates" |
| The signature container and the rule for checking it | "Signatures and trust policy" |
| The machine key's committed slots (one everyday key plus ML-DSA-87 and SLH-DSA-SHAKE-128f backups): if all three are refused the node needs a new PeerId, which is cheap since nobody shares PeerIds | "Identifiers" |

The stored identity blob (`version(u8) || kind(u8) || seed || generations
|| kind-specific body`, version 3) is not frozen: a later release reads
older versions and writes a new one. Fields a later release appends to
version 3 are ignored by this one, so a rollback still loads the identity.

The trust policy itself (which algorithms are currently trusted) is not
frozen: it is a table in code, changed by release.

Beyond identities, these are fixed for the network (changing them is a wire
break, or for names under `H` the migration in [agility](agility.md),
"Changing `H`"):

* Names every node computes alike under `H`: DHT ids, directory placement,
  the bloom index, TNS locations and lanes, pool roots, port ids (including
  vhost ports), route digests, content `chk` and keys, certificate ids
  (stored in every node's certificate floors and revocations), and the 32-
  and 64-byte id sizes.
* The wire header (`version(u8) || type(u16) || length(u32)`; receivers
  accept at most 256 KiB, a cap a later release can raise without a format
  change) and message type ids; the 512-byte cell (only a new
  cell-crypto version moves it); link frame sizes.
* The extension block and offer/choice encodings, including their `u8`
  counts.
* The cipher interface (256-bit key, 128-bit block, 96-bit AEAD nonce,
  16-byte tag) and the 32-byte MAC key: a cipher or hash outside that shape
  needs a new cell-crypto version and code, not just a registry entry.
* The KEM and blind seed labels are not frozen in the sense that keys move
  by their generation counter `g`; changing a label itself changes the
  identity's published KEM or blind keys.

## Encoding

* All integers are big-endian. Lengths are `u32` unless stated.
* The one hash, used for every frozen derivation:

  ```
  H(label, data, n = 32) = SHAKE256(len(label)(u8) || label || data)[..n]
  ```

  SHAKE256 (Keccak) is used for everything frozen because it has kept the
  widest margin against cryptanalysis: published attacks reach about 6 of
  Keccak's 24 rounds, against 37–39 of SHA-256's 64 steps after a jump in 2026.
  `H` also derives every *name* (DHT ids and locations, port ids). Everything
  else (KDFs, MACs, transcripts, AEADs) uses a hash and cipher negotiated or
  named per use, from wire v13 on; see [agility](agility.md).
* Addresses are 32 bytes. Impersonating an existing SID or PeerId needs a
  second preimage: 2^256 classically, about 2^128 with Grover. A collision
  only lets an attacker give two of its own identities one address.

## Algorithm registry

`u32` ids. An id is never reused, even for a withdrawn algorithm. Ids from
`0x8000_0000` up are for experiments; release builds refuse them.

| Id | Algorithm | Public key | Signature / ciphertext |
|---|---|---|---|
| `0x0000_0001` | ML-DSA-44 (FIPS 204) | 1312 | 2420 |
| `0x0000_0002` | ML-DSA-65 (FIPS 204) | 1952 | 3309 |
| `0x0000_0003` | ML-DSA-87 (FIPS 204) | 2592 | 4627 |
| `0x0000_0010` | SLH-DSA-SHAKE-128f (FIPS 205) | 32 | 17088 |
| `0x0000_0011` | SLH-DSA-SHAKE-256s (FIPS 205) | 64 | 29792 |
| `0x0000_0012` | SLH-DSA-SHA2-256s (FIPS 205) | 64 | 29792 |
| `0x0000_0020` | Falcon-512 (round 3 encoding) | 897 | ≤ 666 |
| `0x0000_0030` | ECDSA P-521, SHA-512, low-S | 67 (SEC1 compressed) | 132 (`r ‖ s`) |
| `0x0000_0100` | KEM: ML-KEM-1024 (FIPS 203) + ECDH P-521 | 1635 | 1635 |

* ML-DSA and SLH-DSA sign in FIPS "pure" mode with an empty context; every
  tarnet message already begins with its own domain label.
* ECDSA signatures must have `s ≤ n/2`; the other half is refused, so a
  signature has one encoding. The signer's nonce is hedged (a CSPRNG seeded
  with the key, the message hash and fresh randomness), so broken randomness
  can't repeat a nonce. Verifiers can't tell and don't need to.

### KEM combiner

Two KEMs are registered, each ECDH P-521 hybridized with a post-quantum KEM.
The `u8` ids that name them in messages are in [agility](agility.md),
"KEMs": `0x04` ML-KEM-1024 + P-521 and `0x05` HQC-256 + P-521. (The `u32`
id `0x0000_0100` above names the ML-KEM key type inside bundles; the `u8` id
names the whole exchange.)

```
P-521 half (both KEMs):
  pk_P = SEC1 compressed point, 67 B (0x02 or 0x03, then x)
  (ct_P, ss_P): a fresh ephemeral P-521 key; ct_P = its compressed public
                key (67 B); ss_P = ECDH shared x-coordinate (66 B, big-endian,
                no hashing). Points are checked to be on the curve and not
                the identity; a failure is a hard error.

0x04  ML-KEM-1024 + P-521
  pk = pk_P(67) || ek_M(1568)                       1635 B
  (ct_M, ss_M) = ML-KEM-1024.Encaps(ek_M)           FIPS 203, ss_M 32 B
  ct = ct_P(67) || ct_M(1568)                       1635 B
  ss = hash("tarnet kem v4", ss_M || ss_P || ct_P || pk_P, 32)

0x05  HQC-256 + P-521
  pk = pk_P(67) || ek_H(7237)                       7304 B
  (ct_H, ss_H) = HQC-256.Encaps(ek_H)               ss_H 32 B
  ct = ct_P(67) || ct_H(14421)                      14488 B
  ss = hash("tarnet kem hqc256 p521 v1",
            ss_H || ct_H || ss_P || ct_P || pk_P, 32)
```

* Both are laid out `P-521 part || post-quantum part`, in key and in
  ciphertext; a reader splits at byte 67 and refuses any other total length.
* The input order is exactly as written, no length prefixes (every field has
  a fixed size under its KEM). The ML-KEM combiner is X-Wing's: ML-KEM's own
  secret already binds `ct_M`. HQC's secret isn't relied on to bind `ct_H`,
  so `ct_H` is in its combiner input as well.
* HQC-256 is the draft FIPS 207 parameter set (RustCrypto `hqc-kem`
  0.1.0-rc.2: public key 7237 B, ciphertext 14421 B, shared secret 32 B).
  Its encapsulation takes a 32-byte message and a 16-byte salt, both fresh
  random bytes.
* **The id names the keys, not the combiner.** `hash` is the hash of the
  context the KEM runs in: the link's, the hop's, the tunnel's, the one a
  hidden-service client chose, or the one an application names (see
  [agility](agility.md)). Bundles commit to the KEM key under the `u32` id,
  so that id must never change.
* Wire v12 fixed `BLAKE3-derive_key("tarnet kem v3", …)` here.

## Identifiers

```
leaf(algo, pk) = H("tarnet key leaf v3", algo(u32) || pk)

bundle = version(u8)=3 || kind(u8) || count(u8) || slot*      strictly increasing algo
slot   = algo(u32) || form(u8) || len(u32) || bytes
           form 0: bytes = the public key
           form 1: bytes = its leaf (32), the key not revealed

id(domain) = H(domain, version || kind || count || leaf_1 || … || leaf_n)
PeerId     = id("tarnet peer-id v3")    kind 0x01 machine
SID        = id("tarnet sid v3")        kind 0x02 direct, 0x03 rooted
```

* **A revealed slot for an algorithm a node doesn't know** (a later
  release's backup key) may hold up to 256 KiB (`MAX_UNKNOWN_KEY`; was
  64 KiB). Keys of known algorithms must have exactly their size.
* **Unparseable signers.** Bytes offered as a signer that aren't a
  canonical bundle (or, for a PeerId, aren't a machine bundle) still map to
  an id: `H("tarnet invalid signer v3", bytes)`, with `bytes` the signer
  exactly as offered. The domain is separate from `"tarnet peer-id v3"` and
  `"tarnet sid v3"`, so the id matches no identity and signature checks
  against it fail. It exists so id functions stay total.
* **The kind is part of the preimage,** so the three kinds can never collide,
  and a new kind can be added later without touching existing ones.
* **Which keys a bundle reveals doesn't change the id.** A machine reveals the
  keys it signs with and gives only leaves for its committed backups.
* **A rooted identity's committed keys are its roots.** They are revealed in
  its certificate, never in a bundle on the wire.

### Machines

A machine commits to three keys, derived from its seed (see "Key
derivation"):

| Algorithm | Role today |
|---|---|
| ML-DSA-44 | Signs (revealed) |
| ML-DSA-87 | Backup, if ML-DSA-44's margin is lost |
| SLH-DSA-SHAKE-128f | Emergency backup if lattices fail; signs in milliseconds, 17 KB signatures |

A machine signs with the first of the three, in that order, that its own
policy doesn't refuse, and reveals only that one; the other two stay
leaves. So an operator moves a machine to a backup by refusing ML-DSA-44
in `[crypto] refuse`, and its PeerId stays the same. Verifiers already
trust all three, so nodes that haven't changed their policy accept it. A
machine bundle revealing ML-DSA-44 is about 1.4 KB, ML-DSA-87 about 2.7 KB.

### Direct identities

A direct identity's bundle reveals every key it commits to:

* **Throwaways:** one P-521 key. Signatures are 132 B; authentication is
  classical, which is accepted for an identity nobody trusts yet. Session and
  INTRODUCE confidentiality are still post-quantum (every identity's static
  KEM is hybrid).
* **Disposable record keys** (outer signers of pool claims): one ML-DSA-44 key,
  so a quantum attacker can't forge a higher-sequence copy that pushes the
  real one out.

## Certificates

A rooted identity's key-set certificate binds its SID to the keys it uses day
to day.

```
cert   = version(u8)=1 || sid(32) || seq(u64) || roots || fields || sigs
roots  = count(u8) || (algo(u32) || len(u32) || pk)*        strictly increasing algo
fields = count(u16) || field*                               increasing (type, bytes)
field  = type(u32) || flags(u8) || len(u32) || value
sigs   = a signature container (see below) by the roots

signed = "tarnet keyset v1" || len(u32) || body              body = cert up to sigs
cert_id = H("tarnet keyset id v2", body)
```

* **The id covers the body, not the signatures.** The trust policy ignores
  a signature entry for a root whose algorithm it no longer trusts, so
  anyone could rewrite such an entry; were the signatures part of the id,
  the rewritten copy would be a second valid certificate with the same
  sequence, and a node that saw it first would refuse the real one.

* **The roots must hash to `sid`** as a kind 0x03 bundle with every slot in
  form 0.
* **Flags:** bit 0 = critical; bits 1–3 are reserved and must be zero;
  bits 4–7 are ignored when unknown (advisory flags). A verifier that
  doesn't know a field's type ignores it, unless it is critical, in which
  case it refuses the certificate. New key roles and attributes can therefore
  be added without a reset; only verifiers that predate a critical field
  refuse it.
* **Key fields.** The code writes `sign-key` and `blind-key` fields with
  flags `0x01` (critical). A verifier knows both types, so it never refuses
  a certificate for them. A key field whose algorithm it doesn't know is
  not an error: it needs `algo(u32)` and a non-empty `pk` (a known
  algorithm needs exactly its key size). An unknown-algorithm `sign-key`
  stays in the certificate's signing keys, and the trust policy never
  trusts it. An unknown-algorithm `blind-key` (anything but P-521) is not
  used and is carried, so re-issuing copies it. Two keys for one algorithm
  are refused in both roles.
* **Fields defined in version 1:**

  | Type | Name | Value | Rule |
  |---|---|---|---|
  | `0x0001` | `sign-key` | `algo(u32) \|\| pk` | At least one; at most one per algorithm |
  | `0x0002` | `blind-key` | `algo(u32) \|\| pk` | At most one per algorithm; the TNS envelope key (P-521 today) |
  | `0x0003` | `retired` | empty, critical | Refuse signatures by the identity except on the ZoneKey descriptor carrying this certificate |
  | `0x0004` | `successor` | `sid(32)` | At most one. A hint that the identity continues as another SID |
  | `0x0005` | `revokes-below` | `seq(u64)` | At most one, at most the certificate's own sequence. Certificates of this identity below `seq` are compromised (see "Replaced certificates") |

* **Replaced certificates (wire v13).** A network message is checked only
  against the identity's current certificate. A signature an application
  stored and checks later (`identity_verify`) may name a certificate a
  newer one replaced, and still verifies under it: a routine rotation or
  algorithm migration doesn't invalidate what was signed before.
  * The exception is `revokes-below`. An owner whose key leaked
    recertifies with it (`recertify_revoking`), and every node that sees
    that certificate, or any later one (re-issue copies the field),
    refuses signatures under the older certificates.
  * Without trusted time a thief holding an unrevoked old key can still
    sign as the old certificate; applications that care judge a signature
    when they first accept it and keep their verdict.
  * Nodes keep replaced certificates they verified (8 MB, least recently
    used first) and serve them by id like current ones; anyone can check a
    copy against its id and roots.
  * An identity keeps its last 8 replaced certificates fetchable (a storage node keeps up to 32 per signer): each is
    published with the zone descriptor as a `CertArchive` record at
    `H64("tarnet replaced cert v1", sid || cert_id)`, signed by the
    identity under its current certificate, so only the identity can write
    there ([dht](dht.md)).
  * A node fetches replaced certificates only for an application's request
    (`identity_verify`, `identity_certificate`): the current certificate
    first, then the `CertArchive` record. Network messages never cause it,
    so a peer can't make a node verify old certificates.
    `import_certificate(bytes)` hands one in directly, for history older
    than what the identity keeps.
* **Certificates without a P-521 blind key load.** A later TNS scheme may
  drop P-521; an identity whose certificate has no P-521 blind key loads
  and works, without P-521 blinding.

* **Re-issuing keeps what it doesn't understand.** A new certificate for
  the same identity (key rotation, retirement) copies every field the
  issuing release doesn't interpret: unknown non-critical fields and blind
  keys under other schemes. An older release rotating keys therefore can't
  drop what a newer one added.
* **Loading doesn't apply today's trust lists.** A stored identity loads if
  its keys derive from the seed, whatever the current policy trusts. A
  release that distrusts an algorithm only stops it being used to sign and
  verify; the owner can still load the identity and recertify it onto
  trusted algorithms.
* **Sequence:** a verifier keeps the highest sequence it has accepted for each
  SID (its floor). It refuses a certificate below the floor, and a different
  certificate with the same sequence. There is no expiry: nothing compares
  clocks between nodes. An everyday key that leaked and was replaced can
  still fool a verifier that has never seen the newer certificate; that is
  the accepted residual. Floors are kept for the 100 000 identities used
  most recently. A store accepts identities it has no floor for at 20 per
  second after a burst of 2000, so pushing a followed identity's floor out
  takes most of an hour of sustained effort, and any use of the identity
  meanwhile keeps it. Floors and the highest `revokes-below` seen are
  persisted (`state.redb`, table `cert_floors`, written once a minute and
  seeded at startup), so a restart doesn't reopen rollback to a replaced
  or revoked certificate; a floor only rises. The node's own identities
  aren't written there (their rows carry their certificates, and a
  throwaway's SID never reaches the disk).
* **Size** with the default roots and one ML-DSA-65 key: about 40 KB, almost
  all of it the SLH-DSA signature. A node fetches it once per identity it
  learns and caches it.

Roots sign nothing else. The owner signs a new certificate when the identity
is created, when a release changes the everyday algorithms, and when an
everyday key must be replaced.

## Signatures and trust policy

```
sig = count(u8) || (algo(u32) || len(u32) || bytes)*         strictly increasing algo
```

A signature is checked against a key set `K` (one key per algorithm) under
the trusted set `T` for the signer's role:

1. `R` = the keys in `K` whose algorithm is in `T`. `R` must not be empty.
2. Every key in `R` has an entry, and it verifies.
3. An entry for an algorithm in `K` but not in `T` is ignored. An entry for an
   algorithm not in `K` refuses the signature.

| Signer | `K` | `T` |
|---|---|---|
| Certificate | its roots | trusted roots |
| Rooted identity | its certificate's `sign-key`s | trusted identity signing |
| Machine | the keys its bundle reveals | trusted machine |
| Direct identity | the keys its bundle reveals | trusted direct |

* **No downgrade.** A key whose algorithm is still trusted can never be left
  out, so an attacker who breaks one family still needs all the others.
* **Taking a blow.** When a family is broken, a release removes it from `T`.
  Certificates and signatures then stand on the remaining families, and
  addresses don't change. An identity whose committed roots are all
  distrusted is dead.
* **Ignored entries keep transitions smooth.** A signer can include an entry
  for an algorithm older verifiers still require, and newer ones skip it.
  Because entries can be ignored, never identify a message by hashing its
  signature.

**Trust policy, wire v13** (`src/identity/policy.rs`; not frozen):

| Role | Trusted | Used when creating |
|---|---|---|
| Roots | ML-DSA-87, SLH-DSA-SHAKE-256s, SLH-DSA-SHA2-256s | SLH-DSA-SHAKE-256s + ML-DSA-87 |
| Identity signing | ML-DSA-65, ML-DSA-87, Falcon-512, SLH-DSA-SHAKE-128f | ML-DSA-65 (each identity picks) |
| Machine | ML-DSA-44, ML-DSA-87, SLH-DSA-SHAKE-128f | the first not refused, revealed |
| Direct | P-521, ML-DSA-44, SLH-DSA-SHAKE-128f | P-521 (throwaways), the first post-quantum one not refused (disposable) |

* **SLH-DSA is trusted for everyday and direct signing though nothing uses
  it by default.** After a lattice break, identities recertify onto it, and
  nodes already deployed must accept that without a release. A node
  recertifies its stored identities itself at startup when `[crypto]
  refuse` leaves none of their everyday keys trusted, onto
  `identity.default_signing`, or, if that's unset and the default is
  refused, the first everyday algorithm still trusted. Its
  signatures are about 17 KB.
* **Operators refuse signature algorithms in config.** `[crypto] refuse`
  takes signature algorithm names (`"ml-dsa-44"`, `"falcon-512"`, …)
  besides hashes, ciphers and KEMs. They are removed from every list above
  at startup; refusing every root, everyday or machine algorithm is an
  error.
| TNS blinding | P-521 | P-521 |
| KEM | ML-KEM-1024 + P-521 | the same |

* **Kinds per use:** PeerIds must be machines; persistent identities must be
  rooted; throwaways and disposable record keys are direct.

## Key derivation

Every machine and identity has a 32-byte seed. Keys come from it:

```
machine key, algorithm a     = H("tarnet machine v3", seed || a(u32), len(a))
root key, algorithm a        = H("tarnet root v3", seed || a(u32), len(a))
signing key, a, generation g = H("tarnet sign v3", seed || a(u32) || g(u32), len(a))
blind key, a, generation g   = H("tarnet blind v3", seed || a(u32) || g(u32), len(a))
static KEM, generation g     = H("tarnet kem v3", seed || g(u32), 64 + 66)
                               ML-KEM-1024 (d, z) = first 64; P-521 scalar = the rest
static HQC KEM, generation g = H("tarnet kem hqc v3", seed || g(u32), 32 + 66)
                               HQC-256 key seed = first 32; P-521 scalar = the rest
```

| Algorithm | `len(a)` | Used as |
|---|---|---|
| ML-DSA-* | 32 | ξ for FIPS 204 KeyGen_internal |
| SLH-DSA-*-256s | 96 | SK.seed ‖ SK.prf ‖ PK.seed for FIPS 205 slh_keygen_internal |
| SLH-DSA-*-128f | 48 | the same, 16 bytes each |
| P-521 | 66 | top 7 bits cleared, then taken as the scalar; outside `[1, n)` is refused (probability about 2^-260) |
| Falcon-512 | — | random key generation (no standard seeded derivation); the key is stored |

* **Frozen:** machine and root derivation, because addresses commit to those
  keys. A library update that changed a derived key would change an address,
  so loading checks the address and refuses on a mismatch.
* **Not frozen:** signing, blind and KEM keys. The certificate or a signed
  record names them, so generations can be bumped freely.
* **SLH-DSA implementations** must match FIPS 205 exactly. RustCrypto
  `slh-dsa` 0.2.0 was cross-checked against OpenSSL 4.1 for SHA2-128s,
  SHA2-256s and SHAKE-256s.

## Handshakes

All sizes are for hybrid identities. "Bundle" means a revealed bundle
(about 1.0 KB); "sig" means a policy-1 signature (about 0.73 KB).

### Link

v1 used about 12 KB: an ephemeral X25519 DH, encapsulations to the
responder's static and ephemeral KEM keys, and signatures. Whether a link
got PQ depended on the responder's advertised scheme, and session keys came
from the shared secret alone.

v2 has SIGMA-I shape with a single ephemeral KEM. Message types (the full
registry is in [routing](routing.md), "Message type registry"): `0x0001`
`HandshakeHello`, `0x0002` `HandshakeAuth` (the same type in both
directions, one layout each: the responder's is the first Auth, the
initiator's the second), `0x0003` `HandshakeConfirm`, `0x0004` `Rekey`,
`0x0005` `Keepalive`, `0x0006` `HandshakeRetry`. Wire v13 (link handshake
v3) adds the hash, cipher and KEM negotiation of [agility](agility.md) and
signs raw bytes:

```
1. I → R   Hello:    min(u8) || max(u8) || offer || auth_offer || nonce_i(32)
                     || kem(u8) || retried_from(u8) || len(u32)
                     || eph_pk_i || ext_h
   R → I   Retry:    kem(u8) || ext   only if R refuses the share's KEM; I then sends
                                  a new Hello under that KEM. retried_from names
                                  the KEM it replaces, or is zero on the first Hello.
2. R → I   Auth:     version || min || max || hash(u16) || cipher(u16) || auth(u32)
                     || nonce_r(32) || len(u32) || ct
                     || len(u32) || seal(hs_r, th1; bundle_r, sig_r, ext_r)
3. I → R   Auth:     len(u32) || seal(hs_i, th2; bundle_i, sig_i, ext_i)
4. R → I   Confirm:  mac(hash("tarnet link v4 confirm key", session),
                         "tarnet link v4 confirm responder", th3) (32 bytes)

ext_h, ext_r, ext_i = extension blocks (routing.md, "Encoding rules"); ext_h
          travels in the clear for what must be known before keys exist,
          ext_r and ext_i are sealed
offer   = hash and cipher ids the initiator accepts (agility, "Live exchanges")
auth_offer = count(u8) || count × algorithm(u32), machine signature algorithms
auth = responder's chosen shared signature algorithm, used by both sides
hash, cipher = the responder's choice; every line below uses them
m1      = msg 1 payload;  m2 = msg 2 payload up to the sealed part
ss      = combined KEM to eph_pk_i, combined under hash
th1     = hash("tarnet link v3 th1", len||m1 || len||m2)
hs_r    = hash("tarnet link v3 handshake responder", ss || th1)
hs_i    = hash("tarnet link v3 handshake initiator", ss || th1)
seal    = cipher's aead, zero nonce (each key used once), AAD = the th
          over len(u32)||bundle||len(u32)||sig||ext
sig_r   over "tarnet link responder v3" || len||m1 || len||m2 || len||bundle_r
          || len||ext_r
th2     = hash("tarnet link v3 th2", th1 || len||bundle_r || len||sig_r)
sig_i   over "tarnet link initiator v3" || len||m1 || len||m2
          || len||bundle_r || len||ext_r || len||sig_r || len||bundle_i || len||ext_i
th3     = hash("tarnet link v3 th3", th2 || len||bundle_i || len||sig_i)
session = hash("tarnet link v3 session", ss || th3)
keys    = hash("tarnet link i2r_enc" / "tarnet link r2i_enc", session)
len     = u32
```

* **The signatures cover the messages themselves**, offer and choice
  included, not a digest made with the hash being negotiated. Each side
  checks them against the bytes it sent. v2 signed `th ‖ BLAKE3(bundle)`, so
  a real-time BLAKE3 second preimage could have let an attacker substitute
  handshake fields, including the version range, under a valid signature.
* The responder refuses a choice that would leave it outside its own policy
  and closes the link if the offer shares no hash or no cipher with it.

* **Loss and retransmits:** the lockstep retransmit rules are unchanged (the
  initiator resends on timeout, either side answers a stale message by
  resending). A responder that is already linked answers a repeated message
  3 with its Confirm.

* **Forward secrecy:** comes from the ephemeral KEM alone. The static KEM
  added nothing that the signatures don't already provide.
* **Identities stay hidden:**
  * Both identities travel encrypted, so passive observers learn neither.
  * The initiator reveals its identity only after authenticating the
    responder.
  * The responder's identity is visible to an active attacker, which is
    unavoidable for the side that speaks first.
* **Pinning:** when it knows the PeerId it expects (bootstrap, mainline,
  mDNS, dialling a known peer), the initiator aborts if `bundle_r` doesn't
  hash to it. Today those paths connect with `expected_peer = None`.
* **Size:** about 1.3 + 2.9 + 1.8 ≈ 6 KB, half of v1's. That matters on
  slow radio links.
* **Both sides refuse a peer whose bundle isn't hybrid**: nodes must be.
* The version range is in `m1` and `m2`, which both signatures cover, so the
  version can't be downgraded either.

### Link rekey

v1 computed `new = derive_key("tarnet rekey", kem_ss)`. The previous
secret wasn't mixed in, the algorithm was the weaker of the two identities'
schemes, and the signature covered only `algo || pk || ct`.

```
Rekey = epoch(u64) || kem_algo(u8) || len||kem_pubkey || len||kem_ct || ext || len||sig
        request: the key, empty ct; reply: empty key, the ct
sig over "tarnet link rekey v3" || nonce_i(32) || nonce_r(32) || epoch(u64)
         || kem_algo(u8) || len32||pk || len32||ct || ext          wire v13
binding = hash("tarnet link v3 rekey binding",
               th3 || epoch || len32||pk || len32||ct)
new     = hash("tarnet link v3 rekey", chain || kem_ss || binding)
chain   = the session secret, then each rekey's `new`
hash    = the link's
```

* The handshake nonces name the link in the signature; v2 used `th3`, a
  digest under the link's hash. The KEM combines under the link's hash.

* `epoch` is the key epoch the exchange installs. The responder refuses a
  request for anything but its current epoch + 1.

* Rekeys are always hybrid. `negotiate_rekey` is deleted.
* **Mixing in the previous secret means** an attacker who compromises only
  the rekey's ephemeral key learns nothing.
* **The signatures mean** an attacker who holds only the session keys can't
  take over the rekey and cut the real peer out.

### Circuits

The structure is unchanged ([routing](routing.md), "Onion circuits").

* CREATE's `kem_algo` must be a KEM id the hop's policy accepts (`0x04` or
  `0x05`, see [agility](agility.md), "KEMs"); anything else gets DESTROY.
  In v1 the client used its own identity's KEM for every hop, so a classic
  client built classical circuits.
* CREATED carries the hop's bundle instead of its signing key, and a
  policy-1 signature over the same transcript. The client refuses a CREATED
  from a non-hybrid node.
* Hop keys: `HopKey::derive(pair, kem_secret, transcript)`, with
  `transcript = H("tarnet circuit create transcript v2", raw)`; the
  derivation is in [routing](routing.md), "Cell crypto", "Layer keys".
* **Wire v13:** CREATE names the hop's hash and cipher, chosen from the
  hop's hello record; CREATED signs the raw transcript bytes, and every key,
  tag, keystream and trailer of that layer uses the pair. See
  [routing](routing.md), "Waypoint authentication", and
  [agility](agility.md).
* **Multi-cell relay messages survive loss.** Client authentication made
  STREAM_BEGIN about four cells, and in v1 losing any one piece dropped the
  whole message.
  * Every piece now carries a 4-byte `msg_id` that hashes the message
    (`H("tarnet relay message id v2", command || stream_id || data)`; v12
    used BLAKE3), so retransmissions share it.
  * The receiver keeps pieces by index until the message completes, then
    checks the id against the assembled bytes.
  * Pieces: first is `total_len(u32) || msg_id(4) || bytes`, continuation is
    `index(u16) || msg_id(4) || bytes`.
  * Bounds: 4 partial messages per circuit direction. The last 8
    completed ids are remembered: a whole retransmission of one is delivered
    again (its sender retries because the answer was lost, and every
    multi-cell handler answers a repeat idempotently), but stray late pieces
    of one are evicted first when room is needed.
  * At 50% loss, a four-cell message needs about two retransmissions instead
    of sixteen tries. v3 adds receiver-driven repair (`Repair`, relay cell
    0x1B): see [routing](routing.md), "Repair of multi-cell messages".

### Tunnels

* The KEM is always one the policy accepts, ML-KEM-1024 + P-521 by default.
* Keys come from `KDF(ss, H(offer || response))`. Today they come from `ss`
  alone, and the transcript is bound only through the signatures.
* Tunnels rekey like links (see "Key lifetime"). Today they never rekey.
* **Wire v13:**
  * Message types: `TunnelKeyExchange` `0x0300`, `TunnelKeyResponse`
    `0x0301`.
  * `TunnelKeyExchange` =
    `kem_algo(u8) || offer || pk_len(u32) || ephemeral_pk || initiator(32) ||
    nonce(32) || ext || signer_algo(u8) || len(u32) || signer_pk || len(u32)
    || sig`. `offer` is the encoding of [agility](agility.md). The signed
    bytes are `"tarnet tunnel kex v2" || destination(32) || body_len(u32) ||
    body`, `body` being everything before `signer_algo`.
  * `TunnelKeyResponse` =
    `kem_algo(u8) || hash(u16) || cipher(u16) || ct_len(u32) || kem_ct ||
    responder(32) || nonce(32) || initiator_nonce(32) || ext || signer_algo(u8)
    || len(u32) || signer_pk || len(u32) || sig`. Signed: `"tarnet tunnel
    kex-resp v2" || len32 || exchange_signed || len32 || body`, where
    `exchange_signed` is the exchange's signed bytes as the responder
    received them and `body` everything before `signer_algo`. The initiator
    checks it against what it sent, so a swapped key or narrowed offer
    fails, and refuses a choice outside its own offer.
  * `transcript = hash("tarnet tunnel v3 transcript", response_signed)`
    uses the chosen hash
    (`response_signed` being the bytes just above, signature excluded);

    ```
    session = hash("tarnet tunnel v3 session", ss || transcript)    the chosen hash
    i2r     = hash("tarnet tunnel i2r_enc", session)
    r2i     = hash("tarnet tunnel r2i_enc", session)
    ```

    `i2r` is the initiator's sending base key and the responder's receiving
    one, `r2i` the other way; each is the `chain_0` of the epoch ratchet
    (see "Key lifetime"). The KEM combiner, session keys and frames use the
    chosen pair.
  * **Frame** = `seq(u64) || aead`, `aead = cipher.aead(key_e, nonce = 0⁴ ||
    seq, AAD = "tarnet tunnel data v4" || seq(u64), plaintext)`, `key_e` the
    ratchet's message key for epoch `seq >> 16`. No random nonce. A receiver
    refuses a `seq` already seen or more than 1024 behind the highest seen.
  * **Payload kinds.** A frame's plaintext is `kind(u8) || body`:

    | Kind | Name | Body |
    |---|---|---|
    | 0 | reserved | carried tunnel channels before v13; never reassigned |
    | 1 | app | raw application data |
    | 2 | confirm | empty: the initiator's first frame after a key exchange, proving it holds the new keys |
    | 3 | signal | WebRTC signaling, see [routing](routing.md), "WebRTC signaling" |

    A kind a node doesn't know is dropped, so app data can't be read as
    signaling, nor a later kind as app data. The frame
    travels as the `data` of an `EncryptedData` message ([routing](routing.md),
    "Wire format").

### Key lifetime

Status: **implemented** for links, tunnels and circuits.

In v1:

* Links rekeyed only after 65536 frames, and were never closed for
  idleness, so a quiet link could keep one key for weeks.
* Tunnels never rekeyed.
* Circuits and end-to-end connections never rekeyed and had no maximum
  age.

v2 has two rules:

1. **No traffic key outlives its epoch: a symmetric ratchet.**

   ```
   epoch       = counter >> 16
   chain_{e + 1} = hash("tarnet epoch v4 chain", chain_e)   the context's hash
   key_e         = hash("tarnet epoch v4 message", chain_e)  the epoch's AEAD key
   ```

   chain_0 is the context's base key. A message key is never a KDF input,
   so recovering one (a cipher break) yields no later epoch.

   * The epoch comes from the counter each message already carries, so loss
     and reordering work unchanged.
   * The receiver keeps the previous epoch's key only while its reorder
     window still covers that epoch, then deletes it.
   * A receiver advances at most 4 epochs for one message. Counters are
     authenticated only after decryption, so a forged huge counter costs no
     hashing.
   * Applies to links, tunnels and every circuit layer where a cell is
     sealed or opened (cell crypto version 0): the end layer's AEAD key is
     `hash("tarnet onion v4 end aead", key_e)` (wire v13; v12 derived a
     keystream key and a MAC key). Only the two ends of a direction see its plain counter.
     The initiator counts per hop, so heavy traffic to one hop never pushes
     a rarely addressed one past the 4-epoch jump.
   * A layer's pass-through keystream and its trailer permutation don't
     ratchet. A relay passing a cell on sees only a transformed trailer, and
     can't count cells itself because cells may be lost. Those keys only
     protect against linking; content is under the end layer.

2. **No session goes more than an hour without a fresh KEM.**
   * **Links:** rekey (always hybrid, previous secret mixed in, signed) after
     65536 frames **or** one hour, whichever comes first. The link
     initiator drives it.
   * **Tunnels:** the side that ran the key exchange runs a fresh one after
     65536 messages or an hour (a 60 s sweep). The new tunnel keeps the old
     one's receive keys, so messages already in flight still decrypt.
     A responder that already has a tunnel with the initiator stages the
     new keys (at most 4 at once) and keeps using the old tunnel until a
     frame decrypts under the new keys, which proves the initiator holds
     them; then it switches. So a replayed exchange (after a restart, say)
     can't swap out keys in use. The initiator sends an empty frame of
     kind 2 (see "Tunnels", payload kinds) right after the exchange so the
     switch doesn't wait for data.
   * **Circuits:** the initiator rekeys the innermost layer (the
     destination's hop layer, or the end-to-end layer of a rendezvous) once
     an hour with one KEM exchange inside the current layer, about 1.2 KB
     each way, instead of a KEM per hop:

     ```
     LAYER_REKEY   (relay cell 0x16)  generation(u32) || kem(u8) || len(u32) || ephemeral KEM key || ext
     LAYER_REKEYED (relay cell 0x17)  generation(u32) || kem(u8) || len(u32) || KEM ciphertext || ext
     transcript_g = H("tarnet layer rekey transcript v4",
                      chain_{g-1} || g || kem(u8) || len || pk || len || ct ||
                      len || LAYER_REKEY's ext || len || LAYER_REKEYED's ext)
     keys_g       = HopKey(kem_secret, transcript_g)
     chain_g      = hash("tarnet layer rekey chain v4", kem_secret || transcript_g)
     ```

     `chain_0 = hash("tarnet layer rekey seed v4", kem_secret ||
     transcript)` from the layer's CREATE or rendezvous exchange, and every
     later chain value is likewise secret, so stealing one generation's keys
     doesn't let an attacker run the next rekey. Both
     extension blocks are in the transcript, so anything negotiated in them
     is bound into the new keys. The initiator rekeys under the KEM the
     layer's peer took at setup (the CREATE's, or the rendezvous client
     KEM), not its own current preference, which the peer may refuse. The old
     layer authenticates both messages. The initiator retries one
     generation with the same KEM key until it gets an answer (across
     sweeps if need be), and the responder answers a repeat with the same
     ciphertext, so the two chains never diverge. The initiator switches as
     soon as it has the answer and sends a cell under the new keys. The
     responder switches its sending side only when the first cell under the
     new keys arrives, so neither end seals under keys the other can't open
     yet. Both keep the old receive keys for 120 s after the switch, for
     cells already in flight.
   * The hour is measured on each node's own monotonic clock, and nothing is
     compared between nodes.

Not done:

* **A per-message (Double Ratchet style) asymmetric ratchet.** It is built
  for asynchronous messaging, and a PQ step per message is impossible on
  radio links.
* **A maximum circuit age.** It would cut live connections.

The messenger's group key schedule (MLS-style or sender keys, with PQ steps
spread over messages as in Signal's SPQR) belongs to the messenger design,
not the transport.

### Hidden services

* **Advertise before use.** An old service silently drops an INTRODUCE it
  can't read, after the intro point has acked it, so the client sees only a
  timeout. A new hidden-service feature or port mode must be advertised in
  the service's published introduction records before clients use it; see
  [routing](routing.md), "Hidden services".
* **INTRODUCE:** the cell's `ext` is consumed by the intro point; the
  intro point forwards `ext || hash || cipher || sealed` to the service,
  with its own (empty) block for things it tells the service. INTRODUCE is
  sealed to the identity's current static KEM key (generation `n`) under
  the KEM it names: `sealed = kem(u8) || ct_len(u32) || kem_ct || aead`.
* **Static keys per KEM (wire v13):** the ML-KEM-1024 + P-521 key derives
  from the seed under `"tarnet kem v3"`; the HQC-256 + P-521 key under
  `"tarnet kem hqc v3"`, from the same seed and generation. A service can
  publish intro records under either or both; it publishes one per KEM its
  policy accepts (both by default, about 7.3 KB more per intro point for
  HQC). Clients skip intro records whose KEM or suite they refuse, then
  pick among those under the KEM they rank highest, so HQC is used only
  when it's all a client can take.
* **Wire v13:** the intro record lists the hashes and ciphers the service
  accepts. The client picks a pair and sends it in clear in INTRODUCE,
  before `sealed`; the AAD becomes `"tarnet introduce v3" || service_id ||
  hash || cipher || kem || kem_ct`, so an intro point that rewrites the
  pick or the KEM breaks the seal. The rendezvous transcript, secret and end-to-end keys use
  the pair ([agility](agility.md), "Live exchanges").
* **Rendezvous:** the client's ephemeral key is always a hybrid KEM key
  (`0x04` or `0x05`). In v1 a classic client got no PQ forward secrecy.
* IntroRegister, Peer records and intro records carry bundles and policy-1
  signatures.

#### INTRODUCE and rendezvous key derivations (wire v13)

Let `(hash, cipher)` be the pair the client picked from the service's intro
record, `K_s` the service's static KEM key of the intro record's KEM id
`kem`, and `suite = hash(u16) || cipher(u16)` (4 bytes).

```
client: (static_secret, kem_ct) = Encaps_kem(K_s, hash)           the combiner above
        enc_key = hash("tarnet introduce v3 enc", static_secret, 32)
        intro   = rendezvous(32) || cookie(32) || mode(u8) || port_len(u16) || port
                  || hint_count(u8) || hint_count × peer(32)
                  || client_kem(u8) || pk_len(u32) || client_eph_pk || ext
        aad     = "tarnet introduce v3" || service_id(32) || suite(4) || kem(u8) || kem_ct
        sealed  = kem(u8) || ct_len(u32) || kem_ct
                  || cipher.aead(enc_key, nonce = 0¹², aad, intro)
```

The key is used once, so the nonce is zero. `mode` is 0 reliable ordered, 1
reliable unordered, 2 unreliable unordered. The cell that carries `sealed`
is `service_id(32) || ext || suite(4) || sealed`; the intro point forwards
`ext(empty, 1 byte) || suite(4) || sealed` to the service on the service's
registered circuit.

The service opens `sealed` with the key `kem` names (refusing a KEM or pair
its policy refuses), then answers the client's ephemeral key and builds the
end-to-end layer:

```
(eph_secret, join_ct) = Encaps_client_kem(client_eph_pk, hash)    service side
raw        = suite(4) || len32||sealed || len32||join_ct || len32||join_ext
             join_ext = the JOIN's ext block, as encoded (one 0 byte if empty)
transcript = hash("tarnet rendezvous transcript v2", raw)          selected hash
secret     = hash("tarnet rendezvous secret v2",
                  static_secret || eph_secret || transcript)       the chosen hash
confirm_key = hash("tarnet rendezvous confirm key v2", secret)
confirm    = mac(confirm_key, "tarnet rendezvous confirm v2", transcript, 16)
layer keys = HopKey::derive(pair, secret, transcript)              routing.md, "Layer keys"
join       = ct_len(u32) || join_ct || join_ext || confirm(16)
```

* `static_secret` authenticates the service (only its static key opens
  `sealed`); `eph_secret` gives forward secrecy; `transcript` binds
  `sealed`, the answer and the pair.
* The service sends `RendezvousJoin` (cookie and `join`) toward the
  rendezvous point; the point hands `join` to the client unchanged in
  `RendezvousJoined`. The client decapsulates `join_ct` with its ephemeral
  key, recomputes everything above, and refuses the circuit if `confirm`
  differs. `join_ext` is the service's word to the client, covered by
  `confirm`.
* The derived `HopKey` is in the client's orientation (`forward` = client to
  service); the service uses its `responder()` view. It is added as the
  innermost layer on both circuits, inside every hop's layer. Its first rekey
  chain value is `hash("tarnet layer rekey seed v4", secret || transcript)`
  ("Key lifetime"), which the layer derivation produces. Later rekeys use the
  client's KEM from `client_kem`.
* `transcript` is also the binding of the client's proof ("Client
  authentication").
* **IntroRegister** is signed over `"tarnet intro register v2" ||
  intro_point_peer(32) || transcript(32) || ext`, `transcript` being the
  `H("tarnet circuit create transcript v2", …)` digest of the service's
  CREATE with the intro point (the circuit's last hop).

### Client authentication

The first message to reach the host carries the client's proof:

* direct circuits: `StreamBegin`;
* hidden services: `RendezvousReady`.

```
StreamBegin (relay cell 0x03)
  service_id(32) || mode(u8) || port_len(u16) || port || auth_len(u32) || client_auth || ext
RendezvousReady (relay cell 0x12)
  client_auth                                     (empty in v1)

client_auth = len(u32) || bundle || ext || len(u32) || signature
signed: "tarnet client auth v4" || binding(32) || target_sid(32) || mode(u8)
        || hash_port_name(port)(32) || ext
```

Both messages span several cells, which the loss-tolerant multi-cell
assembly makes affordable (see "Circuits").

* **`binding`:** the destination waypoint's CREATED transcript on direct
  circuits, or the hash the rendezvous end-to-end key is derived from. A
  proof can't be replayed onto another circuit or presented to another host.
* **Wire v13** signs `"tarnet client auth v4" || binding(32) || target_sid
  || mode || H("tarnet port v1", port) || ext`; `ext` is the proof's own
  block, for signed fields authorization may need later. `binding` is the CREATED
  transcript digest or the rendezvous transcript digest, taken with the
  accepted hash for that exchange ([agility](agility.md), "Live exchanges").
  Both ends compute it locally.
* **Mandatory:** a missing or invalid proof gets `StreamRefused`. There is
  no unauthenticated mode, because an opt-in would split every application
  into two code paths.
* **The host gets** `Connection.remote_service_id`, the verified client SID.
  In v1 it held the host's own SID.
* **Which SID:** the node's default identity, unless the caller names one
  (`connect_as`, or a throwaway).
* **Retransmits:** a repeat `StreamBegin` on a circuit that already has a
  stream gets `StreamConnected` again and is not verified twice.
* **Hidden services** hand a connection to the listener only after
  `RendezvousReady` verifies, then answer `StreamConnected` (`StreamRefused`
  on a bad proof). In v1 they handed it over first.
* **Size:** about 1.75 KB hybrid (4 cells) or 100 B ECC, once per connection.
* **Privacy:** the proof is inside the end-to-end layer, so relays and
  rendezvous points never see it.
* **Not deniable, on purpose.** The host holds a signature showing that
  the SID connected. Throwaways are the deniability mechanism. A deniable
  KEM-based option can be added later under a new algorithm id.

## Throwaway identities

A throwaway is a full identity that lives only in daemon memory and belongs
to one IPC client. Like Tor's ephemeral `ADD_ONION` services, it can serve on
a fresh SID until its owner goes away. The CLI front end (`tarnet expose
--ephemeral`) isn't written yet; the API below is.

```rust
let sid = api.create_ephemeral_identity(EphemeralOptions {
    privacy: PrivacyLevel::Hidden { intro_points: 3 },  // the default
    outbound_hops: 3,
    scheme: IdentityScheme::Rooted,                     // or Throwaway
}).await?;
api.connect_as(target, mode, port, Some(sid)).await?;
api.listen_hidden(sid, mode, port, 3, options).await?;
api.drop_ephemeral_identity(sid).await?;  // also when the owning client disconnects
```

| | Throwaway |
|---|---|
| Privacy | Hidden (default) or Public |
| `connect_as` | ✓. Hidden: `outbound_hops ≥ 3` enforced. Public: caller's hops, default 1 |
| Listen | ✓ |
| `peer` / `intro` TNS labels | ✓, managed by the system, never persisted |
| TNS labels set by applications | ✗. Names are for things that last; use a pseudonym |
| `dht_put_signed`, pools | ✓, memory only |
| Visible to and usable by | its owning IPC client only |
| Lifetime | until dropped, its owner disconnects, or the daemon restarts |

* **Rooted throwaways** (the default) have a single ML-DSA-87 root, so they
  are created in milliseconds; they don't need to outlive a lattice break.
* **ECC throwaways** (`IdentityScheme::Throwaway`, one P-521 key, no
  certificate) skip post-quantum key generation entirely.
  * Their session confidentiality is still PQ (see the key agreement
    rules), and so is INTRODUCE to them: every identity's static KEM is
    hybrid.
  * Only their *authentication* is classical: a quantum attacker could
    impersonate them while a connection is live. That matters little for an
    identity nobody trusts yet.
* **Public is allowed, never the default.** It covers "I just want a fresh
  identity". Its `peer` record (SID → PeerId) outlives the throwaway by up
  to the label TTL (10 min).
* **On drop:**
  * connections and listeners close at once;
  * timers stop (intro and label refresh, pool lease, republish);
  * intro points are torn down;
  * its DHT records stop counting as the node's own;
  * keys are zeroized;
  * later attempts to reach it are refused exactly as for a SID the node
    doesn't host.
* **Already published data runs out its TTL.** The DHT never deletes. No
  tombstone is published on drop, because it would mark the moment of death.
* **Key generation:** the daemon keeps a small in-memory pool of generated
  rooted throwaways (two), refilled in the background, so creation returns
  instantly.
* **Republishing:** the node republishes signed content for its persistent
  Public identities. It doesn't for throwaways or Hidden identities: the
  re-PUTs on link-up would link them to the host. Their owners republish.
* **Creation rules:** persistent identities must be rooted, and labels
  starting with `~` are reserved for throwaways (`~` followed by the first
  12 characters of the SID). Throwaways can't be updated or deleted, only
  dropped.
* **Not covered:** throwaways created or used together by one node can be
  linked by timing.

## Persistence invariants

Identity-bound state lives in six tables (`identities`, `tns_labels`,
`tns_records`, `tns_tombstones`, `pools`, `dht_records`), and owners
republish their own records. For throwaways and deleted identities alike:

1. **Nothing tied to an ephemeral identity reaches disk.**
   * **Identity-bound writes:** they go through `Node::db_for(&sid)`, which
     gives no database for a throwaway. That is the path in-memory nodes
     already take. The tombstone write uses it; app labels are refused
     outright.
   * **DHT records:** publishing them for an identity goes through
     `note_owned_records(owner, records)`. For a throwaway it marks them
     memory-only in the store, which never mirrors them to the state database, and
     remembers them for the drop. A TNS lane's signer is a digest, so the
     publish path names the owner instead of the store guessing.
   * **Publication sequences:** a throwaway's are kept in memory. The
     node-wide counter is persisted, so its writes alone would record that
     a throwaway was active. The tests caught exactly that.
   * Throwaways aren't exported or written to `identities`.
2. **Dropping a throwaway and deleting an identity share one teardown
   path** (`remove_identity`). It removes:
   * its hidden service, listeners and zone working set;
   * its cached resolutions;
   * its own DHT records and its sequence counter;
   * its row, labels and tombstones;
   * its keys, erased on drop.

   v1's `delete_identity` removed only the row and the hidden service.
3. **The startup sweep removes orphaned rows** (`StateDb::sweep_orphans`,
   run before the DHT store loads). It deletes:
   * label rows not filed under a live identity's SID (or `""`, the
     default);
   * tombstones of dead SIDs;
   * the node's own SignedContent, ZoneKey and Hello rows whose signer is
     neither the node key nor a live identity.

   The node's own TNS-lane and pool-claim rows have digest or disposable
   signers and expire within minutes; the store drops expired rows at load.
4. **Labels are filed under the identity's base32 SID**, never its name
   (`""` still files the default's). In v1 a new identity reusing a deleted
   one's name inherited and published its labels.
5. **Tests** (`src/node/identity_mgmt.rs`, `lifecycle_tests`):
   * `assert_no_trace` checks the store, listeners, zone working set,
     intros, the node's own DHT records, republish set and every table, for
     a deleted identity, a dropped throwaway, after a restart, and after the
     sweep.
   * A throwaway in use writes no row to any table.
   * A schema registry test fails when a table appears that the sweep and
     `assert_no_trace` don't know.

## Application API

No wire change.

* **Daemon socket.**
  * The socket's directory is 0700 and the socket 0600.
  * On accept, the peer's uid must equal the daemon's (`getpeereid`,
    `SO_PEERCRED`).
  * This separates applications run by one user from each other. It is not
    a boundary against a hostile process running as the same uid.
* **Events reach only the client that asked.**
  * Watches are reference-counted per client; a disconnect releases them.
  * Raw `Data`/`Tunnel` events need `subscribe_raw` (`METHOD_SUBSCRIBE_RAW`;
    the client library sends it from `subscribe_events`).
  * In v1 every client was sent every event, and one client's `dht_unwatch`
    cancelled the watch for all of them.
* **`connect_as` over IPC passes the source identity through**
  (`METHOD_CONNECT_AS`). In v1 it was dropped.
* **Throwaways belong to the client that created them.** Other clients
  don't see them in `list_identities`, and can't connect, listen, sign or
  put as them. They are dropped when their client disconnects.
* **IPC protocol version 0** (`IPC_VERSION = IPC_MIN_VERSION = 0`). Method
  ids `0x0030`–`0x003F` are the identity-bound set:

  | Id | Method | What it does |
  |---|---|---|
  | `0x0030` | `connect_as` | Connect as a named source identity; its SID is what the host sees |
  | `0x0031` | `identity_sign` | Sign as an identity under the application domain |
  | `0x0032` | `identity_verify` | Check an application signature (no secret involved) |
  | `0x0033` | `identity_kem_decap` | Decapsulate to an identity's static KEM key, context-bound |
  | `0x0034` | `identity_kem_pubkey` | An identity's static KEM public key |
  | `0x0035` | `dht_put_signed_as` | Signed DHT put as a chosen identity |
  | `0x0036` | `subscribe_raw` | Opt in to raw overlay events (`Data`, `Tunnel`) on this connection |
  | `0x0037` | `create_ephemeral` | Create a throwaway identity owned by this connection |
  | `0x0038` | `drop_ephemeral` | Drop a throwaway identity this connection owns |
  | `0x0039` | `connect_to_as` | Resolve a target like `connect_to` and connect as a source identity |
  | `0x003A` | `create_identity_with_keys` | Create a rooted identity with chosen root and signing algorithms |
  | `0x003B` | `identity_certificate` | The certificate an application signature names, current or replaced |
  | `0x003C` | `import_certificate` | Give the daemon a certificate (possibly a replaced one) to check stored signatures against |
  | `0x003D` | `set_identity_hold` | Set an identity's circuit hold time: `(label, Option<u32> seconds)` returns the hold now in force |
  | `0x003E` | `crypto_policy` | The hashes, ciphers and KEMs the daemon accepts, best first (its `[crypto]` policy) |
  | `0x003F` | `daemon_info` | The daemon's release and its wire and IPC version ranges (`DaemonInfo`) |

* **IPC status and payload rules.**
  * Response status is `0x00` OK, `0x01` not found, `0x02` error, `0x03`
    `STATUS_UNSUPPORTED`. The daemon answers `0x03`, with a message as the
    payload, for a method id it doesn't know, for a method its build lacks,
    and for a request whose payload it can't decode (a newer option or enum
    value, say). Clients map it to `ApiError::Unsupported`, so an
    application can fall back.
  * Payloads are MessagePack. Structs are named maps (field names as keys):
    a reader ignores keys it doesn't know, and a field added later is
    `#[serde(default)]`. Some request bodies are positional tuples. These
    can't grow, so a new argument means a new method id.
  * Connection events `EVENT_CONN_CLOSED` (`0x0005`), `EVENT_CONN_SUSPENDED`
    (`0x0006`) and `EVENT_CONN_RESUMED` (`0x0007`) carry a
    `ConnEvent { conn_id }` named map. `EVENT_CONN_DATA` (`0x0004`) carries
    a `ConnDataEvent`.
  * Wire v13 added `0x003B` and `0x003C`.
* **Signing as an identity.**
  * `identity_sign(sid, context, msg)` signs `"tarnet app sig v2" ||
    len(context)(u16) || context || msg` under policy 1.
  * The prefix keeps applications from obtaining signatures that verify as
    daemon messages. **A raw signing call is not allowed.**
  * Verification needs no secret: it's `identity_verify` over IPC, or
    `tarnet::node::verify_app_signature` in-process. It isn't in
    `tarnet-api`, which carries no signature crates. It accepts
    signatures under replaced certificates unless they were revoked (see
    "Replaced certificates").
  * `identity_kem_decap(sid, kem, hash, context, ct)` returns a secret
    already passed through a KDF bound to the KEM and the context:
    `hash("tarnet app kem v4", kem(u8) || len(context)(u16) || context || ss)`.
    `kem` picks which of the identity's static keys (one per KEM, all from
    the seed); `hash` is what both the combiner and that KDF use. A refused
    KEM or hash is an error. `identity_kem_pubkey(sid, kem)` returns that
    key's public half.
* **`dht_put_signed`** signs as the default identity, and
  `dht_put_signed_as` as a chosen one. In v1 it signed with the node's
  PeerId key, which tied every signed put to the host.

## Removed

* Curve25519 entirely: Ed25519 and X25519 keys, their derivations, and the
  `ed25519-dalek`, `x25519-dalek` and `curve25519-dalek` dependencies.
* v2's committed backup keys and the identity schemes built on them
  (`FalconEd25519`, Ed25519-only); every v2 SID and PeerId.
* ML-KEM-768 for sessions: every KEM is ML-KEM-1024 + P-521.
* Algorithm choice by negotiation: a verifier accepts what its trust policy
  lists (see "Signatures and trust policy").

## Compatibility and rollout

* **Wire version 13** keeps every v12 identity and replaces the fixed
  BLAKE3 and XChaCha20 with negotiated hashes and ciphers; see
  [agility](agility.md), "Rollout". The rest of this section is v12.
* **Wire version 12, a hard break.** Every SID and PeerId changes. Routing
  tables, directory records, TNS zones, peer records and petnames start
  over, and every node needs the new build, relays included. There is no
  import from v2 identities.
* **The daemon refuses to start on v2 identities,** whether in the identity
  file or `state.redb`, and explains why, so the data directory has to be
  moved aside.
* **DHT records** carry v3 signers. A rooted signer's certificate travels
  separately: in its `ZoneKey` descriptor, which is published before the
  identity's first signed record or label, and by `CertRequest`/`CertChunk`
  from the neighbour a record came from (see [DHT](dht.md)).
* **TNS:** label envelopes are blinded P-521 ECDSA. A quantum attacker could
  flood a label location but not forge its contents, which carry the
  identity's post-quantum signature.
* People who saved SIDs (TNS delegations, `tns set … zone …`) re-enter them.
* **Frozen test vector:** the machine key derived from an all-`07` seed has
  PeerId `4728b8cb883b05bab8ef2017400aef426148cb303177636d52d969055fa66427`
  (`machine_derivation_is_frozen`). A change to it is an identity reset.
* **Transport hardening** shipped with v3 (local policy, no wire change
  except `DhtGetCancel`):
  * unauthenticated inbound handshakes per source (an IPv4 address or IPv6
    /64): at most 8 at once, and 16 started in a burst then 2 per second,
    on top of the global cap. Loopback (local tools, tests, a reverse proxy
    on the same host) is one source with 64 at once, 256 then 32 per
    second;
  * WebSocket upgrades also have per-source limits before the Tarnet
    handshake, with the same address grouping and loopback allowance;
  * new rekey requests from a peer are answered at most 4 at once and 2 per
    second after that; retries of an answered request are free, and an
    ignored request is retried by its sender;
  * handshake, rekey, record and certificate public-key operations run on
    the blocking pool, at most one per core at a time, not on the async
    workers;
  * partly reassembled messages, including a charge for each fragment's
    bookkeeping, are capped per process: 32 MiB across all links and,
    separately, 64 MiB across all streams, so streams can't starve link
    messages. A fragment over its cap drops its message; a reliable stream
    that loses one this way closes;
  * certificate fetches are deduplicated by SID and certificate id, capped
    per neighbour (4, including endpoint circuits) and per circuit (1).
    Up to 64 background verifications, 8 per neighbour and 1 per circuit,
    may retain a message pending a certificate. Each transfer has a 60 s
    deadline that includes sending requests; a node never serves its
    hidden identities' certificates (they are in the DHT), and serves each
    neighbour or circuit at most 32 chunks in a burst then 8 per second;
  * a ZoneKey record's signature is checked under its certificate's
    signing key before the certificate's roots are.
* **Slow links** (local policy). Very slow links (around 2 KB/s) are no
  longer a target, and their end-to-end test was removed. What remains:
  * certificates are served in 4 KiB chunks; a fetcher waits 2 s for a
    chunk (at least twice its airtime on the link), doubling on each miss up
    to 10 s, 5 tries per chunk within 60 s;
  * a TNS lookup asks one label lane first and waits for replies still
    arriving (see [TNS](tns.md));
  * DHT searches cancel their walks when they end;
  * the background-preemption, sparse-flow, RTO, timestamp-echo,
    ACK-on-data and CREATED-replay changes from v2 stay.

## v1 → v2

| Site | v1 | v2 |
|---|---|---|
| KEM implementation | Kyber768 round 3, labelled ML-KEM | FIPS 203 ML-KEM-768 |
| KEM combiner | `H(ss_X ‖ ss_K)` | X-Wing structure |
| Link handshake | PQ only if the responder is hybrid; keys from `ss` alone; ~12 KB | Always hybrid, SIGMA-I, keys from the transcript, ~6 KB |
| Link rekey | Weaker scheme of the pair; no chaining; volume only | Always hybrid; previous secret mixed in; transcript bound; hourly |
| Circuits | Client's own identity KEM on every hop | Always hybrid; CREATED from hybrid nodes only |
| Multi-cell relay messages | Lost piece drops the message | Retransmissions fill gaps |
| Tunnels | Initiator's KEM; keys from `ss` alone; never rekeyed | Always hybrid; transcript KDF; ratchet; rekeyed |
| INTRODUCE | Empty AAD | AAD binds SID and ciphertext |
| Rendezvous ephemeral | Client's identity KEM | Always hybrid |
| Client identity on connections | None (host saw its own SID) | Mandatory hybrid-signed proof |
| Identity → id | Hash of the full signing key | Hash of committed key leaves |
| Static X25519 | Derived from the Ed25519 seed | Its own seed label |
| Silent classic fallback | Yes | Hard error |
| Bootstrap pinning (mainline addresses) | Not pinned | Pinned |
| Signed DHT puts | Node key | Default or chosen identity |
| TNS label rows | Filed under name or SID | Under SID |
| Daemon socket | Any process that can open it; every event to every client | 0600 socket, same uid only; events scoped per client |
| TNS envelope | Ed25519, by design | Unchanged |

## Alternatives considered

* **Client auth by static-static X25519 MAC (CADET-style).** Deniable and
  needs no round trip, but classical. Rejected: PQ now.
* **Client auth by KEM-based implicit authentication.** Deniable, but about
  4 KB per connection, a third message, and an extra round trip for
  protocols where the server speaks first.
* **Optional client auth.** Rejected: two code paths in every application.
* **ML-DSA-44 as the active PQ signature.** Settled standard, but 3.7×
  Falcon's signature size on every CREATED, record and proof. Kept as the
  committed backup instead.
* **FN-DSA now.** FIPS 206 is not final, and betting on the draft risks a
  second break. Commitments make the bet unnecessary.
* **Storing only the seed.** Falcon key generation isn't fixed by a
  standard, so a library change could alter a re-derived key and the SID.
  The Falcon key is stored instead.
* **GNUnet CADET, for comparison.** It always authenticates the initiating
  *peer*, deniably (triple-DH followed by an Axolotl ratchet). It is never
  anonymous and doesn't authenticate application identities.

## Open

* **Key lifetime on circuits:** the epoch ratchet on every layer's
  sealing and opening, and an hourly end-to-end rekey of long-lived
  connections.
* **`tarnet expose --ephemeral`** and other CLI front ends for throwaways.
* **`slh-dsa` is pinned to a release candidate.** It is only a backup, but
  its key derivation must stay exactly as it is, because SIDs commit to its
  public key. Re-check against FIPS 205 vectors before relying on it.
* **Moving Falcon to FN-DSA** once FIPS 206 is final: same keys if the key
  format holds, otherwise a policy switch to ML-DSA.
* **A deniable client-auth algorithm,** if the messenger needs one.
* **`successor` as a verified redirect** for a change of `H`: the plan is in
  [agility](agility.md), "Changing `H`"; the certificate field exists, the
  client behaviour doesn't.
