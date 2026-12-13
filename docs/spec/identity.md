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

The trust policy itself (which algorithms are currently trusted) is not
frozen: it is a table in code, changed by release.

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

```
pk = pk_P(67, compressed) || ek_M(1568)
(ct_M, ss_M) = ML-KEM-1024.Encaps(ek_M)
(ct_P, ss_P) = ephemeral ECDH P-521 with pk_P     ct_P = the ephemeral key, compressed
                                                  ss_P = the shared x-coordinate (66)
ct = ct_P(67) || ct_M(1568)
ss = hash("tarnet kem v4", ss_M || ss_P || ct_P || pk_P, 32)      wire v13
```

The X-Wing structure as in v2, with P-521 in place of X25519. ML-KEM's own
secret binds `ct_M`. Points are checked to be on the curve and not the
identity; a failure is a hard error.

* **The id names the keys, not the combiner.** `hash` is the hash of the
  context the KEM runs in: the link's, the hop's, the tunnel's, the one a
  hidden-service client chose, or the one an application names (see
  [agility](agility.md)). Bundles commit to the KEM key under this id, so
  the id itself must never change.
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

A release switches machines to a backup by trusting it and distrusting
ML-DSA-44. Machines then reveal the backup; PeerIds stay the same. A machine
bundle revealing ML-DSA-44 is about 1.4 KB.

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
* **Flags:** bit 0 = critical; the other bits must be zero. A verifier that
  doesn't know a field's type ignores it, unless it is critical, in which
  case it refuses the certificate. New key roles and attributes can therefore
  be added without a reset; only verifiers that predate a critical field
  refuse it.
* **Fields defined in version 1:**

  | Type | Name | Value | Rule |
  |---|---|---|---|
  | `0x0001` | `sign-key` | `algo(u32) \|\| pk` | At least one; at most one per algorithm |
  | `0x0002` | `blind-key` | `algo(u32) \|\| pk` | At most one; the TNS envelope key (P-521 today) |
  | `0x0003` | `retired` | empty, critical | Refuse signatures by the identity except on the ZoneKey descriptor carrying this certificate |
  | `0x0004` | `successor` | `sid(32)` | At most one. A hint that the identity continues as another SID |

* **Sequence:** a verifier keeps the highest sequence it has accepted for each
  SID (its floor). It refuses a certificate below the floor, and a different
  certificate with the same sequence. There is no expiry: nothing compares
  clocks between nodes. An everyday key that leaked and was replaced can
  still fool a verifier that has never seen the newer certificate; that is
  the accepted residual. Floors are kept for the 100 000 identities used
  most recently. A store accepts identities it has no floor for at 20 per
  second after a burst of 2000, so pushing a followed identity's floor out
  takes most of an hour of sustained effort, and any use of the identity
  meanwhile keeps it.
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

**Trust policy, wire v12** (`src/identity/policy.rs`; not frozen):

| Role | Trusted | Used when creating |
|---|---|---|
| Roots | ML-DSA-87, SLH-DSA-SHAKE-256s, SLH-DSA-SHA2-256s | SLH-DSA-SHAKE-256s + ML-DSA-87 |
| Identity signing | ML-DSA-65, ML-DSA-87, Falcon-512 | ML-DSA-65 (each identity picks) |
| Machine | ML-DSA-44, ML-DSA-87, SLH-DSA-SHAKE-128f | ML-DSA-44 revealed |
| Direct | P-521, ML-DSA-44 | P-521 (throwaways), ML-DSA-44 (disposable) |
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

v2 has SIGMA-I shape with a single ephemeral KEM. Message types: 1 is
`HandshakeHello`, 2 and 3 are `HandshakeAuth` (one layout per direction),
4 is `HandshakeConfirm`, 6 is `HandshakeRetry`. Wire v13 (link handshake
v3) adds the hash, cipher and KEM negotiation of [agility](agility.md) and
signs raw bytes:

```
1. I → R   Hello:    min(u8) || max(u8) || offer || nonce_i(32) || kem(u8) || len(u16)
                     || eph_pk_i || ext_h
   R → I   Retry:    kem(u8) || ext   only if R refuses the share's KEM; I then sends
                                  a new Hello under that KEM, ext_h entry 0x0001 =
                                  the KEM it replaces (agility.md, "KEM in the
                                  link handshake")
2. R → I   Auth:     version || min || max || hash(u16) || cipher(u16) || nonce_r(32)
                     || len(u16) || ct || len(u16) || seal(hs_r, th1; bundle_r, sig_r, ext_r)
3. I → R   Auth:     len(u16) || seal(hs_i, th2; bundle_i, sig_i, ext_i)
4. R → I   Confirm:  hash("tarnet link v3 confirm", session)

ext_h, ext_r, ext_i = extension blocks (routing.md, "Encoding rules"); ext_h
          travels in the clear for what must be known before keys exist,
          ext_r and ext_i are sealed

offer   = hash and cipher ids the initiator accepts (agility, "Live exchanges")
hash, cipher = the responder's choice; every line below uses them
m1      = msg 1 payload;  m2 = msg 2 payload up to the sealed part
ss      = combined KEM to eph_pk_i, combined under hash
th1     = hash("tarnet link v3 th1", len||m1 || len||m2)
hs_r    = hash("tarnet link v3 handshake responder", ss || th1)
hs_i    = hash("tarnet link v3 handshake initiator", ss || th1)
seal    = cipher's aead, zero nonce (each key used once), AAD = the th
          over len(u16)||bundle||len(u16)||sig||ext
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
Rekey = epoch(u64) || kem_algo(u8) || len||kem_pubkey || len||kem_ct || len||sig
        request: the key, empty ct; reply: empty key, the ct
sig over "tarnet link rekey v3" || nonce_i || nonce_r || epoch || kem_algo
         || len32||pk || len32||ct                                  wire v13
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

* CREATE's `kem_algo` must be the combined KEM (`0x03`); anything else gets
  DESTROY. In v1 the client used its own identity's KEM for every hop, so a
  classic client built classical circuits.
* CREATED carries the hop's bundle instead of its signing key, and a
  policy-1 signature over the same transcript. The client refuses a CREATED
  from a non-hybrid node.
* Hop keys are unchanged: `KDF(kem_secret, H(transcript))`.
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
  * Pieces: first is `total_len(u16) || msg_id(4) || bytes`, continuation is
    `index(u8) || msg_id(4) || bytes`.
  * Bounds: 4 partial messages per circuit direction. The last 8
    completed ids are remembered: a whole retransmission of one is delivered
    again (its sender retries because the answer was lost, and every
    multi-cell handler answers a repeat idempotently), but stray late pieces
    of one are evicted first when room is needed.
  * At 50% loss, a four-cell message needs about two retransmissions instead
    of sixteen tries. v3 adds receiver-driven repair (`Repair`, relay cell
    0x1B): see [routing](routing.md), "Repair of multi-cell messages".

### Tunnels

* The KEM is always the combined one.
* Keys come from `KDF(ss, H(offer || response))`. Today they come from `ss`
  alone, and the transcript is bound only through the signatures.
* Tunnels rekey like links (see "Key lifetime"). Today they never rekey.
* **Wire v13:**
  * `TunnelKeyExchange` = `kem_algo || offer || ephemeral_pk || initiator ||
    nonce || ext || signer`. Signed: `"tarnet tunnel kex v2" || destination
    || len32 || body` (everything before the signer fields).
  * `TunnelKeyResponse` = `kem_algo || hash || cipher || kem_ct || responder
    || nonce || initiator_nonce || ext || signer`. Signed: `"tarnet tunnel
    kex-resp v2" || len32 || exchange_signed || len32 || body`, where
    `exchange_signed` is the exchange's signed bytes as the responder
    received them. The initiator checks it against what it sent, so a
    swapped key or narrowed offer fails, and refuses a choice outside its
    own offer.
  * `transcript = H("tarnet tunnel v3 transcript", response_signed)`;
    `session = hash.kdf("tarnet tunnel v3 session", ss || transcript)`. The
    KEM combiner, session keys and frames use the chosen pair; frames are
    `seq(8) || aead(nonce = 0⁴ || seq)`, with no random nonce.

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
   key_{e + 1} = hash("tarnet epoch v3", key_e)       the context's hash (v12: BLAKE3, "v2")
   ```

   * The epoch comes from the counter each message already carries, so loss
     and reordering work unchanged.
   * The receiver keeps the previous epoch's key only while its reorder
     window still covers that epoch, then deletes it.
   * A receiver advances at most 4 epochs for one message. Counters are
     authenticated only after decryption, so a forged huge counter costs no
     hashing.
   * Applies to links, tunnels and every circuit layer where a cell is
     sealed or opened (cell crypto version 2): the end keystream and the tag
     key come from `derive_key("tarnet onion v2 end stream" / "... end
     mac", key_e)`. Only the two ends of a direction see its plain counter.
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
   * **Circuits:** the initiator rekeys the innermost layer (the
     destination's hop layer, or the end-to-end layer of a rendezvous) once
     an hour with one KEM exchange inside the current layer, about 1.2 KB
     each way, instead of a KEM per hop:

     ```
     LAYER_REKEY   (relay cell 0x16)  generation(u32) || kem(u8) || len(u16) || ephemeral KEM key || ext
     LAYER_REKEYED (relay cell 0x17)  generation(u32) || kem(u8) || len(u16) || KEM ciphertext || ext
     transcript_g = derive_key("tarnet layer rekey transcript v2",
                      transcript_{g-1} || g || len || pk || len || ct)
     keys_g       = HopKey(kem_secret, transcript_g)
     ```

     `transcript_0` is the layer's CREATE or rendezvous transcript. The old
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

* **INTRODUCE:** its AEAD AAD is `"tarnet introduce v2" || service_id ||
  kem_ct` (empty in v1). `ext` is consumed by the intro point and never
  reaches the service, so it can't be bound for the service. INTRODUCE is
  sealed to the identity's current static KEM key (generation `n`).
* **Wire v13:** the intro record lists the hashes and ciphers the service
  accepts. The client picks a pair and sends it in clear in INTRODUCE,
  before `sealed`; the AAD becomes `"tarnet introduce v3" || service_id ||
  hash || cipher || kem_ct`, so an intro point that rewrites the pick
  breaks the seal. The rendezvous transcript, secret and end-to-end keys use
  the pair ([agility](agility.md), "Live exchanges").
* **Rendezvous:** the client's ephemeral key is always the combined KEM. In
  v1 a classic client got no PQ forward secrecy.
* IntroRegister, Peer records and intro records carry bundles and policy-1
  signatures.

### Client authentication

The first message to reach the host carries the client's proof:

* direct circuits: `StreamBegin`;
* hidden services: `RendezvousReady`.

```
StreamBegin (relay cell 0x03)
  service_id(32) || mode(u8) || port_len(u16) || port || client_auth
RendezvousReady (relay cell 0x12)
  client_auth                                     (empty in v1)

client_auth = len(u16) || bundle || len(u16) || signature
signed: "tarnet client auth v2" || binding(32) || target_sid(32) || mode(u8)
        || hash_port_name(port)(32)
```

Both messages span several cells, which the loss-tolerant multi-cell
assembly makes affordable (see "Circuits").

* **`binding`:** the destination waypoint's CREATED transcript on direct
  circuits, or the hash the rendezvous end-to-end key is derived from. A
  proof can't be replayed onto another circuit or presented to another host.
* **Wire v13** signs `"tarnet client auth v3" || binding(32) || target_sid
  || mode || H("tarnet port v1", port)`. `binding` is the CREATED
  transcript digest or the rendezvous transcript digest, both taken with
  `H` from v13, so the proof doesn't rest on the negotiated hash
  ([agility](agility.md), "Live exchanges"). Nothing extra is sent: both
  ends hold it.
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
     memory-only in the store, which never mirrors them to SQLite, and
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
* **IPC protocol version 6**, which adds methods `0x0030`–`0x0038`.
* **Signing as an identity.**
  * `identity_sign(sid, context, msg)` signs `"tarnet app sig v2" ||
    len(context)(u16) || context || msg` under policy 1.
  * The prefix keeps applications from obtaining signatures that verify as
    daemon messages. **A raw signing call is not allowed.**
  * Verification needs no secret: it's `identity_verify` over IPC, or
    `tarnet::node::verify_app_signature` in-process. It isn't in
    `tarnet-api`, which carries no signature crates.
  * `identity_kem_decap(sid, ct, context)` returns a secret already passed
    through a KDF bound to the context. Wire v13 adds a `hash` argument,
    the hash both the combiner and that KDF use; a refused hash is an error.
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
  file or `state.db`, and explains why, so the data directory has to be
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
