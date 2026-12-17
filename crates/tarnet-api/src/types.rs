use std::fmt;

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::hex;

/// What kind of identity to create.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum IdentityScheme {
    /// A direct identity with one P-521 key: classical authentication, no
    /// roots, no certificate. Throwaways only.
    Throwaway = 0x32,
    /// A rooted identity: its SID commits to root keys (SLH-DSA-SHAKE-256s +
    /// ML-DSA-87), and a certificate names the keys it signs with.
    Rooted = 0x33,
}

impl IdentityScheme {
    pub const DEFAULT: Self = Self::Rooted;

    pub fn from_u8(v: u8) -> Result<Self, &'static str> {
        match v {
            0x32 => Ok(Self::Throwaway),
            0x33 => Ok(Self::Rooted),
            _ => Err("unknown identity scheme"),
        }
    }

    pub fn signing_algo(self) -> SigningAlgo {
        match self {
            Self::Throwaway => SigningAlgo::Direct,
            Self::Rooted => SigningAlgo::Rooted,
        }
    }
}

impl fmt::Display for IdentityScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Throwaway => write!(f, "throwaway"),
            Self::Rooted => write!(f, "rooted"),
        }
    }
}

/// The kind of a signer, carried on the wire next to its key bundle or
/// reference. It must match what the bytes say (see [`crate::bundle::Kind`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum SigningAlgo {
    /// A node's machine keys.
    Machine = 0x01,
    /// A direct identity (throwaway, disposable record key).
    Direct = 0x02,
    /// A rooted identity, signing with keys its certificate names.
    Rooted = 0x03,
}

impl SigningAlgo {
    pub fn from_u8(v: u8) -> Result<Self, &'static str> {
        match v {
            0x01 => Ok(Self::Machine),
            0x02 => Ok(Self::Direct),
            0x03 => Ok(Self::Rooted),
            _ => Err("unknown signer kind"),
        }
    }

    pub fn kind(self) -> crate::bundle::Kind {
        match self {
            Self::Machine => crate::bundle::Kind::Machine,
            Self::Direct => crate::bundle::Kind::Direct,
            Self::Rooted => crate::bundle::Kind::Rooted,
        }
    }

    pub fn from_kind(k: crate::bundle::Kind) -> Self {
        match k {
            crate::bundle::Kind::Machine => Self::Machine,
            crate::bundle::Kind::Direct => Self::Direct,
            crate::bundle::Kind::Rooted => Self::Rooted,
        }
    }
}

impl fmt::Display for SigningAlgo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Machine => write!(f, "machine"),
            Self::Direct => write!(f, "direct"),
            Self::Rooted => write!(f, "rooted"),
        }
    }
}

/// KEM algorithm (`docs/spec/agility.md`, "KEM registry"). Negotiated like
/// hashes and ciphers: offers list the ids a node accepts, and every message
/// carrying a KEM key or ciphertext names its id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum KemAlgo {
    /// ML-KEM-1024 (FIPS 203) + ECDH P-521, combined.
    MlKem1024P521 = 0x04,
    /// HQC-256 (draft FIPS 207, code-based) + ECDH P-521, combined. The
    /// fallback for a lattice break.
    Hqc256P521 = 0x05,
}

impl KemAlgo {
    /// Every KEM this build implements.
    pub const ALL: &'static [KemAlgo] = &[KemAlgo::MlKem1024P521, KemAlgo::Hqc256P521];

    pub fn from_u8(v: u8) -> Result<Self, &'static str> {
        match v {
            0x04 => Ok(Self::MlKem1024P521),
            0x05 => Ok(Self::Hqc256P521),
            _ => Err("unknown KEM algorithm"),
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }

    /// Config and display name.
    pub fn name(self) -> &'static str {
        match self {
            Self::MlKem1024P521 => "mlkem1024_p521",
            Self::Hqc256P521 => "hqc256_p521",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|k| k.name() == name)
    }
}

impl fmt::Display for KemAlgo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Bytes in a PeerId or ServiceId.
pub const ID_LEN: usize = 64;

/// Hash of a node's machine keys: its address on the network (64 bytes).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerId(pub [u8; ID_LEN]);

/// An identity's address (64 bytes): the hash of its root keys, or of its
/// keys for a direct identity.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ServiceId(pub [u8; ID_LEN]);

/// DHT id of a PeerId, `H("tarnet dht id v1", …)`, used for DHT distance (64 bytes).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct DhtId(pub [u8; 64]);

/// A handle to content-addressed DHT data: `enc_key(32) || chk(32)`, the
/// key that decrypts the content and the hash of the stored blob. Not a DHT
/// location (that is a [`DhtId`], derived from the handle); its first half
/// is a secret, so its `Debug` output shows only the blob hash.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ContentHandle(pub [u8; 64]);

impl ContentHandle {
    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

impl fmt::Debug for ContentHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ContentHandle(chk {})", hex(&self.0[32..40]))
    }
}

impl Serialize for ContentHandle {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        DhtId(self.0).serialize(s)
    }
}

impl<'de> Deserialize<'de> for ContentHandle {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        DhtId::deserialize(d).map(|id| ContentHandle(id.0))
    }
}

/// The id of a port (64 bytes): a commitment like a SID or PeerId, half
/// SHA3-512 and half BLAKE-512 (`docs/spec/agility.md`, "The two roles"), so
/// forging or colliding one takes breaking both families. Every port id comes
/// from one of the constructors, each under its own label.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PortId([u8; Self::LEN]);

impl PortId {
    pub const LEN: usize = ID_LEN;

    /// The id of a port name, as client authentication signs it.
    pub fn named(name: &str) -> Self {
        Self(crate::bundle::h64("tarnet port v2", &[name.as_bytes()]))
    }

    /// The port of a virtual host, from its canonical label ("@" for the
    /// apex) and the port the connector asked for. The label is hashed first:
    /// its digest has a fixed length, so `("ab", "c")` and `("a", "bc")`
    /// can't meet.
    pub fn vhost(canonical_label: &str, supplied_port: &str) -> Self {
        let label = crate::bundle::h64("tarnet vhost label v3", &[canonical_label.as_bytes()]);
        Self(crate::bundle::h64("tarnet vhost port v3", &[&label, supplied_port.as_bytes()]))
    }

    /// Where a node takes WebRTC signaling, from the secret in its hello.
    pub fn webrtc_signaling(secret: &[u8; 16]) -> Self {
        Self(crate::bundle::h64("tarnet webrtc signaling port v3", &[secret]))
    }

    /// A port id a peer sent, to be compared with our own.
    pub fn from_wire(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

/// 128 lowercase hex characters.
impl fmt::Display for PortId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl fmt::Debug for PortId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PortId({})", hex(&self.0[..8]))
    }
}

/// Privacy level for an identity. Strictly local configuration — never transmitted on the wire
/// or stored in DHT. Relay nodes cannot distinguish privacy levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrivacyLevel {
    /// Publish PeerId in TNS. Anyone who resolves the zone can find the node.
    /// Accepts both direct and circuited connections.
    Public,
    /// Rendezvous only. PeerId never exposed. Only IntroductionPoint records published.
    Hidden { intro_points: u8 },
}

impl Default for PrivacyLevel {
    fn default() -> Self {
        PrivacyLevel::Public
    }
}

impl PeerId {
    pub fn as_bytes(&self) -> &[u8; ID_LEN] {
        &self.0
    }
}

impl ServiceId {
    /// Wildcard: listen on all managed ServiceIds (like `::` / `0.0.0.0`).
    pub const ALL: ServiceId = ServiceId([0xFF; 64]);

    /// Loopback: only local processes, never over the network (like `::1`).
    pub const LOCAL: ServiceId = ServiceId([0x00; 64]);

    pub fn as_bytes(&self) -> &[u8; ID_LEN] {
        &self.0
    }

    /// The SID a signer (a bundle or a rooted reference) claims. Bytes that
    /// aren't a canonical signer get a hash under a separate domain, which
    /// matches no identity: signature checks reject them anyway.
    pub fn from_signing_pubkey(pubkey: &[u8]) -> Self {
        match crate::bundle::Signer::parse(pubkey) {
            Some(s) => s.service_id(),
            None => ServiceId(crate::bundle::h64("tarnet invalid signer v5", &[pubkey])),
        }
    }

    /// Whether this is the wildcard ServiceId.
    pub fn is_all(&self) -> bool {
        *self == Self::ALL
    }

    /// Whether this is the loopback ServiceId.
    pub fn is_local(&self) -> bool {
        *self == Self::LOCAL
    }

    /// Parse a string as a ServiceId: exactly 103 Crockford Base32
    /// characters (hyphens ignored), with the 3 padding bits of the last one
    /// zero. Exact, so every ServiceId has one text form and other lengths
    /// stay free for a later text form instead of being silently truncated
    /// into a wrong address.
    pub fn parse(s: &str) -> Result<Self, &'static str> {
        const BAD: &str = "doesn't look like a ServiceId";
        let chars: Vec<char> = s.chars().filter(|c| *c != '-').collect();
        if chars.len() != 103 {
            return Err(BAD);
        }
        let last = crockford_value(chars[102]).ok_or(BAD)?;
        if last & 0x07 != 0 {
            return Err(BAD);
        }
        let bytes = decode_base32(s).map_err(|_| BAD)?;
        let id: [u8; ID_LEN] = bytes.as_slice().try_into().map_err(|_| BAD)?;
        Ok(ServiceId(id))
    }
}

impl DhtId {
    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }

    /// XOR distance between two DHT IDs.
    pub fn xor_distance(&self, other: &DhtId) -> DhtId {
        let mut result = [0u8; 64];
        for i in 0..64 {
            result[i] = self.0[i] ^ other.0[i];
        }
        DhtId(result)
    }
}

impl Ord for DhtId {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.cmp(&other.0)
    }
}

impl PartialOrd for DhtId {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Debug for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PeerId({})", hex(&self.0[..8]))
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex(&self.0))
    }
}

impl fmt::Debug for ServiceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_all() {
            write!(f, "ServiceId(ALL)")
        } else if self.is_local() {
            write!(f, "ServiceId(LOCAL)")
        } else {
            let full = encode_base32(&self.0);
            write!(f, "ServiceId({}..)", &full[..8])
        }
    }
}

impl fmt::Display for ServiceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_all() {
            write!(f, "::ALL")
        } else if self.is_local() {
            write!(f, "::LOCAL")
        } else {
            // 32 bytes → 52 base32 chars
            write!(f, "{}", encode_base32(&self.0))
        }
    }
}

impl fmt::Debug for DhtId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DhtId({})", hex(&self.0[..8]))
    }
}

impl fmt::Display for DhtId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex(&self.0))
    }
}

// ── Serde: binary formats (MessagePack IPC) carry ids as byte strings;
// human-readable ones (JSON exports) as their text forms: base32 for a
// ServiceId, lowercase hex for the rest. Either way they read back. ──

/// Decode exactly `N` bytes of hex (either case).
fn hex_array<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != 2 * N || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// A fixed-size id visitor: bytes, a sequence of byte values, or text.
struct IdVisitor<const N: usize> {
    from_text: fn(&str) -> Option<[u8; N]>,
}

impl<'de, const N: usize> Visitor<'de> for IdVisitor<N> {
    type Value = [u8; N];
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{} bytes or their text form", N)
    }
    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<[u8; N], E> {
        v.try_into()
            .map_err(|_| E::custom(format!("expected {} bytes, got {}", N, v.len())))
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<[u8; N], E> {
        (self.from_text)(v).ok_or_else(|| E::custom(format!("not a valid id: {v:?}")))
    }
    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<[u8; N], A::Error> {
        let mut out = [0u8; N];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(i, &self))?;
        }
        if seq.next_element::<u8>()?.is_some() {
            return Err(de::Error::invalid_length(N + 1, &self));
        }
        Ok(out)
    }
}

fn serialize_id<S: Serializer>(bytes: &[u8], text: impl FnOnce() -> String, s: S) -> Result<S::Ok, S::Error> {
    if s.is_human_readable() {
        s.serialize_str(&text())
    } else {
        s.serialize_bytes(bytes)
    }
}

fn deserialize_id<'de, D: Deserializer<'de>, const N: usize>(
    d: D,
    from_text: fn(&str) -> Option<[u8; N]>,
) -> Result<[u8; N], D::Error> {
    if d.is_human_readable() {
        d.deserialize_any(IdVisitor { from_text })
    } else {
        d.deserialize_bytes(IdVisitor { from_text })
    }
}

impl Serialize for PeerId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_id(&self.0, || hex(&self.0), s)
    }
}

impl<'de> Deserialize<'de> for PeerId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        deserialize_id(d, hex_array::<ID_LEN>).map(PeerId)
    }
}

impl Serialize for ServiceId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_id(&self.0, || encode_base32(&self.0), s)
    }
}

impl<'de> Deserialize<'de> for ServiceId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        deserialize_id(d, |t| ServiceId::parse(t).ok().map(|id| id.0)).map(ServiceId)
    }
}

impl Serialize for DhtId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_id(&self.0, || hex(&self.0), s)
    }
}

impl<'de> Deserialize<'de> for DhtId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        deserialize_id(d, hex_array::<64>).map(DhtId)
    }
}

/// Serde helper for `[u8; 64]` fields that aren't wrapped in DhtId: the
/// same forms as a DhtId (bytes in binary formats, hex text in JSON).
pub mod serde_byte_array_64 {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(data: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        super::serialize_id(data, || super::hex(data), s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        super::deserialize_id(d, super::hex_array::<64>)
    }
}

// ---------------------------------------------------------------------------
// Crockford Base32 encoding
// ---------------------------------------------------------------------------

const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Encode bytes as Crockford Base32 (no padding).
pub fn encode_base32(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let bit_len = bytes.len() * 8;
    let out_len = (bit_len + 4) / 5;
    let mut out = String::with_capacity(out_len);

    let mut buffer: u64 = 0;
    let mut bits_in_buffer = 0;

    for &byte in bytes {
        buffer = (buffer << 8) | byte as u64;
        bits_in_buffer += 8;
        while bits_in_buffer >= 5 {
            bits_in_buffer -= 5;
            let idx = ((buffer >> bits_in_buffer) & 0x1F) as usize;
            out.push(CROCKFORD_ALPHABET[idx] as char);
        }
    }
    if bits_in_buffer > 0 {
        let idx = ((buffer << (5 - bits_in_buffer)) & 0x1F) as usize;
        out.push(CROCKFORD_ALPHABET[idx] as char);
    }
    out
}

/// The value of one Crockford Base32 character (case-insensitive, with
/// O read as 0 and I/L as 1), or `None` for anything else.
fn crockford_value(ch: char) -> Option<u8> {
    Some(match ch.to_ascii_uppercase() {
        '0' | 'O' => 0,
        '1' | 'I' | 'L' => 1,
        c @ '2'..='9' => c as u8 - b'0',
        c @ 'A'..='H' => c as u8 - b'A' + 10,
        'J' => 18,
        'K' => 19,
        'M' => 20,
        'N' => 21,
        c @ 'P'..='T' => c as u8 - b'P' + 22,
        c @ 'V'..='Z' => c as u8 - b'V' + 27,
        _ => return None,
    })
}

/// Decode Crockford Base32 string to bytes. Hyphens are separators.
pub fn decode_base32(s: &str) -> Result<Vec<u8>, &'static str> {
    let mut buffer: u64 = 0;
    let mut bits_in_buffer = 0;
    let mut out = Vec::new();
    for ch in s.chars() {
        if ch == '-' {
            continue;
        }
        let val = crockford_value(ch).ok_or("invalid Crockford Base32 character")?;
        buffer = (buffer << 5) | val as u64;
        bits_in_buffer += 5;
        if bits_in_buffer >= 8 {
            bits_in_buffer -= 8;
            out.push((buffer >> bits_in_buffer) as u8);
        }
    }
    Ok(out)
}

// ── Node status types (serialized over IPC) ──

/// Per-link status snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkStatus {
    pub link_id: u64,
    pub state: String,
    pub direction: String,
    pub rtt_us: u64,
    pub loss_rate: u8,
    pub age_secs: u64,
    pub idle_secs: u64,
    pub transport: String,
}

/// Per-peer status with all its links.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerStatus {
    pub peer_id: PeerId,
    pub links: Vec<LinkStatus>,
}

/// Traffic statistics for a single metric across time windows.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WindowedStats {
    pub total: u64,
    pub last_5min: u64,
    pub last_1hr: u64,
    pub last_1day: u64,
}

/// Global traffic summary.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrafficStatus {
    pub bytes_up: WindowedStats,
    pub bytes_down: WindowedStats,
    pub packets_up: WindowedStats,
    pub packets_down: WindowedStats,
    pub cells_relayed: WindowedStats,
}

/// DHT subsystem status.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DhtStatus {
    pub stored_keys: usize,
    pub stored_records: usize,
    pub local_watches: usize,
    pub remote_watches: usize,
    /// Estimated network size (2^l2nse).
    pub nse: u64,
}

/// Circuit subsystem status.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CircuitStatus {
    pub relay_forwards: usize,
    pub relay_endpoints: usize,
    pub outbound_circuits: usize,
    pub rendezvous_points: usize,
    pub intro_points: usize,
}

/// Complete node status snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeStatus {
    pub peer_id: PeerId,
    pub uptime_secs: u64,
    pub peers: Vec<PeerStatus>,
    pub routes: Vec<(PeerId, PeerId, u32)>,
    pub dht: DhtStatus,
    pub circuits: CircuitStatus,
    pub traffic: TrafficStatus,
}

/// An empty snapshot, for when the daemon can't report status.
impl Default for NodeStatus {
    fn default() -> Self {
        Self {
            peer_id: PeerId([0; 64]),
            uptime_secs: 0,
            peers: Vec::new(),
            routes: Vec::new(),
            dht: DhtStatus::default(),
            circuits: CircuitStatus::default(),
            traffic: TrafficStatus::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn ids_are_text_in_json_and_bytes_in_msgpack() {
        use crate::service::TnsRecord;
        let sid = ServiceId([7; 64]);
        let records = vec![
            TnsRecord::Identity(sid),
            TnsRecord::Zone(ServiceId([9; 64])),
            TnsRecord::ContentRef([3; 64]),
            TnsRecord::Text("hi".into()),
        ];
        let json = serde_json::to_string(&records).unwrap();
        assert!(json.contains(&sid.to_string()), "ServiceId not written as text: {json}");
        assert!(json.contains(&"03".repeat(64)), "content ref not hex: {json}");
        let back: Vec<TnsRecord> = serde_json::from_str(&json).unwrap();
        assert_eq!(back, records);
        // Older exports wrote ids as arrays of byte values: still read.
        let old = format!("{{\"Identity\":{:?}}}", [7u8; 64].to_vec());
        assert_eq!(serde_json::from_str::<TnsRecord>(&old).unwrap(), TnsRecord::Identity(sid));
        // IPC (MessagePack) keeps raw bytes, unchanged.
        let packed = rmp_serde::to_vec_named(&sid).unwrap();
        assert_eq!(packed, [&[0xc4, 64][..], &[7; 64][..]].concat());
        assert_eq!(rmp_serde::from_slice::<ServiceId>(&packed).unwrap(), sid);
        let peer = PeerId([5; 64]);
        let json = serde_json::to_string(&peer).unwrap();
        assert_eq!(json, format!("\"{}\"", "05".repeat(64)));
        assert_eq!(serde_json::from_str::<PeerId>(&json).unwrap(), peer);
    }

    #[test]
    fn service_id_text_is_exact_and_canonical() {
        let sid = ServiceId([0xab; 64]);
        let text = sid.to_string();
        assert_eq!(text.len(), 103);
        assert_eq!(ServiceId::parse(&text).unwrap(), sid);
        assert_eq!(ServiceId::parse(&text.to_lowercase()).unwrap(), sid);
        // Longer input (e.g. 64 hex digits) is refused, not truncated.
        assert!(ServiceId::parse(&"a".repeat(64)).is_err());
        assert!(ServiceId::parse(&text[..102]).is_err());
        // Non-zero padding bits in the last character: not canonical.
        let mut odd = text.clone();
        odd.pop();
        odd.push('1');
        assert!(ServiceId::parse(&odd).is_err());
    }

    use super::*;

    #[test]
    fn service_id_from_signing_pubkey() {
        let pubkey = [0xAB; 32];
        let sid = ServiceId::from_signing_pubkey(&pubkey);
        assert_eq!(sid.0.len(), 64);
        // Deterministic
        assert_eq!(sid, ServiceId::from_signing_pubkey(&pubkey));
        // Different pubkey gives different ServiceId
        let other = ServiceId::from_signing_pubkey(&[0xCD; 32]);
        assert_ne!(sid, other);
    }

    /// Computed by a separate implementation of the spec (SHA3-512 and the
    /// original BLAKE-512). A change here cuts nodes off from each other.
    #[test]
    fn port_ids_match_an_independent_implementation() {
        let secret: [u8; 16] = std::array::from_fn(|i| i as u8);
        let long = "x".repeat(300);
        for (id, want) in [
            (PortId::named("80"), "521181c2c4df3d016acba6ffd1323ded021628ad2b5afcc7126fe85affaeafd5c72dfefabaef118f8f672572a369e1f1c7d4bbaed7d2cfd72b31988b5787f2ad"),
            (PortId::named(&long), "4f23594ec4ce73f32b2b78057f3f1f7ca2e617ead131d0cea8c3cbe9567a22f51c83e2ae34a0a4949ab45c701215a9951a0941c5bbee904380173c88aa4b9c46"),
            (PortId::vhost("@", "22"), "4ab6a877e277bb3ef63d5ab5bdb793d1bdae28a14ab823093984f1312d4032eb53dc01090ee0789b8f4f3380f139ef6d6d33a74eab2b5bcf4d6a66f0e25e630c"),
            (PortId::vhost("ssh", "22"), "3664fee28513f36e7959fa4bd48985e1efc4db97d76dd3b004863d2dac6423a48c94fe554674a46f004e78b70474bf93187d92a2d4f0e56c2b03ab268fcffa15"),
            (PortId::webrtc_signaling(&secret), "75c9efe7e61b7950361e03faf1c2e0a0a42a6ea5d24ea6393f1bd41b2cc0ad59ad8aa03e130b1fd4083b62ea70bc3183c42d017a0acd0fe0bbe4fe4d9bd96f0c"),
        ] {
            assert_eq!(id.to_string(), want);
            assert_eq!(PortId::from_wire(*id.as_bytes()), id);
        }
    }

    /// Both halves must depend on the whole input, or one hash would stand
    /// alone for what the other half misses.
    #[test]
    fn both_halves_of_a_port_id_cover_everything() {
        let base = PortId::vhost("ab", "c");
        for other in [PortId::vhost("a", "bc"), PortId::vhost("ab", "d"), PortId::vhost("b", "c"), PortId::vhost("ab", ""), PortId::named("c")] {
            assert_ne!(base.0[..32], other.0[..32], "SHA3 half");
            assert_ne!(base.0[32..], other.0[32..], "BLAKE half");
        }
    }

    #[test]
    fn service_id_of_a_rooted_reference_is_its_sid() {
        let r = crate::bundle::RootedRef {
            sid: ServiceId([7; 64]),
            cert_id: [8; 32],
        };
        assert_eq!(ServiceId::from_signing_pubkey(&r.encode()), ServiceId([7; 64]));
    }

    #[test]
    fn identity_scheme_roundtrip() {
        assert_eq!(IdentityScheme::from_u8(0x32).unwrap(), IdentityScheme::Throwaway);
        assert_eq!(IdentityScheme::from_u8(0x33).unwrap(), IdentityScheme::Rooted);
        // v2 schemes are refused.
        assert!(IdentityScheme::from_u8(0x11).is_err());
        assert!(IdentityScheme::from_u8(0x12).is_err());
    }

    #[test]
    fn identity_scheme_maps_to_algos() {
        assert_eq!(IdentityScheme::Throwaway.signing_algo(), SigningAlgo::Direct);
        assert_eq!(IdentityScheme::Rooted.signing_algo(), SigningAlgo::Rooted);
    }

    #[test]
    fn base32_roundtrip() {
        let data = b"hello world";
        let encoded = encode_base32(data);
        let decoded = decode_base32(&encoded).unwrap();
        assert_eq!(&decoded, data);
    }

    #[test]
    fn base32_32_bytes() {
        let data = [0x42; 32];
        let encoded = encode_base32(&data);
        // 32 bytes * 8 / 5 = 51.2 -> 52 chars
        assert_eq!(encoded.len(), 52);
        let decoded = decode_base32(&encoded).unwrap();
        assert_eq!(&decoded[..32], &data[..]);
    }

    #[test]
    fn base32_case_insensitive() {
        let data = b"test";
        let encoded = encode_base32(data);
        let lower = encoded.to_lowercase();
        let decoded = decode_base32(&lower).unwrap();
        assert_eq!(&decoded, data);
    }

    #[test]
    fn well_known_service_ids() {
        assert!(ServiceId::ALL.is_all());
        assert!(!ServiceId::ALL.is_local());
        assert!(ServiceId::LOCAL.is_local());
        assert!(!ServiceId::LOCAL.is_all());
        assert_eq!(ServiceId::ALL.0.len(), ID_LEN);
        assert_eq!(ServiceId::LOCAL.0.len(), ID_LEN);
    }

    #[test]
    fn signing_algo_roundtrip() {
        for k in [SigningAlgo::Machine, SigningAlgo::Direct, SigningAlgo::Rooted] {
            assert_eq!(SigningAlgo::from_u8(k as u8).unwrap(), k);
            assert_eq!(SigningAlgo::from_kind(k.kind()), k);
        }
    }

    #[test]
    fn signing_algo_rejects_unknown() {
        assert!(SigningAlgo::from_u8(0x00).is_err());
        assert!(SigningAlgo::from_u8(0x11).is_err());
        assert!(SigningAlgo::from_u8(0x12).is_err());
        assert!(SigningAlgo::from_u8(0xFF).is_err());
    }

    #[test]
    fn kem_algo_roundtrip() {
        assert_eq!(KemAlgo::from_u8(0x04).unwrap(), KemAlgo::MlKem1024P521);
        assert!(KemAlgo::from_u8(0x03).is_err(), "v2 KEM refused");
    }

    #[test]
    fn kem_algo_rejects_unknown() {
        assert!(KemAlgo::from_u8(0x00).is_err());
        assert!(KemAlgo::from_u8(0x01).is_err());
        assert!(KemAlgo::from_u8(0x02).is_err());
        assert!(KemAlgo::from_u8(0xFF).is_err());
    }
}
