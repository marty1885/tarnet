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

/// Hash of a node's machine keys: its address on the network (32 bytes).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerId(pub [u8; 32]);

/// An identity's address (32 bytes): the hash of its root keys, or of its
/// keys for a direct identity.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ServiceId(pub [u8; 32]);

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
        s.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for ContentHandle {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        DhtId::deserialize(d).map(|id| ContentHandle(id.0))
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
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl ServiceId {
    /// Wildcard: listen on all managed ServiceIds (like `::` / `0.0.0.0`).
    pub const ALL: ServiceId = ServiceId([0xFF; 32]);

    /// Loopback: only local processes, never over the network (like `::1`).
    pub const LOCAL: ServiceId = ServiceId([0x00; 32]);

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The SID a signer (a bundle or a rooted reference) claims. Bytes that
    /// aren't a canonical signer get a hash under a separate domain, which
    /// matches no identity: signature checks reject them anyway.
    pub fn from_signing_pubkey(pubkey: &[u8]) -> Self {
        match crate::bundle::Signer::parse(pubkey) {
            Some(s) => s.service_id(),
            None => ServiceId(crate::bundle::h("tarnet invalid signer v3", &[pubkey])),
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

    /// Parse a string as a ServiceId (Crockford Base32).
    pub fn parse(s: &str) -> Result<Self, &'static str> {
        if let Ok(bytes) = decode_base32(s) {
            if bytes.len() >= 32 {
                let mut id = [0u8; 32];
                id.copy_from_slice(&bytes[..32]);
                return Ok(ServiceId(id));
            }
        }

        Err("doesn't look like a ServiceId")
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

// ── Serde: serialize ID types as binary blobs, not arrays of integers ──

impl Serialize for PeerId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for PeerId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = PeerId;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                write!(f, "32 bytes")
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<PeerId, E> {
                if v.len() != 32 {
                    return Err(E::custom(format!("expected 32 bytes, got {}", v.len())));
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(v);
                Ok(PeerId(arr))
            }
        }
        d.deserialize_bytes(V)
    }
}

impl Serialize for ServiceId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for ServiceId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = ServiceId;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                write!(f, "32 bytes")
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<ServiceId, E> {
                if v.len() != 32 {
                    return Err(E::custom(format!("expected 32 bytes, got {}", v.len())));
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(v);
                Ok(ServiceId(arr))
            }
        }
        d.deserialize_bytes(V)
    }
}

impl Serialize for DhtId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for DhtId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = DhtId;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                write!(f, "64 bytes")
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<DhtId, E> {
                if v.len() != 64 {
                    return Err(E::custom(format!("expected 64 bytes, got {}", v.len())));
                }
                let mut arr = [0u8; 64];
                arr.copy_from_slice(v);
                Ok(DhtId(arr))
            }
        }
        d.deserialize_bytes(V)
    }
}

/// Serde helper for `[u8; 64]` fields that aren't wrapped in DhtId.
pub mod serde_byte_array_64 {
    use serde::de::{self, Visitor};
    use serde::{Deserializer, Serializer};
    use std::fmt;

    pub fn serialize<S: Serializer>(data: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(data)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = [u8; 64];
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                write!(f, "64 bytes")
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<[u8; 64], E> {
                if v.len() != 64 {
                    return Err(E::custom(format!("expected 64 bytes, got {}", v.len())));
                }
                let mut arr = [0u8; 64];
                arr.copy_from_slice(v);
                Ok(arr)
            }
        }
        d.deserialize_bytes(V)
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

/// Decode Crockford Base32 string to bytes.
pub fn decode_base32(s: &str) -> Result<Vec<u8>, &'static str> {
    let s = s.to_uppercase();
    let mut buffer: u64 = 0;
    let mut bits_in_buffer = 0;
    let mut out = Vec::new();

    for ch in s.chars() {
        let val = match ch {
            '0' | 'O' => 0,
            '1' | 'I' | 'L' => 1,
            '2' => 2,
            '3' => 3,
            '4' => 4,
            '5' => 5,
            '6' => 6,
            '7' => 7,
            '8' => 8,
            '9' => 9,
            'A' => 10,
            'B' => 11,
            'C' => 12,
            'D' => 13,
            'E' => 14,
            'F' => 15,
            'G' => 16,
            'H' => 17,
            'J' => 18,
            'K' => 19,
            'M' => 20,
            'N' => 21,
            'P' => 22,
            'Q' => 23,
            'R' => 24,
            'S' => 25,
            'T' => 26,
            'V' => 27,
            'W' => 28,
            'X' => 29,
            'Y' => 30,
            'Z' => 31,
            '-' => continue, // allow hyphens as separators
            _ => return Err("invalid Crockford Base32 character"),
        };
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
            peer_id: PeerId([0; 32]),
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
    use super::*;

    #[test]
    fn service_id_from_signing_pubkey() {
        let pubkey = [0xAB; 32];
        let sid = ServiceId::from_signing_pubkey(&pubkey);
        assert_eq!(sid.0.len(), 32);
        // Deterministic
        assert_eq!(sid, ServiceId::from_signing_pubkey(&pubkey));
        // Different pubkey gives different ServiceId
        let other = ServiceId::from_signing_pubkey(&[0xCD; 32]);
        assert_ne!(sid, other);
    }

    #[test]
    fn service_id_of_a_rooted_reference_is_its_sid() {
        let r = crate::bundle::RootedRef {
            sid: ServiceId([7; 32]),
            cert_id: [8; 32],
        };
        assert_eq!(ServiceId::from_signing_pubkey(&r.encode()), ServiceId([7; 32]));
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
        assert_eq!(ServiceId::ALL.0.len(), 32);
        assert_eq!(ServiceId::LOCAL.0.len(), 32);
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
