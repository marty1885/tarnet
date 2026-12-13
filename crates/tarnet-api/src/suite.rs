//! Hash and cipher registries of wire v13 (`docs/spec/agility.md`): ids,
//! names and the offer encoding. The implementations live in the core crate
//! (`tarnet::suite`).

/// A hash registry id. Ids are never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u16)]
pub enum HashId {
    Blake3 = 0x0001,
    Shake256 = 0x0002,
}

/// A cipher registry id. Ids are never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u16)]
pub enum CipherId {
    ChaCha = 0x0001,
    Aes = 0x0002,
    Serpent = 0x0003,
}

impl HashId {
    /// Every hash this build implements.
    pub const ALL: &'static [HashId] = &[HashId::Blake3, HashId::Shake256];

    pub fn as_u16(self) -> u16 {
        self as u16
    }

    /// `None` for an id this build doesn't know (a newer peer's).
    pub fn from_u16(v: u16) -> Option<Self> {
        Self::ALL.iter().copied().find(|h| h.as_u16() == v)
    }

    pub fn name(self) -> &'static str {
        match self {
            HashId::Blake3 => "blake3",
            HashId::Shake256 => "shake256",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|h| h.name() == name)
    }
}

impl CipherId {
    /// Every cipher this build implements.
    pub const ALL: &'static [CipherId] = &[CipherId::ChaCha, CipherId::Aes, CipherId::Serpent];

    pub fn as_u16(self) -> u16 {
        self as u16
    }

    /// `None` for an id this build doesn't know (a newer peer's).
    pub fn from_u16(v: u16) -> Option<Self> {
        Self::ALL.iter().copied().find(|c| c.as_u16() == v)
    }

    pub fn name(self) -> &'static str {
        match self {
            CipherId::ChaCha => "chacha",
            CipherId::Aes => "aes",
            CipherId::Serpent => "serpent",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|c| c.name() == name)
    }
}

impl std::fmt::Display for HashId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl std::fmt::Display for CipherId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// Most entries of each registry an offer may list.
pub const MAX_OFFER: usize = 8;
/// Longest list a reader accepts in an offer. Nodes offer at most
/// [`MAX_OFFER`]; readers allow more so a later release with more
/// registry entries isn't refused.
pub const READ_OFFER_MAX: usize = 32;

/// The hashes, ciphers and KEMs one side accepts, best first.
///
/// Ids are kept raw: an offer from a newer node may list entries this build
/// doesn't know, which the chooser skips.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct Offer {
    pub hashes: Vec<u16>,
    pub ciphers: Vec<u16>,
    /// KEM ids (`KemAlgo`), one byte each.
    pub kems: Vec<u8>,
}

/// Why an offer failed to decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfferError {
    Truncated,
    /// Empty, longer than [`MAX_OFFER`], or listing an id twice.
    Malformed,
}

impl std::fmt::Display for OfferError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            OfferError::Truncated => "offer truncated",
            OfferError::Malformed => "offer empty, too long or repeating an id",
        })
    }
}

impl std::error::Error for OfferError {}

impl Offer {
    /// Encoded length in bytes.
    pub fn encoded_len(&self) -> usize {
        3 + 2 * (self.hashes.len() + self.ciphers.len()) + self.kems.len()
    }

    /// `n_hash(u8) || hash ids(u16 × n) || n_cipher(u8) || cipher ids(u16 × n)
    /// || n_kem(u8) || kem ids(u8 × n)`.
    pub fn encode(&self, buf: &mut Vec<u8>) {
        debug_assert!(Self::valid_list(&self.hashes) && Self::valid_list(&self.ciphers) && Self::valid_list(&self.kems));
        debug_assert!([self.hashes.len(), self.ciphers.len(), self.kems.len()].iter().all(|&n| n <= MAX_OFFER));
        for list in [&self.hashes, &self.ciphers] {
            buf.push(list.len() as u8);
            for id in list {
                buf.extend_from_slice(&id.to_be_bytes());
            }
        }
        buf.push(self.kems.len() as u8);
        buf.extend_from_slice(&self.kems);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(self.encoded_len());
        self.encode(&mut buf);
        buf
    }

    /// Decode an offer from the front of `buf`, returning it and the rest.
    pub fn decode(buf: &[u8]) -> Result<(Offer, &[u8]), OfferError> {
        let (hashes, rest) = Self::decode_list(buf)?;
        let (ciphers, rest) = Self::decode_list(rest)?;
        let (&n, rest) = rest.split_first().ok_or(OfferError::Truncated)?;
        let n = n as usize;
        if rest.len() < n {
            return Err(OfferError::Truncated);
        }
        let kems = rest[..n].to_vec();
        if !Self::valid_list(&kems) {
            return Err(OfferError::Malformed);
        }
        Ok((Offer { hashes, ciphers, kems }, &rest[n..]))
    }

    fn decode_list(buf: &[u8]) -> Result<(Vec<u16>, &[u8]), OfferError> {
        let (&n, rest) = buf.split_first().ok_or(OfferError::Truncated)?;
        let n = n as usize;
        if rest.len() < 2 * n {
            return Err(OfferError::Truncated);
        }
        let list: Vec<u16> = rest[..2 * n]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        if !Self::valid_list(&list) {
            return Err(OfferError::Malformed);
        }
        Ok((list, &rest[2 * n..]))
    }

    /// Non-empty, at most [`READ_OFFER_MAX`] entries, no id twice: one
    /// encoding per set of preferences.
    fn valid_list<T: PartialEq>(list: &[T]) -> bool {
        !list.is_empty()
            && list.len() <= READ_OFFER_MAX
            && list.iter().enumerate().all(|(i, id)| !list[..i].contains(id))
    }

    /// Whether the offer lists `hash`.
    pub fn has_hash(&self, hash: HashId) -> bool {
        self.hashes.contains(&hash.as_u16())
    }

    /// Whether the offer lists `cipher`.
    pub fn has_cipher(&self, cipher: CipherId) -> bool {
        self.ciphers.contains(&cipher.as_u16())
    }

    /// Whether the offer lists `kem`.
    pub fn has_kem(&self, kem: crate::types::KemAlgo) -> bool {
        self.kems.contains(&kem.as_u8())
    }
}

/// The pair a chooser picked: `hash(u16) || cipher(u16)` on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Choice {
    pub hash: HashId,
    pub cipher: CipherId,
}

impl Choice {
    pub const LEN: usize = 4;

    pub fn encode(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.to_bytes());
    }

    /// `hash(u16) || cipher(u16)`.
    pub fn to_bytes(&self) -> [u8; 4] {
        let (h, c) = (self.hash.as_u16().to_be_bytes(), self.cipher.as_u16().to_be_bytes());
        [h[0], h[1], c[0], c[1]]
    }

    /// The raw ids at the front of `buf`, and the rest. Ids are returned raw
    /// so the caller can tell an unknown id from a truncated message.
    pub fn decode_raw(buf: &[u8]) -> Option<((u16, u16), &[u8])> {
        if buf.len() < Self::LEN {
            return None;
        }
        let hash = u16::from_be_bytes([buf[0], buf[1]]);
        let cipher = u16::from_be_bytes([buf[2], buf[3]]);
        Some(((hash, cipher), &buf[Self::LEN..]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_round_trip_and_are_stable() {
        // The registry is wire contract: these numbers never change.
        assert_eq!(HashId::Blake3.as_u16(), 1);
        assert_eq!(HashId::Shake256.as_u16(), 2);
        assert_eq!(CipherId::ChaCha.as_u16(), 1);
        assert_eq!(CipherId::Aes.as_u16(), 2);
        assert_eq!(CipherId::Serpent.as_u16(), 3);
        for h in HashId::ALL {
            assert_eq!(HashId::from_u16(h.as_u16()), Some(*h));
            assert_eq!(HashId::from_name(h.name()), Some(*h));
        }
        for c in CipherId::ALL {
            assert_eq!(CipherId::from_u16(c.as_u16()), Some(*c));
            assert_eq!(CipherId::from_name(c.name()), Some(*c));
        }
        assert_eq!(HashId::from_u16(0x7777), None);
    }

    #[test]
    fn offer_round_trips_and_keeps_unknown_ids() {
        let offer = Offer { hashes: vec![2, 0x7777, 1], ciphers: vec![3, 1], kems: vec![4, 0x77] };
        let mut bytes = offer.to_bytes();
        assert_eq!(bytes, [3, 0, 2, 0x77, 0x77, 0, 1, 2, 0, 3, 0, 1, 2, 4, 0x77]);
        assert_eq!(bytes.len(), offer.encoded_len());
        bytes.push(0xEE);
        let (back, rest) = Offer::decode(&bytes).unwrap();
        assert_eq!(back, offer);
        assert_eq!(rest, [0xEE]);
    }

    #[test]
    fn offer_rejects_non_canonical_lists() {
        assert_eq!(Offer::decode(&[0, 1, 0, 1]), Err(OfferError::Malformed)); // empty
        assert_eq!(Offer::decode(&[2, 0, 1, 0, 1, 1, 0, 1]), Err(OfferError::Malformed)); // twice
        // Readers take longer lists than nodes offer (a later release may
        // list more), up to READ_OFFER_MAX.
        let list = |n: u16| {
            let mut v = vec![n as u8];
            for i in 1..=n {
                v.extend_from_slice(&i.to_be_bytes());
            }
            v
        };
        let mut nine = list(9);
        nine.extend_from_slice(&[1, 0, 1, 1, 4]);
        assert_eq!(Offer::decode(&nine).unwrap().0.hashes.len(), 9);
        let mut long = list(READ_OFFER_MAX as u16 + 1);
        long.extend_from_slice(&[1, 0, 1, 1, 4]);
        assert_eq!(Offer::decode(&long), Err(OfferError::Malformed));
        assert_eq!(Offer::decode(&[1, 0]), Err(OfferError::Truncated));
        assert_eq!(Offer::decode(&[1, 0, 1]), Err(OfferError::Truncated));
        // The KEM list follows the same rules, one byte per id.
        assert_eq!(Offer::decode(&[1, 0, 1, 1, 0, 1, 0]), Err(OfferError::Malformed));
        assert_eq!(Offer::decode(&[1, 0, 1, 1, 0, 1, 2, 4, 4]), Err(OfferError::Malformed));
        assert_eq!(Offer::decode(&[1, 0, 1, 1, 0, 1]), Err(OfferError::Truncated));
        assert_eq!(Offer::decode(&[1, 0, 1, 1, 0, 1, 2, 4]), Err(OfferError::Truncated));
    }
}
