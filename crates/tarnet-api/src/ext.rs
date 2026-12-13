//! Extension blocks (`docs/spec/routing.md`, "Encoding rules"): how a
//! long-lived message gains fields after deployment without a wire break.
//!
//! ```text
//! ext   = count(u8) || entry*              types strictly increasing
//! entry = type(u16) || len(u16) || value
//!         type bit 15: critical
//! ```
//!
//! A receiver ignores entries it doesn't know unless they are critical, in
//! which case it refuses the message. Decoding stays exact: one encoding per
//! block.

/// Bit 15 of an entry type: a receiver that doesn't know it must refuse.
pub const CRITICAL: u16 = 0x8000;
pub const MAX_ENTRIES: usize = 16;
pub const MAX_ENCODED_LEN: usize = 8 * 1024;

/// An extension block. The empty block encodes as one zero byte.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ext {
    entries: Vec<(u16, Vec<u8>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtError {
    Truncated,
    TooLarge,
    /// Types not strictly increasing.
    Malformed,
    /// A critical entry this release doesn't know.
    UnknownCritical(u16),
}

impl std::fmt::Display for ExtError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExtError::Truncated => f.write_str("extension block truncated"),
            ExtError::TooLarge => f.write_str("extension block exceeds limits"),
            ExtError::Malformed => f.write_str("extension block out of order"),
            ExtError::UnknownCritical(t) => write!(f, "unknown critical extension {t:#06x}"),
        }
    }
}

impl std::error::Error for ExtError {}

impl Ext {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Add or replace an entry, keeping types in order.
    pub fn set(&mut self, ty: u16, value: Vec<u8>) {
        let size = self.encoded_len();
        match self.entries.binary_search_by_key(&ty, |(t, _)| *t) {
            Ok(i) => {
                assert!(size - self.entries[i].1.len() + value.len() <= MAX_ENCODED_LEN);
                self.entries[i].1 = value;
            }
            Err(i) => {
                assert!(self.entries.len() < MAX_ENTRIES && size + 4 + value.len() <= MAX_ENCODED_LEN);
                self.entries.insert(i, (ty, value));
            }
        }
    }

    pub fn get(&self, ty: u16) -> Option<&[u8]> {
        self.entries
            .binary_search_by_key(&ty, |(t, _)| *t)
            .ok()
            .map(|i| &self.entries[i].1[..])
    }

    pub fn entries(&self) -> impl Iterator<Item = (u16, &[u8])> {
        self.entries.iter().map(|(t, v)| (*t, &v[..]))
    }

    pub fn encoded_len(&self) -> usize {
        1 + self.entries.iter().map(|(_, v)| 4 + v.len()).sum::<usize>()
    }

    pub fn encode(&self, buf: &mut Vec<u8>) {
        buf.push(self.entries.len() as u8);
        for (t, v) in &self.entries {
            buf.extend_from_slice(&t.to_be_bytes());
            buf.extend_from_slice(&(v.len() as u16).to_be_bytes());
            buf.extend_from_slice(v);
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(self.encoded_len());
        self.encode(&mut buf);
        buf
    }

    /// Decode a block from the front of `data`, returning it and the rest.
    /// Refuses unknown critical entries: `known` lists the types this
    /// release understands for the message being decoded.
    pub fn decode<'a>(data: &'a [u8], known: &[u16]) -> Result<(Self, &'a [u8]), ExtError> {
        Self::decode_with(data, Some(known))
    }

    fn decode_with<'a>(data: &'a [u8], known: Option<&[u16]>) -> Result<(Self, &'a [u8]), ExtError> {
        let (&count, mut rest) = data.split_first().ok_or(ExtError::Truncated)?;
        if usize::from(count) > MAX_ENTRIES {
            return Err(ExtError::TooLarge);
        }
        let mut entries: Vec<(u16, Vec<u8>)> = Vec::with_capacity(count as usize);
        for _ in 0..count {
            if rest.len() < 4 {
                return Err(ExtError::Truncated);
            }
            let ty = u16::from_be_bytes([rest[0], rest[1]]);
            let len = u16::from_be_bytes([rest[2], rest[3]]) as usize;
            if data.len() - rest.len() + 4 + len > MAX_ENCODED_LEN {
                return Err(ExtError::TooLarge);
            }
            rest = &rest[4..];
            if rest.len() < len {
                return Err(ExtError::Truncated);
            }
            if entries.last().is_some_and(|(prev, _)| *prev >= ty) {
                return Err(ExtError::Malformed);
            }
            if ty & CRITICAL != 0 && known.is_some_and(|known| !known.contains(&ty)) {
                return Err(ExtError::UnknownCritical(ty));
            }
            entries.push((ty, rest[..len].to_vec()));
            rest = &rest[len..];
        }
        Ok((Self { entries }, rest))
    }

    /// Decode a block without enforcing criticality: for a node that only
    /// passes the message on, or holds it for others. The consumer checks
    /// [`unknown_critical`](Self::unknown_critical) before acting on it.
    pub fn decode_lenient(data: &[u8]) -> Result<(Self, &[u8]), ExtError> {
        Self::decode_with(data, None)
    }

    /// The first critical entry not in `known`, if any.
    pub fn unknown_critical(&self, known: &[u16]) -> Option<u16> {
        self.entries
            .iter()
            .map(|(ty, _)| *ty)
            .find(|ty| ty & CRITICAL != 0 && !known.contains(ty))
    }

    /// Decode a block that must end `data` exactly.
    pub fn decode_exact(data: &[u8], known: &[u16]) -> Result<Self, ExtError> {
        match Self::decode(data, known)? {
            (ext, []) => Ok(ext),
            _ => Err(ExtError::Malformed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_block_is_one_zero_byte() {
        assert_eq!(Ext::new().to_bytes(), [0]);
        assert_eq!(Ext::decode_exact(&[0], &[]).unwrap(), Ext::new());
    }

    #[test]
    fn round_trips_and_keeps_unknown_entries() {
        let mut e = Ext::new();
        e.set(9, b"later".to_vec());
        e.set(2, b"first".to_vec());
        e.set(CRITICAL | 1, vec![]);
        let bytes = e.to_bytes();
        let d = Ext::decode_exact(&bytes, &[CRITICAL | 1]).unwrap();
        assert_eq!(d, e);
        assert_eq!(d.get(9), Some(&b"later"[..]));
        assert_eq!(d.entries().map(|(t, _)| t).collect::<Vec<_>>(), [2, 9, CRITICAL | 1]);
    }

    #[test]
    fn refuses_unknown_critical_and_non_canonical() {
        let mut e = Ext::new();
        e.set(CRITICAL | 7, vec![1]);
        assert_eq!(Ext::decode_exact(&e.to_bytes(), &[]), Err(ExtError::UnknownCritical(CRITICAL | 7)));
        // Out of order, repeated, truncated, trailing.
        assert_eq!(Ext::decode_exact(&[2, 0, 5, 0, 0, 0, 3, 0, 0], &[]), Err(ExtError::Malformed));
        assert_eq!(Ext::decode_exact(&[2, 0, 5, 0, 0, 0, 5, 0, 0], &[]), Err(ExtError::Malformed));
        assert_eq!(Ext::decode_exact(&[1, 0, 5, 0, 2, 9], &[]), Err(ExtError::Truncated));
        assert_eq!(Ext::decode_exact(&[0, 0], &[]), Err(ExtError::Malformed));
        assert_eq!(Ext::decode_lenient(&[MAX_ENTRIES as u8 + 1]), Err(ExtError::TooLarge));
        assert_eq!(Ext::decode_lenient(&[1, 0, 5, 0x20, 0]), Err(ExtError::TooLarge));
    }
}
