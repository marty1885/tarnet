//! The one byte reader every decoder uses: bounds-checked reads, and
//! [`Reader::finish`], which rejects bytes left over, so each message has
//! exactly one encoding.

use crate::types::{Error, PeerId, Result};

pub(crate) struct Reader<'a> {
    data: &'a [u8],
    pub(crate) pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub(crate) fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    /// An extension block (`docs/spec/routing.md`, "Encoding rules"). `known`
    /// lists the entry types this release understands; an unknown critical
    /// entry refuses the message.
    pub(crate) fn read_ext(&mut self, known: &[u16]) -> Result<tarnet_api::ext::Ext> {
        self.decode_tail(|d| tarnet_api::ext::Ext::decode(d, known))
    }

    /// An extension block decoded without enforcing criticality (forwarders
    /// and storage); see [`Ext::decode_lenient`](tarnet_api::ext::Ext::decode_lenient).
    pub(crate) fn read_ext_lenient(&mut self) -> Result<tarnet_api::ext::Ext> {
        self.decode_tail(tarnet_api::ext::Ext::decode_lenient)
    }

    /// A hash and cipher offer (`docs/spec/agility.md`, "Live exchanges").
    pub(crate) fn read_offer(&mut self) -> Result<tarnet_api::suite::Offer> {
        self.decode_tail(tarnet_api::suite::Offer::decode)
    }

    pub(crate) fn read_auth_offer(&mut self) -> Result<Vec<u32>> {
        let count = usize::from(self.read_u8()?);
        if count == 0 || count > tarnet_api::suite::READ_OFFER_MAX {
            return Err(Error::Wire("invalid machine authentication offer length".into()));
        }
        let mut ids = Vec::with_capacity(count);
        for _ in 0..count {
            let id = self.read_u32()?;
            if ids.contains(&id) {
                return Err(Error::Wire("duplicate machine authentication algorithm".into()));
            }
            ids.push(id);
        }
        Ok(ids)
    }

    /// Decode one value from the unread bytes with `f` (which returns the
    /// value and what it left over), mapping its error to [`Error::Wire`]
    /// and advancing past what it consumed.
    fn decode_tail<T, E: std::fmt::Display>(
        &mut self,
        f: impl FnOnce(&'a [u8]) -> std::result::Result<(T, &'a [u8]), E>,
    ) -> Result<T> {
        let (v, rest) = f(&self.data[self.pos..]).map_err(|e| Error::Wire(e.to_string()))?;
        self.pos = self.data.len() - rest.len();
        Ok(v)
    }

    /// The next `n` bytes, or an error (without allocating) if fewer remain.
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&end| end <= self.data.len())
            .ok_or_else(|| Error::Protocol("unexpected end of data".into()))?;
        let v = &self.data[self.pos..end];
        self.pos = end;
        Ok(v)
    }

    /// The message ends here: bytes left over are an error. Every decoder
    /// calls this last, so a message has exactly one encoding (a hash of the
    /// raw bytes identifies it; appending junk can't make a copy look new).
    pub(crate) fn finish(&self) -> Result<()> {
        if self.pos != self.data.len() {
            return Err(Error::Wire(format!(
                "{} trailing bytes after message",
                self.data.len() - self.pos
            )));
        }
        Ok(())
    }

    pub(crate) fn read_u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn read_u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }

    pub(crate) fn read_u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }

    pub(crate) fn read_u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }

    pub(crate) fn read_array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().unwrap())
    }

    pub(crate) fn read_bytes(&mut self, n: usize) -> Result<Vec<u8>> {
        Ok(self.take(n)?.to_vec())
    }

    /// A length-prefixed byte field: [`read_len`](Self::read_len), then that
    /// many bytes. The reader of [`write_vec`].
    pub(crate) fn read_vec(&mut self) -> Result<Vec<u8>> {
        let n = self.read_len()?;
        self.read_bytes(n)
    }

    /// A length prefix for a variable-size field: `u32`, at most one
    /// message's payload ([`crate::wire::MAX_PAYLOAD`]).
    pub(crate) fn read_len(&mut self) -> Result<usize> {
        let n = self.read_u32()? as usize;
        if n > crate::wire::MAX_PAYLOAD {
            return Err(Error::Wire(format!("field length {n} exceeds a message")));
        }
        Ok(n)
    }

    pub(crate) fn read_rest(&mut self) -> Vec<u8> {
        let v = self.data[self.pos..].to_vec();
        self.pos = self.data.len();
        v
    }
}

impl Reader<'_> {
    /// A peer list: `count(u8) || count × peer(32)`, at most `max` long.
    pub(crate) fn read_peers(&mut self, max: usize, what: &str) -> Result<Vec<PeerId>> {
        let count = self.read_u8()? as usize;
        if count > max {
            return Err(Error::Wire(format!("{} lists {} peers (max {})", what, count, max)));
        }
        (0..count).map(|_| self.read_array::<32>().map(PeerId)).collect()
    }
}

/// Write a variable-size field's length prefix (`u32`; see
/// [`Reader::read_len`]).
pub(crate) fn write_len(buf: &mut Vec<u8>, n: usize) {
    buf.extend_from_slice(&(n as u32).to_be_bytes());
}

/// Write a length-prefixed byte field as [`Reader::read_vec`] reads it.
pub(crate) fn write_vec(buf: &mut Vec<u8>, bytes: &[u8]) {
    write_len(buf, bytes.len());
    buf.extend_from_slice(bytes);
}

pub(crate) fn write_auth_offer(buf: &mut Vec<u8>, ids: &[u32]) {
    assert!(!ids.is_empty() && ids.len() <= tarnet_api::suite::READ_OFFER_MAX);
    buf.push(ids.len() as u8);
    for id in ids {
        buf.extend_from_slice(&id.to_be_bytes());
    }
}

/// Write a peer list as [`Reader::read_peers`] reads it, losslessly (up
/// to the u8 count). Writer limits belong where lists are built, not here: a
/// node that decodes and re-encodes a message (a forwarder, or a verifier
/// rebuilding signed bytes) must reproduce what a newer node sent, even if
/// its list is longer than this release would build.
pub(crate) fn write_peers(buf: &mut Vec<u8>, peers: &[PeerId]) {
    let peers = &peers[..peers.len().min(u8::MAX as usize)];
    buf.push(peers.len() as u8);
    for p in peers {
        buf.extend_from_slice(p.as_bytes());
    }
}
