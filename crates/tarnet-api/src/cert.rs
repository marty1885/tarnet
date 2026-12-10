//! Key-set certificates (see `docs/spec/identity.md`, "Certificates").
//!
//! A rooted identity's certificate binds its SID to the keys it signs with.
//! This module parses and encodes certificates; it doesn't check signatures,
//! which needs the crypto crates (`tarnet::identity`). The format is frozen.

use crate::bundle::{self, key_len};
use crate::types::ServiceId;

/// Certificate format version.
pub const VERSION: u8 = 1;

/// Domain of the message the roots sign.
pub const SIGNED_LABEL: &[u8] = b"tarnet keyset v1";

/// Largest certificate accepted. The default roots make about 40 KB.
pub const MAX_CERT: usize = 256 * 1024;

/// Field types.
pub mod field {
    /// `algo(u32) || pk`: a key the identity signs with. At least one, at
    /// most one per algorithm.
    pub const SIGN_KEY: u32 = 0x0001;
    /// `algo(u32) || pk`: the TNS envelope key. At most one.
    pub const BLIND_KEY: u32 = 0x0002;
    /// Empty, critical: the identity is retired.
    pub const RETIRED: u32 = 0x0003;
    /// `sid(32)`: the identity continues as another SID.
    pub const SUCCESSOR: u32 = 0x0004;
}

/// Field flag: a verifier that doesn't know the field must refuse the
/// certificate.
pub const FLAG_CRITICAL: u8 = 0x01;

/// One field, for encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub ty: u32,
    pub flags: u8,
    pub value: Vec<u8>,
}

impl Field {
    pub fn key(ty: u32, algo: u32, pk: &[u8]) -> Self {
        let mut value = algo.to_be_bytes().to_vec();
        value.extend_from_slice(pk);
        Self {
            ty,
            flags: FLAG_CRITICAL,
            value,
        }
    }
}

/// A parsed certificate. Its signatures are not checked yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cert {
    /// The complete encoding.
    pub bytes: Vec<u8>,
    pub sid: ServiceId,
    pub seq: u64,
    /// Root keys, strictly increasing by algorithm. They hash to `sid`.
    pub roots: Vec<(u32, Vec<u8>)>,
    /// Keys the identity signs with, strictly increasing by algorithm.
    pub sign_keys: Vec<(u32, Vec<u8>)>,
    pub blind_key: Option<(u32, Vec<u8>)>,
    pub retired: bool,
    pub successor: Option<ServiceId>,
    /// Length of the signed body (the encoding up to the signatures).
    body_len: usize,
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        let (head, rest) = self.0.split_at_checked(n).ok_or("certificate truncated")?;
        self.0 = rest;
        Ok(head)
    }
    fn u8(&mut self) -> Result<u8, &'static str> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, &'static str> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32, &'static str> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, &'static str> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn consumed_from(&self, start: &[u8]) -> usize {
        start.len() - self.0.len()
    }
}

fn key_field(value: &[u8]) -> Result<(u32, Vec<u8>), &'static str> {
    let (a, pk) = value.split_at_checked(4).ok_or("key field too short")?;
    let a = u32::from_be_bytes(a.try_into().unwrap());
    match key_len(a) {
        Some(n) if n == pk.len() => Ok((a, pk.to_vec())),
        Some(_) => Err("key field has the wrong length for its algorithm"),
        // A key for an algorithm this release doesn't know: kept, and left
        // to the trust policy, which never trusts it.
        None if !pk.is_empty() => Ok((a, pk.to_vec())),
        None => Err("empty key field"),
    }
}

impl Cert {
    /// Parse a certificate's structure: canonical ordering, the roots hash to
    /// the SID, fields well formed, no unknown critical field. Signatures
    /// are not checked.
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() > MAX_CERT {
            return Err("certificate too large");
        }
        let mut r = Reader(bytes);
        if r.u8()? != VERSION {
            return Err("unknown certificate version");
        }
        let sid = ServiceId(r.take(32)?.try_into().unwrap());
        let seq = r.u64()?;

        let root_count = r.u8()?;
        if root_count == 0 {
            return Err("certificate has no roots");
        }
        let mut roots: Vec<(u32, Vec<u8>)> = Vec::with_capacity(root_count as usize);
        for _ in 0..root_count {
            let a = r.u32()?;
            let len = r.u32()? as usize;
            let pk = r.take(len)?;
            if roots.last().is_some_and(|(prev, _)| *prev >= a) {
                return Err("roots out of order");
            }
            match key_len(a) {
                Some(n) if n != len => return Err("root key has the wrong length"),
                None if len == 0 => return Err("empty root key"),
                _ => {}
            }
            roots.push((a, pk.to_vec()));
        }
        let refs: Vec<(u32, &[u8])> = roots.iter().map(|(a, k)| (*a, &k[..])).collect();
        if bundle::rooted_service_id(&refs) != sid {
            return Err("roots don't hash to the certificate's SID");
        }

        let field_count = r.u16()?;
        let mut sign_keys: Vec<(u32, Vec<u8>)> = Vec::new();
        let mut blind_key = None;
        let mut retired = false;
        let mut successor = None;
        let mut prev: Option<(u32, &[u8])> = None;
        for _ in 0..field_count {
            let ty = r.u32()?;
            let flags = r.u8()?;
            let len = r.u32()? as usize;
            let value = r.take(len)?;
            if flags & !FLAG_CRITICAL != 0 {
                return Err("reserved field flags set");
            }
            if prev.is_some_and(|p| p >= (ty, value)) {
                return Err("fields out of order");
            }
            prev = Some((ty, value));
            match ty {
                field::SIGN_KEY => {
                    let (a, pk) = key_field(value)?;
                    // The field ordering sorts the big-endian algorithm prefix,
                    // so keys for one algorithm are adjacent.
                    if sign_keys.last().is_some_and(|(b, _)| *b == a) {
                        return Err("two signing keys for one algorithm");
                    }
                    sign_keys.push((a, pk));
                }
                field::BLIND_KEY => {
                    if blind_key.is_some() {
                        return Err("two blind keys");
                    }
                    blind_key = Some(key_field(value)?);
                }
                field::RETIRED => {
                    if !value.is_empty() {
                        return Err("retired field has a value");
                    }
                    if flags != FLAG_CRITICAL {
                        return Err("retired field is not critical");
                    }
                    retired = true;
                }
                field::SUCCESSOR => {
                    if successor.is_some() {
                        return Err("two successor fields");
                    }
                    successor = Some(ServiceId(value.try_into().map_err(|_| "successor is not a SID")?));
                }
                _ if flags & FLAG_CRITICAL != 0 => return Err("unknown critical field"),
                _ => {}
            }
        }
        if sign_keys.is_empty() {
            return Err("certificate names no signing key");
        }
        let body_len = r.consumed_from(bytes);
        // The signatures: a canonical container, checked later.
        bundle::parse_signature(r.0).ok_or("malformed certificate signatures")?;
        Ok(Self {
            bytes: bytes.to_vec(),
            sid,
            seq,
            roots,
            sign_keys,
            blind_key,
            retired,
            successor,
            body_len,
        })
    }

    /// The message the roots sign: `label || len(u32) || body`.
    pub fn signed_message(&self) -> Vec<u8> {
        signed_message(&self.bytes[..self.body_len])
    }

    /// The roots' signature container.
    pub fn signatures(&self) -> &[u8] {
        &self.bytes[self.body_len..]
    }

    /// This certificate's id.
    pub fn id(&self) -> [u8; 32] {
        body_id(&self.bytes[..self.body_len])
    }

    /// The certificate's roots as `(algo, key)` slices.
    pub fn root_refs(&self) -> Vec<(u32, &[u8])> {
        self.roots.iter().map(|(a, k)| (*a, &k[..])).collect()
    }

    /// The signing keys as `(algo, key)` slices.
    pub fn sign_key_refs(&self) -> Vec<(u32, &[u8])> {
        self.sign_keys.iter().map(|(a, k)| (*a, &k[..])).collect()
    }
}

/// A certificate's id: `H("tarnet keyset id v1", cert)`.
///
/// The id covers the body only, not the roots' signatures: a signature
/// entry the trust policy ignores (a root whose algorithm is no longer
/// trusted) could otherwise be rewritten by anyone into a second, equally
/// valid certificate with another id, and that copy reaching a node first
/// would make it refuse the real one. Bytes that aren't a certificate get
/// an id no certificate has.
pub fn cert_id(bytes: &[u8]) -> [u8; 32] {
    match body_len(bytes) {
        Some(n) => body_id(&bytes[..n]),
        None => bundle::h("tarnet keyset id not a certificate", &[bytes]),
    }
}

fn body_id(body: &[u8]) -> [u8; 32] {
    bundle::h("tarnet keyset id v2", &[body])
}

/// Where a certificate's body ends, from its framing alone (nothing else
/// is checked).
fn body_len(bytes: &[u8]) -> Option<usize> {
    fn walk(bytes: &[u8]) -> Result<usize, &'static str> {
        if bytes.len() > MAX_CERT {
            return Err("certificate too large");
        }
        let mut r = Reader(bytes);
        r.u8()?;
        r.take(32)?;
        r.u64()?;
        for _ in 0..r.u8()? {
            r.u32()?;
            let len = r.u32()? as usize;
            r.take(len)?;
        }
        for _ in 0..r.u16()? {
            r.u32()?;
            r.u8()?;
            let len = r.u32()? as usize;
            r.take(len)?;
        }
        Ok(r.consumed_from(bytes))
    }
    walk(bytes).ok()
}

/// The signed message for a certificate body.
pub fn signed_message(body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(SIGNED_LABEL.len() + 4 + body.len());
    m.extend_from_slice(SIGNED_LABEL);
    m.extend_from_slice(&(body.len() as u32).to_be_bytes());
    m.extend_from_slice(body);
    m
}

/// Encode a certificate body (everything the roots sign). `roots` must be
/// strictly increasing by algorithm; fields are sorted here.
pub fn encode_body(seq: u64, roots: &[(u32, &[u8])], mut fields: Vec<Field>) -> Vec<u8> {
    assert!(!roots.is_empty() && roots.len() <= 255);
    assert!(roots.windows(2).all(|w| w[0].0 < w[1].0), "roots out of order");
    fields.sort_by(|a, b| (a.ty, &a.value).cmp(&(b.ty, &b.value)));
    let sid = bundle::rooted_service_id(roots);
    let mut out = vec![VERSION];
    out.extend_from_slice(&sid.0);
    out.extend_from_slice(&seq.to_be_bytes());
    out.push(roots.len() as u8);
    for (a, pk) in roots {
        out.extend_from_slice(&a.to_be_bytes());
        out.extend_from_slice(&(pk.len() as u32).to_be_bytes());
        out.extend_from_slice(pk);
    }
    out.extend_from_slice(&(fields.len() as u16).to_be_bytes());
    for f in &fields {
        out.extend_from_slice(&f.ty.to_be_bytes());
        out.push(f.flags);
        out.extend_from_slice(&(f.value.len() as u32).to_be_bytes());
        out.extend_from_slice(&f.value);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::{algo, encode_signature};

    const SHAKE_PK: [u8; 64] = [1; 64];
    const DSA_PK: [u8; 2592] = [2; 2592];

    fn roots() -> Vec<(u32, &'static [u8])> {
        vec![(algo::MLDSA87, &DSA_PK[..]), (algo::SLHDSA_SHAKE_256S, &SHAKE_PK[..])]
    }

    fn sample(fields: Vec<Field>) -> Vec<u8> {
        let mut c = encode_body(7, &roots(), fields);
        c.extend(encode_signature(&[(algo::MLDSA87, &[0; 4]), (algo::SLHDSA_SHAKE_256S, &[0; 4])]));
        c
    }

    fn sign_key() -> Field {
        Field::key(field::SIGN_KEY, algo::MLDSA65, &[3; 1952])
    }

    #[test]
    fn roundtrip() {
        let bytes = sample(vec![sign_key(), Field::key(field::BLIND_KEY, algo::P521, &[4; 67])]);
        let c = Cert::parse(&bytes).unwrap();
        assert_eq!(c.sid, bundle::rooted_service_id(&roots()));
        assert_eq!(c.seq, 7);
        assert_eq!(c.sign_keys, vec![(algo::MLDSA65, vec![3; 1952])]);
        assert_eq!(c.blind_key, Some((algo::P521, vec![4; 67])));
        assert!(!c.retired);
        assert!(c.signed_message().starts_with(SIGNED_LABEL));
        assert_eq!(c.id(), cert_id(&bytes));
        assert_ne!(c.signatures().len(), 0);
    }

    #[test]
    fn roots_must_hash_to_the_sid() {
        let mut bytes = sample(vec![sign_key()]);
        bytes[1] ^= 1;
        assert_eq!(Cert::parse(&bytes), Err("roots don't hash to the certificate's SID"));
    }

    #[test]
    fn unknown_fields() {
        let ignored = Field {
            ty: 0x0999,
            flags: 0,
            value: vec![1, 2],
        };
        assert!(Cert::parse(&sample(vec![sign_key(), ignored])).is_ok());
        let critical = Field {
            ty: 0x0999,
            flags: FLAG_CRITICAL,
            value: vec![],
        };
        assert_eq!(Cert::parse(&sample(vec![sign_key(), critical])), Err("unknown critical field"));
        let reserved = Field {
            ty: 0x0999,
            flags: 0x80,
            value: vec![],
        };
        assert!(Cert::parse(&sample(vec![sign_key(), reserved])).is_err());
    }

    #[test]
    fn structural_refusals() {
        assert!(Cert::parse(&sample(vec![])).is_err(), "no signing key");
        let two = vec![sign_key(), Field::key(field::SIGN_KEY, algo::MLDSA65, &[5; 1952])];
        assert!(Cert::parse(&sample(two)).is_err(), "two keys for one algorithm");
        let wrong_len = vec![Field::key(field::SIGN_KEY, algo::MLDSA65, &[5; 10])];
        assert!(Cert::parse(&sample(wrong_len)).is_err());
        let bytes = sample(vec![sign_key()]);
        assert!(Cert::parse(&bytes[..bytes.len() - 1]).is_err(), "truncated signatures");
        let mut v = bytes.clone();
        v[0] = 2;
        assert!(Cert::parse(&v).is_err(), "unknown version");
    }

    #[test]
    fn retired_and_successor() {
        let bytes = sample(vec![
            sign_key(),
            Field {
                ty: field::RETIRED,
                flags: FLAG_CRITICAL,
                value: vec![],
            },
            Field {
                ty: field::SUCCESSOR,
                flags: 0,
                value: vec![9; 32],
            },
        ]);
        let c = Cert::parse(&bytes).unwrap();
        assert!(c.retired);
        assert_eq!(c.successor, Some(ServiceId([9; 32])));
    }
}
