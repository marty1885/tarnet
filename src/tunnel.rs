use std::collections::{BTreeSet, HashMap};

use zeroize::Zeroizing;

use crate::crypto::Ratchet;
use crate::suite::{counter_nonce, CipherOps as _, Choice, HashOps as _};
use crate::types::{Error, PeerId, Result};

const TAG_SIZE: usize = 16;
const SEQ_SIZE: usize = 8;
const REPLAY_WINDOW: u64 = 1024;
const TUNNEL_DATA_CONTEXT: &[u8] = b"tarnet tunnel data v4";

/// A tunnel's receive key and replay state.
struct RecvKeys {
    suite: Choice,
    dec: Ratchet,
    recv_highest: Option<u64>,
    recv_seen: BTreeSet<u64>,
}

impl RecvKeys {
    fn new(suite: Choice, key: [u8; 32]) -> Self {
        Self {
            suite,
            dec: Ratchet::new(suite.hash, key),
            recv_highest: None,
            recv_seen: BTreeSet::new(),
        }
    }

    fn check_replay(&self, sequence: u64) -> Result<()> {
        if self.recv_seen.contains(&sequence) {
            return Err(Error::Replay("duplicate tunnel sequence".into()));
        }
        if let Some(highest) = self.recv_highest {
            if sequence <= highest && highest - sequence >= REPLAY_WINDOW {
                return Err(Error::Replay("tunnel sequence outside replay window".into()));
            }
        }
        Ok(())
    }

    fn record_sequence(&mut self, sequence: u64) {
        let highest = self.recv_highest.map_or(sequence, |h| h.max(sequence));
        self.recv_highest = Some(highest);
        self.recv_seen.insert(sequence);
        let oldest = highest.saturating_sub(REPLAY_WINDOW - 1);
        self.recv_seen = self.recv_seen.split_off(&oldest);
    }

    fn open(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let sequence = u64::from_be_bytes(data[..SEQ_SIZE].try_into().unwrap());
        self.check_replay(sequence)?;
        let key = Zeroizing::new(
            self.dec
                .recv_candidate(sequence)
                .ok_or_else(|| Error::Crypto("tunnel message outside the key's epochs".into()))?,
        );
        let plaintext = self
            .suite
            .cipher
            .open(&key, &counter_nonce(sequence), &data_aad(sequence), &data[SEQ_SIZE..])
            .ok_or_else(|| Error::Crypto("tunnel AEAD decryption failed".into()))?;
        // Commit replay and ratchet state only after authentication succeeds.
        // A forged packet with a high sequence number must not advance them.
        self.record_sequence(sequence);
        self.dec.commit(sequence);
        Ok(plaintext)
    }
}

fn data_aad(sequence: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(TUNNEL_DATA_CONTEXT.len() + SEQ_SIZE);
    aad.extend_from_slice(TUNNEL_DATA_CONTEXT);
    aad.extend_from_slice(&sequence.to_be_bytes());
    aad
}

/// Hash of a tunnel key exchange: the response's signed bytes, which hold
/// the initiator's whole signed message (both ends, offer, key, nonce) and
/// the response (choice, ciphertext, nonces). Under `H`, like the other
/// transcripts; the tunnel's keys are derived from it and the KEM secret
/// under the chosen hash.
pub fn kex_transcript(response_signed: &[u8]) -> [u8; 32] {
    tarnet_api::bundle::h("tarnet tunnel v3 transcript", &[response_signed])
}

/// End-to-end encrypted tunnel to a remote peer.
/// Identified by the remote PeerId — one tunnel per peer.
pub struct Tunnel {
    pub remote_peer: PeerId,
    /// Forwarding hints toward `remote_peer` when we have no route to it.
    pub hints: Vec<PeerId>,
    /// The hash and cipher the key exchange chose.
    suite: Choice,
    enc: Ratchet,
    send_seq: u64,
    recv: RecvKeys,
    /// The receive keys of the tunnel this one replaced, kept until this
    /// one is replaced in turn, so messages the peer sent before switching
    /// still decrypt (rekeys lose nothing).
    prev_recv: Option<RecvKeys>,
    /// Responder side: nonces of the key exchanges that created this tunnel
    /// and replaced its predecessors, newest last, so a replay of any of them
    /// can't swap the keys while the tunnel lives.
    pub kex_nonces: Vec<[u8; 32]>,
    /// Responder side: tunnels from key exchanges that would replace this
    /// one, waiting for the initiator to prove it holds their keys (its
    /// first frame under them). A replayed exchange never gets there, so it
    /// can't swap out keys the initiator is using. Newest last.
    pending: Vec<Tunnel>,
    /// Whether we ran the key exchange (and so drive its rekeys).
    is_initiator: bool,
    /// When the keys were made (local monotonic clock).
    created_at: std::time::Instant,
    /// Last time it carried data either way, for eviction.
    last_used: std::time::Instant,
}

/// Key exchanges a tunnel remembers (see [`Tunnel::kex_nonces`]).
const KEX_NONCES_MAX: usize = 64;
/// Replacements a tunnel holds unconfirmed at once (see [`Tunnel::stage`]).
const PENDING_MAX: usize = 4;

impl Tunnel {
    /// Remember the key exchange that (re)created this tunnel.
    pub fn remember_kex(&mut self, nonce: [u8; 32]) {
        if self.kex_nonces.len() >= KEX_NONCES_MAX {
            self.kex_nonces.remove(0);
        }
        self.kex_nonces.push(nonce);
    }

    /// Create a new tunnel from a completed key exchange: keys come from the
    /// KEM secret and the exchange's transcript ([`kex_transcript`]).
    /// `is_initiator` determines which direction gets which keys.
    pub fn new(
        remote_peer: PeerId,
        suite: Choice,
        shared_secret: &[u8; 32],
        transcript: &[u8; 32],
        is_initiator: bool,
    ) -> Self {
        let h = suite.hash;
        let session = h.kdf("tarnet tunnel v3 session", &[shared_secret, transcript]);
        let mut enc = h.kdf("tarnet tunnel i2r_enc", &[&*session]);
        let mut dec = h.kdf("tarnet tunnel r2i_enc", &[&*session]);

        if !is_initiator {
            std::mem::swap(&mut enc, &mut dec);
        }

        let now = std::time::Instant::now();
        Self {
            remote_peer,
            hints: Vec::new(),
            suite,
            enc: Ratchet::new(h, *enc),
            send_seq: 0,
            recv: RecvKeys::new(suite, *dec),
            prev_recv: None,
            kex_nonces: Vec::new(),
            pending: Vec::new(),
            is_initiator,
            created_at: now,
            last_used: now,
        }
    }

    /// Take over from the tunnel this one replaces: its receive keys stay
    /// usable for stragglers, and its key-exchange memory carries on.
    pub fn succeed(&mut self, old: Tunnel) {
        let mut old = old;
        self.prev_recv = Some(std::mem::replace(&mut old.recv, RecvKeys::new(old.suite, [0; 32])));
        self.kex_nonces = std::mem::take(&mut old.kex_nonces);
    }

    /// Responder: hold `new`, from the key exchange `nonce`, until the
    /// initiator's first frame under its keys arrives; this tunnel keeps
    /// carrying traffic both ways meanwhile.
    pub fn stage(&mut self, mut new: Tunnel, nonce: [u8; 32]) {
        self.remember_kex(nonce);
        new.hints = self.hints.clone();
        if self.pending.len() >= PENDING_MAX {
            self.pending.remove(0);
        }
        self.pending.push(new);
    }

    /// Whether this tunnel is due for a fresh key exchange, which only the
    /// side that ran the last one starts (`docs/spec/identity.md`, "Key
    /// lifetime").
    pub fn needs_rekey(&self) -> bool {
        self.is_initiator
            && (self.send_seq >= crate::link::REKEY_INTERVAL
                || self.created_at.elapsed() >= crate::link::REKEY_MAX_AGE)
    }

    /// Encrypt data for sending through the tunnel.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let sequence = self.send_seq;
        self.send_seq = self
            .send_seq
            .checked_add(1)
            .ok_or_else(|| Error::Crypto("tunnel sequence exhausted; rekey required".into()))?;
        // Counter nonce: each direction has its own key and `sequence` never
        // repeats under it (a rekey makes a new tunnel).
        let key = Zeroizing::new(self.enc.send_key(sequence));
        let ciphertext = self
            .suite
            .cipher
            .seal(&key, &counter_nonce(sequence), &data_aad(sequence), plaintext);

        let mut out = Vec::with_capacity(SEQ_SIZE + ciphertext.len());
        out.extend_from_slice(&sequence.to_be_bytes());
        out.extend_from_slice(&ciphertext);
        self.last_used = std::time::Instant::now();
        Ok(out)
    }

    /// Decrypt data received through the tunnel: under the current keys, or
    /// the replaced tunnel's while the peer may still be using them.
    pub fn decrypt(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        if data.len() < SEQ_SIZE + TAG_SIZE {
            return Err(Error::Crypto("tunnel ciphertext too short".into()));
        }
        let plaintext = match self.recv.open(data) {
            Ok(p) => p,
            Err(e) => match self.prev_recv.as_mut().map(|prev| prev.open(data)) {
                Some(Ok(p)) => p,
                _ => {
                    // A frame under a staged replacement's keys proves the
                    // initiator holds them: switch over.
                    let Some((i, p)) = self
                        .pending
                        .iter_mut()
                        .enumerate()
                        .find_map(|(i, t)| t.recv.open(data).ok().map(|p| (i, p)))
                    else {
                        return Err(e);
                    };
                    let mut old = self.pending.remove(i);
                    std::mem::swap(self, &mut old);
                    self.hints = old.hints.clone();
                    self.succeed(old);
                    p
                }
            },
        };
        self.last_used = std::time::Instant::now();
        Ok(plaintext)
    }
}

/// First byte of every tunnel plaintext: a channel message (wire-framed).
pub const PAYLOAD_CHANNEL: u8 = 0;
/// First byte of every tunnel plaintext: raw application data.
pub const PAYLOAD_APP: u8 = 1;
/// First byte of every tunnel plaintext: an empty frame the initiator sends
/// right after a key exchange, so the responder switches to the new keys
/// even when no data is waiting ([`Tunnel::stage`]).
pub const PAYLOAD_CONFIRM: u8 = 2;

/// A tunnel plaintext: `kind(u8) || body`. The kind is explicit, so app data
/// can never be read as a channel message, and a channel message type added
/// later is dropped by old nodes instead of reaching the app as data. Kinds
/// a node doesn't know are dropped.
pub fn frame_payload(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + body.len());
    out.push(kind);
    out.extend_from_slice(body);
    out
}

/// Tunnel table: maps remote PeerId → Tunnel.
/// No relay state — tunnels are pure e2e encryption keyed by peer.
///
/// Bounded: past [`MAX_TUNNELS`], a new tunnel evicts the one used least
/// recently. Tunnels aren't expired by idleness, since the far end can't
/// tell its peer forgot one; under a flood of new initiators, the tunnels
/// in use survive.
pub struct TunnelTable {
    tunnels: HashMap<PeerId, Tunnel>,
}

/// Tunnels held at once.
pub const MAX_TUNNELS: usize = 4096;

impl TunnelTable {
    pub fn new() -> Self {
        Self {
            tunnels: HashMap::new(),
        }
    }

    /// Register a tunnel to a remote peer.
    pub fn add(&mut self, tunnel: Tunnel) {
        if !self.tunnels.contains_key(&tunnel.remote_peer) && self.tunnels.len() >= MAX_TUNNELS {
            if let Some(stale) = self
                .tunnels
                .iter()
                .min_by_key(|(_, t)| t.last_used)
                .map(|(p, _)| *p)
            {
                self.tunnels.remove(&stale);
            }
        }
        self.tunnels.insert(tunnel.remote_peer, tunnel);
    }

    /// Peers whose tunnel is due for a fresh key exchange we should start.
    pub fn rekey_due(&self) -> Vec<PeerId> {
        self.tunnels
            .values()
            .filter(|t| t.needs_rekey())
            .map(|t| t.remote_peer)
            .collect()
    }

    pub fn len(&self) -> usize {
        self.tunnels.len()
    }

    /// Look up a tunnel by remote peer.
    pub fn get(&self, peer: &PeerId) -> Option<&Tunnel> {
        self.tunnels.get(peer)
    }

    pub fn get_mut(&mut self, peer: &PeerId) -> Option<&mut Tunnel> {
        self.tunnels.get_mut(peer)
    }

    /// Remove a tunnel by remote peer.
    pub fn remove(&mut self, peer: &PeerId) -> Option<Tunnel> {
        self.tunnels.remove(peer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SUITE: Choice = Choice {

        hash: crate::suite::HashId::Shake256,
        cipher: crate::suite::CipherId::Serpent,
    };

    #[test]
    fn a_replacement_waits_for_the_initiator_and_a_replay_never_takes_over() {
        let (ia, ib) = (PeerId([1; 32]), PeerId([2; 32]));
        // A live tunnel, both ends.
        let mut a = Tunnel::new(ib, SUITE, &[1; 32], &[3; 32], true);
        let mut b = Tunnel::new(ia, SUITE, &[1; 32], &[3; 32], false);
        // A replayed exchange: the responder builds keys nobody holds.
        b.stage(Tunnel::new(ia, SUITE, &[7; 32], &[7; 32], false), [7; 32]);
        // The live keys keep working both ways.
        assert_eq!(b.decrypt(&a.encrypt(b"still").unwrap()).unwrap(), b"still");
        assert_eq!(a.decrypt(&b.encrypt(b"here").unwrap()).unwrap(), b"here");
        // A genuine rekey: staged, then confirmed by the initiator's first
        // frame under the new keys.
        let mut a2 = Tunnel::new(ib, SUITE, &[9; 32], &[8; 32], true);
        b.stage(Tunnel::new(ia, SUITE, &[9; 32], &[8; 32], false), [9; 32]);
        let reply_before = b.encrypt(b"old keys").unwrap();
        assert_eq!(b.decrypt(&a2.encrypt(&frame_payload(PAYLOAD_CONFIRM, &[])).unwrap()).unwrap(), [PAYLOAD_CONFIRM]);
        assert!(b.pending.is_empty(), "the other staged keys go");
        // The responder now sends under the new keys...
        assert_eq!(a2.decrypt(&b.encrypt(b"new").unwrap()).unwrap(), b"new");
        // ...and still reads what the initiator sent under the old ones.
        assert_eq!(b.decrypt(&a.encrypt(b"late").unwrap()).unwrap(), b"late");
        // A frame sent under the old keys before the switch still opens.
        assert_eq!(a.decrypt(&reply_before).unwrap(), b"old keys");
        // The replayed exchange is remembered: it can't be staged again.
        assert!(b.kex_nonces.contains(&[7; 32]));
    }

    #[test]
    fn keys_bind_the_transcript() {
        let mut a = Tunnel::new(PeerId([2; 32]), SUITE, &[1; 32], &[3; 32], true);
        let mut b = Tunnel::new(PeerId([1; 32]), SUITE, &[1; 32], &[4; 32], false);
        let ct = a.encrypt(b"x").unwrap();
        assert!(b.decrypt(&ct).is_err());
    }

    #[test]
    fn replacement_keeps_stragglers_readable() {
        let (ia, ib) = (PeerId([1; 32]), PeerId([2; 32]));
        let mut a = Tunnel::new(ib, SUITE, &[1; 32], &[3; 32], true);
        let b = Tunnel::new(ia, SUITE, &[1; 32], &[3; 32], false);
        let old_msg = a.encrypt(b"sent before the rekey").unwrap();
        // Both sides switch to a new exchange; the old message arrives late.
        let mut a2 = Tunnel::new(ib, SUITE, &[9; 32], &[8; 32], true);
        let mut b2 = Tunnel::new(ia, SUITE, &[9; 32], &[8; 32], false);
        a2.succeed(a);
        b2.succeed(b);
        assert_eq!(b2.decrypt(&old_msg).unwrap(), b"sent before the rekey");
        let new_msg = a2.encrypt(b"after").unwrap();
        assert_eq!(b2.decrypt(&new_msg).unwrap(), b"after");
        // Replays are still caught, under either key.
        assert!(b2.decrypt(&old_msg).is_err());
        assert!(b2.decrypt(&new_msg).is_err());
    }

    #[test]
    fn only_the_initiator_rekeys_and_only_when_due() {
        let mut a = Tunnel::new(PeerId([2; 32]), SUITE, &[1; 32], &[3; 32], true);
        let b = Tunnel::new(PeerId([1; 32]), SUITE, &[1; 32], &[3; 32], false);
        assert!(!a.needs_rekey());
        a.created_at -= crate::link::REKEY_MAX_AGE;
        assert!(a.needs_rekey());
        let mut b = b;
        b.created_at -= crate::link::REKEY_MAX_AGE;
        assert!(!b.needs_rekey());
    }

    #[test]
    fn the_table_is_bounded_and_keeps_tunnels_in_use() {
        let mut table = TunnelTable::new();
        for i in 0..MAX_TUNNELS as u32 {
            let mut id = [0u8; 32];
            id[..4].copy_from_slice(&i.to_be_bytes());
            table.add(Tunnel::new(PeerId(id), SUITE, &[1; 32], &[0x5a; 32], false));
        }
        // The first is in use; adding one more evicts some other.
        let first = PeerId([0; 32]);
        table.get_mut(&first).unwrap().encrypt(b"x").unwrap();
        table.add(Tunnel::new(PeerId([0xFF; 32]), SUITE, &[1; 32], &[0x5a; 32], false));
        assert_eq!(table.len(), MAX_TUNNELS);
        assert!(table.get(&first).is_some());
        assert!(table.get(&PeerId([0xFF; 32])).is_some());
    }

    #[test]
    fn tunnel_encrypt_decrypt() {
        let shared = [42u8; 32];
        let mut initiator = Tunnel::new(PeerId([2; 32]), SUITE, &shared, &[0x5a; 32], true);
        let mut responder = Tunnel::new(PeerId([1; 32]), SUITE, &shared, &[0x5a; 32], false);

        let msg = b"end-to-end encrypted data";
        let encrypted = initiator.encrypt(msg).unwrap();
        let decrypted = responder.decrypt(&encrypted).unwrap();
        assert_eq!(decrypted, msg);

        let response = b"response through tunnel";
        let enc2 = responder.encrypt(response).unwrap();
        let dec2 = initiator.decrypt(&enc2).unwrap();
        assert_eq!(dec2, response);
    }

    #[test]
    fn tunnel_tamper_detected() {
        let shared = [42u8; 32];
        let mut initiator = Tunnel::new(PeerId([2; 32]), SUITE, &shared, &[0x5a; 32], true);
        let mut responder = Tunnel::new(PeerId([1; 32]), SUITE, &shared, &[0x5a; 32], false);

        let mut encrypted = initiator.encrypt(b"data").unwrap();
        encrypted[SEQ_SIZE] ^= 0xff;
        assert!(responder.decrypt(&encrypted).is_err());
    }

    #[test]
    fn tunnel_accepts_reordering_and_rejects_replay() {
        let shared = [7u8; 32];
        let mut sender = Tunnel::new(PeerId([2; 32]), SUITE, &shared, &[0x5a; 32], true);
        let mut receiver = Tunnel::new(PeerId([1; 32]), SUITE, &shared, &[0x5a; 32], false);
        let first = sender.encrypt(b"first").unwrap();
        let second = sender.encrypt(b"second").unwrap();

        assert_eq!(receiver.decrypt(&second).unwrap(), b"second");
        assert_eq!(receiver.decrypt(&first).unwrap(), b"first");
        assert!(matches!(receiver.decrypt(&first), Err(Error::Replay(_))));
    }

    #[test]
    fn unauthenticated_sequence_does_not_advance_replay_window() {
        let shared = [8u8; 32];
        let mut sender = Tunnel::new(PeerId([2; 32]), SUITE, &shared, &[0x5a; 32], true);
        let mut receiver = Tunnel::new(PeerId([1; 32]), SUITE, &shared, &[0x5a; 32], false);
        let valid = sender.encrypt(b"valid").unwrap();
        let mut forged = valid.clone();
        forged[..SEQ_SIZE].copy_from_slice(&u64::MAX.to_be_bytes());

        assert!(matches!(receiver.decrypt(&forged), Err(Error::Crypto(_))));
        assert_eq!(receiver.decrypt(&valid).unwrap(), b"valid");
    }

    #[test]
    fn tunnel_table_peer_keyed() {
        let mut table = TunnelTable::new();
        let shared = [42u8; 32];
        let peer_a = PeerId([1; 32]);
        let peer_b = PeerId([2; 32]);

        let tunnel_a = Tunnel::new(peer_a, SUITE, &shared, &[0x5a; 32], true);
        let tunnel_b = Tunnel::new(peer_b, SUITE, &shared, &[0x5a; 32], true);

        table.add(tunnel_a);
        table.add(tunnel_b);

        assert!(table.get(&peer_a).is_some());
        assert!(table.get(&peer_b).is_some());
        assert!(table.get(&PeerId([3; 32])).is_none());

        table.remove(&peer_a);
        assert!(table.get(&peer_a).is_none());
        assert!(table.get(&peer_b).is_some());
    }
}
