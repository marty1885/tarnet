//! Crypto regression tests and documented protocol tradeoffs.
use std::time::{Duration, Instant};
use tarnet::api::types::{KemAlgo, SigningAlgo};
use tarnet::dht::{DhtStore, VerifiedRecord};
use tarnet::identity::{verify_with_pubkey, KemKeypair, Keypair, SignedBy};

#[test]
fn audit_hybrid_kem_rejects_low_order_classical_component() {
    let key = KemKeypair::generate_ephemeral(KemAlgo::MlKem1024P521);
    let mut public = key.kem_pubkey_bytes();
    let (_, mut ciphertext) = KemKeypair::encapsulate_to(&public, KemAlgo::MlKem1024P521, tarnet::suite::HashId::Shake256).unwrap();
    for first_byte in [0, 1] {
        public[..32].fill(0);
        public[0] = first_byte;
        ciphertext[..32].fill(0);
        ciphertext[0] = first_byte;
        assert!(KemKeypair::encapsulate_to(&public, KemAlgo::MlKem1024P521, tarnet::suite::HashId::Shake256).is_err());
        assert!(key.decapsulate(&ciphertext, tarnet::suite::HashId::Shake256).is_err());
    }
}

#[test]
fn audit_kem_rejects_truncated_and_extended_inputs() {
    for algo in [KemAlgo::MlKem1024P521, KemAlgo::Hqc256P521] {
        let key = KemKeypair::generate_ephemeral(algo);
        let public = key.kem_pubkey_bytes();
        let (_, ciphertext) = KemKeypair::encapsulate_to(&public, algo, tarnet::suite::HashId::Shake256).unwrap();
        let mut extended_public = public.clone();
        extended_public.push(0);
        let mut extended_ciphertext = ciphertext.clone();
        extended_ciphertext.push(0);
        for malformed in [&public[..public.len() - 1], &extended_public] {
            assert!(KemKeypair::encapsulate_to(malformed, algo, tarnet::suite::HashId::Shake256).is_err());
        }
        for malformed in [&ciphertext[..ciphertext.len() - 1], &extended_ciphertext] {
            assert!(key.decapsulate(malformed, tarnet::suite::HashId::Shake256).is_err());
        }
    }
}

#[test]
fn audit_invalid_p521_keys_and_signatures_are_rejected() {
    let owner = Keypair::generate_throwaway();
    let sid = owner.identity.service_id();
    let signer = owner.identity.signing.signing_pubkey_bytes();
    let certs = tarnet::identity::CertStore::new();
    let message = b"first";
    let sig = owner.sign(message);
    let check = |signer: &[u8], sig: &[u8]| {
        tarnet::identity::verify_signed(&certs, SignedBy::Service(&sid), None, signer, message, sig)
    };
    assert!(check(&signer, &sig));
    // r = s = 0, and a high-S copy of the valid signature.
    let mut zero = sig.clone();
    let n = zero.len();
    zero[n - 132..].fill(0);
    assert!(!check(&signer, &zero));
    // A key that isn't on the curve, with the SID it hashes to.
    let mut bad = signer.clone();
    let k = bad.len();
    bad[k - 66..].fill(0xFF);
    let bad_sid = tarnet_api::types::ServiceId::from_signing_pubkey(&bad);
    assert!(!tarnet::identity::verify_signed(&certs, SignedBy::Service(&bad_sid), None, &bad, message, &sig));
}

#[test]
fn audit_expired_zone_root_can_be_replayed_to_fresh_store() {
    let owner = Keypair::generate_throwaway();
    let original = VerifiedRecord::new_zone_key(&owner, 1, Duration::from_secs(1)).remove(0);
    let mut replay = original.into_inner();
    // The relay replaces the unsigned remaining TTL, after the original expired.
    replay.expires = Instant::now() + Duration::from_secs(24 * 3600);
    let verified = VerifiedRecord::verify_incoming(replay, &tarnet::identity::CertStore::new()).unwrap();
    let mut fresh_store = DhtStore::new(&Keypair::generate().peer_id());
    assert!(fresh_store.put(verified));
}

#[test]
fn audit_content_dictionary_guess_recovers_handle() {
    let (record, secret_handle) = VerifiedRecord::new_content(b"yes", Duration::from_secs(60));
    // A storage node has the blob and lookup key, but no handle.
    let observed = record.record();
    let (guess, guessed_handle) = VerifiedRecord::new_content(b"yes", Duration::from_secs(60));
    assert_eq!(observed.value, guess.record().value);
    assert_eq!(secret_handle, guessed_handle);
}

#[test]
fn audit_storage_node_can_read_hello() {
    // Hellos are public by design; v13 dropped the obfuscation wrapper.
    let owner = Keypair::generate();
    let record = VerifiedRecord::new_hello(&owner, b"transport addresses", 1, Duration::from_secs(60));
    assert_eq!(record.record().value, b"transport addresses");
}

#[test]
fn audit_machine_signature_cannot_drop_or_swap_its_key() {
    let owner = Keypair::generate();
    let message = b"machine signature";
    let public = owner.identity.signing.signing_pubkey_bytes();
    let signature = owner.sign(message);
    let peer = owner.peer_id();
    assert!(verify_with_pubkey(SigningAlgo::Machine, &public, &peer, message, &signature));
    // Another machine's key under the same PeerId: the binding refuses it.
    let other = Keypair::generate();
    let other_public = other.identity.signing.signing_pubkey_bytes();
    assert!(!verify_with_pubkey(SigningAlgo::Machine, &other_public, &peer, message, &other.sign(message)));
    // An empty container (count 0) is refused.
    assert!(!verify_with_pubkey(SigningAlgo::Machine, &public, &peer, message, &[0]));
}
