//! Signature refusal end to end: with every ML-DSA size refused (the
//! response to a lattice break), machines sign with their committed
//! SLH-DSA backup (~17 KB signatures) and new identities with Falcon-512
//! under SLH-DSA roots. Links, circuits, layer rekeys, signed DHT content,
//! TNS publication and a hidden-service connection must all still work.
//!
//! The refuse list is process-wide, so this is its own test binary.

use std::time::Duration;

mod common;
use common::*;

use tarnet::identity::{policy, Keypair};
use tarnet_api::bundle::algo;
use tarnet_api::service::{ListenerOptions, PortMode};
use tarnet_api::types::{IdentityScheme, PrivacyLevel};

#[test]
fn refusing_the_default_everyday_key_moves_new_identities_on() {
    // Pure check of the defaults; the end-to-end test below sets the
    // process-wide list for good, so this one restores nothing.
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    policy::set_refused(&["ml-dsa-65".into()]).unwrap();
    let d = policy::RootedDefaults::from_names(None, None).expect("starts with only the refusal set");
    assert_eq!(d.signing(), &[algo::MLDSA87]);
    assert!(!d.roots().is_empty());
    // An explicit choice of a refused algorithm is still an error.
    assert!(policy::RootedDefaults::from_names(None, Some(&["ml-dsa-65".into()])).is_err());
}

static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

async fn spawn_chain(count: usize) -> Vec<TestNode> {
    spawn_chain_with(count, || {
        let keypair = Keypair::generate();
        assert!(keypair.sign(b"size").len() > 10_000, "machine didn't move to its SLH-DSA backup");
        keypair
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_ml_dsa_refused_still_carries_the_network() {
    init_log();
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    policy::set_refused(&["ml-dsa-44".into(), "ml-dsa-65".into(), "ml-dsa-87".into()]).unwrap();
    let d = policy::defaults().expect("refusing all ML-DSA leaves defaults");
    assert_eq!(d.signing(), &[algo::FALCON512]);

    let nodes = spawn_chain(5).await;
    let (client, host) = (&nodes[0].node, &nodes[4].node);
    for n in &nodes[..4] {
        assert!(wait_route(host, n.node.peer_id(), Duration::from_secs(30)).await, "host has no route");
    }
    for n in &nodes[1..] {
        assert!(wait_route(client, n.node.peer_id(), Duration::from_secs(30)).await, "client has no route");
    }

    // A multi-hop circuit (CREATED and EXTENDED carry SLH-DSA signatures)
    // and its layer rekeys.
    let circuit = tokio::time::timeout(
        Duration::from_secs(60),
        client.build_circuit(nodes[1].node.peer_id(), vec![nodes[2].node.peer_id(), nodes[3].node.peer_id()]),
    )
    .await
    .expect("circuit build timed out")
    .expect("circuit build failed");
    for _ in 0..2 {
        assert!(client.rekey_circuits_now().await.unwrap() >= 1, "layer rekey failed");
    }
    client.destroy_circuit(circuit).await.unwrap();

    // Signed content: SLH-DSA-signed records stored and read across nodes.
    let handle = host.dht_put_signed_content(b"signed without ml-dsa", 600).await.unwrap();
    let found = wait_for(Duration::from_secs(30), || {
        let (client, handle) = (client.clone(), handle.clone());
        async move {
            client
                .dht_get_signed_content(&handle, Duration::from_secs(5))
                .await
                .iter()
                .any(|(_, v)| v == b"signed without ml-dsa")
        }
    })
    .await;
    assert!(found, "signed content not found from the far end");

    // A hidden identity: Falcon-512 everyday key, SLH-DSA root. Its intro
    // set goes out through TNS and the client reads it back from there.
    let sid = host
        .create_identity("hidden", PrivacyLevel::Hidden { intro_points: 1 }, 2, IdentityScheme::DEFAULT)
        .await
        .unwrap();
    let listener = host
        .circuit_listen(sid, PortMode::ReliableOrdered, "80", ListenerOptions::default())
        .await
        .unwrap();
    if host.hidden_intro_peers(&sid).await.is_empty() {
        host.publish_hidden_service(sid, 1).await.expect("publish_hidden_service failed");
    }
    let mut intro_points = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while intro_points.is_empty() && tokio::time::Instant::now() < deadline {
        intro_points = tarnet::tns::lookup_label(client, &sid, "intro")
            .await
            .into_iter()
            .filter_map(|r| match r {
                tarnet::tns::TnsRecord::IntroductionPoint { relay_peer_id, kem_algo, kem_pubkey, offer } => {
                    Some((relay_peer_id, kem_algo, kem_pubkey, offer))
                }
                _ => None,
            })
            .collect();
        if intro_points.is_empty() {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
    let resolved = !intro_points.is_empty();
    assert!(resolved, "intro set never resolved through TNS");

    let accepting = host.clone();
    let accept = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(90), accepting.circuit_accept(listener.id))
            .await
            .expect("accept timed out")
            .expect("accept failed")
    });
    let conn = tokio::time::timeout(
        Duration::from_secs(90),
        client.connect_via_rendezvous(sid, PortMode::ReliableOrdered, "80", &intro_points, 2),
    )
    .await
    .expect("connect timed out")
    .expect("connect failed");
    let served = accept.await.unwrap();
    conn.send(b"no lattice signatures").await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(30), served.recv()).await.unwrap().unwrap();
    assert_eq!(got, b"no lattice signatures");
    served.send(&[9; 3000]).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(30), conn.recv()).await.unwrap().unwrap();
    assert_eq!(got, [9; 3000]);
}
