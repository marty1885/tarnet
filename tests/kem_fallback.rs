//! The fallback KEM (HQC-256 + P-521) carries real traffic: links, multi-hop
//! circuits, layer rekeys and a hidden-service connection.
//!
//! HQC key shares (~7 KB) and ciphertexts (~14 KB) plus signatures push
//! EXTEND/EXTENDED and handshakes past 16 KB, so this is what catches a
//! message or buffer cap too small for the fallback.
//!
//! The suite policy is process-wide, so this is its own test binary and runs
//! everything in one test, setting the policy for each phase.

use std::sync::Arc;
use std::time::Duration;

use tarnet::identity::Keypair;
use tarnet::node::Node;
use tarnet::suite::{KemAlgo, SuitePolicy};
use tarnet::transport::tcp::TcpDiscovery;
use tarnet_api::service::{ListenerOptions, PortMode};
use tarnet_api::types::{IdentityScheme, PrivacyLevel};

struct TestNode {
    node: Arc<Node>,
    addr: String,
}

async fn spawn_node(bootstrap: Vec<String>) -> TestNode {
    let node = Arc::new(Node::new(Keypair::generate()));
    let disc = TcpDiscovery::bind(&["127.0.0.1:0".into()]).await.unwrap();
    let addr = disc.local_addrs()[0].to_string();
    let n = node.clone();
    tokio::spawn(async move {
        n.run(Box::new(disc), bootstrap, vec![]).await.ok();
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    TestNode { node, addr }
}

async fn wait_for<F, Fut>(timeout: Duration, mut f: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if f().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    false
}

async fn spawn_chain(count: usize) -> Vec<TestNode> {
    let mut nodes = vec![spawn_node(vec![]).await];
    for i in 1..count {
        let bootstrap = vec![nodes[i - 1].addr.clone()];
        nodes.push(spawn_node(bootstrap).await);
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    for i in 0..count - 1 {
        let (a, b) = (nodes[i].node.clone(), nodes[i + 1].node.peer_id());
        let linked = wait_for(Duration::from_secs(10), || {
            let a = a.clone();
            async move { a.connected_peers().await.contains(&b) }
        })
        .await;
        assert!(linked, "node {i} never linked to node {}", i + 1);
    }
    nodes
}

async fn wait_route(node: &Node, peer: tarnet::types::PeerId) -> bool {
    wait_for(Duration::from_secs(15), || {
        let entries = node.routing_entries();
        async move { entries.await.iter().any(|(d, _, _)| *d == peer) }
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fallback_kem_carries_links_circuits_and_hidden_services() {
    let _ = env_logger::builder().is_test(true).try_init();

    // Phase 1: ML-KEM refused everywhere, so every link, CREATE, EXTEND and
    // layer rekey that succeeds ran under HQC.
    tarnet::suite::set_policy(SuitePolicy::refusing(&["mlkem1024_p521".into()]).unwrap());
    let nodes = spawn_chain(4).await;
    let (a, b, c, d) = (&nodes[0].node, &nodes[1].node, &nodes[2].node, &nodes[3].node);
    assert!(wait_route(a, d.peer_id()).await, "no route across the chain");
    let circuit = tokio::time::timeout(
        Duration::from_secs(30),
        a.build_circuit(b.peer_id(), vec![c.peer_id(), d.peer_id()]),
    )
    .await
    .expect("HQC circuit build timed out")
    .expect("HQC circuit build failed");
    assert_eq!(a.circuit_layer_count(circuit).await, Some(2));
    for _ in 0..2 {
        assert!(a.rekey_circuits_now().await.unwrap() >= 1, "HQC layer rekey failed");
    }
    a.destroy_circuit(circuit).await.unwrap();
    // Phase 1's nodes keep running; phase 2 builds a separate chain.

    // Phase 2: HQC preferred (identity keys stay ML-KEM, so it stays
    // accepted): a hidden service over two-hop circuits on both ends.
    tarnet::suite::set_policy(
        SuitePolicy::default().with_kems(vec![KemAlgo::Hqc256P521, KemAlgo::MlKem1024P521]).unwrap(),
    );
    let nodes = spawn_chain(5).await;
    let (client, host) = (&nodes[0].node, &nodes[4].node);
    for n in &nodes[..4] {
        assert!(wait_route(host, n.node.peer_id()).await);
    }
    for n in &nodes[1..] {
        assert!(wait_route(client, n.node.peer_id()).await);
    }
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
    let kp = host.keypair_for_service(&sid).await.unwrap();
    let intro_points: Vec<_> = host
        .hidden_intro_peers(&sid)
        .await
        .into_iter()
        .map(|p| (p, kp.identity.kem.algo().as_u8(), kp.identity.kem.kem_pubkey_bytes(), tarnet::suite::policy().offer()))
        .collect();
    assert!(!intro_points.is_empty());
    let accepting = host.clone();
    let accept = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(60), accepting.circuit_accept(listener.id))
            .await
            .expect("accept timed out")
            .expect("accept failed")
    });
    let conn = tokio::time::timeout(
        Duration::from_secs(60),
        client.connect_via_rendezvous(sid, PortMode::ReliableOrdered, "80", &intro_points, 2),
    )
    .await
    .expect("connect timed out")
    .expect("connect failed");
    let served = accept.await.unwrap();
    conn.send(b"over hqc").await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(20), served.recv()).await.unwrap().unwrap();
    assert_eq!(got, b"over hqc");
    assert!(client.rekey_circuits_now().await.unwrap() >= 1);
    served.send(&[7; 3000]).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(20), conn.recv()).await.unwrap().unwrap();
    assert_eq!(got, [7; 3000]);
}
