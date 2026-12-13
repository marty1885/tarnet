//! Helpers shared by the integration test binaries.
#![allow(dead_code)]

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use tarnet::identity::Keypair;
use tarnet::node::Node;
use tarnet::transport::tcp::TcpDiscovery;
use tarnet::types::PeerId;
use tarnet_api::service::{Connection, ListenerOptions, PortMode};
use tarnet_api::types::ServiceId;

pub const TEST_MODE: PortMode = PortMode::ReliableOrdered;

pub fn init_log() {
    let _ = env_logger::builder().is_test(true).try_init();
}

pub struct TestNode {
    pub node: Arc<Node>,
    pub addr: String,
}

/// Spawn a node on an ephemeral localhost TCP port, bootstrapped to `bootstrap`.
pub async fn spawn_node(bootstrap: Vec<String>) -> TestNode {
    spawn_node_with_keys(bootstrap, Keypair::generate()).await
}

pub async fn spawn_node_with_keys(bootstrap: Vec<String>, keypair: Keypair) -> TestNode {
    let node = Arc::new(Node::new(keypair));
    let disc = TcpDiscovery::bind(&["127.0.0.1:0".into()]).await.unwrap();
    let addr = disc.local_addrs()[0].to_string();
    let n = node.clone();
    tokio::spawn(async move {
        n.run(Box::new(disc), bootstrap, vec![]).await.ok();
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    TestNode { node, addr }
}

/// Poll until condition is true, or timeout.
pub async fn wait_for<F, Fut>(timeout: Duration, mut f: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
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

/// Wait until `a` has a direct link to `b`.
pub async fn wait_linked(a: &Arc<Node>, b: &Arc<Node>, timeout: Duration) -> bool {
    let pid_b = b.peer_id();
    wait_for(timeout, || {
        let a = a.clone();
        async move { a.connected_peers().await.contains(&pid_b) }
    })
    .await
}

/// Wait until node has a route to `peer_id`.
pub async fn wait_route(node: &Node, peer_id: PeerId, timeout: Duration) -> bool {
    wait_for(timeout, || {
        let entries = node.routing_entries();
        async move { entries.await.iter().any(|(d, _, _)| *d == peer_id) }
    })
    .await
}

/// Spawn a linear chain A — B — C — D ... with every node's keypair from `keys`.
pub async fn spawn_chain_with(count: usize, mut keys: impl FnMut() -> Keypair) -> Vec<TestNode> {
    assert!(count >= 2);
    let mut nodes = Vec::with_capacity(count);
    nodes.push(spawn_node_with_keys(vec![], keys()).await);
    for i in 1..count {
        let bootstrap = vec![nodes[i - 1].addr.clone()];
        nodes.push(spawn_node_with_keys(bootstrap, keys()).await);
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    // Wait for route propagation across the chain.
    tokio::time::sleep(Duration::from_millis(500 * (count as u64 - 1))).await;
    for i in 0..count - 1 {
        assert!(
            wait_linked(&nodes[i].node, &nodes[i + 1].node, Duration::from_secs(20)).await,
            "node {} should be connected to node {}",
            i,
            i + 1
        );
    }
    nodes
}

/// Spawn a linear chain: A — B — C — D ...
pub async fn spawn_chain(count: usize) -> Vec<TestNode> {
    spawn_chain_with(count, Keypair::generate).await
}

/// Two linked nodes: the second bootstrapped to the first.
pub async fn spawn_pair() -> (TestNode, TestNode) {
    let mut v = spawn_chain(2).await;
    let b = v.pop().unwrap();
    let a = v.pop().unwrap();
    (a, b)
}

/// The node's default identity: a rooted identity that can own a zone and
/// whose key signs its signed DHT content (the machine key does neither).
pub async fn default_identity(node: &Node) -> Keypair {
    let sid = node.default_service_id().await;
    node.keypair_for_service(&sid).await.unwrap()
}

/// Two linked nodes (`a` bootstrapped to `b`) with a "80" circuit connection
/// from `a` to a wildcard listener on `b`: `(a, b, conn_a, conn_b)`.
pub async fn circuit_pair() -> (TestNode, TestNode, Connection, Connection) {
    let b = spawn_node(vec![]).await;
    let listener_b = b
        .node
        .circuit_listen(ServiceId::ALL, TEST_MODE, "80", ListenerOptions::default())
        .await
        .unwrap();
    let nb = b.node.clone();
    let accept_handle = tokio::spawn(async move { nb.circuit_accept(listener_b.id).await.unwrap() });

    let a = spawn_node(vec![b.addr.clone()]).await;
    assert!(
        wait_linked(&a.node, &b.node, Duration::from_secs(10)).await,
        "A could not link to B"
    );

    let service_id_b = b.node.default_service_id().await;
    let conn_a = tokio::time::timeout(
        Duration::from_secs(10),
        a.node
            .circuit_connect(service_id_b, TEST_MODE, "80", Some(b.node.peer_id()), None),
    )
    .await
    .expect("connect timed out")
    .expect("connect failed");
    let conn_b = tokio::time::timeout(Duration::from_secs(10), accept_handle)
        .await
        .expect("accept timed out")
        .expect("accept task failed");
    (a, b, conn_a, conn_b)
}
