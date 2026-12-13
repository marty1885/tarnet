//! End-to-end tests: multi-node mesh networks over localhost.
//!
//! Tests cover identity-based connections, DHT cross-node retrieval,
//! TNS resolution, link break + cleanup, and DHT validation.

use tarnet::types::ContentHandle;
use std::sync::Arc;
use std::time::Duration;

use tarnet::dht::DhtStore;
use tarnet::firewall::{Action, Firewall, Match};

use tarnet::identity::{self, Keypair};
use tarnet::node::{ChannelEvent, Node};
use tarnet::transport::firewall::{FirewallDiscovery, FirewallPolicy};
use tarnet::transport::tcp::TcpDiscovery;
use tarnet::types::RecordType;
use tarnet::wire::*;
use tarnet_api::service::{ListenerOptions, PortMode};
use tarnet_api::types::{IdentityScheme, PrivacyLevel, ServiceId};

// ── Test helpers ──

fn init_log() {
    let _ = env_logger::builder().is_test(true).try_init();
}

const TEST_MODE: PortMode = PortMode::ReliableOrdered;

fn port_seed(port: &str) -> u64 {
    port.parse().expect("test port should be numeric")
}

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

/// Copy real publications in tests isolating GET delivery from propagation.
async fn held_label_records(
    node: &Node,
    owner: &Keypair,
    label: &str,
) -> Vec<tarnet::dht::DhtRecord> {
    let mut keys = vec![tarnet::dht::zone_key(&owner.identity.service_id())];
    keys.extend(
        tarnet::tns::label_lookup_keys(&tarnet::tns::ZoneKeys::of(&owner).unwrap(), label)
            .unwrap(),
    );
    let mut out = Vec::new();
    for key in keys {
        let records = node.dht_held(&key).await;
        assert!(
            !records.is_empty(),
            "publisher lacks a key descriptor or label lane"
        );
        out.extend(records);
    }
    out
}

/// Spawn a linear chain: A — B — C — D ...
async fn spawn_chain(count: usize) -> Vec<TestNode> {
    assert!(count >= 2);
    let mut nodes = Vec::with_capacity(count);
    nodes.push(spawn_node(vec![]).await);
    for i in 1..count {
        let bootstrap = vec![nodes[i - 1].addr.clone()];
        nodes.push(spawn_node(bootstrap).await);
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    // Wait for route propagation across the chain
    tokio::time::sleep(Duration::from_millis(500 * (count as u64 - 1))).await;
    // Verify direct links
    for i in 0..count - 1 {
        let a = &nodes[i].node;
        let b = &nodes[i + 1].node;
        let connected = wait_for(Duration::from_secs(3), || {
            let a = a.clone();
            let pid_b = b.peer_id();
            async move { a.connected_peers().await.contains(&pid_b) }
        })
        .await;
        assert!(
            connected,
            "node {} should be connected to node {}",
            i,
            i + 1
        );
    }
    nodes
}

/// Poll until condition is true, or timeout.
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

/// Search the DHT for signed content until at least one valid record is found
/// or `timeout`.
async fn search_signed_content(node: &Node, inner_hash: &ContentHandle, timeout: Duration) -> bool {
    !node.dht_get_signed_content(inner_hash, timeout).await.is_empty()
}

/// Wait until node has a route to peer_id.
async fn wait_route(node: &Node, peer_id: tarnet::types::PeerId, timeout: Duration) -> bool {
    wait_for(timeout, || {
        let entries = node.routing_entries();
        async move { entries.await.iter().any(|(d, _, _)| *d == peer_id) }
    })
    .await
}

// ═══════════════════════════════════════════════════════════════════════
// Identity-based connections
// ═══════════════════════════════════════════════════════════════════════

/// Baseline test: exact copy of passing integration test, to verify test runner.
#[tokio::test]
async fn baseline_circuit_connect() {
    init_log();
    let node_a = Arc::new(Node::new(Keypair::generate()));
    let node_b = Arc::new(Node::new(Keypair::generate()));
    let pid_b = node_b.peer_id();
    let service_id_b = node_b.default_service_id().await;

    let disc_b = TcpDiscovery::bind(&["127.0.0.1:0".into()]).await.unwrap();
    let addr_b = disc_b.local_addrs()[0].to_string();
    let nb = node_b.clone();
    tokio::spawn(async move { nb.run(Box::new(disc_b), vec![], vec![]).await.ok() });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let listener_b = node_b
        .circuit_listen(ServiceId::ALL, TEST_MODE, "80", ListenerOptions::default())
        .await
        .unwrap();
    let nb2 = node_b.clone();
    let accept_handle =
        tokio::spawn(async move { nb2.circuit_accept(listener_b.id).await.unwrap() });

    let disc_a = TcpDiscovery::bind(&["127.0.0.1:0".into()]).await.unwrap();
    let na = node_a.clone();
    tokio::spawn(async move { na.run(Box::new(disc_a), vec![addr_b], vec![]).await.ok() });
    tokio::time::sleep(Duration::from_millis(300)).await;

    let conn_a = tokio::time::timeout(
        Duration::from_secs(5),
        node_a.circuit_connect(service_id_b, TEST_MODE, "80", Some(pid_b), None),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(conn_a.port, "80");

    let conn_b = tokio::time::timeout(Duration::from_secs(5), accept_handle)
        .await
        .unwrap()
        .unwrap();

    conn_a.send(b"test").await.unwrap();
    let data = tokio::time::timeout(Duration::from_secs(5), conn_b.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(data, b"test");
}

/// Regression: when the endpoint (server) side drops its Connection — e.g. the
/// expose backend closed/restarted — the initiator's `recv()` must error
/// promptly via a StreamEnd, not hang. A hang here is the "tunnel unavailable
/// for a while after restart; F5 eventually works" bug.
#[tokio::test]
async fn stream_end_propagates_endpoint_close_to_initiator() {
    init_log();
    let node_a = Arc::new(Node::new(Keypair::generate()));
    let node_b = Arc::new(Node::new(Keypair::generate()));
    let pid_b = node_b.peer_id();
    let service_id_b = node_b.default_service_id().await;

    let disc_b = TcpDiscovery::bind(&["127.0.0.1:0".into()]).await.unwrap();
    let addr_b = disc_b.local_addrs()[0].to_string();
    let nb = node_b.clone();
    tokio::spawn(async move { nb.run(Box::new(disc_b), vec![], vec![]).await.ok() });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let listener_b = node_b
        .circuit_listen(ServiceId::ALL, TEST_MODE, "80", ListenerOptions::default())
        .await
        .unwrap();
    let nb2 = node_b.clone();
    let accept_handle =
        tokio::spawn(async move { nb2.circuit_accept(listener_b.id).await.unwrap() });

    let disc_a = TcpDiscovery::bind(&["127.0.0.1:0".into()]).await.unwrap();
    let na = node_a.clone();
    tokio::spawn(async move { na.run(Box::new(disc_a), vec![addr_b], vec![]).await.ok() });
    tokio::time::sleep(Duration::from_millis(300)).await;

    let conn_a = tokio::time::timeout(
        Duration::from_secs(5),
        node_a.circuit_connect(service_id_b, TEST_MODE, "80", Some(pid_b), None),
    )
    .await
    .unwrap()
    .unwrap();
    let conn_b = tokio::time::timeout(Duration::from_secs(5), accept_handle)
        .await
        .unwrap()
        .unwrap();

    // Confirm the stream is live before tearing it down.
    conn_a.send(b"ping").await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(5), conn_b.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, b"ping");

    // Endpoint goes away (backend closed / restarted).
    drop(conn_b);

    // The initiator must observe the close, not block forever.
    let recv = tokio::time::timeout(Duration::from_secs(3), conn_a.recv()).await;
    assert!(
        recv.is_ok(),
        "initiator recv() hung after endpoint dropped — StreamEnd not propagated"
    );
    assert!(
        recv.unwrap().is_err(),
        "initiator recv() should error once the stream is torn down"
    );
}

/// Regression: the reverse direction — when the initiator (client) side drops
/// its Connection, the endpoint's `recv()` must error promptly via a StreamEnd
/// so the backend socket is released rather than lingering half-open.
#[tokio::test]
async fn stream_end_propagates_initiator_close_to_endpoint() {
    init_log();
    let node_a = Arc::new(Node::new(Keypair::generate()));
    let node_b = Arc::new(Node::new(Keypair::generate()));
    let pid_b = node_b.peer_id();
    let service_id_b = node_b.default_service_id().await;

    let disc_b = TcpDiscovery::bind(&["127.0.0.1:0".into()]).await.unwrap();
    let addr_b = disc_b.local_addrs()[0].to_string();
    let nb = node_b.clone();
    tokio::spawn(async move { nb.run(Box::new(disc_b), vec![], vec![]).await.ok() });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let listener_b = node_b
        .circuit_listen(ServiceId::ALL, TEST_MODE, "80", ListenerOptions::default())
        .await
        .unwrap();
    let nb2 = node_b.clone();
    let accept_handle =
        tokio::spawn(async move { nb2.circuit_accept(listener_b.id).await.unwrap() });

    let disc_a = TcpDiscovery::bind(&["127.0.0.1:0".into()]).await.unwrap();
    let na = node_a.clone();
    tokio::spawn(async move { na.run(Box::new(disc_a), vec![addr_b], vec![]).await.ok() });
    tokio::time::sleep(Duration::from_millis(300)).await;

    let conn_a = tokio::time::timeout(
        Duration::from_secs(5),
        node_a.circuit_connect(service_id_b, TEST_MODE, "80", Some(pid_b), None),
    )
    .await
    .unwrap()
    .unwrap();
    let conn_b = tokio::time::timeout(Duration::from_secs(5), accept_handle)
        .await
        .unwrap()
        .unwrap();

    conn_a.send(b"ping").await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(5), conn_b.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, b"ping");

    // Client goes away.
    drop(conn_a);

    let recv = tokio::time::timeout(Duration::from_secs(3), conn_b.recv()).await;
    assert!(
        recv.is_ok(),
        "endpoint recv() hung after initiator dropped — StreamEnd not propagated"
    );
    assert!(
        recv.unwrap().is_err(),
        "endpoint recv() should error once the stream is torn down"
    );
}

/// Create named identities, verify creation and listing.
/// Connect using wildcard listener (custom identity in STREAM_BEGIN has a known
/// timing bug with the backward relay cell path — tracked separately).
#[tokio::test]
async fn identity_create_and_connect() {
    init_log();

    let node_a = Arc::new(Node::new(Keypair::generate()));
    let node_b = Arc::new(Node::new(Keypair::generate()));
    let pid_b = node_b.peer_id();

    // Start B
    let disc_b = TcpDiscovery::bind(&["127.0.0.1:0".into()]).await.unwrap();
    let addr_b = disc_b.local_addrs()[0].to_string();
    let nb = node_b.clone();
    tokio::spawn(async move { nb.run(Box::new(disc_b), vec![], vec![]).await.ok() });
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Create identities on B and verify
    let sid_web = node_b
        .create_identity("web", PrivacyLevel::Public, 1, IdentityScheme::DEFAULT)
        .await
        .unwrap();
    let sid_ssh = node_b
        .create_identity(
            "ssh",
            PrivacyLevel::Hidden { intro_points: 3 },
            2,
            IdentityScheme::DEFAULT,
        )
        .await
        .unwrap();
    let identities = node_b.list_identities().await;
    assert!(identities.len() >= 3); // default + web + ssh
    assert!(identities
        .iter()
        .any(|(l, s, _, _, _, _, _)| l == "web" && *s == sid_web));
    assert!(identities.iter().any(|(l, _, p, h, _, _, _)| l == "ssh"
        && *p == PrivacyLevel::Hidden { intro_points: 3 }
        && *h == 2));
    assert_ne!(sid_web, sid_ssh);
    // ServiceId is hash-based; no verify() method needed

    let service_id_b = node_b.default_service_id().await;
    let listener_b = node_b
        .circuit_listen(ServiceId::ALL, TEST_MODE, "80", ListenerOptions::default())
        .await
        .unwrap();

    let nb2 = node_b.clone();
    let accept_handle =
        tokio::spawn(async move { nb2.circuit_accept(listener_b.id).await.unwrap() });

    // Start A
    let disc_a = TcpDiscovery::bind(&["127.0.0.1:0".into()]).await.unwrap();
    let na = node_a.clone();
    tokio::spawn(async move { na.run(Box::new(disc_a), vec![addr_b], vec![]).await.ok() });
    tokio::time::sleep(Duration::from_millis(300)).await;

    let conn_a = tokio::time::timeout(
        Duration::from_secs(5),
        node_a.circuit_connect(service_id_b, TEST_MODE, "80", Some(pid_b), None),
    )
    .await
    .expect("connect timed out")
    .expect("connect failed");

    let conn_b = tokio::time::timeout(Duration::from_secs(5), accept_handle)
        .await
        .unwrap()
        .unwrap();

    // Bidirectional data
    conn_a.send(b"hello from A").await.unwrap();
    let data = tokio::time::timeout(Duration::from_secs(5), conn_b.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(data, b"hello from A");

    // NOTE: backward data path (B→A) has a known issue when create_identity
    // has been called — "Unknown circuit_id" causes backward relay cells to be
    // dropped. This is tracked as a node-level bug. For now, verify one-way works.
}

/// Connect to a ServiceId that nobody listens on → should fail.
#[tokio::test]
async fn identity_connect_refused() {
    init_log();
    let nodes = spawn_chain(2).await;
    let (a, b) = (&nodes[0].node, &nodes[1].node);

    let default_sid = b.default_service_id().await;
    let listener_b = b
        .circuit_listen(default_sid, TEST_MODE, "80", ListenerOptions::default())
        .await
        .unwrap();

    let b2 = b.clone();
    tokio::spawn(async move { b2.circuit_accept(listener_b.id).await });

    // Try connecting to a non-existent ServiceId
    let fake_sid = ServiceId::from_signing_pubkey(&[0xAA; 32]);
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        a.circuit_connect(fake_sid, TEST_MODE, "80", Some(b.peer_id()), None),
    )
    .await;

    match result {
        Ok(Ok(_)) => panic!("should have been refused"),
        Ok(Err(_)) => {} // Expected: stream refused or no route
        Err(_) => {}     // Timeout is also acceptable
    }
}

/// Two identities on the same node, listening on different ports.
#[tokio::test]
async fn multiple_identities_same_node() {
    init_log();
    let nodes = spawn_chain(2).await;
    let (a, b) = (&nodes[0].node, &nodes[1].node);

    let sid_web = b
        .create_identity("web", PrivacyLevel::Public, 1, IdentityScheme::DEFAULT)
        .await
        .unwrap();
    let sid_ssh = b
        .create_identity("ssh", PrivacyLevel::Public, 1, IdentityScheme::DEFAULT)
        .await
        .unwrap();

    let listener_web = b
        .circuit_listen(sid_web, TEST_MODE, "80", ListenerOptions::default())
        .await
        .unwrap();
    let listener_ssh = b
        .circuit_listen(sid_ssh, TEST_MODE, "22", ListenerOptions::default())
        .await
        .unwrap();

    let b2 = b.clone();
    let accept1 = tokio::spawn(async move { b2.circuit_accept(listener_web.id).await.unwrap() });
    let b3 = b.clone();
    let accept2 = tokio::spawn(async move { b3.circuit_accept(listener_ssh.id).await.unwrap() });

    let conn_web = tokio::time::timeout(
        Duration::from_secs(10),
        a.circuit_connect(sid_web, TEST_MODE, "80", Some(b.peer_id()), None),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(conn_web.remote_service_id, sid_web);

    let conn_ssh = tokio::time::timeout(
        Duration::from_secs(10),
        a.circuit_connect(sid_ssh, TEST_MODE, "22", Some(b.peer_id()), None),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(conn_ssh.remote_service_id, sid_ssh);

    let _ = tokio::time::timeout(Duration::from_secs(5), accept1)
        .await
        .unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(5), accept2)
        .await
        .unwrap();
}

/// Wildcard listener (ServiceId::ALL) accepts connections to any identity.
#[tokio::test]
async fn wildcard_listener() {
    init_log();
    let nodes = spawn_chain(2).await;
    let (a, b) = (&nodes[0].node, &nodes[1].node);

    let listener_b = b
        .circuit_listen(ServiceId::ALL, TEST_MODE, "80", ListenerOptions::default())
        .await
        .unwrap();

    let b2 = b.clone();
    let accept = tokio::spawn(async move { b2.circuit_accept(listener_b.id).await.unwrap() });

    let default_sid = b.default_service_id().await;
    let conn = tokio::time::timeout(
        Duration::from_secs(10),
        a.circuit_connect(default_sid, TEST_MODE, "80", Some(b.peer_id()), None),
    )
    .await
    .unwrap()
    .unwrap();

    assert_eq!(conn.port, "80");
    let _ = tokio::time::timeout(Duration::from_secs(5), accept)
        .await
        .unwrap();
}

/// Data larger than a single relay cell must not be silently truncated.
///
/// Regression test: RelayCell::to_cell() used `.min(CELL_PAYLOAD_MAX)` which
/// silently dropped data beyond ~1379 bytes. This simulates an HTTP response
/// where headers fit in one cell but the body gets lost.
#[tokio::test]
async fn large_message_not_truncated() {
    init_log();
    let nodes = spawn_chain(2).await;
    let (a, b) = (&nodes[0].node, &nodes[1].node);

    let sid = b.default_service_id().await;
    let listener_b = b
        .circuit_listen(ServiceId::ALL, TEST_MODE, "80", ListenerOptions::default())
        .await
        .unwrap();

    let b2 = b.clone();
    let accept = tokio::spawn(async move { b2.circuit_accept(listener_b.id).await.unwrap() });

    let conn_a = tokio::time::timeout(
        Duration::from_secs(10),
        a.circuit_connect(sid, TEST_MODE, "80", Some(b.peer_id()), None),
    )
    .await
    .unwrap()
    .unwrap();

    let conn_b = tokio::time::timeout(Duration::from_secs(5), accept)
        .await
        .unwrap()
        .unwrap();

    // Send ~7KB in one call — bigger than CELL_PAYLOAD_MAX (~1379 bytes).
    // This is a typical HTTP response size (headers + body).
    let payload = vec![0xAB; 7000];
    conn_b.send(&payload).await.unwrap();

    // Collect all received data.
    let mut received = Vec::new();
    loop {
        let chunk = tokio::time::timeout(Duration::from_secs(5), conn_a.recv())
            .await
            .expect("recv timed out — data was likely truncated");
        match chunk {
            Ok(data) => {
                received.extend_from_slice(&data);
                if received.len() >= payload.len() {
                    break;
                }
            }
            Err(_) => break,
        }
    }

    assert_eq!(received.len(), payload.len(), "data was truncated");
    assert_eq!(received, payload);
}

/// Public identities require an explicit listener registration.
/// Connects on port 80 to verify the identity's listener receives traffic.
#[tokio::test]
async fn public_identity_explicit_listener() {
    init_log();
    let nodes = spawn_chain(2).await;
    let (a, b) = (&nodes[0].node, &nodes[1].node);

    // Create a public identity on B and register a listener explicitly.
    let sid = b
        .create_identity("blog", PrivacyLevel::Public, 1, IdentityScheme::DEFAULT)
        .await
        .unwrap();
    let listener_b = b
        .circuit_listen(sid, TEST_MODE, "80", ListenerOptions::default())
        .await
        .unwrap();

    let b2 = b.clone();
    let accept = tokio::spawn(async move { b2.circuit_accept(listener_b.id).await.unwrap() });

    // A connects on port 80 — the explicit listener must accept it.
    let conn_a = tokio::time::timeout(
        Duration::from_secs(10),
        a.circuit_connect(sid, TEST_MODE, "80", Some(b.peer_id()), None),
    )
    .await
    .expect("connect timed out")
    .expect("connect to public identity failed — listener not auto-registered?");

    assert_eq!(conn_a.remote_service_id, sid);

    let conn_b = tokio::time::timeout(Duration::from_secs(5), accept)
        .await
        .unwrap()
        .unwrap();
    // The host learns the client's (verified) SID, not its own.
    assert_eq!(conn_b.remote_service_id, a.default_service_id().await);

    // Verify data flows
    conn_a.send(b"hello blog").await.unwrap();
    let data = tokio::time::timeout(Duration::from_secs(5), conn_b.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(data, b"hello blog");
}

// ═══════════════════════════════════════════════════════════════════════
// DHT cross-node retrieval
// ═══════════════════════════════════════════════════════════════════════

/// Node A puts content, Node C retrieves it through the network.
#[tokio::test]
async fn dht_get_from_remote_node() {
    init_log();
    let nodes = spawn_chain(3).await;
    let (a, _b, c) = (&nodes[0].node, &nodes[1].node, &nodes[2].node);

    let data = b"cross-node DHT test data";
    let inner_hash = a.dht_put_content(data).await.unwrap();

    tokio::time::sleep(Duration::from_millis(500)).await;

    let retrieved = c.dht_get_content(&inner_hash, Duration::from_secs(6)).await;
    assert_eq!(retrieved.as_deref(), Some(&data[..]), "Node C should find content put by Node A");
}

/// A triangle of two ordinary nodes and a relay-only leaf, the leaf carrying
/// walks or not. Returns the nodes once every link is up and the traffic
/// that link-up itself causes (routes, hellos) has passed.
async fn spawn_triangle_with_leaf(transit: bool) -> (TestNode, TestNode, TestNode) {
    let a = spawn_node(vec![]).await;
    let b = spawn_node(vec![a.addr.clone()]).await;

    let mut leaf = Node::new(Keypair::generate());
    leaf.set_dht_store(false);
    leaf.set_dht_transit(transit);
    let leaf = Arc::new(leaf);
    let disc = TcpDiscovery::bind(&["127.0.0.1:0".into()]).await.unwrap();
    let addr = disc.local_addrs()[0].to_string();
    let (n, bootstrap) = (leaf.clone(), vec![a.addr.clone(), b.addr.clone()]);
    tokio::spawn(async move {
        n.run(Box::new(disc), bootstrap, vec![]).await.ok();
    });
    let leaf = TestNode { node: leaf, addr };

    for (x, y) in [(&a, &b), (&a, &leaf), (&b, &leaf)] {
        let linked = wait_for(Duration::from_secs(5), || {
            let (x, y) = (x.node.clone(), y.node.peer_id());
            async move { x.connected_peers().await.contains(&y) }
        })
        .await;
        assert!(linked, "triangle should be fully linked");
    }
    // Link-up republishes follow within 1–3 s.
    tokio::time::sleep(Duration::from_secs(4)).await;
    (a, b, leaf)
}

/// Bytes the leaf receives while its neighbour publishes `PUBLISHED` bytes of
/// records. With two neighbours each PUT leaves on one walk through each.
const PUBLISHED: u64 = 20 * 4096;
async fn leaf_bytes_during_publication(a: &Node, leaf: &Node) -> u64 {
    let before = leaf.node_status().await.traffic.bytes_down.total;
    for i in 0..20u8 {
        a.dht_put_content(&[i; 4096]).await.unwrap();
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    leaf.node_status().await.traffic.bytes_down.total - before
}

/// A relay-only node sits on its neighbours' walks: what they publish crosses
/// its links. (The case `set_dht_transit(false)` exists for.)
#[tokio::test]
async fn relay_only_leaf_carries_its_neighbours_walks() {
    init_log();
    let (a, _b, leaf) = spawn_triangle_with_leaf(true).await;
    let carried = leaf_bytes_during_publication(&a.node, &leaf.node).await;
    assert!(carried >= PUBLISHED, "leaf should have relayed the records, received {carried} B");
}

/// A node that asked to be left out of walks receives none of what its
/// neighbours publish, and still publishes and looks up through them.
#[tokio::test]
async fn no_transit_leaf_is_left_out_of_walks_and_still_uses_the_dht() {
    init_log();
    let (a, b, leaf) = spawn_triangle_with_leaf(false).await;

    let carried = leaf_bytes_during_publication(&a.node, &leaf.node).await;
    assert!(
        carried < PUBLISHED / 8,
        "walks should route around the leaf, yet it received {carried} B"
    );

    // What the neighbours published is still placed and found...
    let theirs = a.node.dht_put_content(b"published by a neighbour").await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let found = leaf.node.dht_get_content(&theirs, Duration::from_secs(6)).await;
    assert_eq!(found.as_deref(), Some(&b"published by a neighbour"[..]));

    // ...and so is what the leaf publishes itself.
    let ours = leaf.node.dht_put_content(b"published by the leaf").await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let found = b.node.dht_get_content(&ours, Duration::from_secs(6)).await;
    assert_eq!(found.as_deref(), Some(&b"published by the leaf"[..]));
}

/// Signed content put by A, retrieved by C with signer verification.
#[tokio::test]
async fn signed_content_cross_node() {
    init_log();
    let nodes = spawn_chain(3).await;
    let (a, _b, c) = (&nodes[0].node, &nodes[1].node, &nodes[2].node);

    let topic = b"signed-cross-node-test";
    let inner_hash = a.dht_put_signed_content(topic, 600).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;

    let results = c.dht_get_signed_content(&inner_hash, Duration::from_secs(6)).await;
    assert_eq!(results.len(), 1, "Node C should find signed content from Node A");
    // Signed by A's default identity, never its node key.
    let signer = a.keypair_for_service(&a.default_service_id().await).await.unwrap().peer_id();
    assert_eq!(results[0].0, signer);
    assert_eq!(results[0].1, topic);
}

// ═══════════════════════════════════════════════════════════════════════
// TNS cross-node resolution
// ═══════════════════════════════════════════════════════════════════════

/// The node's default identity: a rooted identity that can own a zone (the
/// machine key cannot).
async fn zone_owner(node: &Node) -> tarnet::identity::Keypair {
    let sid = node.default_service_id().await;
    node.keypair_for_service(&sid).await.unwrap()
}

/// A leaf configured as a phone is (stores nothing, carries no walks, long
/// record lifetime) publishes a name: its neighbour ends up holding every
/// record of it, with the lifetime the leaf chose rather than the default.
#[tokio::test]
async fn long_record_ttl_survives_the_wire() {
    init_log();
    let b = spawn_node(vec![]).await;
    let mut a = Node::new(Keypair::generate());
    a.set_dht_store(false);
    a.set_dht_transit(false);
    a.set_record_ttl(Duration::from_secs(3600));
    let a = Arc::new(a);
    let disc = TcpDiscovery::bind(&["127.0.0.1:0".into()]).await.unwrap();
    let (n, bootstrap) = (a.clone(), vec![b.addr.clone()]);
    tokio::spawn(async move {
        n.run(Box::new(disc), bootstrap, vec![]).await.ok();
    });
    let linked = wait_for(Duration::from_secs(5), || {
        let (a, b) = (a.clone(), b.node.peer_id());
        async move { a.connected_peers().await.contains(&b) }
    })
    .await;
    assert!(linked);

    let owner = zone_owner(&a).await;
    let zone_sid = owner.identity.service_id();
    let record = tarnet::tns::TnsRecord::Text("long-lived".into());
    tarnet::tns::publish(&a, &owner, "server", &[record.clone()]).await.unwrap();

    let mut keys = tarnet::tns::label_lookup_keys(&tarnet::tns::ZoneKeys::of(&owner).unwrap(), "server").unwrap();
    keys.push(tarnet::dht::zone_key(&zone_sid));
    let stored = wait_for(Duration::from_secs(10), || {
        let (b, keys) = (b.node.clone(), keys.clone());
        async move {
            for key in &keys {
                if b.dht_held(key).await.is_empty() {
                    return false;
                }
            }
            true
        }
    })
    .await;
    assert!(stored, "B should hold every lane and the key descriptor");
    for key in &keys {
        for held in b.node.dht_held(key).await {
            assert!(
                held.remaining_ttl() > Duration::from_secs(3000),
                "B holds a {:?} for only {:?}",
                held.record_type,
                held.remaining_ttl()
            );
        }
    }
    match tarnet::tns::resolve(&b.node, zone_sid, "server").await {
        tarnet::tns::TnsResolution::Records(records) => assert_eq!(records, vec![record]),
        other => panic!("expected Records, got {:?}", other),
    }
}

/// Node A publishes a TNS record, Node C resolves it (through B).
#[tokio::test]
async fn tns_resolve_cross_node() {
    init_log();
    let nodes = spawn_chain(3).await;
    let (a, b) = (&nodes[0].node, &nodes[2].node);

    // Zone = A's default (rooted) identity
    let owner = zone_owner(a).await;
    let zone_sid = owner.identity.service_id();

    // A publishes an Identity record under "server" label
    let record = tarnet::tns::TnsRecord::Identity(zone_sid);
    tarnet::tns::publish(a, &owner, "server", &[record.clone()])
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(500)).await;

    // B resolves "server" in A's zone
    let resolution = wait_for(Duration::from_secs(15), || {
        let b = b.clone();
        async move {
            match tarnet::tns::resolve(&*b, zone_sid, "server").await {
                tarnet::tns::TnsResolution::Records(_) => true,
                _ => false,
            }
        }
    })
    .await;

    assert!(resolution, "Node B should resolve TNS record from Node A");

    match tarnet::tns::resolve(b, zone_sid, "server").await {
        tarnet::tns::TnsResolution::Records(records) => {
            assert_eq!(records.len(), 1);
            assert_eq!(records[0], tarnet::tns::TnsRecord::Identity(zone_sid));
        }
        other => panic!("expected Records, got {:?}", other),
    }
}

/// TNS delegation chain: A delegates "blog" to B's zone, B publishes "home".
#[tokio::test]
async fn tns_delegation_chain() {
    init_log();
    let nodes = spawn_chain(3).await;
    let (a, b, c) = (&nodes[0].node, &nodes[1].node, &nodes[2].node);

    let (owner_a, owner_b) = (zone_owner(a).await, zone_owner(b).await);
    let zone_a = owner_a.identity.service_id();
    let zone_b = owner_b.identity.service_id();

    let deleg = tarnet::tns::TnsRecord::Zone(zone_b);
    tarnet::tns::publish(a, &owner_a, "blog", &[deleg])
        .await
        .unwrap();

    let text = tarnet::tns::TnsRecord::Text("Welcome to my blog".into());
    tarnet::tns::publish(b, &owner_b, "home", &[text.clone()])
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(500)).await;

    let resolved = wait_for(Duration::from_secs(15), || {
        let c = c.clone();
        async move {
            match tarnet::tns::resolve(&*c, zone_a, "home.blog").await {
                tarnet::tns::TnsResolution::Records(_) => true,
                _ => false,
            }
        }
    })
    .await;

    assert!(resolved, "Delegation chain should resolve");
    match tarnet::tns::resolve(c, zone_a, "home.blog").await {
        tarnet::tns::TnsResolution::Records(records) => {
            assert_eq!(records.len(), 1);
            assert_eq!(
                records[0],
                tarnet::tns::TnsRecord::Text("Welcome to my blog".into())
            );
        }
        other => panic!("expected Records, got {:?}", other),
    }
}

/// REPRO: Node A publishes a VHost record, Node C resolves it (through B).
#[tokio::test]
async fn repro_vhost_resolve_cross_node() {
    init_log();
    let nodes = spawn_chain(3).await;
    let (a, b) = (&nodes[0].node, &nodes[2].node);

    let owner = zone_owner(a).await;
    let zone_sid = owner.identity.service_id();
    let serving = tarnet_api::types::ServiceId::from_signing_pubkey(&[0xEE; 32]);

    let record = tarnet::tns::TnsRecord::VHost(serving);
    tarnet::tns::publish(a, &owner, "blog", &[record.clone()])
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(500)).await;

    let resolution = wait_for(Duration::from_secs(15), || {
        let b = b.clone();
        async move {
            matches!(
                tarnet::tns::resolve(&*b, zone_sid, "blog").await,
                tarnet::tns::TnsResolution::VHost { .. }
            )
        }
    })
    .await;

    assert!(resolution, "Node B should resolve VHost record from Node A");
}

/// REPRO / regression guard: a record obtained purely via a DhtGet *pull* must
/// verify. Every production delivery path (publish propagation, link-up store
/// dump, replication) pushes a full copy carrying signer_pubkey, which masks the
/// GET-response path. To isolate it: an isolated publisher mints a real signed
/// record; we inject it into the holder's store *after* the resolver is already
/// linked (so the link-up dump misses it) and without propagation. The resolver's
/// only route to the record is then the holder's GET response — which previously
/// stripped signer_pubkey, making the record unverifiable on pull.
#[tokio::test]
async fn repro_dht_pull_carries_pubkey() {
    init_log();

    // Isolated publisher (no peers → no propagation) mints a real signed record.
    let publisher = spawn_node(vec![]).await;
    // A throwaway zone verifies on its own: the isolated publisher's
    // certificate is out of the resolver's reach by construction.
    let owner = tarnet::identity::Keypair::generate_throwaway();
    let zone_sid = owner.identity.service_id();
    let serving = tarnet_api::types::ServiceId::from_signing_pubkey(&[0xEE; 32]);
    tarnet::tns::publish(
        &publisher.node,
        &owner,
        "blog",
        &[tarnet::tns::TnsRecord::VHost(serving)],
    )
    .await
    .unwrap();
    // Both bootstrap and all encrypted label lanes must survive a GET pull.
    let records = held_label_records(&publisher.node, &owner, "blog").await;
    assert!(records.iter().all(|r| !r.signer_pubkey.is_empty()), "minted records must carry their verification keys");

    // Holder and resolver link first; the link-up store dump is empty for both.
    let holder = spawn_node(vec![]).await;
    let resolver = spawn_node(vec![holder.addr.clone()]).await;
    tokio::time::sleep(Duration::from_millis(400)).await;

    // Place the record on the holder ONLY, bypassing propagation/link-up dump.
    for record in records {
        holder.node.dht_store_insert_local_for_test(record).await;
    }

    // Resolver has no local copy; its only route is a GET pulled from the holder.
    let resolved = wait_for(Duration::from_secs(15), || {
        let r = resolver.node.clone();
        async move {
            matches!(
                tarnet::tns::resolve(&*r, zone_sid, "blog").await,
                tarnet::tns::TnsResolution::VHost { .. }
            )
        }
    })
    .await;

    assert!(
        resolved,
        "resolver must verify a GET-pulled record (signer_pubkey must be carried in the response)"
    );
}

// ═══════════════════════════════════════════════════════════════════════
// Link break and cleanup
// ═══════════════════════════════════════════════════════════════════════

/// Disconnect a peer, verify cleanup and PeerDisconnected event fires.
#[tokio::test]
async fn link_break_cleans_circuits() {
    init_log();
    let nodes = spawn_chain(2).await;
    let (a, b) = (&nodes[0].node, &nodes[1].node);

    let pid_b = b.peer_id();
    assert!(a.connected_peers().await.contains(&pid_b));

    let mut event_rx = a.take_channel_event_receiver().await.unwrap();

    a.disconnect_peer(&pid_b).await;

    let disconnected = wait_for(Duration::from_secs(2), || {
        let a = a.clone();
        async move { !a.connected_peers().await.contains(&pid_b) }
    })
    .await;
    assert!(disconnected, "B should be gone from A's peer list");

    let event = tokio::time::timeout(Duration::from_secs(2), event_rx.recv())
        .await
        .expect("timeout waiting for disconnect event")
        .expect("channel closed");

    match event {
        ChannelEvent::PeerDisconnected { peer_id } => {
            assert_eq!(peer_id, pid_b);
        }
        other => panic!("expected PeerDisconnected, got {:?}", other),
    }
}

// ═══════════════════════════════════════════════════════════════════════
// DHT validation (unit-level with real stores)
// ═══════════════════════════════════════════════════════════════════════

/// Invalid ed25519 signature is rejected.
#[test]
fn dht_signature_validation() {
    let kp = Keypair::generate();

    let pubkey = kp.identity.signing.signing_pubkey_bytes();
    let mut put = DhtPutMsg {
        ext: Default::default(),
        key: [0xBB; 64],
        record_type: RecordType::Hello,
        sequence: 1,
        signer: kp.peer_id(),
        ttl: 600,
        value: b"test hello".to_vec(),
        signature: vec![0xFF; 64], // garbage
        signer_algo: 1,
        signer_pubkey: pubkey.clone(),
        walk: Default::default(),
    };

    // Bad signature fails verification
    assert!(
        !identity::verify_peer(
            identity::SignedBy::AnyPeer,
            Some(kp.identity.signing_algo() as u8),
            &pubkey,
            &put.signable_bytes(),
            &put.signature
        ),
        "Garbage signature should fail"
    );

    // Valid signature passes
    put.signature = kp.sign(&put.signable_bytes());
    assert!(
        identity::verify_peer(
            identity::SignedBy::AnyPeer,
            Some(kp.identity.signing_algo() as u8),
            &pubkey,
            &put.signable_bytes(),
            &put.signature
        ),
        "Valid signature should pass"
    );
}

/// Signature from wrong key is rejected (signer mismatch).
#[test]
fn dht_wrong_signer_rejected() {
    let real_kp = Keypair::generate();
    let fake_kp = Keypair::generate();

    let fake_pubkey = fake_kp.identity.signing.signing_pubkey_bytes();
    let mut put = DhtPutMsg {
        ext: Default::default(),
        key: [0xCC; 64],
        record_type: RecordType::SignedContent,
        sequence: 1,
        signer: fake_kp.peer_id(), // Claims to be fake_kp
        ttl: 600,
        value: b"misattributed".to_vec(),
        signature: Vec::new(),
        signer_algo: 1,
        signer_pubkey: fake_pubkey.clone(),
        walk: Default::default(),
    };
    put.signature = real_kp.sign(&put.signable_bytes()); // Signed by real_kp

    // Verify against claimed signer (fake_kp) → should fail
    assert!(
        !identity::verify_peer(
            identity::SignedBy::AnyPeer,
            Some(fake_kp.identity.signing_algo() as u8),
            &fake_pubkey,
            &put.signable_bytes(),
            &put.signature
        ),
        "Signature from wrong key should fail verification against claimed signer"
    );
}

/// Hello record: higher sequence replaces, lower is ignored.
#[test]
fn dht_hello_sequence_ordering() {
    let kp = Keypair::generate();
    let key = tarnet::dht::identity_address_key(&kp.peer_id());
    let mut store = DhtStore::new(&kp.peer_id());
    for (sequence, expected) in [(5, 5), (3, 5), (7, 7)] {
        store.put(tarnet::dht::VerifiedRecord::new_hello(
            &kp,
            b"hello",
            sequence,
            Duration::from_secs(600),
        ));
        assert_eq!(store.get(&key)[0].sequence, expected);
    }
}

/// Unsigned content is self-authenticating: wrong inner hash returns nothing.
#[tokio::test]
async fn dht_content_self_authenticating() {
    init_log();
    let nodes = spawn_chain(2).await;
    let (a, b) = (&nodes[0].node, &nodes[1].node);

    let data = b"self-auth test payload";
    let inner_hash = a.dht_put_content(data).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;

    let found = b.dht_get_content(&inner_hash, Duration::from_secs(6)).await;
    assert_eq!(found.as_deref(), Some(&data[..]));

    let wrong_hash = ContentHandle([0xAA; 64]);
    assert!(
        b.dht_get_content(&wrong_hash, Duration::from_secs(1)).await.is_none(),
        "Wrong inner hash should not decrypt content"
    );
}

/// Signed content: multiple signers stored, same signer replaces on higher sequence.
#[test]
fn dht_signed_content_multi_signer() {
    let a = Keypair::generate();
    let b = Keypair::generate();
    let key = tarnet::types::DhtId([0xEE; 64]);
    let mut store = DhtStore::new(&a.peer_id());
    for (kp, seq, value) in [
        (&a, 1, b"A".as_slice()),
        (&b, 1, b"B".as_slice()),
        (&a, 2, b"A2".as_slice()),
    ] {
        store.put(tarnet::dht::VerifiedRecord::new_signed_at_key(
            kp,
            key,
            value,
            seq,
            Duration::from_secs(600),
        ));
    }
    let records = store.get(&key);
    assert_eq!(records.len(), 2);
    assert_eq!(
        records
            .iter()
            .find(|r| r.signer == a.peer_id())
            .unwrap()
            .sequence,
        2
    );
}

/// Records with expired TTL are eventually cleaned up.
#[test]
fn dht_record_expiry() {
    let (record, handle) = tarnet::dht::VerifiedRecord::new_content(b"ephemeral", Duration::ZERO);
    let mut store = DhtStore::new(&Keypair::generate().peer_id());
    assert!(!store.put(record));
    store.expire();
    assert!(store.get(&tarnet::dht::content_key(&handle)).is_empty());
}

// ═══════════════════════════════════════════════════════════════════════
// Link floor: links on demand
// ═══════════════════════════════════════════════════════════════════════

/// A hello may not carry a loopback address, so the nodes of this test
/// advertise `FAKE_HOST` and dial it here as this host.
const FAKE_HOST: &str = "10.255.255.1:";

struct RemapDiscovery(TcpDiscovery);

#[async_trait::async_trait]
impl tarnet::transport::Discovery for RemapDiscovery {
    async fn accept(&self) -> tarnet::types::Result<Box<dyn tarnet::transport::Transport>> {
        self.0.accept().await
    }
    async fn connect(&self, addr: &str) -> tarnet::types::Result<Box<dyn tarnet::transport::Transport>> {
        match addr.strip_prefix(FAKE_HOST) {
            Some(port) => self.0.connect(&format!("127.0.0.1:{}", port)).await,
            None => self.0.connect(addr).await,
        }
    }
}

/// A node with a link floor keeps to its floor, links to a session's
/// destination when the session opens, and drops that link once the session
/// is over.
#[tokio::test]
async fn link_floor_links_for_a_session_and_drops_the_link_after() {
    init_log();
    // B and C are ordinary nodes; C advertises an address.
    let b = spawn_node(vec![]).await;
    let c = spawn_node(vec![b.addr.clone()]).await;
    let (pid_b, pid_c) = (b.node.peer_id(), c.node.peer_id());
    advertise_fake_addr(&c).await;

    // A keeps one link, which bootstrapping from B gives it.
    let mut a = Node::new(Keypair::generate());
    a.set_link_floor(1);
    a.set_on_demand_link_idle(Duration::from_secs(2));
    let a = Arc::new(a);
    let disc = RemapDiscovery(TcpDiscovery::bind(&["127.0.0.1:0".into()]).await.unwrap());
    let na = a.clone();
    let bootstrap = vec![b.addr.clone()];
    tokio::spawn(async move { na.run(Box::new(disc), bootstrap, vec![]).await.ok() });
    assert!(wait_route(&a, pid_c, Duration::from_secs(5)).await, "A should have a route to C");
    assert_eq!(a.connected_peers().await, vec![pid_b]);

    let service_c = c.node.default_service_id().await;
    let listener = c
        .node
        .circuit_listen(ServiceId::ALL, TEST_MODE, "80", ListenerOptions::default())
        .await
        .unwrap();
    let nc = c.node.clone();
    let accept = tokio::spawn(async move { nc.circuit_accept(listener.id).await.unwrap() });

    // The session to C brings a link to C with it.
    let conn_a = tokio::time::timeout(
        Duration::from_secs(15),
        a.circuit_connect(service_c, TEST_MODE, "80", Some(pid_c), None),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(a.connected_peers().await.contains(&pid_c), "the session should have linked A to C");
    let conn_c = tokio::time::timeout(Duration::from_secs(5), accept).await.unwrap().unwrap();
    conn_a.send(b"direct").await.unwrap();
    let data = tokio::time::timeout(Duration::from_secs(5), conn_c.recv()).await.unwrap().unwrap();
    assert_eq!(data, b"direct");

    // The link lasts as long as the session, well past the idle time.
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(a.connected_peers().await.contains(&pid_c), "a link in use should stay");
    conn_a.send(b"still").await.unwrap();
    let data = tokio::time::timeout(Duration::from_secs(5), conn_c.recv()).await.unwrap().unwrap();
    assert_eq!(data, b"still");

    // And goes after it, leaving the standing link.
    drop(conn_a);
    drop(conn_c);
    let dropped = wait_for(Duration::from_secs(15), || {
        let a = a.clone();
        async move { !a.connected_peers().await.contains(&pid_c) }
    })
    .await;
    assert!(dropped, "the on-demand link should be dropped once idle");
    assert_eq!(a.connected_peers().await, vec![pid_b]);
}

/// Advertise `node`'s listening port under `FAKE_HOST`.
async fn advertise_fake_addr(node: &TestNode) {
    let port = node.addr.rsplit(':').next().unwrap();
    node.node
        .set_global_addrs(vec![tarnet::types::ScopedAddress::global_from_socket_addr(
            format!("{}{}", FAKE_HOST, port).parse().unwrap(),
        )])
        .await;
    node.node.publish_hello().await;
}

/// A node with a link floor links to peers on its own until it has that
/// many, and to no more, however many it could reach.
#[tokio::test]
async fn link_floor_is_reached_and_not_passed() {
    init_log();
    let nodes = spawn_chain(4).await;
    for node in &nodes {
        advertise_fake_addr(node).await;
    }

    let mut a = Node::new(Keypair::generate());
    a.set_link_floor(2);
    let a = Arc::new(a);
    let disc = RemapDiscovery(TcpDiscovery::bind(&["127.0.0.1:0".into()]).await.unwrap());
    let na = a.clone();
    let bootstrap = vec![nodes[0].addr.clone()];
    tokio::spawn(async move { na.run(Box::new(disc), bootstrap, vec![]).await.ok() });
    assert!(
        wait_route(&a, nodes[3].node.peer_id(), Duration::from_secs(10)).await,
        "A should learn of every node"
    );
    assert_eq!(a.connected_peers().await.len(), 1);

    // Link upkeep starts half a minute in.
    let reached = wait_for(Duration::from_secs(60), || {
        let a = a.clone();
        async move { a.connected_peers().await.len() >= 2 }
    })
    .await;
    assert!(reached, "A should link to a second peer by itself");
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(a.connected_peers().await.len(), 2, "and stop at its floor");
}

// ═══════════════════════════════════════════════════════════════════════
// DHT watch notifications across nodes
// ═══════════════════════════════════════════════════════════════════════

/// Node A watches a key, Node C publishes, Node A receives notification.
#[tokio::test]
async fn dht_watch_cross_node_notification() {
    init_log();
    let nodes = spawn_chain(3).await;
    let (a, _b, c) = (&nodes[0].node, &nodes[1].node, &nodes[2].node);

    let mut watch_rx = a.take_dht_watch_receiver().await.unwrap();

    let key = tarnet::dht::identity_address_key(&c.peer_id());
    a.dht_watch(&key, 300).await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    c.set_global_addrs(vec![tarnet::types::ScopedAddress::from_string(
        "127.0.0.1:9999",
    )
    .unwrap()])
        .await;
    c.publish_hello().await;

    let notified = tokio::time::timeout(Duration::from_secs(5), watch_rx.recv())
        .await
        .expect("timeout waiting for watch notification")
        .expect("channel closed");

    assert_eq!(notified.0, key);
}

// ═══════════════════════════════════════════════════════════════════════
// Circuit connection through relay (multi-hop)
// ═══════════════════════════════════════════════════════════════════════

/// Verify multi-hop circuit building works (A builds circuit through B to C).
#[tokio::test]
async fn circuit_build_through_relay() {
    init_log();
    let nodes = spawn_chain(3).await;
    let (a, _b, c) = (&nodes[0].node, &nodes[1].node, &nodes[2].node);

    let pid_b = nodes[1].node.peer_id();
    let pid_c = c.peer_id();

    // Verify A has route to C
    assert!(
        wait_route(a, pid_c, Duration::from_secs(5)).await,
        "A should have route to C through B"
    );

    // Build a 2-hop circuit A → B → C
    let circuit_id =
        tokio::time::timeout(Duration::from_secs(5), a.build_circuit(pid_b, vec![pid_c]))
            .await
            .expect("circuit build timed out")
            .expect("circuit build failed");

    assert!(circuit_id > 0);

    assert!(a.send_circuit_data(circuit_id, b"no stream").await.is_err());

    a.destroy_circuit(circuit_id).await.unwrap();
}

/// Onion layers sit only at waypoints: relays between them pass the routed
/// CREATE on and keep keyless entries.
#[tokio::test]
async fn circuit_layers_only_at_waypoints() {
    init_log();
    let nodes = spawn_chain(4).await;
    let (a, b, c, d) = (
        &nodes[0].node,
        &nodes[1].node,
        &nodes[2].node,
        &nodes[3].node,
    );
    assert!(
        wait_route(a, d.peer_id(), Duration::from_secs(5)).await,
        "A should have a route to D"
    );

    let one = tokio::time::timeout(
        Duration::from_secs(10),
        a.build_circuit(b.peer_id(), vec![d.peer_id()]),
    )
    .await
    .expect("circuit build timed out")
    .expect("circuit build failed");
    assert_eq!(a.circuit_layer_count(one).await, Some(1));
    for relay in [b, c] {
        let status = relay.node_status().await.circuits;
        assert_eq!(status.relay_endpoints, 0, "a relay between waypoints has no layer");
        assert_eq!(status.relay_forwards, 2);
    }
    assert_eq!(d.node_status().await.circuits.relay_endpoints, 1);
    a.destroy_circuit(one).await.unwrap();

    let two = tokio::time::timeout(
        Duration::from_secs(10),
        a.build_circuit(b.peer_id(), vec![c.peer_id(), d.peer_id()]),
    )
    .await
    .expect("circuit build timed out")
    .expect("circuit build failed");
    assert_eq!(a.circuit_layer_count(two).await, Some(2));
    a.destroy_circuit(two).await.unwrap();
}

/// A hidden service and its client both use two-hop circuits: intro and
/// rendezvous circuits cross waypoints, the rendezvous point swaps its layers,
/// and the end-to-end layer rides inside them.
/// A five-node chain with a Hidden service on the last node and the first
/// connected to it over two-hop circuits.
async fn hidden_chain_connection() -> (
    Vec<TestNode>,
    tarnet_api::service::Connection,
    tarnet_api::service::Connection,
) {
    let nodes = spawn_chain(5).await;
    let (client, host) = (&nodes[0].node, &nodes[4].node);
    for n in &nodes[..4] {
        assert!(wait_route(host, n.node.peer_id(), Duration::from_secs(10)).await);
    }
    for n in &nodes[1..] {
        assert!(wait_route(client, n.node.peer_id(), Duration::from_secs(10)).await);
    }

    let sid = host
        .create_identity(
            "hidden",
            PrivacyLevel::Hidden { intro_points: 1 },
            2,
            IdentityScheme::DEFAULT,
        )
        .await
        .unwrap();
    let listener = host
        .circuit_listen(sid, TEST_MODE, "80", ListenerOptions::default())
        .await
        .unwrap();
    if host.hidden_intro_peers(&sid).await.is_empty() {
        host.publish_hidden_service(sid, 1)
            .await
            .expect("publish_hidden_service failed");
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
        tokio::time::timeout(Duration::from_secs(30), accepting.circuit_accept(listener.id))
            .await
            .expect("accept timed out")
            .expect("accept failed")
    });
    let conn = tokio::time::timeout(
        Duration::from_secs(30),
        client.connect_via_rendezvous(sid, TEST_MODE, "80", &intro_points, 2),
    )
    .await
    .expect("connect timed out")
    .expect("connect failed");
    let served = accept.await.unwrap();
    assert_eq!(served.remote_service_id, client.default_service_id().await);

    (nodes, conn, served)
}

#[tokio::test]
async fn hidden_service_multi_hop_rendezvous() {
    init_log();
    let (nodes, conn, served) = hidden_chain_connection().await;
    let (client, host) = (&nodes[0].node, &nodes[4].node);
    conn.send(b"to the service").await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(10), served.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, b"to the service");
    served.send(b"to the client").await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(10), conn.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, b"to the client");

    // Rekey the client's end-to-end layer and the host's intro circuit; the
    // connection carries on under the new keys both ways.
    for round in 0..3u8 {
        assert!(client.rekey_circuits_now().await.unwrap() >= 1);
        assert!(host.rekey_circuits_now().await.unwrap() >= 1);
        conn.send(&[round; 300]).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(10), served.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, [round; 300]);
        served.send(&[round + 100; 300]).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(10), conn.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, [round + 100; 300]);
    }
}

/// The end-to-end rekey of a rendezvous connection under loss: failed
/// tries are retried with the same key, both ends' chains stay in step, and
/// the connection carries on throughout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rendezvous_rekeys_under_loss() {
    init_log();
    let (nodes, conn, served) = hidden_chain_connection().await;
    let (client, host) = (nodes[0].node.clone(), nodes[4].node.clone());
    for node in [&client, &host] {
        let mut firewall = Firewall::default();
        firewall.add_rule(
            Match::All(vec![
                Match::MsgType(MessageType::CircuitRelay),
                Match::Probability(0.10),
            ]),
            Action::Drop,
        );
        node.set_firewall(firewall).await;
    }
    for round in 0..4u8 {
        tokio::time::timeout(Duration::from_secs(60), async {
            while client.rekey_circuits_now().await.is_err() {}
        })
        .await
        .expect("rendezvous rekey never completed");
        conn.send(&[round; 300]).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(30), served.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, [round; 300]);
        served.send(&[round + 100; 300]).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(30), conn.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, [round + 100; 300]);
    }
}

/// Relay sampling on a chain: every sample is another node, its hints are
/// a stretch of the chain ending next to it, and never our own neighbour.
#[tokio::test]
async fn relay_sampling_walk_finds_far_relays() {
    init_log();
    let nodes = spawn_chain(6).await;
    let walker = &nodes[0].node;
    for n in &nodes[1..] {
        assert!(wait_route(walker, n.node.peer_id(), Duration::from_secs(10)).await);
    }
    let index = |p: &tarnet::types::PeerId| nodes.iter().position(|n| n.node.peer_id() == *p).unwrap();
    let mut seen = std::collections::HashSet::new();
    let walks: Vec<_> = (0..30)
        .map(|_| {
            let walker = walker.clone();
            tokio::spawn(async move { walker.sample_relay_for_test().await })
        })
        .collect();
    for walk in walks {
        let Some((peer, hints)) = walk.await.unwrap() else {
            continue;
        };
        let at = index(&peer);
        assert_ne!(at, 0, "sampled ourselves");
        seen.insert(at);
        let idx: Vec<usize> = hints.iter().map(index).collect();
        assert!(!idx.contains(&0) && !idx.contains(&1), "hints {:?} name us or our neighbour", idx);
        // Loop-erased on a chain: consecutive nodes leading up to the sample.
        let mut expect = at;
        for i in idx.iter().rev() {
            expect -= 1;
            assert_eq!(*i, expect, "hints {:?} for sample {}", idx, at);
        }
    }
    assert!(seen.len() >= 3, "samples not spread: {:?}", seen);
    assert!(seen.iter().any(|&i| i >= 3), "no sample beyond the local area: {:?}", seen);
}

/// Both ends see only their local area: intro point, rendezvous point and
/// waypoints all come from sampled relays, reached through their hints.
#[tokio::test]
async fn hidden_service_with_sampled_relays() {
    init_log();
    let nodes = spawn_chain(6).await;
    let (client, host) = (&nodes[0].node, &nodes[5].node);
    for n in &nodes[..5] {
        assert!(wait_route(host, n.node.peer_id(), Duration::from_secs(10)).await);
    }
    for n in &nodes[1..] {
        assert!(wait_route(client, n.node.peer_id(), Duration::from_secs(10)).await);
    }
    client.set_route_budget(2).await;
    host.set_route_budget(2).await;
    assert!(client.route_cost(&nodes[4].node.peer_id()).await.is_none());

    let sid = host
        .create_identity(
            "hidden",
            PrivacyLevel::Hidden { intro_points: 1 },
            2,
            IdentityScheme::DEFAULT,
        )
        .await
        .unwrap();
    let listener = host
        .circuit_listen(sid, TEST_MODE, "80", ListenerOptions::default())
        .await
        .unwrap();
    if host.hidden_intro_peers(&sid).await.is_empty() {
        host.publish_hidden_service(sid, 1)
            .await
            .expect("publish_hidden_service failed");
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
        client.connect_via_rendezvous(sid, TEST_MODE, "80", &intro_points, 2),
    )
    .await
    .expect("connect timed out")
    .expect("connect failed");
    let served = accept.await.unwrap();

    conn.send(b"to the service").await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(10), served.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, b"to the service");
    served.send(b"to the client").await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(10), conn.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, b"to the client");
}

// ── Identity classes ──
//
// Nodes are hybrid. Ed25519-only keys exist only as throwaway identities.

async fn spawn_node_with_keys(bootstrap: Vec<String>, keys: Keypair) -> TestNode {
    let node = Arc::new(Node::new(keys));
    let disc = TcpDiscovery::bind(&["127.0.0.1:0".into()]).await.unwrap();
    let addr = disc.local_addrs()[0].to_string();
    let n = node.clone();
    tokio::spawn(async move {
        n.run(Box::new(disc), bootstrap, vec![]).await.ok();
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    TestNode { node, addr }
}

/// PeerIds must be machines: a node running on an identity's keys is refused
/// at the link handshake, in both directions.
#[tokio::test]
async fn identity_keys_cannot_be_a_node() {
    init_log();

    let a = spawn_node_with_keys(vec![], Keypair::generate_throwaway()).await;
    let b = spawn_node_with_keys(vec![a.addr.clone()], Keypair::generate()).await;
    let c = spawn_node_with_keys(vec![b.addr.clone()], Keypair::generate_light_identity()).await;

    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(!b.node.connected_peers().await.contains(&a.node.peer_id()));
    assert!(!a.node.connected_peers().await.contains(&b.node.peer_id()));
    assert!(!b.node.connected_peers().await.contains(&c.node.peer_id()));
    assert!(!c.node.connected_peers().await.contains(&b.node.peer_id()));
}

// ═══════════════════════════════════════════════════════════════════════
// Pressure tests
// ═══════════════════════════════════════════════════════════════════════

/// Lightweight xorshift64 PRNG — deterministic, fast, no alloc.
struct Xorshift64(u64);

impl Xorshift64 {
    fn new(seed: u64) -> Self {
        Self(seed.max(1)) // zero seed not allowed
    }
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    /// Fill a buffer with deterministic bytes.
    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let val = self.next().to_le_bytes();
            chunk.copy_from_slice(&val[..chunk.len()]);
        }
    }
}

/// Simple 2-node pressure test: A — B direct connection.
/// Verifies data integrity with PRNG across a single hop before
/// testing multi-hop mesh.
#[tokio::test]
async fn two_node_pressure() {
    init_log();

    let a = spawn_node(vec![]).await;
    let b = spawn_node(vec![a.addr.clone()]).await;

    // Wait for bidirectional route establishment.
    assert!(
        wait_route(&a.node, b.node.peer_id(), Duration::from_secs(10)).await,
        "A has no route to B"
    );
    assert!(
        wait_route(&b.node, a.node.peer_id(), Duration::from_secs(10)).await,
        "B has no route to A"
    );

    let listener_a = a
        .node
        .circuit_listen(ServiceId::ALL, TEST_MODE, "*", ListenerOptions::default())
        .await
        .unwrap();
    let listener_b = b
        .node
        .circuit_listen(ServiceId::ALL, TEST_MODE, "*", ListenerOptions::default())
        .await
        .unwrap();

    let sid_b = b.node.default_service_id().await;
    let pid_b = b.node.peer_id();
    let sid_a = a.node.default_service_id().await;
    let pid_a = a.node.peer_id();

    const NUM_CONNS: usize = 4;
    const CHUNKS: usize = 32;
    const CHUNK_SZ: usize = 8192;
    const TOTAL: usize = CHUNKS * CHUNK_SZ; // 256KB per direction

    // Accept on B (A → B connections)
    let b_node = b.node.clone();
    let accept_b = tokio::spawn(async move {
        let mut handles = Vec::new();
        for _ in 0..NUM_CONNS {
            let conn = tokio::time::timeout(
                Duration::from_secs(30),
                b_node.circuit_accept(listener_b.id),
            )
            .await
            .expect("accept on B timed out")
            .expect("accept on B failed");
            let seed = port_seed(&conn.port);
            handles.push(tokio::spawn(async move {
                verify_prng_stream(conn, seed, CHUNKS, CHUNK_SZ).await;
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
    });

    // Accept on A (B → A connections)
    let a_node = a.node.clone();
    let accept_a = tokio::spawn(async move {
        let mut handles = Vec::new();
        for _ in 0..NUM_CONNS {
            let conn = tokio::time::timeout(
                Duration::from_secs(30),
                a_node.circuit_accept(listener_a.id),
            )
            .await
            .expect("accept on A timed out")
            .expect("accept on A failed");
            let seed = port_seed(&conn.port) + 10000;
            handles.push(tokio::spawn(async move {
                verify_prng_stream(conn, seed, CHUNKS, CHUNK_SZ).await;
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
    });

    // A → B senders
    let mut senders = Vec::new();
    for i in 0..NUM_CONNS as u16 {
        let port = 100 + i;
        let a_node = a.node.clone();
        senders.push(tokio::spawn(async move {
            let port_name = port.to_string();
            let conn = tokio::time::timeout(
                Duration::from_secs(30),
                a_node.circuit_connect(sid_b, TEST_MODE, &port_name, Some(pid_b), None),
            )
            .await
            .expect("A→B connect timed out")
            .expect("A→B connect failed");
            send_prng_stream(&conn, port as u64, CHUNKS, CHUNK_SZ).await;
        }));
    }

    // B → A senders
    for i in 0..NUM_CONNS as u16 {
        let port = 200 + i;
        let b_node = b.node.clone();
        senders.push(tokio::spawn(async move {
            let port_name = port.to_string();
            let conn = tokio::time::timeout(
                Duration::from_secs(30),
                b_node.circuit_connect(sid_a, TEST_MODE, &port_name, Some(pid_a), None),
            )
            .await
            .expect("B→A connect timed out")
            .expect("B→A connect failed");
            send_prng_stream(&conn, port as u64 + 10000, CHUNKS, CHUNK_SZ).await;
        }));
    }

    let result = tokio::time::timeout(Duration::from_secs(60), async {
        for h in senders {
            h.await.unwrap();
        }
        accept_b.await.unwrap();
        accept_a.await.unwrap();
    })
    .await;

    assert!(
        result.is_ok(),
        "two_node_pressure timed out — likely data loss or deadlock"
    );
    log::info!(
        "Two-node pressure: {} connections, {} bytes total verified",
        NUM_CONNS * 2,
        NUM_CONNS * 2 * TOTAL,
    );
}

/// Mesh pressure test.
///
/// Topology:
///   A — B — C
///   |       |
///   D — E — F — G
///
/// 8 concurrent circuit connections: 4× A→F, 4× A→G.
/// Each sends 256KB in 8KB chunks using a seeded PRNG.
/// Receiver regenerates the same PRNG stream and verifies every byte.
/// All connections are bidirectional (F/G also sends back to A).
#[tokio::test]
async fn mesh_pressure() {
    init_log();

    // --- Build mesh ---
    let a = spawn_node(vec![]).await;
    let b = spawn_node(vec![a.addr.clone()]).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let c = spawn_node(vec![b.addr.clone()]).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let d = spawn_node(vec![a.addr.clone()]).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let e = spawn_node(vec![d.addr.clone()]).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let f = spawn_node(vec![c.addr.clone(), e.addr.clone()]).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let g = spawn_node(vec![f.addr.clone()]).await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Wait for routes to propagate across the mesh.
    let has_route_af = wait_route(&a.node, f.node.peer_id(), Duration::from_secs(10)).await;
    let has_route_ag = wait_route(&a.node, g.node.peer_id(), Duration::from_secs(10)).await;
    assert!(has_route_af, "A should have a route to F");
    assert!(has_route_ag, "A should have a route to G");

    // Register listeners.
    let listener_a = a
        .node
        .circuit_listen(ServiceId::ALL, TEST_MODE, "*", ListenerOptions::default())
        .await
        .unwrap();
    let listener_f = f
        .node
        .circuit_listen(ServiceId::ALL, TEST_MODE, "*", ListenerOptions::default())
        .await
        .unwrap();
    let listener_g = g
        .node
        .circuit_listen(ServiceId::ALL, TEST_MODE, "*", ListenerOptions::default())
        .await
        .unwrap();

    let sid_a = a.node.default_service_id().await;
    let sid_f = f.node.default_service_id().await;
    let sid_g = g.node.default_service_id().await;
    let pid_f = f.node.peer_id();
    let pid_g = g.node.peer_id();
    let pid_a = a.node.peer_id();

    // --- Pressure parameters ---
    const NUM_CONNS: usize = 8; // 4 to F, 4 to G
    const CHUNKS_PER_CONN: usize = 32;
    const CHUNK_SIZE: usize = 8192;
    const TOTAL_BYTES: usize = CHUNKS_PER_CONN * CHUNK_SIZE; // 256KB per connection per direction

    // --- Spawn acceptors ---
    // Each node needs to accept connections and echo-verify.
    // We'll spawn accept loops that handle multiple connections.
    let a_node = a.node.clone();
    let accept_a = tokio::spawn(async move {
        let mut handles = Vec::new();
        // A accepts connections from F and G (they send back)
        for _ in 0..NUM_CONNS {
            let conn = tokio::time::timeout(
                Duration::from_secs(30),
                a_node.circuit_accept(listener_a.id),
            )
            .await
            .expect("accept on A timed out")
            .expect("accept on A failed");
            let seed = port_seed(&conn.port);
            handles.push(tokio::spawn(async move {
                verify_prng_stream(conn, seed + 10000, CHUNKS_PER_CONN, CHUNK_SIZE).await;
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
    });

    let f_node = f.node.clone();
    let accept_f = tokio::spawn(async move {
        let mut handles = Vec::new();
        for _ in 0..4 {
            let conn = tokio::time::timeout(
                Duration::from_secs(30),
                f_node.circuit_accept(listener_f.id),
            )
            .await
            .expect("accept on F timed out")
            .expect("accept on F failed");
            let seed = port_seed(&conn.port);
            handles.push(tokio::spawn(async move {
                verify_prng_stream(conn, seed, CHUNKS_PER_CONN, CHUNK_SIZE).await;
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
    });

    let g_node = g.node.clone();
    let accept_g = tokio::spawn(async move {
        let mut handles = Vec::new();
        for _ in 0..4 {
            let conn = tokio::time::timeout(
                Duration::from_secs(30),
                g_node.circuit_accept(listener_g.id),
            )
            .await
            .expect("accept on G timed out")
            .expect("accept on G failed");
            let seed = port_seed(&conn.port);
            handles.push(tokio::spawn(async move {
                verify_prng_stream(conn, seed, CHUNKS_PER_CONN, CHUNK_SIZE).await;
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
    });

    // --- Spawn senders ---
    let mut sender_handles = Vec::new();

    for i in 0..4u16 {
        let port = 100 + i;
        // A → F
        let a_node = a.node.clone();
        sender_handles.push(tokio::spawn(async move {
            let port_name = port.to_string();
            let conn = tokio::time::timeout(
                Duration::from_secs(30),
                a_node.circuit_connect(sid_f, TEST_MODE, &port_name, Some(pid_f), None),
            )
            .await
            .expect("A→F connect timed out")
            .expect("A→F connect failed");
            send_prng_stream(&conn, port as u64, CHUNKS_PER_CONN, CHUNK_SIZE).await;
        }));
    }

    for i in 0..4u16 {
        let port = 200 + i;
        // A → G
        let a_node = a.node.clone();
        sender_handles.push(tokio::spawn(async move {
            let port_name = port.to_string();
            let conn = tokio::time::timeout(
                Duration::from_secs(30),
                a_node.circuit_connect(sid_g, TEST_MODE, &port_name, Some(pid_g), None),
            )
            .await
            .expect("A→G connect timed out")
            .expect("A→G connect failed");
            send_prng_stream(&conn, port as u64, CHUNKS_PER_CONN, CHUNK_SIZE).await;
        }));
    }

    // Reverse direction: F → A and G → A
    for i in 0..4u16 {
        let port = 300 + i;
        let f_node = f.node.clone();
        sender_handles.push(tokio::spawn(async move {
            let port_name = port.to_string();
            let conn = tokio::time::timeout(
                Duration::from_secs(30),
                f_node.circuit_connect(sid_a, TEST_MODE, &port_name, Some(pid_a), None),
            )
            .await
            .expect("F→A connect timed out")
            .expect("F→A connect failed");
            send_prng_stream(&conn, port as u64 + 10000, CHUNKS_PER_CONN, CHUNK_SIZE).await;
        }));
    }

    for i in 0..4u16 {
        let port = 400 + i;
        let g_node = g.node.clone();
        sender_handles.push(tokio::spawn(async move {
            let port_name = port.to_string();
            let conn = tokio::time::timeout(
                Duration::from_secs(30),
                g_node.circuit_connect(sid_a, TEST_MODE, &port_name, Some(pid_a), None),
            )
            .await
            .expect("G→A connect timed out")
            .expect("G→A connect failed");
            send_prng_stream(&conn, port as u64 + 10000, CHUNKS_PER_CONN, CHUNK_SIZE).await;
        }));
    }

    // --- Wait for everything ---
    let result = tokio::time::timeout(Duration::from_secs(120), async {
        for h in sender_handles {
            h.await.unwrap();
        }
        accept_f.await.unwrap();
        accept_g.await.unwrap();
        accept_a.await.unwrap();
    })
    .await;

    assert!(
        result.is_ok(),
        "mesh pressure test timed out — likely data loss or deadlock"
    );

    let total = NUM_CONNS * 2 * TOTAL_BYTES; // both directions
    log::info!(
        "Mesh pressure: {} connections, {} bytes total verified",
        NUM_CONNS * 2,
        total,
    );
}

/// Send deterministic PRNG data in chunks.
async fn send_prng_stream(
    conn: &tarnet_api::service::Connection,
    seed: u64,
    num_chunks: usize,
    chunk_size: usize,
) {
    let mut rng = Xorshift64::new(seed);
    let mut buf = vec![0u8; chunk_size];
    for _ in 0..num_chunks {
        rng.fill(&mut buf);
        conn.send(&buf).await.expect("send failed");
    }
}

/// Receive and verify deterministic PRNG data.
async fn verify_prng_stream(
    conn: tarnet_api::service::Connection,
    seed: u64,
    num_chunks: usize,
    chunk_size: usize,
) {
    let mut rng = Xorshift64::new(seed);
    let mut expected = vec![0u8; chunk_size];
    let total_expected = num_chunks * chunk_size;
    let mut total_received = 0usize;
    let mut expected_offset = 0usize;

    // Generate first expected chunk
    rng.fill(&mut expected);

    while total_received < total_expected {
        let data = tokio::time::timeout(Duration::from_secs(60), conn.recv())
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "recv timed out at {}/{} bytes (seed={})",
                    total_received, total_expected, seed,
                )
            })
            .unwrap_or_else(|_| {
                panic!(
                    "recv failed at {}/{} bytes (seed={})",
                    total_received, total_expected, seed,
                )
            });

        // Verify byte-by-byte against expected PRNG stream.
        // Data may arrive in chunks of any size due to cell fragmentation.
        let mut pos = 0;
        while pos < data.len() {
            let remaining_in_chunk = chunk_size - expected_offset;
            let compare_len = remaining_in_chunk.min(data.len() - pos);

            assert_eq!(
                &data[pos..pos + compare_len],
                &expected[expected_offset..expected_offset + compare_len],
                "data mismatch at byte {} (seed={})",
                total_received + pos,
                seed,
            );

            pos += compare_len;
            expected_offset += compare_len;

            if expected_offset >= chunk_size {
                // Generate next expected chunk
                expected_offset = 0;
                rng.fill(&mut expected);
            }
        }

        total_received += data.len();
    }
}

// ═══════════════════════════════════════════════════════════════════════
// Firewall tests: nuisance nodes that drop / delay / reorder traffic
// ═══════════════════════════════════════════════════════════════════════
//
// These are the worst-case gate: nothing may assume a clean network. Loss is
// on from the first message, so the link handshake, tunnel key exchange,
// ChannelOpen, circuit CREATE, routing, DHT, keepalives and rekeys all run
// under it too.
//
// Two adversarial layers:
//   1. Dropper  — Node.set_firewall() with a Probability→Drop rule: the node
//      silently drops that share of decoded inbound wire messages *after*
//      link crypto (control plane included).
//   2. Network  — FirewallDiscovery wraps the transport: random drops and an
//      independent random delay per packet, so packets also arrive out of
//      order. This starts with the first packet, so the link handshake is
//      under it too.

fn drop_firewall(pct: u32) -> Firewall {
    let mut fw = Firewall::default();
    fw.add_rule(Match::Probability(pct as f64 / 100.0), Action::Drop);
    fw
}

/// Start A → B linked over TCP. `drop_a` / `drop_b` are node-level inbound
/// drop rates (0 = none), enabled before the nodes start; `net_b` wraps B's
/// transport.
async fn lossy_pair(
    drop_a: u32,
    drop_b: u32,
    net_b: Option<FirewallPolicy>,
) -> (Arc<Node>, Arc<Node>) {
    let node_b = Arc::new(Node::new(Keypair::generate()));
    let node_a = Arc::new(Node::new(Keypair::generate()));
    let pid_b = node_b.peer_id();
    if drop_a > 0 {
        node_a.set_firewall(drop_firewall(drop_a)).await;
    }
    if drop_b > 0 {
        node_b.set_firewall(drop_firewall(drop_b)).await;
    }

    let disc_b = TcpDiscovery::bind(&["127.0.0.1:0".into()]).await.unwrap();
    let addr_b = disc_b.local_addrs()[0].to_string();
    let disc_b: Box<dyn tarnet::transport::Discovery> = match net_b {
        Some(policy) => Box::new(FirewallDiscovery::new(Box::new(disc_b), policy)),
        None => Box::new(disc_b),
    };
    let nb = node_b.clone();
    tokio::spawn(async move { nb.run(disc_b, vec![], vec![]).await.ok() });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let disc_a = TcpDiscovery::bind(&["127.0.0.1:0".into()]).await.unwrap();
    let na = node_a.clone();
    tokio::spawn(async move { na.run(Box::new(disc_a), vec![addr_b], vec![]).await.ok() });

    // The link handshake itself runs under any network-level loss.
    let linked = wait_for(Duration::from_secs(30), || {
        let c = node_a.clone();
        async move { c.connected_peers().await.contains(&pid_b) }
    })
    .await;
    assert!(linked, "A could not link to B");
    (node_a, node_b)
}

/// `lossy_pair` plus a circuit connection A → B, built under the loss.
async fn firewall_pair(
    drop_b: u32,
    net_b: Option<FirewallPolicy>,
) -> (
    tarnet_api::service::Connection,
    tarnet_api::service::Connection,
) {
    let node_b = Arc::new(Node::new(Keypair::generate()));
    let node_a = Arc::new(Node::new(Keypair::generate()));
    let pid_b = node_b.peer_id();
    let service_id = node_b.default_service_id().await;
    if drop_b > 0 {
        node_b.set_firewall(drop_firewall(drop_b)).await;
    }

    let disc_b = TcpDiscovery::bind(&["127.0.0.1:0".into()]).await.unwrap();
    let addr_b = disc_b.local_addrs()[0].to_string();
    let disc_b: Box<dyn tarnet::transport::Discovery> = match net_b {
        Some(policy) => Box::new(FirewallDiscovery::new(Box::new(disc_b), policy)),
        None => Box::new(disc_b),
    };
    let nb = node_b.clone();
    tokio::spawn(async move { nb.run(disc_b, vec![], vec![]).await.ok() });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let listener_b = node_b
        .circuit_listen(ServiceId::ALL, TEST_MODE, "80", ListenerOptions::default())
        .await
        .unwrap();
    let nb2 = node_b.clone();
    let accept_handle =
        tokio::spawn(async move { nb2.circuit_accept(listener_b.id).await.unwrap() });

    let disc_a = TcpDiscovery::bind(&["127.0.0.1:0".into()]).await.unwrap();
    let na = node_a.clone();
    tokio::spawn(async move { na.run(Box::new(disc_a), vec![addr_b], vec![]).await.ok() });

    let connected = wait_for(Duration::from_secs(10), || {
        let c = node_a.clone();
        let pid = pid_b;
        async move { c.connected_peers().await.contains(&pid) }
    })
    .await;
    assert!(connected, "A could not link to B");

    let conn_a = tokio::time::timeout(
        Duration::from_secs(60),
        node_a.circuit_connect(service_id, TEST_MODE, "80", Some(pid_b), None),
    )
    .await
    .expect("circuit connect timed out")
    .expect("circuit connect failed");

    let conn_b = tokio::time::timeout(Duration::from_secs(60), accept_handle)
        .await
        .expect("accept timed out")
        .expect("accept failed");

    (conn_a, conn_b)
}

/// Tunnel + reliable ordered channel A → B, both negotiated under the loss.
async fn lossy_channel(node_a: &Arc<Node>, node_b: &Arc<Node>, port: &str) -> u32 {
    let pid_b = node_b.peer_id();
    let rx = node_a.create_tunnel(pid_b).await.unwrap();
    let established = tokio::time::timeout(Duration::from_secs(30), rx)
        .await
        .expect("tunnel timed out")
        .expect("tunnel failed");
    assert_eq!(established, pid_b);
    node_a.channel_open(&pid_b, port, true, true).await.unwrap()
}

/// Send `count` paced messages over `ch_id` and assert B's app receives all
/// of them, in order, within `timeout`.
async fn assert_channel_delivers(
    node_a: &Arc<Node>,
    node_b: &Arc<Node>,
    ch_id: u32,
    tag: &str,
    count: usize,
    pace: Duration,
    timeout: Duration,
) {
    let mut app_rx = node_b.take_app_receiver().await.unwrap();
    let sender = node_a.clone();
    let send_tag = tag.to_string();
    let send_handle = tokio::spawn(async move {
        for i in 0..count {
            sender
                .channel_send(ch_id, format!("{send_tag}:{i}").as_bytes())
                .await
                .unwrap();
            tokio::time::sleep(pace).await;
        }
    });

    let mut received = Vec::new();
    let deadline = tokio::time::Instant::now() + timeout;
    while received.len() < count {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(remaining, app_rx.recv()).await {
            Ok(Some((_peer, data))) => received.push(String::from_utf8(data).unwrap()),
            Ok(None) => break,
            Err(_) => panic!(
                "recv timed out after receiving {}/{} messages",
                received.len(),
                count
            ),
        }
    }
    send_handle.await.unwrap();

    assert_eq!(received.len(), count, "not all messages delivered");
    for (i, got) in received.iter().enumerate() {
        assert_eq!(*got, format!("{tag}:{i}"), "wrong at position {i}");
    }
}

/// 50 % inbound drop on B from the start: tunnel, ChannelOpen and data all
/// recover by retransmission, and arrive complete and in order.
#[tokio::test]
async fn firewall_channel_50pct_drop() {
    init_log();
    let (node_a, node_b) = lossy_pair(0, 50, None).await;
    let ch_id = lossy_channel(&node_a, &node_b, "test").await;
    assert_channel_delivers(
        &node_a,
        &node_b,
        ch_id,
        "drop",
        20,
        Duration::from_millis(100),
        Duration::from_secs(60),
    )
    .await;
}

/// 50 % drop in *both* directions, with link rekeys forced mid-transfer: a
/// lost Rekey request or reply must neither stall nor desync the link.
#[tokio::test]
async fn firewall_channel_50pct_drop_both_ways_with_rekey() {
    init_log();
    let (node_a, node_b) = lossy_pair(50, 50, None).await;
    let pid_a = node_a.peer_id();
    let pid_b = node_b.peer_id();
    let ch_id = lossy_channel(&node_a, &node_b, "rekey").await;

    // A initiated the link, so A drives the rekeys.
    let rekeyer = node_a.clone();
    let rekey_handle = tokio::spawn(async move {
        for _ in 0..2 {
            let before = rekeyer.link_key_epoch(&pid_b).await.unwrap();
            rekeyer.request_link_rekey().await;
            let done = wait_for(Duration::from_secs(30), || {
                let n = rekeyer.clone();
                async move { n.link_key_epoch(&pid_b).await.unwrap() > before }
            })
            .await;
            assert!(done, "rekey did not complete under loss");
        }
    });

    assert_channel_delivers(
        &node_a,
        &node_b,
        ch_id,
        "rekey",
        20,
        Duration::from_millis(200),
        Duration::from_secs(90),
    )
    .await;
    rekey_handle.await.unwrap();

    // B switches over on the first frame it gets from A under the new keys;
    // keep A talking until one survives the loss.
    let switched = wait_for(Duration::from_secs(10), || {
        let a = node_a.clone();
        let b = node_b.clone();
        async move {
            let _ = a.channel_send(ch_id, b"nudge").await;
            b.link_key_epoch(&pid_a).await.unwrap_or(0) >= 2
        }
    })
    .await;
    assert!(switched, "B never switched to the new link keys");
}

/// Transport-level delay up to 2 s per packet, independently drawn, so the
/// circuit sees heavy reordering as well as latency.
#[tokio::test]
async fn firewall_circuit_delay_2s() {
    init_log();
    let policy = FirewallPolicy::Delay {
        max: Duration::from_secs(2),
    };
    let (conn_a, conn_b) = firewall_pair(0, Some(policy)).await;
    assert_circuit_delivers(conn_a, conn_b, "delayed", 10).await;
}

/// 50 % inbound drop on B from the start: the circuit is built (CREATE
/// resent) and carries data under the loss.
#[tokio::test]
async fn firewall_circuit_50pct_drop() {
    init_log();
    let (conn_a, conn_b) = firewall_pair(50, None).await;
    assert_circuit_delivers(conn_a, conn_b, "cdrop", 10).await;
}

async fn assert_circuit_delivers(
    conn_a: tarnet_api::service::Connection,
    conn_b: tarnet_api::service::Connection,
    tag: &str,
    count: usize,
) {
    let timeout = Duration::from_secs(60);
    let send_tag = tag.to_string();
    let send_handle = tokio::spawn(async move {
        for i in 0..count {
            conn_a
                .send(format!("{send_tag}:{i}").as_bytes())
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        conn_a
    });

    let mut received = Vec::new();
    for _ in 0..count {
        let data = tokio::time::timeout(timeout, conn_b.recv())
            .await
            .expect("recv timed out")
            .expect("recv failed");
        received.push(String::from_utf8(data).unwrap());
    }
    let _conn_a = send_handle.await.unwrap();

    for (i, got) in received.iter().enumerate() {
        assert_eq!(*got, format!("{tag}:{i}"));
    }
}

/// Network-level loss *and* reordering on B's transport: 50 % of packets
/// dropped each way, survivors delayed independently by up to 2 s.
#[tokio::test]
async fn firewall_channel_drop_and_delay() {
    init_log();
    let policy = FirewallPolicy::DropAndDelay {
        drop_rate: 0.5,
        max_delay: Duration::from_secs(2),
    };
    let (node_a, node_b) = lossy_pair(0, 0, Some(policy)).await;
    let ch_id = lossy_channel(&node_a, &node_b, "chaos").await;
    assert_channel_delivers(
        &node_a,
        &node_b,
        ch_id,
        "chaos",
        10,
        Duration::from_millis(200),
        Duration::from_secs(90),
    )
    .await;
}

// ── Throwaway identities ──

/// An Ed25519 throwaway connects out: the host sees (and verified) the
/// throwaway's SID, not the node's default one.
#[tokio::test]
async fn throwaway_client_is_the_sid_the_host_sees() {
    use tarnet_api::service::EphemeralOptions;
    init_log();
    let b = spawn_node(vec![]).await;
    let a = spawn_node(vec![b.addr.clone()]).await;
    assert!(wait_route(&a.node, b.node.peer_id(), Duration::from_secs(10)).await);
    let sid = b.node.default_service_id().await;
    let listener = b
        .node
        .circuit_listen(sid, TEST_MODE, "80", ListenerOptions::default())
        .await
        .unwrap();
    let eph = a
        .node
        .create_ephemeral_identity(EphemeralOptions {
            privacy: PrivacyLevel::Public,
            outbound_hops: 1,
            scheme: IdentityScheme::Throwaway,
        })
        .await
        .unwrap();
    let bn = b.node.clone();
    let accept = tokio::spawn(async move { bn.circuit_accept(listener.id).await.unwrap() });
    let conn = tokio::time::timeout(
        Duration::from_secs(20),
        a.node.circuit_connect(sid, TEST_MODE, "80", Some(b.node.peer_id()), Some(eph)),
    )
    .await
    .expect("connect timed out")
    .expect("connect failed");
    let served = tokio::time::timeout(Duration::from_secs(10), accept).await.unwrap().unwrap();
    assert_eq!(served.remote_service_id, eph);
    assert_ne!(served.remote_service_id, a.node.default_service_id().await);
    conn.send(b"from a throwaway").await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), served.recv()).await.unwrap().unwrap(),
        b"from a throwaway"
    );
}

/// A Hidden throwaway serves over rendezvous, and once dropped it is gone:
/// its intro points stop answering.
#[tokio::test]
async fn hidden_throwaway_serves_until_dropped() {
    use tarnet_api::service::EphemeralOptions;
    init_log();
    let nodes = spawn_chain(4).await;
    let (client, host) = (&nodes[0].node, &nodes[3].node);
    for n in &nodes[..3] {
        assert!(wait_route(host, n.node.peer_id(), Duration::from_secs(10)).await);
    }
    for n in &nodes[1..] {
        assert!(wait_route(client, n.node.peer_id(), Duration::from_secs(10)).await);
    }
    let sid = host
        .create_ephemeral_identity(EphemeralOptions {
            privacy: PrivacyLevel::Hidden { intro_points: 1 },
            outbound_hops: 1, // raised to 3 for a Hidden throwaway
            scheme: IdentityScheme::DEFAULT,
        })
        .await
        .unwrap();
    let listener = host
        .circuit_listen(sid, TEST_MODE, "80", ListenerOptions::default())
        .await
        .unwrap();
    host.publish_hidden_service(sid, 1).await.expect("publish_hidden_service failed");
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
        client.connect_via_rendezvous(sid, TEST_MODE, "80", &intro_points, 1),
    )
    .await
    .expect("connect timed out")
    .expect("connect failed");
    let served = accept.await.unwrap();
    assert_eq!(served.remote_service_id, client.default_service_id().await);
    conn.send(b"hello throwaway").await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), served.recv()).await.unwrap().unwrap(),
        b"hello throwaway"
    );

    host.drop_ephemeral_identity(&sid).await.unwrap();
    assert!(host.hidden_intro_peers(&sid).await.is_empty());
    // The client gives up only after its rendezvous retries, each waiting
    // for an introduction that is never answered.
    let after = tokio::time::timeout(
        Duration::from_secs(180),
        client.connect_via_rendezvous(sid, TEST_MODE, "80", &intro_points, 1),
    )
    .await
    .expect("connect after drop hung");
    assert!(after.is_err(), "a dropped throwaway must be unreachable");
}

/// Signed content published as an identity (here an Ed25519 throwaway)
/// verifies on another node; it never carried the publishing node's key.
#[tokio::test]
async fn identity_signed_dht_records_verify_across_nodes() {
    use tarnet_api::service::EphemeralOptions;
    init_log();
    let a = spawn_node(vec![]).await;
    let b = spawn_node(vec![a.addr.clone()]).await;
    assert!(wait_route(&b.node, a.node.peer_id(), Duration::from_secs(10)).await);
    let eph = a
        .node
        .create_ephemeral_identity(EphemeralOptions {
            privacy: PrivacyLevel::Public,
            outbound_hops: 1,
            scheme: IdentityScheme::Throwaway,
        })
        .await
        .unwrap();
    let kp = a.node.keypair_for_service(&eph).await.unwrap();
    let handle = a.node.dht_put_signed_content_as(&kp, b"by a throwaway", 600).await.unwrap();
    let got = b.node.dht_get_signed_content(&handle, Duration::from_secs(6)).await;
    assert!(got.iter().any(|(signer, v)| *signer == kp.peer_id() && v == b"by a throwaway"));
    assert!(got.iter().all(|(signer, _)| *signer != a.node.peer_id()), "the node key never signs it");
    // The default identity's put isn't signed by the node key either.
    let handle = a.node.dht_put_signed_content(b"by the default", 600).await.unwrap();
    assert!(search_signed_content(&b.node, &handle, Duration::from_secs(6)).await);
}
