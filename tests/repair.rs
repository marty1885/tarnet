//! Circuit repair (`docs/spec/multipath.md`): connections outlive the
//! relays under them as long as some path remains.

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use tarnet::identity::Keypair;
use tarnet::node::Node;
use tarnet::transport::firewall::{FirewallDiscovery, FirewallPolicy, LinkCut};
use tarnet::transport::tcp::TcpDiscovery;
use tarnet::types::PeerId;
use tarnet_api::service::{Connection, ListenerOptions};
use tarnet_api::types::ServiceId;

struct Spawned {
    node: Arc<Node>,
    addr: String,
}

/// A node whose links all run through `cut`.
async fn spawn_cuttable(bootstrap: Vec<String>, cut: Option<Arc<LinkCut>>) -> Spawned {
    spawn_with(bootstrap, cut, Keypair::generate()).await
}

async fn spawn_with(bootstrap: Vec<String>, cut: Option<Arc<LinkCut>>, keys: Keypair) -> Spawned {
    let node = Arc::new(Node::new(keys));
    let disc = TcpDiscovery::bind(&["127.0.0.1:0".into()]).await.unwrap();
    let addr = disc.local_addrs()[0].to_string();
    let disc: Box<dyn tarnet::transport::Discovery> = match cut {
        Some(cut) => Box::new(FirewallDiscovery::new(Box::new(disc), FirewallPolicy::Drop { rate: 0.0 }).with_cut(cut)),
        None => Box::new(disc),
    };
    let n = node.clone();
    tokio::spawn(async move {
        n.run(disc, bootstrap, vec![]).await.ok();
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    Spawned { node, addr }
}

/// Echo every message on connections to `node`'s port "80".
async fn echo_server(node: &Arc<Node>) {
    let listener = node
        .circuit_listen(ServiceId::ALL, TEST_MODE, "80", ListenerOptions::default())
        .await
        .unwrap();
    let n = node.clone();
    tokio::spawn(async move {
        while let Ok(conn) = n.circuit_accept(listener.id).await {
            tokio::spawn(async move {
                while let Ok(msg) = conn.recv().await {
                    if conn.send(&msg).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
}

async fn connect(a: &Arc<Node>, b: &Arc<Node>) -> Connection {
    let sid = b.default_service_id().await;
    tokio::time::timeout(
        Duration::from_secs(60),
        a.circuit_connect(sid, TEST_MODE, "80", Some(b.peer_id()), None),
    )
    .await
    .expect("connect timed out")
    .expect("connect failed")
}

async fn round_trip(conn: &Connection, msg: &[u8], within: Duration) -> Result<(), String> {
    conn.send(msg).await.map_err(|e| format!("send: {e}"))?;
    match tokio::time::timeout(within, conn.recv()).await {
        Ok(Ok(back)) if back == msg => Ok(()),
        Ok(Ok(other)) => Err(format!("wrong echo: {:?}", String::from_utf8_lossy(&other))),
        Ok(Err(e)) => Err(format!("recv: {e}")),
        Err(_) => Err("no echo in time".into()),
    }
}

/// The neighbour `a`'s only circuit is live through now.
async fn live_hop(a: &Node) -> PeerId {
    let legs = a.circuit_legs().await;
    assert_eq!(legs.len(), 1, "expected one circuit, have {:?}", legs.len());
    legs[0].1
}

/// A diamond: a — r1 — b and a — r2 — b, with no a — b link.
async fn diamond() -> (Arc<Node>, Arc<Node>, Vec<(Arc<Node>, Arc<LinkCut>)>) {
    let b = spawn_cuttable(vec![], None).await;
    let c1 = LinkCut::new();
    let c2 = LinkCut::new();
    let r1 = spawn_cuttable(vec![b.addr.clone()], Some(c1.clone())).await;
    let r2 = spawn_cuttable(vec![b.addr.clone()], Some(c2.clone())).await;
    let a = spawn_cuttable(vec![r1.addr.clone(), r2.addr.clone()], None).await;
    for r in [&r1, &r2] {
        assert!(wait_linked(&a.node, &r.node, Duration::from_secs(20)).await);
        assert!(wait_linked(&r.node, &b.node, Duration::from_secs(20)).await);
    }
    assert!(wait_route(&a.node, b.node.peer_id(), Duration::from_secs(30)).await);
    echo_server(&b.node).await;
    (a.node, b.node, vec![(r1.node, c1), (r2.node, c2)])
}

/// The relay a connection runs through goes away: the connection moves to
/// the other one and carries on, nothing lost.
#[tokio::test]
async fn connection_survives_its_relay_dying() {
    init_log();
    let (a, b, relays) = diamond().await;
    assert!(!a.connected_peers().await.contains(&b.peer_id()), "a and b must not link directly");
    let conn = connect(&a, &b).await;
    round_trip(&conn, b"before", Duration::from_secs(10)).await.unwrap();

    let used = live_hop(&a).await;
    let (_, cut) = relays.iter().find(|(r, _)| r.peer_id() == used).expect("circuit not through a relay");
    cut.cut();
    let started = Instant::now();
    // Sent while the path is down: it waits, then arrives.
    round_trip(&conn, b"during", Duration::from_secs(60)).await.unwrap();
    log::info!("connection carried on after relay death in {:?}", started.elapsed());
    assert_ne!(live_hop(&a).await, used, "circuit should have moved off the dead relay");
    for i in 0..20u32 {
        round_trip(&conn, format!("after {i}").as_bytes(), Duration::from_secs(10)).await.unwrap();
    }
}

/// The relay hangs: links stay up but nothing gets through. The silence
/// is noticed and the connection moves to the other relay.
#[tokio::test]
async fn connection_survives_its_relay_hanging() {
    init_log();
    let (a, b, relays) = diamond().await;
    let conn = connect(&a, &b).await;
    round_trip(&conn, b"before", Duration::from_secs(10)).await.unwrap();

    let used = live_hop(&a).await;
    let (_, cut) = relays.iter().find(|(r, _)| r.peer_id() == used).unwrap();
    cut.hang();
    let started = Instant::now();
    round_trip(&conn, b"during", Duration::from_secs(60)).await.unwrap();
    let took = started.elapsed();
    log::info!("connection carried on after relay hang in {:?}", took);
    assert!(took < Duration::from_secs(45), "detection took {:?}", took);
    assert_ne!(live_hop(&a).await, used);
    round_trip(&conn, b"after", Duration::from_secs(10)).await.unwrap();
}

/// A chain with no other path: the relay drops out and comes back within
/// the hold time, and the connection continues.
#[tokio::test]
async fn chain_connection_waits_out_a_relay_restart() {
    init_log();
    let b = spawn_cuttable(vec![], None).await;
    let cut = LinkCut::new();
    let r = spawn_cuttable(vec![b.addr.clone()], Some(cut.clone())).await;
    let a = spawn_cuttable(vec![r.addr.clone()], None).await;
    assert!(wait_linked(&a.node, &r.node, Duration::from_secs(20)).await);
    assert!(wait_route(&a.node, b.node.peer_id(), Duration::from_secs(30)).await);
    echo_server(&b.node).await;
    let conn = connect(&a.node, &b.node).await;
    round_trip(&conn, b"before", Duration::from_secs(10)).await.unwrap();

    cut.cut();
    tokio::time::sleep(Duration::from_secs(10)).await;
    cut.restore();
    round_trip(&conn, b"after restart", Duration::from_secs(90)).await.unwrap();
}

/// An identity that asks for no hold gets today's behaviour: the
/// connection closes with its relay.
#[tokio::test]
async fn no_hold_means_no_repair() {
    init_log();
    let (a, b, relays) = diamond().await;
    a.set_identity_hold("default", Some(0)).await.unwrap();
    let conn = connect(&a, &b).await;
    round_trip(&conn, b"before", Duration::from_secs(10)).await.unwrap();
    let used = live_hop(&a).await;
    relays.iter().find(|(r, _)| r.peer_id() == used).unwrap().1.cut();
    let closed = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if conn.send(b"x").await.is_err() {
                return;
            }
            if let Ok(Err(_)) = tokio::time::timeout(Duration::from_millis(500), conn.recv()).await {
                return;
            }
        }
    })
    .await;
    assert!(closed.is_ok(), "connection should close without a hold");
}

/// A full mesh of `n` nodes, each with its own cut switch.
async fn mesh(n: usize) -> Vec<(Arc<Node>, Arc<LinkCut>)> {
    let mut nodes: Vec<(Spawned, Arc<LinkCut>)> = Vec::new();
    for _ in 0..n {
        let cut = LinkCut::new();
        let bootstrap = nodes.iter().map(|(s, _)| s.addr.clone()).collect();
        let s = spawn_cuttable(bootstrap, Some(cut.clone())).await;
        nodes.push((s, cut));
    }
    for i in 0..n {
        for j in 0..n {
            if i != j {
                assert!(wait_linked(&nodes[i].0.node, &nodes[j].0.node, Duration::from_secs(30)).await);
            }
        }
    }
    nodes.into_iter().map(|(s, c)| (s.node, c)).collect()
}

/// Kill waypoint `index` of a circuit with `hops` waypoints in a mesh: the
/// circuit replaces it with another relay and the connection carries on.
async fn waypoint_replaced(hops: u8, index: usize) {
    init_log();
    let nodes = mesh(6).await;
    let (a, b) = (nodes[0].0.clone(), nodes[1].0.clone());
    a.update_identity("default", tarnet_api::types::PrivacyLevel::Public, hops).await.unwrap();
    echo_server(&b).await;
    let conn = connect(&a, &b).await;
    round_trip(&conn, b"before", Duration::from_secs(10)).await.unwrap();
    let legs = a.circuit_legs().await;
    assert_eq!(legs.len(), 1);
    let waypoints = legs[0].2.clone();
    assert_eq!(waypoints.len(), hops as usize, "waypoints {:?}", waypoints);
    let dead = waypoints[index];
    assert_ne!(dead, b.peer_id());
    nodes.iter().find(|(n, _)| n.peer_id() == dead).unwrap().1.cut();

    let started = Instant::now();
    round_trip(&conn, b"during", Duration::from_secs(90)).await.unwrap();
    log::info!("waypoint {} replaced, connection back in {:?}", index, started.elapsed());
    let now = a.circuit_legs().await;
    assert!(!now[0].2.contains(&dead), "dead waypoint still in {:?}", now[0].2);
    assert_eq!(now[0].2.last(), Some(&b.peer_id()));
    round_trip(&conn, b"after", Duration::from_secs(10)).await.unwrap();
}

#[tokio::test]
async fn first_waypoint_replaced_when_it_dies() {
    waypoint_replaced(2, 0).await;
}

#[tokio::test]
async fn middle_waypoint_replaced_when_it_dies() {
    waypoint_replaced(3, 1).await;
}

/// A relay on the path forges DESTROY both ways. Both ends hold their
/// state and repair instead of closing.
#[tokio::test]
async fn forged_destroy_causes_a_repair_not_a_close() {
    init_log();
    let (a, b, relays) = diamond().await;
    let conn = connect(&a, &b).await;
    round_trip(&conn, b"before", Duration::from_secs(10)).await.unwrap();
    let used = live_hop(&a).await;
    let relay = &relays.iter().find(|(r, _)| r.peer_id() == used).unwrap().0;
    assert!(relay.forge_destroys().await > 0, "relay forwards nothing");
    round_trip(&conn, b"after forged destroy", Duration::from_secs(30)).await.unwrap();
    for i in 0..5u32 {
        round_trip(&conn, format!("then {i}").as_bytes(), Duration::from_secs(10)).await.unwrap();
    }
}

/// A middle waypoint restarts with the same identity and no circuit state.
/// It can't take the reattach, so the circuit replaces it and continues.
#[tokio::test]
async fn waypoint_rebooted_without_state_is_replaced() {
    init_log();
    // A mesh of 6, each node's keys kept so one can come back as itself.
    let mut keys = Vec::new();
    let mut nodes: Vec<(Spawned, Arc<LinkCut>)> = Vec::new();
    for _ in 0..6 {
        let kp = Keypair::generate();
        keys.push(kp.clone());
        let cut = LinkCut::new();
        let bootstrap = nodes.iter().map(|(s, _)| s.addr.clone()).collect();
        nodes.push((spawn_with(bootstrap, Some(cut.clone()), kp).await, cut));
    }
    for i in 0..6 {
        for j in 0..6 {
            if i != j {
                assert!(wait_linked(&nodes[i].0.node, &nodes[j].0.node, Duration::from_secs(30)).await);
            }
        }
    }
    let (a, b) = (nodes[0].0.node.clone(), nodes[1].0.node.clone());
    a.update_identity("default", tarnet_api::types::PrivacyLevel::Public, 3).await.unwrap();
    echo_server(&b).await;
    let conn = connect(&a, &b).await;
    round_trip(&conn, b"before", Duration::from_secs(10)).await.unwrap();
    let waypoints = a.circuit_legs().await[0].2.clone();
    let w = waypoints[1];
    let i = nodes.iter().position(|(s, _)| s.node.peer_id() == w).unwrap();

    // Gone for good at its old address; back at a new one, same keys.
    nodes[i].1.cut();
    let others: Vec<String> = nodes.iter().enumerate().filter(|(j, _)| *j != i).map(|(_, (s, _))| s.addr.clone()).collect();
    let reborn = spawn_with(others, None, keys[i].clone()).await;
    assert_eq!(reborn.node.peer_id(), w);

    round_trip(&conn, b"after reboot", Duration::from_secs(90)).await.unwrap();
    let now = a.circuit_legs().await[0].2.clone();
    assert_eq!(now.last(), Some(&b.peer_id()));
    round_trip(&conn, b"and on", Duration::from_secs(10)).await.unwrap();
}

/// A chain that stays down past the hold time: both ends close, the
/// initiator soon after the hold, the far end once its held layer expires.
#[tokio::test]
async fn chain_down_past_hold_closes_both_ends() {
    init_log();
    let b = spawn_cuttable(vec![], None).await;
    let cut = LinkCut::new();
    let r = spawn_cuttable(vec![b.addr.clone()], Some(cut.clone())).await;
    let a = spawn_cuttable(vec![r.addr.clone()], None).await;
    assert!(wait_route(&a.node, b.node.peer_id(), Duration::from_secs(30)).await);
    a.node.set_identity_hold("default", Some(5)).await.unwrap();

    let listener = b
        .node
        .circuit_listen(ServiceId::ALL, TEST_MODE, "80", ListenerOptions::default())
        .await
        .unwrap();
    let nb = b.node.clone();
    let accepted = tokio::spawn(async move { nb.circuit_accept(listener.id).await.unwrap() });
    let conn = connect(&a.node, &b.node).await;
    let far = accepted.await.unwrap();
    conn.send(b"hi").await.unwrap();
    assert_eq!(far.recv().await.unwrap(), b"hi");

    cut.cut();
    let started = Instant::now();
    // Data in flight keeps the initiator's stream busy.
    let _ = conn.send(b"into the void").await;
    let closed = tokio::time::timeout(Duration::from_secs(40), async {
        loop {
            match tokio::time::timeout(Duration::from_millis(500), conn.recv()).await {
                Ok(Err(_)) => return,
                _ => {
                    if conn.send(b"x").await.is_err() {
                        return;
                    }
                }
            }
        }
    })
    .await;
    assert!(closed.is_ok(), "initiator still open {:?} after the cut", started.elapsed());
    log::info!("initiator closed {:?} after the cut (hold 5 s)", started.elapsed());
    assert!(started.elapsed() >= Duration::from_secs(5), "closed before the hold ran out");

    let far_closed = tokio::time::timeout(Duration::from_secs(120), async {
        loop {
            if far.recv().await.is_err() {
                return;
            }
        }
    })
    .await;
    assert!(far_closed.is_ok(), "far end still open {:?} after the cut", started.elapsed());
    log::info!("far end closed {:?} after the cut", started.elapsed());
}
