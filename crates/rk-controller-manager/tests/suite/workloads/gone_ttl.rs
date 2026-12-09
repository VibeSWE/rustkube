//! Opt-in gone-node TTL (`node.rustkube.io/gone-ttl`, RustKube only): the
//! NodeLifecycle controller deletes an opted-in Node that has been gone for
//! its TTL, and nothing else.

use std::collections::BTreeMap;

use rk_api_coordination::{Lease, LeaseSpec};
use rk_api_core::Node;
use rk_api_meta::MicroTime;
use rk_controller_manager::workloads::nodelifecycle::{ANN_GONE_TTL, NODE_LEASE_NAMESPACE};

use super::super::{consistently, eventually, make_ns, meta, stop};
use super::{Peer, SHORT, ZONE, manual_clock, node, node_cond, start_lifecycle, wall};

fn gone_node(name: &str, ttl: Option<&str>, ready: &str, at: rk_api_meta::Time) -> Node {
    let mut n = node(name, &[(ZONE, "z1")]);
    n.metadata.annotations = ttl.map(|t| BTreeMap::from([(ANN_GONE_TTL.to_owned(), t.to_owned())]));
    n.status.conditions = vec![node_cond("Ready", ready, at)];
    n
}

/// `roam` (10m, gone) is deleted once 10 minutes pass with no sign of life;
/// `plain` (no annotation), `short` (5m, below the minimum), `renewing`
/// (10m, its Lease renewed midway) and the heartbeating `alive` (10m,
/// Ready) all stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gone_ttl_deletes_only_an_opted_in_node_gone_past_its_ttl() {
    let server = super::super::fake::FakeServer::new();
    make_ns(&server, NODE_LEASE_NAMESPACE).await;
    let clock = manual_clock();
    let t0 = wall(&clock);
    server.create_now(gone_node("alive", Some("10m"), "True", t0));
    for (name, ttl) in [
        ("roam", Some("10m")),
        ("plain", None),
        ("short", Some("5m")),
        ("renewing", Some("10m")),
    ] {
        server.create_now(gone_node(name, ttl, "Unknown", t0));
    }
    server.create_now(Lease {
        metadata: meta(NODE_LEASE_NAMESPACE, "renewing"),
        spec: LeaseSpec {
            holder_identity: Some("renewing".to_owned()),
            renew_time: Some(MicroTime::from_unix(t0.unix_seconds(), 0)),
            ..LeaseSpec::default()
        },
        ..Lease::default()
    });
    let h = start_lifecycle(&server, &clock, |_| {}).await;
    let mut peer = Peer {
        server: &server,
        clock: &clock,
        node: "alive",
        pressure: false,
    };
    peer.heartbeat().await;
    let present = |n: &str| server.get::<Node>("", n).is_some();
    // 6 minutes in: nothing is due; `renewing` renews.
    peer.advance(360).await;
    consistently("nothing deleted before the TTL", SHORT, || {
        ["alive", "roam", "plain", "short", "renewing"]
            .iter()
            .all(|n| present(n))
    })
    .await;
    let now = wall(&clock);
    server.mutate_lease(NODE_LEASE_NAMESPACE, "renewing", |l| {
        l.spec.renew_time = Some(MicroTime::from_unix(now.unix_seconds(), 0));
    });
    // 11 minutes in: `roam` is past its TTL, `renewing` is not (5 minutes).
    peer.advance(300).await;
    eventually(&server, NODE_LEASE_NAMESPACE, "roam deleted", || {
        !present("roam")
    })
    .await;
    consistently("only roam is deleted", SHORT, || {
        ["alive", "plain", "short", "renewing"]
            .iter()
            .all(|n| present(n))
    })
    .await;
    stop(h).await;
}
