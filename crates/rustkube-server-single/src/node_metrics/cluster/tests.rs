use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use rk_api_core::{Node, NodeAddress};
use rk_metrics_api::{MetricsSource, TextSource};

use super::{
    DEFAULT_KUBELET_PORT, HealthChange, KubeletTarget, ScrapeHealth, SourceSet, kubelet_target,
    kubelet_target_with_loopback, plan_targets, plan_targets_with_loopback,
};

const PREFERRED: [&str; 3] = ["InternalIP", "ExternalIP", "Hostname"];

fn node(name: &str, addrs: &[(&str, &str)], port: i32) -> Node {
    let mut n = Node::default();
    name.clone_into(&mut n.metadata.name);
    n.status.addresses = addrs
        .iter()
        .map(|(t, a)| NodeAddress {
            type_: (*t).to_owned(),
            address: (*a).to_owned(),
        })
        .collect();
    n.status.daemon_endpoints.kubelet_endpoint.port = port;
    n
}

fn target(node: &str, addr: &str) -> KubeletTarget {
    KubeletTarget {
        node: node.to_owned(),
        addr: addr.parse::<SocketAddr>().expect("addr"),
    }
}

fn src(node: &str) -> Arc<dyn MetricsSource> {
    Arc::new(TextSource::new(node.to_owned(), String::new))
}

#[test]
fn the_preferred_ip_address_and_the_published_port_are_dialed() {
    let n = node(
        "w1",
        &[
            ("Hostname", "w1"),
            ("ExternalIP", "203.0.113.9"),
            ("InternalIP", "10.0.0.7"),
        ],
        41234,
    );
    assert_eq!(
        kubelet_target(&n, &PREFERRED),
        Some(target("w1", "10.0.0.7:41234"))
    );
    // No published port: the upstream default.
    let n = node("w2", &[("ExternalIP", "203.0.113.9")], 0);
    let want = format!("203.0.113.9:{DEFAULT_KUBELET_PORT}");
    assert_eq!(kubelet_target(&n, &PREFERRED), Some(target("w2", &want)));
    // IPv6.
    let n = node("w3", &[("InternalIP", "fd00::7")], 10250);
    assert_eq!(
        kubelet_target(&n, &PREFERRED),
        Some(target("w3", "[fd00::7]:10250"))
    );
    // A malformed InternalIP falls through to the next preferred type.
    let n = node(
        "w4",
        &[("InternalIP", "not-an-ip"), ("ExternalIP", "198.51.100.4")],
        10250,
    );
    assert_eq!(
        kubelet_target(&n, &PREFERRED),
        Some(target("w4", "198.51.100.4:10250"))
    );
}

#[test]
fn a_node_without_an_ip_address_has_no_target() {
    assert_eq!(
        kubelet_target(&node("h", &[("Hostname", "h.example")], 10250), &PREFERRED),
        None
    );
    assert_eq!(kubelet_target(&node("e", &[], 10250), &PREFERRED), None);
    // A port outside u16 is not a port: the default, like the node proxy.
    let n = node("big", &[("InternalIP", "10.0.0.8")], 70_000);
    assert_eq!(
        kubelet_target(&n, &PREFERRED),
        Some(target("big", "10.0.0.8:10250"))
    );
}

#[test]
fn co_hosted_nodes_share_an_ip_and_are_told_apart_by_name_and_port() {
    // The server's own node and an agent on the same host (ephemeral
    // kubelet port), plus a second co-hosted agent: the local one is
    // matched by NAME only, so both agents stay even though their IP is the
    // server's.
    let nodes = [
        node("server", &[("InternalIP", "10.0.0.2")], 10250),
        node("agent-a", &[("InternalIP", "10.0.0.2")], 39001),
        node("agent-b", &[("InternalIP", "10.0.0.2")], 39002),
        node("far", &[("InternalIP", "10.0.0.3")], 10250),
        node("hostname-only", &[("Hostname", "x")], 10250),
    ];
    assert_eq!(
        plan_targets(&nodes, Some("server"), &PREFERRED),
        vec![
            target("agent-a", "10.0.0.2:39001"),
            target("agent-b", "10.0.0.2:39002"),
            target("far", "10.0.0.3:10250"),
        ]
    );
    // An HA voter has no local node: every node is remote.
    assert_eq!(plan_targets(&nodes, None, &PREFERRED).len(), 4);
}

#[test]
fn the_source_list_is_rebuilt_only_when_a_target_changes() {
    let mut set = SourceSet::new(Some(src("server")));
    let mut made = Vec::new();
    let mut make = |t: &KubeletTarget| {
        made.push(t.node.clone());
        src(&t.node)
    };
    let first = set
        .update(
            vec![target("a", "10.0.0.2:39001"), target("b", "10.0.0.3:10250")],
            &mut make,
        )
        .expect("changed");
    let names: Vec<_> = first.iter().map(|s| s.node_name().to_owned()).collect();
    assert_eq!(names, ["server", "a", "b"]);
    // Same plan: nothing to install, nothing rebuilt.
    assert!(
        set.update(
            vec![target("a", "10.0.0.2:39001"), target("b", "10.0.0.3:10250")],
            &mut make
        )
        .is_none()
    );
    // `a` restarted on a new ephemeral port; `b` is gone; `c` joined.
    let next = set
        .update(
            vec![target("a", "10.0.0.2:39555"), target("c", "10.0.0.4:10250")],
            &mut make,
        )
        .expect("changed");
    let names: Vec<_> = next.iter().map(|s| s.node_name().to_owned()).collect();
    assert_eq!(names, ["server", "a", "c"]);
    assert_eq!(made, ["a", "b", "a", "c"]);
    assert!(set.covers("server") && set.covers("a") && set.covers("c") && !set.covers("b"));
}

#[test]
fn an_unchanged_target_keeps_its_source() {
    let mut set = SourceSet::new(None);
    let a = set
        .update(vec![target("a", "10.0.0.2:1")], |t| src(&t.node))
        .expect("changed");
    let both = set
        .update(
            vec![target("a", "10.0.0.2:1"), target("b", "10.0.0.3:1")],
            |t| src(&t.node),
        )
        .expect("changed");
    assert!(
        Arc::ptr_eq(&a[0], &both[0]),
        "a's source (and its connector) is reused"
    );
}

#[test]
fn a_failing_node_is_reported_once_per_state_change() {
    let mut h = ScrapeHealth::default();
    let all = |_: &str| true;
    let failing: BTreeMap<String, String> = [(
        "w".to_owned(),
        "tls handshake with 10.0.0.3:10250: no cert".to_owned(),
    )]
    .into();
    assert_eq!(
        h.observe(&failing, all),
        [HealthChange::Failing {
            node: "w".to_owned(),
            error: "tls handshake with 10.0.0.3:10250: no cert".to_owned(),
        }]
    );
    // Still failing (another error text, as at every HPA-cadence scrape):
    // silent.
    let other: BTreeMap<String, String> = [("w".to_owned(), "dial: refused".to_owned())].into();
    assert!(h.observe(&other, all).is_empty());
    assert!(h.observe(&other, all).is_empty());
    // Recovered once; then quiet again.
    assert_eq!(
        h.observe(&BTreeMap::new(), all),
        [HealthChange::Recovered {
            node: "w".to_owned()
        }]
    );
    assert!(h.observe(&BTreeMap::new(), all).is_empty());
    // A failing node that was deleted is forgotten without a "recovered".
    assert_eq!(h.observe(&other, all).len(), 1);
    assert!(h.observe(&BTreeMap::new(), |n: &str| n != "w").is_empty());
}

#[test]
fn exploit_kubelet_target_rejects_ssrf_non_global_unicast_ips() {
    for bad_ip in [
        "127.0.0.1",
        "127.0.0.53",
        "::1",
        "169.254.169.254",
        "fe80::1",
        "0.0.0.0",
        "::",
        "224.0.0.1",
        "ff02::1",
        "255.255.255.255",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ] {
        let n = node("evil", &[("InternalIP", bad_ip)], 10250);
        assert_eq!(
            kubelet_target(&n, &PREFERRED),
            None,
            "kubelet_target must reject SSRF / non-global-unicast IP {bad_ip}"
        );
    }
}

#[test]
fn allow_loopback_permits_only_loopback_and_still_blocks_other_ssrf_ips() {
    let v4_loopback = node("agent-v4", &[("InternalIP", "127.0.0.1")], 10250);
    let v6_loopback = node("agent-v6", &[("InternalIP", "::1")], 10250);
    assert_eq!(
        kubelet_target_with_loopback(&v4_loopback, &PREFERRED, false),
        None
    );
    assert_eq!(
        kubelet_target_with_loopback(&v6_loopback, &PREFERRED, false),
        None
    );
    assert_eq!(
        kubelet_target_with_loopback(&v4_loopback, &PREFERRED, true),
        Some(target("agent-v4", "127.0.0.1:10250"))
    );
    assert_eq!(
        kubelet_target_with_loopback(&v6_loopback, &PREFERRED, true),
        Some(target("agent-v6", "[::1]:10250"))
    );
    assert!(plan_targets(std::slice::from_ref(&v4_loopback), None, &PREFERRED).is_empty());
    assert_eq!(
        plan_targets_with_loopback(&[v4_loopback, v6_loopback], None, &PREFERRED, true),
        vec![
            target("agent-v4", "127.0.0.1:10250"),
            target("agent-v6", "[::1]:10250"),
        ]
    );
    for still_blocked in [
        "169.254.169.254",
        "fe80::1",
        "0.0.0.0",
        "::",
        "224.0.0.1",
        "ff02::1",
        "255.255.255.255",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ] {
        let n = node("evil", &[("InternalIP", still_blocked)], 10250);
        assert_eq!(
            kubelet_target_with_loopback(&n, &PREFERRED, true),
            None,
            "allow_loopback must still reject non-loopback SSRF IP {still_blocked}"
        );
    }
}
