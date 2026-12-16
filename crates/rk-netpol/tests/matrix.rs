//! Truth tables ported from the upstream v1.37.3 NetworkPolicy e2e matrix
//! (`test/e2e/network/netpol/network_policy.go`): namespaces x, y, z, each
//! with pods a, b, c serving 80/81 on TCP, UDP and SCTP under the upstream
//! port names `serve-<port>-<proto>`. Every case checks all 81 pod pairs.

#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use std::collections::BTreeMap;
use std::net::IpAddr;

use rk_api_meta::generated::meta_v1::{LabelSelector, LabelSelectorRequirement};
use rk_api_meta::wellknown::IntOrString;
use rk_api_networking::networking_v1::{
    IPBlock, NetworkPolicy, NetworkPolicyEgressRule, NetworkPolicyIngressRule, NetworkPolicyPeer,
    NetworkPolicyPort,
};
use rk_netpol::{
    Cidr, Isolation, NAMESPACE_NAME_LABEL, NamedPort, NamespaceInfo, PodInfo, Protocol, Ruleset,
    Scope, Verdict, compile,
};

const NS: [&str; 3] = ["x", "y", "z"];
const PODS: [&str; 3] = ["a", "b", "c"];

fn labels(kv: &[(&str, &str)]) -> BTreeMap<String, String> {
    kv.iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn ip(n: usize, p: usize) -> IpAddr {
    format!("10.0.{n}.{}", p + 10).parse().unwrap()
}

fn world() -> (Vec<PodInfo>, Vec<NamespaceInfo>) {
    let mut pods = Vec::new();
    for (n, ns) in NS.iter().enumerate() {
        for (p, pod) in PODS.iter().enumerate() {
            let mut named_ports = Vec::new();
            for port in [80u16, 81] {
                for (proto, s) in [
                    (Protocol::Tcp, "tcp"),
                    (Protocol::Udp, "udp"),
                    (Protocol::Sctp, "sctp"),
                ] {
                    named_ports.push(NamedPort {
                        name: format!("serve-{port}-{s}"),
                        protocol: proto,
                        port,
                    });
                }
            }
            pods.push(PodInfo {
                namespace: (*ns).to_owned(),
                name: (*pod).to_owned(),
                node_name: format!("node-{}", p % 2),
                labels: labels(&[("pod", pod)]),
                ips: vec![ip(n, p)],
                host_network: false,
                named_ports,
            });
        }
    }
    let nss = NS
        .iter()
        .map(|ns| NamespaceInfo {
            name: (*ns).to_owned(),
            labels: labels(&[("ns", ns), (NAMESPACE_NAME_LABEL, ns)]),
        })
        .collect();
    (pods, nss)
}

fn sel(kv: &[(&str, &str)]) -> LabelSelector {
    LabelSelector {
        match_labels: Some(labels(kv)),
        match_expressions: Vec::new(),
    }
}

fn sel_expr(key: &str, op: &str, values: &[&str]) -> LabelSelector {
    LabelSelector {
        match_labels: None,
        match_expressions: vec![LabelSelectorRequirement {
            key: key.to_owned(),
            operator: op.to_owned(),
            values: values.iter().map(|v| (*v).to_owned()).collect(),
        }],
    }
}

fn pods_peer(s: LabelSelector) -> NetworkPolicyPeer {
    NetworkPolicyPeer {
        pod_selector: Some(Box::new(s)),
        ..Default::default()
    }
}

fn ns_peer(s: LabelSelector) -> NetworkPolicyPeer {
    NetworkPolicyPeer {
        namespace_selector: Some(Box::new(s)),
        ..Default::default()
    }
}

fn both_peer(ns: LabelSelector, pod: LabelSelector) -> NetworkPolicyPeer {
    NetworkPolicyPeer {
        pod_selector: Some(Box::new(pod)),
        namespace_selector: Some(Box::new(ns)),
        ..Default::default()
    }
}

fn block_peer(cidr: &str, except: &[&str]) -> NetworkPolicyPeer {
    NetworkPolicyPeer {
        ip_block: Some(Box::new(IPBlock {
            cidr: cidr.to_owned(),
            except: except.iter().map(|e| (*e).to_owned()).collect(),
        })),
        ..Default::default()
    }
}

fn port(proto: Option<&str>, port: Option<IntOrString>, end: Option<i32>) -> NetworkPolicyPort {
    NetworkPolicyPort {
        protocol: proto.map(str::to_owned),
        port,
        end_port: end,
    }
}

fn tcp(n: i32) -> NetworkPolicyPort {
    port(Some("TCP"), Some(IntOrString::from_int(n)), None)
}

fn ingress(
    from: Vec<NetworkPolicyPeer>,
    ports: Vec<NetworkPolicyPort>,
) -> NetworkPolicyIngressRule {
    NetworkPolicyIngressRule { from, ports }
}

fn egress(to: Vec<NetworkPolicyPeer>, ports: Vec<NetworkPolicyPort>) -> NetworkPolicyEgressRule {
    NetworkPolicyEgressRule { to, ports }
}

fn policy(
    ns: &str,
    target: LabelSelector,
    types: &[&str],
    ing: Vec<NetworkPolicyIngressRule>,
    eg: Vec<NetworkPolicyEgressRule>,
) -> NetworkPolicy {
    let mut np = NetworkPolicy::default();
    ns.clone_into(&mut np.metadata.namespace);
    "p".clone_into(&mut np.metadata.name);
    np.spec.pod_selector = target;
    np.spec.policy_types = types.iter().map(|t| (*t).to_owned()).collect();
    np.spec.ingress = ing;
    np.spec.egress = eg;
    np
}

fn everything() -> LabelSelector {
    LabelSelector::default()
}

/// Peer index `ns*3 + pod`.
fn idx(name: &str) -> usize {
    let (ns, pod) = name.split_once('/').unwrap();
    NS.iter().position(|n| *n == ns).unwrap() * 3 + PODS.iter().position(|p| *p == pod).unwrap()
}

/// Asserts the 9x9 verdict table for `proto`/`port` equals `expect(from, to)`.
fn check(
    policies: &[NetworkPolicy],
    proto: Protocol,
    port: u16,
    expect: impl Fn(&str, &str) -> bool,
) {
    let (pods, nss) = world();
    let compiled = compile(policies, &pods, &nss, Scope::All);
    assert!(compiled.issues.is_empty(), "{:?}", compiled.issues);
    let node_plans: BTreeMap<&str, Ruleset> = ["node-0", "node-1"]
        .into_iter()
        .map(|n| {
            let c = compile(policies, &pods, &nss, Scope::Node(n));
            (n, Ruleset::plan(&c, &pods, &[]))
        })
        .collect();
    let names: Vec<String> = NS
        .iter()
        .flat_map(|n| PODS.iter().map(move |p| format!("{n}/{p}")))
        .collect();
    let mut wrong = Vec::new();
    for from in &names {
        for to in &names {
            let (f, t) = (idx(from), idx(to));
            let (src, dst) = (pods[f].ips[0], pods[t].ips[0]);
            let got = compiled.allows(src, dst, proto, port);
            if got != expect(from, to) {
                wrong.push(format!("{from}->{to} got {got}"));
            }
            // The per-node data-plane plan must agree with the oracle: the
            // packet crosses the source node's and the destination node's
            // forward hooks (once when both are the same node).
            let mut nodes = vec![pods[f].node_name.as_str(), pods[t].node_name.as_str()];
            nodes.dedup();
            let planned = nodes
                .iter()
                .all(|n| node_plans[*n].verdict(src, dst, proto, port) == Verdict::Accept);
            if planned != got {
                wrong.push(format!("{from}->{to} plan {planned} != oracle {got}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{proto:?}/{port}: {wrong:?}");
}

#[test]
fn no_policies_allow_everything() {
    check(&[], Protocol::Tcp, 80, |_, _| true);
}

#[test]
fn default_deny_ingress() {
    let p = policy("x", everything(), &["Ingress"], vec![], vec![]);
    check(&[p], Protocol::Tcp, 80, |_, to| !to.starts_with("x/"));
}

#[test]
fn default_deny_all_ingress_and_egress() {
    let p = policy("x", everything(), &["Ingress", "Egress"], vec![], vec![]);
    check(&[p], Protocol::Udp, 81, |f, t| {
        !f.starts_with("x/") && !t.starts_with("x/")
    });
}

#[test]
fn ingress_from_same_namespace_pod_selector() {
    let p = policy(
        "x",
        sel(&[("pod", "a")]),
        &["Ingress"],
        vec![ingress(vec![pods_peer(sel(&[("pod", "b")]))], vec![])],
        vec![],
    );
    check(&[p], Protocol::Tcp, 80, |f, t| t != "x/a" || f == "x/b");
}

#[test]
fn ingress_any_pod_selector_in() {
    let p = policy(
        "x",
        sel(&[("pod", "a")]),
        &["Ingress"],
        vec![ingress(
            vec![pods_peer(sel_expr("pod", "In", &["b", "c"]))],
            vec![],
        )],
        vec![],
    );
    check(&[p], Protocol::Tcp, 80, |f, t| {
        t != "x/a" || f == "x/b" || f == "x/c"
    });
}

#[test]
fn ingress_from_all_namespaces() {
    let p = policy(
        "x",
        sel(&[("pod", "a")]),
        &["Ingress"],
        vec![ingress(vec![ns_peer(everything())], vec![])],
        vec![],
    );
    check(&[p], Protocol::Tcp, 80, |_, _| true);
}

#[test]
fn deny_ingress_from_other_namespaces() {
    let p = policy(
        "x",
        everything(),
        &["Ingress"],
        vec![ingress(vec![pods_peer(everything())], vec![])],
        vec![],
    );
    check(&[p], Protocol::Tcp, 80, |f, t| {
        !t.starts_with("x/") || f.starts_with("x/")
    });
}

#[test]
fn namespace_selector_match_expressions_not_in() {
    let p = policy(
        "x",
        sel(&[("pod", "a")]),
        &["Ingress"],
        vec![ingress(
            vec![ns_peer(sel_expr("ns", "NotIn", &["y"]))],
            vec![],
        )],
        vec![],
    );
    check(&[p], Protocol::Tcp, 80, |f, t| {
        t != "x/a" || !f.starts_with("y/")
    });
}

#[test]
fn pod_and_namespace_selector_in_one_peer_is_and() {
    let p = policy(
        "x",
        sel(&[("pod", "a")]),
        &["Ingress"],
        vec![ingress(
            vec![both_peer(sel(&[("ns", "y")]), sel(&[("pod", "b")]))],
            vec![],
        )],
        vec![],
    );
    check(&[p], Protocol::Tcp, 80, |f, t| t != "x/a" || f == "y/b");
}

#[test]
fn pod_and_namespace_selector_in_two_peers_is_or() {
    let p = policy(
        "x",
        sel(&[("pod", "a")]),
        &["Ingress"],
        vec![ingress(
            vec![
                ns_peer(sel(&[("ns", "y")])),
                pods_peer(sel(&[("pod", "b")])),
            ],
            vec![],
        )],
        vec![],
    );
    check(&[p], Protocol::Tcp, 80, |f, t| {
        t != "x/a" || f.starts_with("y/") || f == "x/b"
    });
}

#[test]
fn ingress_port_specific() {
    let p = policy(
        "x",
        sel(&[("pod", "a")]),
        &["Ingress"],
        vec![ingress(vec![], vec![tcp(81)])],
        vec![],
    );
    check(std::slice::from_ref(&p), Protocol::Tcp, 80, |_, t| {
        t != "x/a"
    });
    check(std::slice::from_ref(&p), Protocol::Tcp, 81, |_, _| true);
    // `protocol: TCP` never admits UDP or SCTP on the same port.
    check(std::slice::from_ref(&p), Protocol::Udp, 81, |_, t| {
        t != "x/a"
    });
    check(&[p], Protocol::Sctp, 81, |_, t| t != "x/a");
}

#[test]
fn ingress_named_port_resolves_on_target() {
    let p = policy(
        "x",
        sel(&[("pod", "a")]),
        &["Ingress"],
        vec![ingress(
            vec![],
            vec![port(
                Some("UDP"),
                Some(IntOrString::from_str("serve-81-udp")),
                None,
            )],
        )],
        vec![],
    );
    check(std::slice::from_ref(&p), Protocol::Udp, 81, |_, _| true);
    check(std::slice::from_ref(&p), Protocol::Udp, 80, |_, t| {
        t != "x/a"
    });
    check(&[p], Protocol::Tcp, 81, |_, t| t != "x/a");
}

#[test]
fn ingress_named_port_with_wrong_protocol_matches_nothing() {
    let p = policy(
        "x",
        sel(&[("pod", "a")]),
        &["Ingress"],
        vec![ingress(
            vec![],
            vec![port(
                None,
                Some(IntOrString::from_str("serve-81-udp")),
                None,
            )],
        )],
        vec![],
    );
    check(std::slice::from_ref(&p), Protocol::Udp, 81, |_, t| {
        t != "x/a"
    });
    check(&[p], Protocol::Tcp, 81, |_, t| t != "x/a");
}

#[test]
fn ingress_protocol_only_allows_every_port_of_it() {
    let p = policy(
        "x",
        sel(&[("pod", "a")]),
        &["Ingress"],
        vec![ingress(vec![], vec![port(Some("UDP"), None, None)])],
        vec![],
    );
    check(std::slice::from_ref(&p), Protocol::Udp, 80, |_, _| true);
    check(std::slice::from_ref(&p), Protocol::Udp, 81, |_, _| true);
    check(&[p], Protocol::Tcp, 80, |_, t| t != "x/a");
}

#[test]
fn end_port_range() {
    let p = policy(
        "x",
        sel(&[("pod", "a")]),
        &["Ingress"],
        vec![ingress(
            vec![],
            vec![port(Some("TCP"), Some(IntOrString::from_int(81)), Some(82))],
        )],
        vec![],
    );
    check(std::slice::from_ref(&p), Protocol::Tcp, 80, |_, t| {
        t != "x/a"
    });
    check(std::slice::from_ref(&p), Protocol::Tcp, 81, |_, _| true);
    check(std::slice::from_ref(&p), Protocol::Tcp, 82, |_, _| true);
    check(&[p], Protocol::Tcp, 83, |_, t| t != "x/a");
}

#[test]
fn allow_all_policy_takes_precedence_over_deny() {
    let deny = policy("x", sel(&[("pod", "a")]), &["Ingress"], vec![], vec![]);
    let allow = policy(
        "x",
        sel(&[("pod", "a")]),
        &["Ingress"],
        vec![ingress(vec![], vec![])],
        vec![],
    );
    check(&[deny, allow], Protocol::Tcp, 80, |_, _| true);
}

#[test]
fn egress_allow_all_takes_precedence_over_egress_to_one_pod() {
    let one = policy(
        "x",
        sel(&[("pod", "a")]),
        &["Egress"],
        vec![],
        vec![egress(vec![pods_peer(sel(&[("pod", "b")]))], vec![])],
    );
    check(std::slice::from_ref(&one), Protocol::Tcp, 80, |f, t| {
        f != "x/a" || t == "x/b"
    });
    let all = policy(
        "x",
        sel(&[("pod", "a")]),
        &["Egress"],
        vec![],
        vec![egress(vec![], vec![])],
    );
    check(&[one, all], Protocol::Tcp, 80, |_, _| true);
}

#[test]
fn deny_egress_from_all_pods_in_namespace() {
    let p = policy("x", everything(), &["Egress"], vec![], vec![]);
    check(&[p], Protocol::Tcp, 80, |f, _| !f.starts_with("x/"));
}

#[test]
fn egress_to_other_namespace_pod_and_namespace_selector() {
    let p = policy(
        "x",
        sel(&[("pod", "a")]),
        &["Egress"],
        vec![],
        vec![egress(
            vec![both_peer(sel(&[("ns", "y")]), sel(&[("pod", "a")]))],
            vec![],
        )],
    );
    check(&[p], Protocol::Tcp, 80, |f, t| f != "x/a" || t == "y/a");
}

#[test]
fn egress_named_port_resolves_on_destination_pods() {
    let p = policy(
        "x",
        sel(&[("pod", "a")]),
        &["Egress"],
        vec![],
        vec![egress(
            vec![],
            vec![port(
                None,
                Some(IntOrString::from_str("serve-80-tcp")),
                None,
            )],
        )],
    );
    check(std::slice::from_ref(&p), Protocol::Tcp, 80, |_, _| true);
    check(&[p], Protocol::Tcp, 81, |f, _| f != "x/a");
}

#[test]
fn client_side_egress_deny_wins_over_server_allow() {
    let server = policy(
        "y",
        everything(),
        &["Ingress"],
        vec![ingress(vec![], vec![])],
        vec![],
    );
    let client = policy("x", sel(&[("pod", "a")]), &["Egress"], vec![], vec![]);
    check(&[server, client], Protocol::Tcp, 80, |f, _| f != "x/a");
}

#[test]
fn ingress_and_egress_controlled_independently() {
    let p = policy(
        "x",
        sel(&[("pod", "a")]),
        &["Ingress", "Egress"],
        vec![ingress(vec![pods_peer(sel(&[("pod", "b")]))], vec![])],
        vec![egress(vec![pods_peer(sel(&[("pod", "c")]))], vec![])],
    );
    check(&[p], Protocol::Tcp, 80, |f, t| {
        (t != "x/a" || f == "x/b") && (f != "x/a" || t == "x/c")
    });
}

#[test]
fn egress_cidr_block() {
    let p = policy(
        "x",
        sel(&[("pod", "a")]),
        &["Egress"],
        vec![],
        vec![egress(vec![block_peer("10.0.1.0/24", &[])], vec![])],
    );
    check(&[p], Protocol::Tcp, 80, |f, t| {
        f != "x/a" || t.starts_with("y/")
    });
}

#[test]
fn egress_cidr_block_except() {
    let p = policy(
        "x",
        sel(&[("pod", "a")]),
        &["Egress"],
        vec![],
        vec![egress(
            vec![block_peer("10.0.1.0/24", &["10.0.1.11/32"])],
            vec![],
        )],
    );
    check(&[p], Protocol::Tcp, 80, |f, t| {
        f != "x/a" || (t.starts_with("y/") && t != "y/b")
    });
}

#[test]
fn ip_in_both_cidr_and_except_is_allowed_by_a_second_policy() {
    let p1 = policy(
        "x",
        sel(&[("pod", "a")]),
        &["Egress"],
        vec![],
        vec![egress(
            vec![block_peer("10.0.1.0/24", &["10.0.1.11/32"])],
            vec![],
        )],
    );
    let mut p2 = policy(
        "x",
        sel(&[("pod", "a")]),
        &["Egress"],
        vec![],
        vec![egress(vec![block_peer("10.0.1.11/32", &[])], vec![])],
    );
    p2.metadata.name = "p2".to_owned();
    check(&[p1, p2], Protocol::Tcp, 80, |f, t| {
        f != "x/a" || t.starts_with("y/")
    });
}

#[test]
fn policy_types_default_adds_egress_only_with_egress_rules() {
    // No policyTypes, no egress rules: ingress-only default deny.
    let ing_only = policy("x", sel(&[("pod", "a")]), &[], vec![], vec![]);
    check(&[ing_only], Protocol::Tcp, 80, |_, t| t != "x/a");
    // No policyTypes plus an egress rule: both directions isolated.
    let both = policy(
        "x",
        sel(&[("pod", "a")]),
        &[],
        vec![],
        vec![egress(vec![pods_peer(sel(&[("pod", "b")]))], vec![])],
    );
    check(&[both], Protocol::Tcp, 80, |f, t| {
        t != "x/a" && (f != "x/a" || t == "x/b")
    });
}

#[test]
fn sctp_policy_still_isolates_tcp() {
    let p = policy(
        "x",
        sel(&[("pod", "a")]),
        &["Ingress"],
        vec![ingress(
            vec![],
            vec![port(Some("SCTP"), Some(IntOrString::from_int(80)), None)],
        )],
        vec![],
    );
    check(std::slice::from_ref(&p), Protocol::Sctp, 80, |_, _| true);
    check(&[p], Protocol::Tcp, 80, |_, t| t != "x/a");
}

#[test]
fn host_network_pods_are_exempt_and_never_peers() {
    let (mut pods, nss) = world();
    pods[0].host_network = true; // x/a
    let deny = policy("x", everything(), &["Ingress", "Egress"], vec![], vec![]);
    let allow_b = policy(
        "y",
        everything(),
        &["Ingress"],
        vec![ingress(vec![ns_peer(sel(&[("ns", "x")]))], vec![])],
        vec![],
    );
    let c = compile(&[deny, allow_b], &pods, &nss, Scope::All);
    assert!(!c.pods.iter().any(|p| p.namespace == "x" && p.name == "a"));
    let yb = c
        .pods
        .iter()
        .find(|p| p.namespace == "y" && p.name == "b")
        .unwrap();
    // x/b is a peer, the host-network x/a is not.
    assert!(yb.ingress.allows(ip(0, 1), Protocol::Tcp, 80));
    assert!(!yb.ingress.allows(ip(0, 0), Protocol::Tcp, 80));
}

#[test]
fn node_scope_compiles_only_local_pods() {
    let (pods, nss) = world();
    let p = policy("x", everything(), &["Ingress"], vec![], vec![]);
    let c = compile(&[p], &pods, &nss, Scope::Node("node-1"));
    assert!(c.pods.iter().all(|r| r.name == "b"), "{:?}", c.pods);
    assert_eq!(c.pods.len(), 3);
    let xb = c.pods.iter().find(|r| r.namespace == "x").unwrap();
    assert_eq!(xb.ingress, Isolation::Isolated(Vec::new()));
}

#[test]
fn invalid_except_drops_peer_instead_of_widening() {
    let p = policy(
        "x",
        sel(&[("pod", "a")]),
        &["Egress"],
        vec![],
        vec![egress(vec![block_peer("10.0.0.0/8", &["bogus"])], vec![])],
    );
    let (pods, nss) = world();
    let c = compile(&[p], &pods, &nss, Scope::All);
    assert_eq!(c.issues.len(), 1);
    assert!(!c.allows(ip(0, 0), ip(1, 0), Protocol::Tcp, 80));
}

#[test]
fn fail_closed_gate_drops_pod_ips_not_yet_seen() {
    let (pods, nss) = world();
    let p = policy("x", everything(), &["Ingress"], vec![], vec![]);
    let c = compile(&[p], &pods, &nss, Scope::Node("node-0"));
    // One pod range shared by every node (no per-node split).
    let gate = [Cidr::parse("10.0.0.0/16").unwrap()];
    let plan = Ruleset::plan(&c, &pods, &gate);
    // A pod IP the agent has not seen yet (a brand-new pod) is dropped both
    // ways, even with no policy for it.
    let fresh: IpAddr = "10.0.2.99".parse().unwrap();
    assert_eq!(
        plan.verdict(ip(1, 0), fresh, Protocol::Tcp, 80),
        Verdict::DropUnknown
    );
    assert_eq!(
        plan.verdict(fresh, ip(1, 0), Protocol::Tcp, 80),
        Verdict::DropUnknown
    );
    // Known pods follow their rules, including pods on the other node
    // (y/b lives on node-1 but shares the range).
    assert_eq!(
        plan.verdict(ip(1, 0), ip(0, 0), Protocol::Tcp, 80),
        Verdict::DropIngress
    );
    assert_eq!(
        plan.verdict(ip(1, 1), ip(1, 2), Protocol::Tcp, 80),
        Verdict::Accept
    );
    let outside: IpAddr = "198.51.100.1".parse().unwrap();
    assert_eq!(
        plan.verdict(outside, ip(1, 0), Protocol::Udp, 53),
        Verdict::Accept
    );
}

#[test]
fn fail_closed_gate_is_disarmed_without_any_policy() {
    let (pods, nss) = world();
    let gate = [Cidr::parse("10.0.0.0/16").unwrap()];
    let fresh: IpAddr = "10.0.2.99".parse().unwrap();
    // No NetworkPolicy anywhere: no pod can be selected, so an unseen pod IP
    // is allowed (a lagging agent is no outage) and nothing is programmed.
    let c = compile(&[], &pods, &nss, Scope::Node("node-0"));
    let plan = Ruleset::plan(&c, &pods, &gate);
    assert!(plan.gate_cidrs.is_empty() && plan.known_ips.is_empty());
    assert_eq!(
        plan.verdict(ip(1, 0), fresh, Protocol::Tcp, 80),
        Verdict::Accept
    );
    // One policy anywhere (here selecting no local pod) arms the gate.
    let p = policy("z", sel(&[("pod", "nobody")]), &["Ingress"], vec![], vec![]);
    let c = compile(&[p], &pods, &nss, Scope::Node("node-0"));
    let plan = Ruleset::plan(&c, &pods, &gate);
    assert_eq!(
        plan.verdict(ip(1, 0), fresh, Protocol::Tcp, 80),
        Verdict::DropUnknown
    );
}

#[test]
fn plan_groups_selector_peers_into_one_rule() {
    let (pods, nss) = world();
    let p = policy(
        "x",
        sel(&[("pod", "a")]),
        &["Ingress"],
        vec![ingress(vec![ns_peer(everything())], vec![tcp(80)])],
        vec![],
    );
    let c = compile(&[p], &pods, &nss, Scope::Node("node-0"));
    let plan = Ruleset::plan(&c, &pods, &[]);
    let xa = plan
        .pods
        .iter()
        .find(|p| p.namespace == "x" && p.name == "a")
        .unwrap();
    let rules = &xa.ingress.as_ref().unwrap().rules;
    assert_eq!(rules.len(), 1, "{rules:?}");
}

// ---------------------------------------------------------------------------
// Mutation-testing survivors (cargo-mutants, .github/workflows/mutants.yml).
// ---------------------------------------------------------------------------

/// Two pods in `x` whose named port `web` maps to different numbers.
fn named_world() -> (Vec<PodInfo>, Vec<NamespaceInfo>) {
    let pod = |name: &str, last: u8, web: u16| PodInfo {
        namespace: "x".to_owned(),
        name: name.to_owned(),
        node_name: "node-0".to_owned(),
        labels: labels(&[("pod", name)]),
        ips: vec![IpAddr::from([10, 0, 0, last])],
        host_network: false,
        named_ports: vec![NamedPort {
            name: "web".to_owned(),
            protocol: Protocol::Tcp,
            port: web,
        }],
    };
    let nss = vec![NamespaceInfo {
        name: "x".to_owned(),
        labels: labels(&[(NAMESPACE_NAME_LABEL, "x")]),
    }];
    (vec![pod("a", 1, 8080), pod("b", 2, 9090)], nss)
}

/// A named port resolves on the policy's TARGET for ingress and on the PEER
/// for egress (mutants: the `dir == Dir::Ingress` match guard → true / false).
#[test]
fn named_ports_resolve_on_target_for_ingress_and_peer_for_egress() {
    let (pods, nss) = named_world();
    let web = || vec![port(Some("TCP"), Some(IntOrString::from_str("web")), None)];
    let (a, b) = (pods[0].ips[0], pods[1].ips[0]);
    // Ingress to a from b on `web`: a's own 8080.
    let ing = [policy(
        "x",
        sel(&[("pod", "a")]),
        &["Ingress"],
        vec![ingress(vec![pods_peer(sel(&[("pod", "b")]))], web())],
        vec![],
    )];
    let c = compile(&ing, &pods, &nss, Scope::All);
    assert!(c.issues.is_empty(), "{:?}", c.issues);
    assert!(c.allows(b, a, Protocol::Tcp, 8080));
    assert!(!c.allows(b, a, Protocol::Tcp, 9090));
    // Egress from b to a on `web`: the peer a's 8080, not b's own 9090.
    let eg = [policy(
        "x",
        sel(&[("pod", "b")]),
        &["Egress"],
        vec![],
        vec![egress(vec![pods_peer(sel(&[("pod", "a")]))], web())],
    )];
    let c = compile(&eg, &pods, &nss, Scope::All);
    assert!(c.issues.is_empty(), "{:?}", c.issues);
    assert!(c.allows(b, a, Protocol::Tcp, 8080));
    assert!(!c.allows(b, a, Protocol::Tcp, 9090));
}

#[test]
fn from_pod_reads_ips_named_ports_and_skips_terminal_pods() {
    use rk_api_core::{Container, ContainerPort, Pod, PodIP};
    let mut pod = Pod::default();
    pod.metadata.namespace = "x".to_owned();
    pod.metadata.name = "a".to_owned();
    pod.status.pod_ip = "10.0.0.9".to_owned();
    pod.status.pod_ips = vec![
        PodIP {
            ip: "10.0.0.1".to_owned(),
        },
        PodIP {
            ip: "fd00::1".to_owned(),
        },
    ];
    pod.spec.init_containers.push(Container {
        ports: vec![
            ContainerPort {
                name: "web".to_owned(),
                container_port: 8080,
                ..ContainerPort::default()
            },
            ContainerPort {
                name: String::new(),
                container_port: 1,
                ..ContainerPort::default()
            },
            ContainerPort {
                name: "dns".to_owned(),
                container_port: 53,
                protocol: "UDP".to_owned(),
                ..ContainerPort::default()
            },
        ],
        ..Container::default()
    });
    let info = PodInfo::from_pod(&pod).expect("running pod");
    assert_eq!(
        info.ips,
        [
            "10.0.0.1".parse::<IpAddr>().unwrap(),
            "fd00::1".parse().unwrap()
        ]
    );
    assert_eq!(info.resolve_named("web", Protocol::Tcp), Some(8080));
    assert_eq!(info.resolve_named("dns", Protocol::Udp), Some(53));
    assert_eq!(info.resolve_named("dns", Protocol::Tcp), None);
    assert!(info.named_ports.iter().all(|p| !p.name.is_empty()));
    pod.status.pod_ips.clear();
    assert_eq!(
        PodInfo::from_pod(&pod).unwrap().ips,
        ["10.0.0.9".parse::<IpAddr>().unwrap()]
    );
    for phase in ["Succeeded", "Failed"] {
        pod.status.phase = phase.to_owned();
        assert_eq!(PodInfo::from_pod(&pod), None, "{phase}");
    }
}

#[test]
fn protocol_numbers_and_strict_cidr_parsing() {
    assert_eq!(
        [Protocol::Tcp, Protocol::Udp, Protocol::Sctp].map(Protocol::number),
        [6, 17, 132]
    );
    for bad in [
        "10.0.0.0/+8",
        "10.0.0.0/",
        "10.0.0.0/0008",
        "10.0.0.0/33",
        "fd00::/129",
    ] {
        assert_eq!(Cidr::parse(bad), None, "{bad}");
    }
    assert_eq!(
        Cidr::parse("10.1.2.3/8").map(|c| (c.addr(), c.prefix())),
        Some(("10.0.0.0".parse().unwrap(), 8))
    );
    let v6 = Cidr::parse("fd00:1:2:3::9/48").unwrap();
    assert_eq!(
        (v6.addr(), v6.prefix()),
        ("fd00:1:2::".parse().unwrap(), 48)
    );
    assert!(v6.contains("fd00:1:2:ffff::1".parse().unwrap()));
    assert!(!v6.contains("fd00:1:3::1".parse().unwrap()));
}

#[test]
fn subtract_splits_around_the_except() {
    let got: Vec<String> = rk_netpol::subtract(
        Cidr::parse("10.0.0.0/22").unwrap(),
        &[Cidr::parse("10.0.1.0/24").unwrap()],
    )
    .iter()
    .map(|c| format!("{}/{}", c.addr(), c.prefix()))
    .collect();
    assert_eq!(got, ["10.0.0.0/24", "10.0.2.0/23"]);
    let got6: Vec<String> = rk_netpol::subtract(
        Cidr::parse("fd00::/126").unwrap(),
        &[Cidr::parse("fd00::1/128").unwrap()],
    )
    .iter()
    .map(|c| format!("{}/{}", c.addr(), c.prefix()))
    .collect();
    assert_eq!(got6, ["fd00::/128", "fd00::2/127"]);
}
