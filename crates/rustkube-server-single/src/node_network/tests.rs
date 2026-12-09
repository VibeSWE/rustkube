use super::*;

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap_or_else(|e| panic!("{s}: {e}"))
}

fn route(table: u32, proto: u8, ty: u8, dst: &str, gw: Option<&str>) -> HostRoute {
    let (net, len) = dst.split_once('/').unwrap_or((dst, "32"));
    HostRoute {
        table,
        protocol: proto,
        route_type: ty,
        dst: (len != "0").then(|| ip(net)),
        dst_len: len.parse().unwrap_or(32),
        gateway: gw.map(ip),
        oif: None,
        onlink: false,
        prefsrc: None,
    }
}

/// A host on 192.0.2.10/24 with a default route via 192.0.2.1, a
/// second NIC on 10.0.0.0/16 and a route to 203.0.113.0/24 via a router.
fn host() -> Vec<HostRoute> {
    vec![
        route(
            RT_TABLE_MAIN,
            4,
            RTN_UNICAST,
            "0.0.0.0/0",
            Some("192.0.2.1"),
        ),
        route(RT_TABLE_MAIN, 2, RTN_UNICAST, "192.0.2.0/24", None),
        route(RT_TABLE_MAIN, 2, RTN_UNICAST, "10.0.0.0/16", None),
        route(
            RT_TABLE_MAIN,
            4,
            RTN_UNICAST,
            "203.0.113.0/24",
            Some("192.0.2.254"),
        ),
        route(RT_TABLE_LOCAL, 2, RTN_LOCAL, "192.0.2.10/32", None),
        route(RT_TABLE_LOCAL, 2, RTN_LOCAL, "127.0.0.1/32", None),
        // Our own pod route must never make a peer look on-link.
        route(
            RT_TABLE_MAIN,
            RTPROT_RUSTKUBE,
            RTN_UNICAST,
            "203.0.113.128/25",
            Some("192.0.2.11"),
        ),
        // Another table (e.g. a VPN's) is not the main table.
        route(52, 3, RTN_UNICAST, "198.51.100.7/32", None),
    ]
}

#[test]
fn on_link_requires_a_connected_longest_match_in_the_main_table() {
    let rt = host();
    assert_eq!(
        on_link(ip("192.0.2.11"), &rt, RTPROT_RUSTKUBE),
        OnLink::Direct
    );
    assert_eq!(
        on_link(ip("10.0.200.3"), &rt, RTPROT_RUSTKUBE),
        OnLink::Direct
    );
    assert_eq!(
        on_link(ip("192.0.2.10"), &rt, RTPROT_RUSTKUBE),
        OnLink::Local
    );
    assert_eq!(
        on_link(ip("203.0.113.130"), &rt, RTPROT_RUSTKUBE),
        OnLink::Gateway(ip("192.0.2.254"))
    );
    assert_eq!(
        on_link(ip("198.51.100.7"), &rt, RTPROT_RUSTKUBE),
        OnLink::Gateway(ip("192.0.2.1"))
    );
    assert_eq!(
        on_link(ip("8.8.8.8"), &[], RTPROT_RUSTKUBE),
        OnLink::Unreachable
    );
}

fn peer(name: &str, cidr: &str, addr: Option<&str>) -> PeerNode {
    PeerNode {
        name: name.to_owned(),
        pod_cidr: cidr.to_owned(),
        internal_ip: addr.map(ip),
    }
}

#[test]
fn desired_routes_skip_self_and_flag_unroutable_peers() {
    let own = parse_pod_cidr("10.244.0.0/24");
    let peers = [
        peer("me", "10.244.0.0/24", Some("192.0.2.10")),
        peer("w1", "10.244.1.0/24", Some("192.0.2.11")),
        peer("w2", "10.244.2.0/24", Some("10.0.3.4")),
        peer("pending", "", Some("192.0.2.12")),
        peer("far", "10.244.3.0/24", Some("203.0.113.9")),
        peer("noip", "10.244.4.0/24", None),
        peer("dup", "10.244.5.0/24", Some("192.0.2.10")),
        peer("v6", "fd00::/64", Some("192.0.2.13")),
        peer("overlap", "10.244.0.0/16", Some("192.0.2.14")),
    ];
    let (want, problems) = desired_routes("me", own, Some(policy()), &peers, &host());
    assert_eq!(
        want,
        vec![
            GatewayRoute {
                dst: ip("10.244.1.0"),
                dst_len: 24,
                via: ip("192.0.2.11")
            },
            GatewayRoute {
                dst: ip("10.244.2.0"),
                dst_len: 24,
                via: ip("10.0.3.4")
            },
        ]
    );
    let flagged: Vec<&str> = problems.iter().map(|(p, _)| p.as_str()).collect();
    assert_eq!(flagged, ["far", "noip", "dup", "v6", "overlap"]);
    let far = problems
        .first()
        .map(|(_, m)| m.as_str())
        .unwrap_or_default();
    assert!(
        far.contains("one L2 segment") && far.contains("--cni-conf-dir"),
        "{far}"
    );
    assert!(far.contains("router 192.0.2.254"), "{far}");
}

#[test]
fn route_only_peer_routes_every_node_and_installs_them() {
    // A `--disable-agent` voter at 192.0.2.10: no Node of its own, a
    // worker co-located on this host (192.0.2.10) is skipped silently.
    let peers = [
        peer("cp", "10.244.0.0/24", Some("192.0.2.12")),
        peer("w1", "10.244.1.0/24", Some("192.0.2.11")),
        peer("colocated", "10.244.2.0/24", Some("192.0.2.10")),
        peer("far", "10.244.3.0/24", Some("203.0.113.9")),
        peer("pending", "", Some("192.0.2.13")),
    ];
    let rt = host();
    let (want, problems) = desired_routes("", None, Some(policy()), &peers, &rt);
    let gw = |dst: &str, via: &str| GatewayRoute {
        dst: ip(dst),
        dst_len: 24,
        via: ip(via),
    };
    assert_eq!(
        want,
        vec![
            gw("10.244.0.0", "192.0.2.12"),
            gw("10.244.1.0", "192.0.2.11")
        ]
    );
    let flagged: Vec<&str> = problems.iter().map(|(p, _)| p.as_str()).collect();
    assert_eq!(flagged, ["far"]);
    // `host()` carries a stale owned route (203.0.113.128/25): it is not
    // wanted, so it goes; foreign routes are never touched.
    let d = diff_routes(&want, &rt, RTPROT_RUSTKUBE);
    assert_eq!(d.install, want);
    assert_eq!(d.remove, vec![(ip("203.0.113.128"), 25)], "{d:?}");
    assert!(d.foreign.is_empty(), "{d:?}");
    // Fresh voter (no owned routes yet): both routes installed, nothing
    // else touched.
    let fresh: Vec<HostRoute> = rt
        .iter()
        .filter(|r| r.protocol != RTPROT_RUSTKUBE)
        .cloned()
        .collect();
    let d = diff_routes(&want, &fresh, RTPROT_RUSTKUBE);
    assert_eq!(d.install, want);
    assert!(d.remove.is_empty() && d.foreign.is_empty(), "{d:?}");
    // Worker w1 left: its owned route goes.
    let mut installed = fresh;
    installed.push(route(
        RT_TABLE_MAIN,
        RTPROT_RUSTKUBE,
        RTN_UNICAST,
        "10.244.0.0/24",
        Some("192.0.2.12"),
    ));
    installed.push(route(
        RT_TABLE_MAIN,
        RTPROT_RUSTKUBE,
        RTN_UNICAST,
        "10.244.1.0/24",
        Some("192.0.2.11"),
    ));
    let (want, _) = desired_routes("", None, Some(policy()), &peers[..1], &installed);
    let d = diff_routes(&want, &installed, RTPROT_RUSTKUBE);
    assert!(d.install.is_empty(), "{d:?}");
    assert_eq!(d.remove, vec![(ip("10.244.1.0"), 24)]);
}

#[test]
fn masquerade_ranges_follow_the_mode() {
    let peers = [
        peer("a", "10.244.0.0/24", Some("192.0.2.11")),
        peer("b", "", Some("192.0.2.12")),
        peer("c", "10.244.2.0/24", None),
    ];
    assert!(masquerade_ranges(Masquerade::Off, None, &peers).is_empty());
    let cluster = parse_pod_cidr("10.244.0.0/16").unwrap();
    assert_eq!(
        masquerade_ranges(Masquerade::Cluster(cluster), None, &peers),
        vec![cluster]
    );
    assert_eq!(
        masquerade_ranges(Masquerade::NodePodCidrs, None, &peers),
        vec![
            parse_pod_cidr("10.244.0.0/24").unwrap(),
            parse_pod_cidr("10.244.2.0/24").unwrap()
        ]
    );
    // A Node range outside a known cluster network is never covered.
    let mut rogue = peers.to_vec();
    rogue.push(peer("rogue", "0.0.0.0/0", Some("192.0.2.13")));
    assert_eq!(
        masquerade_ranges(Masquerade::NodePodCidrs, Some(cluster), &rogue),
        vec![
            parse_pod_cidr("10.244.0.0/24").unwrap(),
            parse_pod_cidr("10.244.2.0/24").unwrap()
        ]
    );
}

fn policy() -> NodeCidrPolicy {
    NodeCidrPolicy::new(parse_pod_cidr("10.244.0.0/16").unwrap(), 24).unwrap()
}

#[test]
fn only_node_blocks_of_the_cluster_network_with_one_owner_are_routed() {
    let peers = [
        peer("a", "10.244.1.0/24", Some("192.0.2.11")),
        peer("outside", "198.51.100.0/24", Some("192.0.2.12")),
        peer("default", "0.0.0.0/0", Some("192.0.2.13")),
        peer("wide", "10.244.0.0/16", Some("192.0.2.14")),
        peer("dup1", "10.244.7.0/24", Some("192.0.2.15")),
        peer("dup2", "10.244.7.0/24", Some("192.0.2.16")),
    ];
    let (want, problems) = desired_routes("", None, Some(policy()), &peers, &host());
    assert_eq!(
        want,
        vec![GatewayRoute {
            dst: ip("10.244.1.0"),
            dst_len: 24,
            via: ip("192.0.2.11")
        }]
    );
    let flagged: BTreeMap<&str, &str> = problems
        .iter()
        .map(|(p, m)| (p.as_str(), m.as_str()))
        .collect();
    assert_eq!(
        flagged.keys().copied().collect::<Vec<_>>(),
        ["default", "dup1", "dup2", "outside", "wide"]
    );
    assert!(flagged["outside"].contains("outside the cluster pod network 10.244.0.0/16"));
    assert!(flagged["default"].contains("outside the cluster pod network"));
    assert!(flagged["wide"].contains("not one /24 node block"));
    assert!(flagged["dup1"].contains("overlaps peer node dup2's"));
    assert!(flagged["dup2"].contains("overlaps peer node dup1's"));

    // Without a known policy only overlaps are refused: the wide range
    // makes every block inside it ambiguous (fail closed).
    let (want, problems) = desired_routes("", None, None, &peers, &host());
    assert!(want.is_empty(), "{want:?}");
    assert!(
        problems
            .iter()
            .any(|(p, m)| p == "a" && m.contains("ambiguous owner")),
        "{problems:?}"
    );
}

#[test]
fn own_block_problem_gates_the_worker_default_conflist() {
    // F-141: a worker writes its conflist only for one node block of
    // the trusted cluster range that no other Node shares.
    let peers = [
        peer("me", "10.244.1.0/24", None),
        peer("w2", "10.244.2.0/24", None),
        peer("v6", "fd00::/64", None),
    ];
    assert_eq!(
        own_block_problem("me", "10.244.1.0/24", Some(policy()), &peers),
        None
    );
    let p = |cidr: &str, pol: Option<NodeCidrPolicy>| {
        own_block_problem("me", cidr, pol, &peers).unwrap_or_default()
    };
    assert!(p("fd00:1::/64", Some(policy())).contains("not an IPv4 CIDR"));
    assert!(p("10.244.1.0/24", None).contains("no trusted cluster pod network policy"));
    assert!(p("10.245.1.0/24", Some(policy())).contains("outside the cluster pod network"));
    assert!(p("10.244.0.0/16", Some(policy())).contains("not one /24 node block"));
    assert!(p("10.244.1.0/25", Some(policy())).contains("not one /24 node block"));
    assert!(
        p("10.244.2.0/24", Some(policy())).contains("overlaps the podCIDR of node(s) w2"),
        "{}",
        p("10.244.2.0/24", Some(policy()))
    );
}

#[test]
fn route_only_peer_needs_disable_agent_joins_and_the_default_network() {
    let mut c = ServerConfig::for_tests("/tmp/x");
    assert!(!route_only_peer(&c));
    c.disable_agent = true;
    assert!(!route_only_peer(&c));
    c.agent_join = Some(crate::config::AgentJoin::default());
    assert!(route_only_peer(&c));
    let r = route_only_config(&c);
    assert!(r.node_name.is_empty() && r.routes && !r.write_conflist);
    assert_eq!(r.masquerade, Masquerade::Off);
    c.cni.default_config = false;
    assert!(!route_only_peer(&c));
}

#[test]
fn diff_touches_only_owned_routes_and_respects_foreign_ones() {
    let want = vec![
        GatewayRoute {
            dst: ip("10.244.1.0"),
            dst_len: 24,
            via: ip("192.0.2.11"),
        },
        GatewayRoute {
            dst: ip("10.244.2.0"),
            dst_len: 24,
            via: ip("192.0.2.12"),
        },
        GatewayRoute {
            dst: ip("10.244.3.0"),
            dst_len: 24,
            via: ip("192.0.2.13"),
        },
        GatewayRoute {
            dst: ip("10.244.4.0"),
            dst_len: 24,
            via: ip("192.0.2.14"),
        },
        GatewayRoute {
            dst: ip("10.244.6.0"),
            dst_len: 24,
            via: ip("192.0.2.16"),
        },
    ];
    let o = RTPROT_RUSTKUBE;
    let rt = vec![
        // Up to date.
        route(
            RT_TABLE_MAIN,
            o,
            RTN_UNICAST,
            "10.244.1.0/24",
            Some("192.0.2.11"),
        ),
        // Peer moved: replaced in place.
        route(
            RT_TABLE_MAIN,
            o,
            RTN_UNICAST,
            "10.244.2.0/24",
            Some("192.0.2.99"),
        ),
        // Hand-added equivalent route: satisfied, left alone.
        route(
            RT_TABLE_MAIN,
            3,
            RTN_UNICAST,
            "10.244.3.0/24",
            Some("192.0.2.13"),
        ),
        // Someone else's conflicting route: never replaced.
        route(
            RT_TABLE_MAIN,
            3,
            RTN_UNICAST,
            "10.244.4.0/24",
            Some("192.0.2.200"),
        ),
        // Node gone: removed.
        route(
            RT_TABLE_MAIN,
            o,
            RTN_UNICAST,
            "10.244.5.0/24",
            Some("192.0.2.15"),
        ),
        // Not ours, not wanted: untouched.
        route(
            RT_TABLE_MAIN,
            3,
            RTN_UNICAST,
            "10.99.0.0/24",
            Some("192.0.2.1"),
        ),
        // Ours but another table: ignored.
        route(100, o, RTN_UNICAST, "10.244.7.0/24", Some("192.0.2.17")),
    ];
    let d = diff_routes(&want, &rt, o);
    assert_eq!(
        d.install,
        vec![
            GatewayRoute {
                dst: ip("10.244.2.0"),
                dst_len: 24,
                via: ip("192.0.2.12")
            },
            GatewayRoute {
                dst: ip("10.244.6.0"),
                dst_len: 24,
                via: ip("192.0.2.16")
            },
        ]
    );
    assert_eq!(d.remove, vec![(ip("10.244.5.0"), 24)]);
    assert_eq!(
        d.foreign,
        vec![(
            GatewayRoute {
                dst: ip("10.244.4.0"),
                dst_len: 24,
                via: ip("192.0.2.14")
            },
            Some(ip("192.0.2.200"))
        )]
    );
    // Converged: nothing to do; everything owned and unwanted goes.
    let done = vec![route(
        RT_TABLE_MAIN,
        o,
        RTN_UNICAST,
        "10.244.1.0/24",
        Some("192.0.2.11"),
    )];
    assert_eq!(diff_routes(&want[..1], &done, o), RouteDiff::default());
    assert_eq!(
        diff_routes(&[], &done, o).remove,
        vec![(ip("10.244.1.0"), 24)]
    );
}

#[test]
fn peer_node_reads_the_first_ipv4_internal_ip() {
    let mut n = Node::default();
    n.metadata.name = "w".to_owned();
    n.spec.pod_cidr = "10.244.1.0/24".to_owned();
    n.status.addresses = vec![
        rk_api_core::NodeAddress {
            type_: "Hostname".to_owned(),
            address: "w".to_owned(),
        },
        rk_api_core::NodeAddress {
            type_: "InternalIP".to_owned(),
            address: "fd00::5".to_owned(),
        },
        rk_api_core::NodeAddress {
            type_: "InternalIP".to_owned(),
            address: "192.0.2.11".to_owned(),
        },
    ];
    assert_eq!(
        PeerNode::from_node(&n),
        peer("w", "10.244.1.0/24", Some("192.0.2.11"))
    );
}
