use super::*;
use crate::default_cni::{PodMtu, render, write_owned};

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
        vtep_mac: None,
        backend: None,
        vxlan: None,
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
                via: ip("192.0.2.11"),
                onlink: None,
            },
            GatewayRoute {
                dst: ip("10.244.2.0"),
                dst_len: 24,
                via: ip("10.0.3.4"),
                onlink: None,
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
        onlink: None,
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

fn annotated(name: &str, cidr: &str, addr: &str) -> PeerNode {
    let mac = pod_overlay::vtep_mac(ip(addr));
    PeerNode {
        vtep_mac: Some(pod_overlay::format_mac(mac)),
        backend: Some("auto".to_owned()),
        vxlan: Some("1/8472".to_owned()),
        ..peer(name, cidr, Some(addr))
    }
}

#[test]
fn a_peer_on_another_vni_or_port_gets_a_problem_and_no_overlay_route() {
    let own = parse_pod_cidr("10.244.0.0/24");
    let dev = Onlink {
        oif: 9,
        src: ip("192.0.2.10"),
    };
    let other_port = PeerNode {
        vxlan: Some("1/8473".to_owned()),
        ..annotated("far2", "10.244.4.0/24", "203.0.113.10")
    };
    let peers = [
        peer("me", "10.244.0.0/24", Some("192.0.2.10")),
        // Same L2, other VNI: auto keeps host-gw, so no problem.
        PeerNode {
            vxlan: Some("7/8472".to_owned()),
            ..annotated("near", "10.244.1.0/24", "192.0.2.11")
        },
        annotated("far", "10.244.3.0/24", "203.0.113.9"),
        other_port,
        // An older node without the annotation: taken as matching.
        PeerNode {
            vxlan: None,
            ..annotated("old", "10.244.5.0/24", "203.0.113.11")
        },
    ];
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
    for backend in [PodNetworkBackend::Auto, PodNetworkBackend::Vxlan] {
        let overlay = PodNetworkSettings {
            backend,
            ..PodNetworkSettings::default()
        };
        let cfg = worker_config("me", tmp.path().to_path_buf(), policy(), &overlay);
        let (planned, mismatched) = vxlan_mismatches(&cfg, &peers);
        let names: Vec<&str> = mismatched.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["near", "far2"], "{backend:?}");
        let plan = plan_peers("me", own, None, &planned, &host(), backend, Some(dev));
        let mut out = Applied {
            problems: plan.problems.clone(),
            pending: plan.pending.clone(),
            ..Applied::default()
        };
        flag_mismatches(&mut out, mismatched);
        assert!(out.pending.is_empty(), "{backend:?}: {:?}", out.pending);
        let flagged: Vec<&str> = out.problems.iter().map(|(p, _)| p.as_str()).collect();
        let via_overlay: Vec<&str> = plan.overlay.iter().map(|o| o.name.as_str()).collect();
        if backend == PodNetworkBackend::Auto {
            assert_eq!(flagged, ["far2"]);
            assert_eq!(via_overlay, ["far", "old"]);
        } else {
            assert_eq!(flagged, ["near", "far2"]);
            assert_eq!(via_overlay, ["far", "old"]);
        }
        let far2 = out
            .problems
            .iter()
            .find(|(p, _)| p == "far2")
            .map(|(_, m)| m);
        let msg = far2.unwrap_or_else(|| panic!("no far2 problem"));
        assert!(
            msg.contains("VNI 1 / UDP port 8473, this node VNI 1 / UDP port 8472")
                && msg.contains("--vxlan-port"),
            "{msg}"
        );
        assert!(
            plan.routes.iter().all(|r| r.dst != ip("10.244.4.0")),
            "no route to far2: {plan:?}"
        );
    }
    // host-gw runs no overlay: nothing to compare.
    let cfg = worker_config(
        "me",
        tmp.path().to_path_buf(),
        policy(),
        &PodNetworkSettings::default(),
    );
    assert!(vxlan_mismatches(&cfg, &peers).1.is_empty());
}

#[test]
fn backends_pick_host_gw_or_the_overlay_per_peer() {
    let own = parse_pod_cidr("10.244.0.0/24");
    let dev = Onlink {
        oif: 9,
        src: ip("192.0.2.10"),
    };
    let peers = [
        peer("me", "10.244.0.0/24", Some("192.0.2.10")),
        annotated("near", "10.244.1.0/24", "192.0.2.11"),
        annotated("far", "10.244.3.0/24", "203.0.113.9"),
        // Off-link and not published yet.
        peer("late", "10.244.4.0/24", Some("203.0.113.10")),
        peer("noip", "10.244.5.0/24", None),
    ];
    let rt = host();
    let route = |dst: &str, via: &str, onlink: Option<Onlink>| GatewayRoute {
        dst: ip(dst),
        dst_len: 24,
        via: ip(via),
        onlink,
    };
    // auto: near stays host-gw, far goes through the overlay.
    let plan = plan_peers(
        "me",
        own,
        None,
        &peers,
        &rt,
        PodNetworkBackend::Auto,
        Some(dev),
    );
    assert_eq!(
        plan.routes,
        [
            route("10.244.1.0", "192.0.2.11", None),
            route("10.244.3.0", "203.0.113.9", Some(dev)),
        ]
    );
    assert_eq!(plan.overlay.len(), 1);
    assert_eq!(plan.overlay[0].node_ip, ip("203.0.113.9"));
    assert_eq!(
        plan.overlay[0].mac,
        pod_overlay::vtep_mac(ip("203.0.113.9"))
    );
    assert_eq!(plan.pending, ["late"]);
    let flagged: Vec<&str> = plan.problems.iter().map(|(p, _)| p.as_str()).collect();
    assert_eq!(flagged, ["noip"]);
    // vxlan: every published peer through the overlay.
    let plan = plan_peers(
        "me",
        own,
        None,
        &peers,
        &rt,
        PodNetworkBackend::Vxlan,
        Some(dev),
    );
    assert!(
        plan.routes.iter().all(|r| r.onlink == Some(dev)),
        "{plan:?}"
    );
    assert_eq!(plan.overlay.len(), 2);
    // No device this pass: overlay peers are problems, host-gw ones stay.
    let plan = plan_peers("me", own, None, &peers, &rt, PodNetworkBackend::Auto, None);
    assert_eq!(plan.routes, [route("10.244.1.0", "192.0.2.11", None)]);
    let flagged: Vec<&str> = plan.problems.iter().map(|(p, _)| p.as_str()).collect();
    assert_eq!(flagged, ["far", "late", "noip"]);
    assert!(plan.problems[0].1.contains("no overlay device"), "{plan:?}");
    // host-gw: off-link peers are problems that point at the overlay.
    let (want, problems) = desired_routes("me", own, None, &peers, &rt);
    assert_eq!(want, [route("10.244.1.0", "192.0.2.11", None)]);
    assert!(
        problems[0].1.contains("--pod-network-backend=auto"),
        "{problems:?}"
    );
}

#[test]
fn host_gw_and_overlay_routes_replace_each_other_in_place() {
    let dev = Onlink {
        oif: 9,
        src: ip("192.0.2.10"),
    };
    let o = RTPROT_RUSTKUBE;
    let host_gw = route(
        RT_TABLE_MAIN,
        o,
        RTN_UNICAST,
        "10.244.3.0/24",
        Some("203.0.113.9"),
    );
    let overlay = HostRoute {
        oif: Some(9),
        onlink: true,
        prefsrc: Some(ip("192.0.2.10")),
        ..host_gw.clone()
    };
    let want_overlay = GatewayRoute {
        dst: ip("10.244.3.0"),
        dst_len: 24,
        via: ip("203.0.113.9"),
        onlink: Some(dev),
    };
    let want_gw = GatewayRoute {
        onlink: None,
        ..want_overlay
    };
    // Same gateway, other mode: replaced (one NLM_F_REPLACE, no delete).
    let d = diff_routes(&[want_overlay], core::slice::from_ref(&host_gw), o);
    assert_eq!(
        (d.install.as_slice(), d.remove.len()),
        (&[want_overlay][..], 0)
    );
    let d = diff_routes(&[want_gw], core::slice::from_ref(&overlay), o);
    assert_eq!((d.install.as_slice(), d.remove.len()), (&[want_gw][..], 0));
    // Converged either way.
    assert_eq!(
        diff_routes(&[want_overlay], core::slice::from_ref(&overlay), o),
        RouteDiff::default()
    );
    assert_eq!(
        diff_routes(&[want_gw], core::slice::from_ref(&host_gw), o),
        RouteDiff::default()
    );
    // The device was recreated (new index) or the node moved: replaced.
    let moved = HostRoute {
        oif: Some(10),
        ..overlay.clone()
    };
    assert_eq!(
        diff_routes(&[want_overlay], &[moved], o).install,
        [want_overlay]
    );
    // A foreign route with the same next hop satisfies host-gw only.
    let foreign = HostRoute {
        protocol: 3,
        ..host_gw
    };
    assert_eq!(
        diff_routes(&[want_gw], core::slice::from_ref(&foreign), o),
        RouteDiff::default()
    );
    assert_eq!(diff_routes(&[want_overlay], &[foreign], o).foreign.len(), 1);
}

#[test]
fn vtep_annotations_are_published_refreshed_and_withdrawn() {
    let mac = pod_overlay::vtep_mac(ip("192.0.2.10"));
    let vx = VxlanSettings::default();
    let none: Published = (None, None, None);
    let fresh: Published = (
        Some(pod_overlay::format_mac(mac)),
        Some("auto".to_owned()),
        Some("1/8472".to_owned()),
    );
    let auto = PodNetworkBackend::Auto;
    let patch = vtep_annotation_patch(auto, &vx, &none, Some(mac)).unwrap();
    assert!(
        patch.contains("0e:6b:c0:00:02:0a")
            && patch.contains("\"auto\"")
            && patch.contains("\"1/8472\""),
        "{patch}"
    );
    assert_eq!(vtep_annotation_patch(auto, &vx, &fresh, Some(mac)), None);
    // Backend switched to vxlan: republished.
    assert!(vtep_annotation_patch(PodNetworkBackend::Vxlan, &vx, &fresh, Some(mac)).is_some());
    // Port changed (or an older node without the VXLAN identity): republished.
    let moved = VxlanSettings {
        port: 8473,
        ..VxlanSettings::default()
    };
    let patch = vtep_annotation_patch(auto, &moved, &fresh, Some(mac)).unwrap();
    assert!(patch.contains("\"1/8473\""), "{patch}");
    let older: Published = (fresh.0.clone(), fresh.1.clone(), None);
    assert!(vtep_annotation_patch(auto, &vx, &older, Some(mac)).is_some());
    // Device failed this pass: left alone.
    assert_eq!(vtep_annotation_patch(auto, &vx, &none, None), None);
    // host-gw withdraws stale annotations, and is quiet without them.
    let gone = vtep_annotation_patch(PodNetworkBackend::HostGw, &vx, &fresh, None).unwrap();
    assert!(gone.contains("null"), "{gone}");
    assert_eq!(
        vtep_annotation_patch(PodNetworkBackend::HostGw, &vx, &none, None),
        None
    );
}

#[test]
fn peer_node_reads_the_overlay_annotations() {
    let mut n = Node::default();
    n.metadata.name = "w".to_owned();
    n.metadata.annotations = Some(
        [
            (ANNOTATION_VTEP_MAC, "0e:6b:c0:00:02:0b"),
            (ANNOTATION_BACKEND, "vxlan"),
            (pod_overlay::ANNOTATION_VXLAN, "4096/4789"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect(),
    );
    let p = PeerNode::from_node(&n);
    assert_eq!(p.vtep_mac.as_deref(), Some("0e:6b:c0:00:02:0b"));
    assert_eq!(p.backend.as_deref(), Some("vxlan"));
    assert_eq!(p.vxlan.as_deref(), Some("4096/4789"));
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
            via: ip("192.0.2.11"),
            onlink: None,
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

/// F-197: with `auto`, an overlay device that could not be created (no
/// vxlan module, the InternalIP not on this host...) does not withhold the
/// conflist: pods start at the host-gw MTU for the on-link peers, and an
/// off-link peer gets a problem and no route (`plan_peers(Auto, None)`, see
/// `backends_pick_host_gw_or_the_overlay_per_peer`). `vxlan`
/// still holds its pods back.
#[test]
fn auto_writes_the_conflist_when_the_vxlan_device_cannot_be_created() {
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let mut cfg = worker_config(
        "me",
        tmp.path().to_path_buf(),
        policy(),
        &PodNetworkSettings::default(),
    );
    cfg.routes = true;
    cfg.backend = PodNetworkBackend::Auto;
    let not_created = pod_overlay::DeviceOutcome {
        errors: vec!["vxlan: create rk.vxlan (VNI 1, UDP 8472): not supported".to_owned()],
        ..pod_overlay::DeviceOutcome::default()
    };
    let mut out = Applied::default();
    assert_eq!(
        super::overlay::record_device(&mut out, not_created.clone(), ip("192.0.2.10")),
        None
    );
    assert_eq!(out.errors.len(), 1, "{:?}", out.errors);
    let mtu = super::conflist::pass_mtu(&cfg, out.overlay_mtu, out.overlay_failed);
    assert_eq!(mtu, PodMtu::Default);
    let peers = [
        peer("me", "10.244.1.0/24", Some("192.0.2.10")),
        peer("w2", "10.244.2.0/24", Some("192.0.2.20")),
    ];
    let (res, retry) = super::conflist::conflist_pass(&cfg, "10.244.1.0/24", &peers, mtu);
    assert!(
        matches!(res, Some(Ok(WriteOutcome::Written))) && !retry,
        "{res:?}"
    );
    assert_eq!(subnet_of(tmp.path()).as_deref(), Some("10.244.1.0/24"));
    cfg.backend = PodNetworkBackend::Vxlan;
    let mut out = Applied::default();
    assert_eq!(
        super::overlay::record_device(&mut out, not_created, ip("192.0.2.10")),
        None
    );
    assert_eq!(
        super::conflist::pass_mtu(&cfg, out.overlay_mtu, out.overlay_failed),
        PodMtu::Pending
    );
    // A device that is up is never "failed".
    let up = pod_overlay::DeviceOutcome {
        index: Some(9),
        mtu: Some(1450),
        ..pod_overlay::DeviceOutcome::default()
    };
    let mut out = Applied::default();
    assert!(super::overlay::record_device(&mut out, up, ip("192.0.2.10")).is_some());
    assert!(!out.overlay_failed);
    assert_eq!(out.overlay_mtu, Some(1450));
}

/// F-158's conflist step at the host-gw pod MTU (these nodes run no
/// overlay; the overlay MTU cases live in `conflist.rs`).
fn conflist_pass(
    cfg: &NodeNetworkConfig,
    own_cidr: &str,
    peers: &[PeerNode],
) -> (Option<Result<WriteOutcome, String>>, bool) {
    super::conflist::conflist_pass(cfg, own_cidr, peers, PodMtu::Default)
}

/// The conflist path of a [`conflist_pass`] node under `root`.
fn conflist_at(root: &std::path::Path) -> PathBuf {
    conf_dir(root).join(crate::default_cni::FILE_NAME)
}

fn subnet_of(root: &std::path::Path) -> Option<String> {
    let raw = std::fs::read_to_string(conflist_at(root)).ok()?;
    let v: serde_json::Value = serde_json::from_str(&raw).ok()?;
    v["plugins"][0]["ipam"]["ranges"][0][0]["subnet"]
        .as_str()
        .map(str::to_owned)
}

#[test]
fn worker_quiesces_on_lost_node_cleared_cidr_and_collision_every_pass() {
    // F-158: a RUNNING worker whose Node is deleted, whose podCIDR is
    // cleared, or whose block collides with another Node's stops new
    // CNI ADDs (our conflist removed); the IPAM leases stay.
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let cfg = worker_config(
        "me",
        tmp.path().to_path_buf(),
        policy(),
        &PodNetworkSettings::default(),
    );
    assert_eq!(cfg.conflist, ConflistMode::Follow);
    let lease = tmp.path().join("cni/ipam/rustkube/10.244.1.7");
    std::fs::create_dir_all(lease.parent().unwrap_or(tmp.path()))
        .unwrap_or_else(|e| panic!("mkdir: {e}"));
    std::fs::write(&lease, "ctr").unwrap_or_else(|e| panic!("write: {e}"));
    // Not assigned yet: nothing written, nothing reported.
    let waiting = [peer("w2", "10.244.2.0/24", None)];
    assert_eq!(conflist_pass(&cfg, "", &waiting), (None, false));
    let ok = [
        peer("me", "10.244.1.0/24", None),
        peer("w2", "10.244.2.0/24", None),
    ];
    let valid = |cfg: &NodeNetworkConfig| {
        let (res, failed) = conflist_pass(cfg, "10.244.1.0/24", &ok);
        assert!(matches!(res, Some(Ok(_))) && !failed, "{res:?}");
        assert_eq!(subnet_of(tmp.path()).as_deref(), Some("10.244.1.0/24"));
    };
    let quiesced = |res: Option<Result<WriteOutcome, String>>, failed: bool, why: &str| {
        let msg = res.and_then(Result::err).unwrap_or_default();
        assert!(msg.contains(why) && msg.contains("removed"), "{msg}");
        assert!(!failed);
        assert!(
            !conflist_at(tmp.path()).exists(),
            "{why}: conflist must be gone"
        );
        assert!(lease.exists(), "running pods keep their leases");
    };
    valid(&cfg);
    // The Node deleted (not in the snapshot): an empty range.
    let (res, failed) = conflist_pass(&cfg, "", &waiting);
    quiesced(res, failed, "no spec.podCIDR");
    valid(&cfg);
    // spec.podCIDR cleared.
    let cleared = [peer("me", "", None), peer("w2", "10.244.2.0/24", None)];
    let (res, failed) = conflist_pass(&cfg, "", &cleared);
    quiesced(res, failed, "no spec.podCIDR");
    valid(&cfg);
    // Another Node now claims the same block.
    let dup = [
        peer("me", "10.244.1.0/24", None),
        peer("w2", "10.244.1.0/24", None),
    ];
    let (res, failed) = conflist_pass(&cfg, "10.244.1.0/24", &dup);
    quiesced(res, failed, "overlaps the podCIDR of node(s) w2");
    // Still invalid on the next pass: stays quiesced, reported.
    let (res, failed) = conflist_pass(&cfg, "10.244.1.0/24", &dup);
    assert!(
        res.and_then(Result::err)
            .unwrap_or_default()
            .contains("no default CNI config")
    );
    assert!(!failed && !conflist_at(tmp.path()).exists());
    valid(&cfg);
}

#[test]
fn embedded_node_quiesces_on_lost_claim_and_rewrites_only_its_claim() {
    // F-158: the server's own node (formerly never touched after
    // startup) quiesces on the same losses, and only ever rewrites the
    // range startup claimed.
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let mut sc = ServerConfig::for_tests(tmp.path());
    sc.node_name = "cp".to_owned();
    let claim = "10.244.0.0/24";
    let cfg = embedded_config(&sc, Some(claim));
    assert_eq!(cfg.conflist, ConflistMode::Pinned(Some(claim.to_owned())));
    assert_eq!(cfg.pod_network, sc.node_cidr_policy().ok());
    // What startup wrote (`default_cni::effective`).
    let dir = conf_dir(tmp.path());
    assert_eq!(
        write_owned(&dir, &render(tmp.path(), claim, None)).ok(),
        Some(WriteOutcome::Written)
    );
    let ok = [peer("cp", claim, None), peer("w1", "10.244.1.0/24", None)];
    let pass = |own: &str, peers: &[PeerNode]| conflist_pass(&cfg, own, peers);
    assert_eq!(pass(claim, &ok), (Some(Ok(WriteOutcome::Unchanged)), false));
    let gone = |(res, failed): (Option<Result<WriteOutcome, String>>, bool), why: &str| {
        let msg = res.and_then(Result::err).unwrap_or_default();
        assert!(msg.contains(why), "{msg}");
        assert!(!failed && !conflist_at(tmp.path()).exists(), "{why}");
    };
    gone(
        pass("", &[peer("w1", "10.244.1.0/24", None)]),
        "no spec.podCIDR",
    );
    assert_eq!(pass(claim, &ok), (Some(Ok(WriteOutcome::Written)), false));
    gone(pass("", &[peer("cp", "", None)]), "no spec.podCIDR");
    assert_eq!(pass(claim, &ok), (Some(Ok(WriteOutcome::Written)), false));
    let dup = [peer("cp", claim, None), peer("w1", claim, None)];
    gone(pass(claim, &dup), "overlaps the podCIDR of node(s) w1");
    let moved = [peer("cp", "10.244.5.0/24", None)];
    gone(pass("10.244.5.0/24", &moved), "claimed at startup");
    assert_eq!(subnet_of(tmp.path()), None);
    // A claim withheld at startup never gets a conflist.
    let withheld = embedded_config(&sc, None);
    let (res, _) = conflist_pass(&withheld, claim, &ok);
    assert!(
        res.and_then(Result::err)
            .unwrap_or_default()
            .contains("withheld")
    );
    assert!(!conflist_at(tmp.path()).exists());
    // F-131: a pre-IPAM multi-block claim keeps working.
    let legacy = embedded_config(&sc, Some("10.244.0.0/16"));
    let only = [peer("cp", "10.244.0.0/16", None)];
    assert_eq!(
        conflist_pass(&legacy, "10.244.0.0/16", &only),
        (Some(Ok(WriteOutcome::Written)), false)
    );
}

#[test]
fn a_failed_quiesce_is_reported_retried_and_never_followed_by_a_write() {
    // F-158: fail closed. The conflist path cannot be read or removed
    // (here: a directory in its place).
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
    std::fs::create_dir_all(conflist_at(tmp.path())).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let mut sc = ServerConfig::for_tests(tmp.path());
    sc.node_name = "cp".to_owned();
    for cfg in [
        worker_config(
            "cp",
            tmp.path().to_path_buf(),
            policy(),
            &PodNetworkSettings::default(),
        ),
        embedded_config(&sc, Some("10.244.0.0/24")),
    ] {
        for own in ["", "10.244.0.0/24"] {
            let peers = [peer("cp", own, None), peer("w1", "10.244.0.0/24", None)];
            let (res, failed) = conflist_pass(&cfg, own, &peers);
            let msg = res.and_then(Result::err).unwrap_or_default();
            assert!(failed, "{:?} {own:?}: must retry", cfg.conflist);
            assert!(
                msg.contains("removing the default CNI config failed"),
                "{msg}"
            );
            assert!(conflist_at(tmp.path()).is_dir(), "nothing written");
        }
    }
    // Route-only peers never touch it.
    let off = route_only_config(&sc);
    assert_eq!(conflist_pass(&off, "", &[]), (None, false));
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
    assert!(r.node_name.is_empty() && r.routes && r.conflist == ConflistMode::Off);
    assert_eq!(r.masquerade, Masquerade::Off);
    c.cni.default_config = false;
    assert!(!route_only_peer(&c));
}

#[test]
fn diff_touches_only_owned_routes_and_respects_foreign_ones() {
    let gw = |dst: &str, via: &str| GatewayRoute {
        dst: ip(dst),
        dst_len: 24,
        via: ip(via),
        onlink: None,
    };
    let want = vec![
        gw("10.244.1.0", "192.0.2.11"),
        gw("10.244.2.0", "192.0.2.12"),
        gw("10.244.3.0", "192.0.2.13"),
        gw("10.244.4.0", "192.0.2.14"),
        gw("10.244.6.0", "192.0.2.16"),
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
            gw("10.244.2.0", "192.0.2.12"),
            gw("10.244.6.0", "192.0.2.16"),
        ]
    );
    assert_eq!(d.remove, vec![(ip("10.244.5.0"), 24)]);
    assert_eq!(
        d.foreign,
        vec![(gw("10.244.4.0", "192.0.2.14"), Some(ip("192.0.2.200")))]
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
