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
        claims: crate::node_ipam::ipv4_network(cidr).into_iter().collect(),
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
        peer("overlap", "10.244.0.0/24", Some("192.0.2.14")),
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
        // D 6/7 (c): a malformed annotation is unknown, never matching.
        PeerNode {
            vxlan: Some("garbage".to_owned()),
            ..annotated("bad", "10.244.6.0/24", "203.0.113.12")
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
        assert_eq!(names, ["near", "far2", "bad"], "{backend:?}");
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
            assert_eq!(flagged, ["far2", "bad"]);
            assert_eq!(via_overlay, ["far", "old"]);
        } else {
            assert_eq!(flagged, ["near", "far2", "bad"]);
            assert_eq!(via_overlay, ["far", "old"]);
        }
        let bad = out.problems.iter().find(|(p, _)| p == "bad");
        let bad = bad.map(|(_, m)| m.as_str()).unwrap_or_default();
        assert!(
            bad.contains("invalid rustkube.io/vxlan annotation \"garbage\""),
            "{bad}"
        );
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
    // F-326 D12: a route destination is exactly one node block of the
    // policy, and ownership counts EVERY range a Node names: a supernet
    // (here the default route and the whole cluster range) makes every
    // block it covers ambiguous, so nothing it covers is routed.
    let peers = [
        peer("a", "10.244.1.0/24", Some("192.0.2.11")),
        peer("outside", "198.51.100.0/24", Some("192.0.2.12")),
        peer("default", "0.0.0.0/0", Some("192.0.2.13")),
        peer("wide", "10.244.0.0/16", Some("192.0.2.14")),
        peer("dup1", "10.244.7.0/24", Some("192.0.2.15")),
        peer("dup2", "10.244.7.0/24", Some("192.0.2.16")),
    ];
    let (want, problems) = desired_routes("", None, Some(policy()), &peers, &host());
    assert!(want.is_empty(), "{want:?}");
    let flagged: BTreeMap<&str, &str> = problems
        .iter()
        .map(|(p, m)| (p.as_str(), m.as_str()))
        .collect();
    assert_eq!(
        flagged.keys().copied().collect::<Vec<_>>(),
        ["a", "default", "dup1", "dup2", "outside", "wide"]
    );
    assert!(
        flagged["a"].contains("overlaps peer node default's range 0.0.0.0/0"),
        "{}",
        flagged["a"]
    );
    assert!(flagged["outside"].contains("outside the cluster pod network 10.244.0.0/16"));
    assert!(flagged["default"].contains("outside the cluster pod network"));
    assert!(flagged["wide"].contains("not one /24 node block"));
    assert!(flagged["dup1"].contains("ambiguous owner"));
    assert!(flagged["dup2"].contains("ambiguous owner"));

    // Without the supernets: the single-owner block is routed; a range
    // outside the cluster refuses no one it does not intersect.
    let narrow: Vec<PeerNode> = peers
        .iter()
        .filter(|p| p.name != "default" && p.name != "wide")
        .cloned()
        .collect();
    let (want, problems) = desired_routes("", None, Some(policy()), &narrow, &host());
    assert_eq!(
        want,
        vec![GatewayRoute {
            dst: ip("10.244.1.0"),
            dst_len: 24,
            via: ip("192.0.2.11"),
            onlink: None,
        }]
    );
    let flagged: Vec<&str> = problems.iter().map(|(p, _)| p.as_str()).collect();
    assert_eq!(flagged, ["outside", "dup1", "dup2"]);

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

/// F-326 D12: ownership counts every range a Node names, whatever its
/// size; route destinations stay exact node blocks. An imported `/25`
/// secondary of a dual-stack (IPv6-primary) Node, a disagreeing larger
/// scalar, a dual-stack Node's IPv6 secondary and a range outside the
/// cluster, seen by a worker and by a route-only voter alike. B3: every
/// list is one the API accepts (at most one range per family).
#[test]
fn any_intersecting_range_blocks_a_route_but_only_node_blocks_are_routed() {
    let peers = [
        from_fields("a", "10.244.1.0/24", &["10.244.1.0/24"], "192.0.2.31"),
        from_fields("sub", "", &["fd00:2::/64", "10.244.1.128/25"], "192.0.2.32"),
        from_fields("big", "10.244.2.0/23", &["10.244.20.0/24"], "192.0.2.33"),
        from_fields("b2", "", &["10.244.2.0/24"], "192.0.2.34"),
        from_fields("b3", "10.244.3.0/24", &["10.244.3.0/24"], "192.0.2.35"),
        from_fields(
            "unrelated",
            "",
            &["10.244.30.0/24", "fd00:30::/64"],
            "192.0.2.36",
        ),
        from_fields("outside", "", &["198.51.100.0/24"], "192.0.2.38"),
        from_fields("plain", "", &["10.244.31.0/24"], "192.0.2.37"),
    ];
    let mut worker = peers.to_vec();
    worker.push(from_fields(
        "me",
        "10.244.5.0/24",
        &["10.244.5.0/24"],
        "192.0.2.10",
    ));
    for (own, own_cidr, all) in [
        ("", None, peers.to_vec()),
        ("me", parse_pod_cidr("10.244.5.0/24"), worker),
    ] {
        let (want, problems) = desired_routes(own, own_cidr, Some(policy()), &all, &host());
        let routed: Vec<String> = want
            .iter()
            .map(|r| format!("{}/{}", r.dst, r.dst_len))
            .collect();
        assert_eq!(
            routed,
            ["10.244.30.0/24", "10.244.31.0/24"],
            "{own:?}: {problems:?}"
        );
        let flagged: BTreeMap<&str, &str> = problems
            .iter()
            .map(|(p, m)| (p.as_str(), m.as_str()))
            .collect();
        assert!(
            flagged["a"].contains("overlaps peer node sub's range 10.244.1.128/25"),
            "{own:?}: {problems:?}"
        );
        for b in ["b2", "b3"] {
            assert!(
                flagged[b].contains("overlaps peer node big's range 10.244.2.0/23"),
                "{own:?} {b}: {problems:?}"
            );
        }
        // `big` routes nothing (inconsistent fields); `sub` (an IPv6
        // primary) and `outside` (not a cluster block) are only noted as not
        // routed, never as an ambiguous owner; `unrelated` (dual-stack,
        // IPv4 first) and `plain` are not flagged at all.
        assert!(
            flagged["sub"].contains("not an IPv4 CIDR"),
            "{own:?}: {problems:?}"
        );
        assert!(
            flagged["outside"].contains("outside the cluster pod network"),
            "{own:?}: {problems:?}"
        );
        for noted in ["sub", "outside"] {
            assert!(
                !flagged[noted].contains("overlaps"),
                "{own:?} {noted}: {problems:?}"
            );
        }
        for fine in ["unrelated", "plain", "big"] {
            assert!(!flagged.contains_key(fine), "{own:?} {fine}: {problems:?}");
        }
    }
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
        super::overlay::record_device(&mut out, not_created.clone(), "rk.vxlan", ip("192.0.2.10")),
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
        super::overlay::record_device(&mut out, not_created, "rk.vxlan", ip("192.0.2.10")),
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
    assert!(super::overlay::record_device(&mut out, up, "rk.vxlan", ip("192.0.2.10")).is_some());
    assert!(!out.overlay_failed);
    assert_eq!(out.overlay_mtu, Some(1450));
}

/// F-238: pod traffic leaving on the overlay device keeps its source only
/// while that device is ours. A foreign vxlan device holding its name
/// (F-226), or a link of another kind, gets no `oifname` accept: what it
/// carries is masqueraded.
#[test]
fn a_refused_foreign_device_gets_no_masquerade_accept() {
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let mut cfg = worker_config(
        "me",
        tmp.path().to_path_buf(),
        policy(),
        &PodNetworkSettings::default(),
    );
    cfg.routes = true;
    let dev = cfg.vxlan.device.clone();
    let local = ip("192.0.2.10");
    let foreign = pod_overlay::DeviceOutcome {
        refused: true,
        errors: vec![format!(
            "vxlan device {dev} exists but was not created by RustKube"
        )],
        foreign: Some(format!(
            "vxlan device {dev} exists but was not created by RustKube"
        )),
        ..pod_overlay::DeviceOutcome::default()
    };
    let up = pod_overlay::DeviceOutcome {
        index: Some(9),
        mtu: Some(1450),
        ..pod_overlay::DeviceOutcome::default()
    };
    let other_kind = pod_overlay::DeviceOutcome {
        refused: true,
        errors: vec![format!(
            "link {dev} exists and is not a vxlan device (bridge)"
        )],
        ..pod_overlay::DeviceOutcome::default()
    };
    let failed = pod_overlay::DeviceOutcome {
        errors: vec!["vxlan: create: not supported".to_owned()],
        ..pod_overlay::DeviceOutcome::default()
    };
    for backend in [PodNetworkBackend::Auto, PodNetworkBackend::Vxlan] {
        cfg.backend = backend;
        let mut out = Applied::default();
        assert_eq!(
            super::overlay::record_device(&mut out, foreign.clone(), &dev, local),
            None
        );
        assert_eq!(
            masq_overlay_device(&cfg, &out),
            None,
            "{backend:?}: foreign"
        );
        let mut out = Applied::default();
        assert_eq!(
            super::overlay::record_device(&mut out, other_kind.clone(), &dev, local),
            None
        );
        assert_eq!(
            masq_overlay_device(&cfg, &out),
            None,
            "{backend:?}: other kind"
        );
        let mut out = Applied::default();
        assert!(super::overlay::record_device(&mut out, up.clone(), &dev, local).is_some());
        assert_eq!(
            masq_overlay_device(&cfg, &out),
            Some(dev.as_str()),
            "{backend:?}: up"
        );
        // No device of that name (creation failed): the accept matches
        // nothing and stays, so a transient failure never masquerades.
        let mut out = Applied::default();
        let _ = super::overlay::record_device(&mut out, failed.clone(), &dev, local);
        assert_eq!(
            masq_overlay_device(&cfg, &out),
            Some(dev.as_str()),
            "{backend:?}: failed"
        );
        // Before any device pass (no route dump): as before F-238.
        assert_eq!(
            masq_overlay_device(&cfg, &Applied::default()),
            Some(dev.as_str()),
            "{backend:?}: no pass"
        );
    }
    cfg.backend = PodNetworkBackend::HostGw;
    assert_eq!(masq_overlay_device(&cfg, &Applied::default()), None);
}

/// D 6/7 (d) + 5/7: `auto`'s failure -> recovery pass sequence. The failed
/// pass writes the conflist at the default MTU, the next pass with the
/// device up writes it at the overlay MTU, and that one transition (only)
/// warns that pods started meanwhile keep the default MTU until recreated.
#[test]
fn auto_failure_then_recovery_raises_the_pod_mtu_once_with_a_warning() {
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let mut cfg = worker_config(
        "me",
        tmp.path().to_path_buf(),
        policy(),
        &PodNetworkSettings::default(),
    );
    cfg.routes = true;
    cfg.backend = PodNetworkBackend::Auto;
    let peers = [peer("me", "10.244.1.0/24", Some("192.0.2.10"))];
    let pass = |dev: pod_overlay::DeviceOutcome| {
        let mut out = Applied::default();
        let _ = super::overlay::record_device(&mut out, dev, "rk.vxlan", ip("192.0.2.10"));
        let mtu = super::conflist::pass_mtu(&cfg, out.overlay_mtu, out.overlay_failed);
        let (res, _) = super::conflist::conflist_pass(&cfg, "10.244.1.0/24", &peers, mtu);
        assert!(matches!(res, Some(Ok(_))), "{mtu:?}: {res:?}");
        Some(mtu)
    };
    let failed = pass(pod_overlay::DeviceOutcome {
        errors: vec!["vxlan: create rk.vxlan: not supported".to_owned()],
        ..pod_overlay::DeviceOutcome::default()
    });
    assert_eq!(failed, Some(PodMtu::Default));
    let up = || pod_overlay::DeviceOutcome {
        index: Some(9),
        mtu: Some(1450),
        ..pod_overlay::DeviceOutcome::default()
    };
    let recovered = pass(up());
    assert_eq!(recovered, Some(PodMtu::Overlay(1450)));
    let w = super::conflist::mtu_raised(failed, recovered)
        .unwrap_or_else(|| panic!("the raise must warn"));
    assert!(
        w.contains("MTU 1450") && w.contains("until they are recreated"),
        "{w}"
    );
    // Once: the next pass keeps the overlay MTU; a first pass, vxlan's
    // Pending -> Overlay and host-gw never warn.
    assert_eq!(super::conflist::mtu_raised(recovered, pass(up())), None);
    assert_eq!(super::conflist::mtu_raised(None, recovered), None);
    assert_eq!(
        super::conflist::mtu_raised(Some(PodMtu::Pending), recovered),
        None
    );
    assert_eq!(
        super::conflist::mtu_raised(Some(PodMtu::Default), Some(PodMtu::Default)),
        None
    );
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

/// F-158 (rc6): the kubelet's CNI `ADD` gate follows every pass: closed
/// until the first authoritative result, closed whenever the claim is
/// withheld or lost, a quiesce fails (even with the stale conflist still
/// readable) or the pass died; open only over the validated claim (or a
/// conflist we never own).
#[test]
fn add_gate_opens_only_after_an_authoritative_pass() {
    use std::os::unix::fs::PermissionsExt as _;
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let mut sc = ServerConfig::for_tests(tmp.path());
    sc.node_name = "cp".to_owned();
    let claim = "10.244.0.0/24";
    let ok = [peer("cp", claim, None), peer("w1", "10.244.1.0/24", None)];
    let gate = CniAddGate::closed();
    let step = |cfg: &NodeNetworkConfig, own: &str, peers: &[PeerNode]| {
        let (res, failed) = conflist_pass(cfg, own, peers);
        gate_add_after_pass(cfg, res.as_ref());
        (res, failed)
    };
    // A stale conflist from an earlier run is on disk.
    let dir = conf_dir(tmp.path());
    assert!(write_owned(&dir, &render(tmp.path(), claim, None)).is_ok());

    // Degraded bring-up: no validated claim → withheld, gate stays closed.
    let withheld = embedded_config(&sc, None).with_add_gate(gate.clone());
    let _withheld = step(&withheld, claim, &ok);
    assert!(!gate.is_open(), "no ADD without a validated claim");
    assert!(!conflist_at(tmp.path()).exists());

    // The first authoritative pass over the validated claim opens it.
    let pinned = embedded_config(&sc, Some(claim)).with_add_gate(gate.clone());
    assert_eq!(
        step(&pinned, claim, &ok),
        (Some(Ok(WriteOutcome::Written)), false)
    );
    assert!(gate.is_open());
    assert_eq!(
        step(&pinned, claim, &ok),
        (Some(Ok(WriteOutcome::Unchanged)), false)
    );
    assert!(gate.is_open());

    // A lost / colliding claim closes it.
    let dup = [peer("cp", claim, None), peer("w1", claim, None)];
    let _lost = step(&pinned, claim, &dup);
    assert!(!gate.is_open(), "collision must close ADD");
    let _back = step(&pinned, claim, &ok);
    assert!(gate.is_open());

    // A quiesce that cannot unlink the stale conflist (it stays readable
    // to the kubelet) closes the gate: ADD never uses it.
    let ro = std::fs::Permissions::from_mode(0o555);
    std::fs::set_permissions(&dir, ro).unwrap_or_else(|e| panic!("chmod: {e}"));
    let (res, failed) = step(&pinned, claim, &dup);
    let rw = std::fs::Permissions::from_mode(0o755);
    std::fs::set_permissions(&dir, rw).unwrap_or_else(|e| panic!("chmod: {e}"));
    assert!(!gate.is_open(), "a failed quiesce must close ADD: {res:?}");
    if failed {
        // (Unprivileged runs only: root unlinks through 0555.)
        assert!(conflist_at(tmp.path()).is_file(), "still readable");
    }
    let _back = step(&pinned, claim, &ok);
    assert!(gate.is_open());

    // An unreadable / unremovable path closes it as well.
    std::fs::remove_file(conflist_at(tmp.path())).unwrap_or_else(|e| panic!("rm: {e}"));
    std::fs::create_dir_all(conflist_at(tmp.path())).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let (_res, failed) = step(&pinned, claim, &dup);
    assert!(failed && !gate.is_open());
    std::fs::remove_dir(conflist_at(tmp.path())).unwrap_or_else(|e| panic!("rmdir: {e}"));

    // A pass that died (no outcome) closes it.
    let _back = step(&pinned, claim, &ok);
    assert!(gate.is_open());
    gate_add_after_pass(&pinned, None);
    assert!(!gate.is_open());

    // A conflist we never own admits ADD over a valid range.
    std::fs::write(
        conflist_at(tmp.path()),
        r#"{"cniVersion":"1.0.0","name":"user","plugins":[{"type":"bridge"}]}"#,
    )
    .unwrap_or_else(|e| panic!("write: {e}"));
    assert_eq!(
        step(&pinned, claim, &ok),
        (Some(Ok(WriteOutcome::Foreign)), false)
    );
    assert!(gate.is_open());

    // A worker waiting for its first podCIDR stays closed.
    let wgate = CniAddGate::closed();
    let worker = worker_config(
        "cp",
        tmp.path().join("w"),
        policy(),
        &PodNetworkSettings::default(),
    )
    .with_add_gate(wgate.clone());
    let (res, _) = conflist_pass(&worker, "", &[peer("cp", "", None)]);
    gate_add_after_pass(&worker, res.as_ref());
    assert!(!wgate.is_open());
    let (res, _) = conflist_pass(&worker, claim, &ok);
    gate_add_after_pass(&worker, res.as_ref());
    assert!(wgate.is_open());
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
fn only_an_overlay_route_only_server_waits_for_its_vtep_publisher() {
    use crate::pod_overlay::{PodNetworkBackend, VtepAdvert};
    let mut c = ServerConfig::for_tests("/tmp/x");
    c.disable_agent = true;
    c.agent_join = Some(crate::config::AgentJoin::default());
    c.advertise_host = Some("192.0.2.50".to_owned());
    // The default host-gw path: no advert, so its passes (and routes) never
    // wait, even when a publisher never publishes.
    let gw = route_only_config(&c);
    assert_eq!(gw.backend, PodNetworkBackend::HostGw);
    assert!(gw.advert.is_none() && !waits_for_publisher(&gw));
    let mut forced = gw.clone();
    forced.advert = Some(VtepAdvert::new());
    assert!(!waits_for_publisher(&forced));
    // vxlan: waits until the publisher published once (its withdrawal).
    c.pod_overlay.backend = PodNetworkBackend::Vxlan;
    let vx = route_only_config(&c);
    let advert = vx.advert.clone().unwrap_or_default();
    assert!(vx.advert.is_some() && waits_for_publisher(&vx));
    advert.mark_published(None);
    assert!(!waits_for_publisher(&vx));
}

/// F-209 x F-158: a pass that died withdraws the VTEP record its earlier
/// passes advertised AND closes the CNI `ADD` gate they opened.
#[test]
fn a_dead_pass_withdraws_the_vtep_record_and_closes_add() {
    use crate::pod_overlay::{VtepAdvert, VtepRecord, VxlanSettings};
    let mut cfg = embedded_config(&ServerConfig::for_tests("/tmp/x"), None);
    let gate = CniAddGate::closed();
    gate.open();
    let advert = VtepAdvert::new();
    let record = VtepRecord::of(&VxlanSettings::default());
    assert!(advert.set(Some(record)));
    cfg = cfg.with_add_gate(gate.clone());
    cfg.advert = Some(advert.clone());
    assert_eq!(advert.wanted(), Some(record));
    after_dead_pass(&cfg);
    assert_eq!(
        advert.wanted(),
        None,
        "a dead pass must withdraw the record"
    );
    assert!(!gate.is_open(), "a dead pass must close ADD");
    // Without an advert or a gate it is a no-op.
    after_dead_pass(&embedded_config(&ServerConfig::for_tests("/tmp/x"), None));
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
fn peer_node_reads_the_primary_pod_cidr() {
    // F-326 D2: `spec.podCIDRs[0]`, else `spec.podCIDR`; disagreeing
    // fields give no range.
    let cases: [(&str, &[&str], &str); 6] = [
        ("", &[], ""),
        ("10.244.1.0/24", &[], "10.244.1.0/24"),
        ("", &["10.244.2.0/24"], "10.244.2.0/24"),
        ("", &["10.244.3.0/24", "fd00:3::/64"], "10.244.3.0/24"),
        (
            "10.244.4.0/24",
            &["10.244.4.0/24", "fd00:4::/64"],
            "10.244.4.0/24",
        ),
        ("10.244.5.0/24", &["10.244.6.0/24"], ""),
    ];
    for (scalar, list, want) in cases {
        let mut n = Node::default();
        n.metadata.name = "w".to_owned();
        n.spec.pod_cidr = scalar.to_owned();
        n.spec.pod_cidrs = list.iter().map(|c| (*c).to_owned()).collect();
        assert_eq!(
            PeerNode::from_node(&n).pod_cidr,
            want,
            "{scalar:?} {list:?}"
        );
    }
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

/// F-226: a foreign vxlan device under our name (the F-198 refusal) posts
/// exactly one Warning Event on the Node naming the device with the `ip
/// link del` hint; later passes post nothing more, and a refusal that
/// clears and comes back bumps that Event's count instead of a new one.
#[tokio::test]
async fn a_foreign_overlay_device_posts_one_warning_event_and_a_repeat_bumps_it() {
    use rk_api_core::Event;
    use rk_client_api::mock::{MockClient, MockVerb};
    use rk_client_api::{ContentFormat, GetOptions, NamespaceScope, ObjectRef, ResourceObject};
    use rk_controller_manager::Kube;

    let settings = VxlanSettings::default();
    let want = pod_overlay::DeviceWant {
        settings: &settings,
        local: ip("192.0.2.10"),
        underlay_index: 2,
        mtu: 1450,
    };
    let theirs = rk_cni::overlay::LinkDetails {
        index: 7,
        flags: 1,
        name: settings.device.clone(),
        mtu: Some(1450),
        mac: Some([2, 0, 0, 0, 0, 9]),
        kind: Some("vxlan".to_owned()),
        vxlan: None,
    };
    let pod_overlay::DevicePlan::RefuseForeign(msg) = pod_overlay::plan_device(&want, &[theirs])
    else {
        panic!("a foreign {} must be refused", settings.device);
    };
    let cfg = NodeNetworkConfig {
        node_name: "n1".to_owned(),
        data_dir: PathBuf::from("/nonexistent"),
        conflist: ConflistMode::Off,
        routes: true,
        masquerade: Masquerade::Off,
        pod_network: None,
        component: "rustkube-agent",
        backend: PodNetworkBackend::Vxlan,
        vxlan: settings.clone(),
        underlay: None,
        advert: None,
        add_gate: None,
    };
    let client = MockClient::with_format(ContentFormat::Json);
    let ctx = node_context("n1");
    let mut reported = Reported::default();
    let pass = |refused: bool| Applied {
        device_refused: refused.then(|| (settings.device.clone(), msg.clone())),
        ..Applied::default()
    };
    let calls = |verb: MockVerb| {
        client
            .recorded_calls()
            .iter()
            .filter(|c| c.verb == verb && c.path.contains("/events"))
            .count()
    };
    for _ in 0..3 {
        report(&client, &ctx, &cfg, "", pass(true), &mut reported).await;
    }
    assert_eq!(calls(MockVerb::Create), 1, "one Event across passes");
    assert_eq!(calls(MockVerb::Patch), 0, "no bump while it stays refused");
    let Some((name, 1)) = reported.device_events.posted.get(&settings.device).cloned() else {
        panic!(
            "the posted Event is recorded once: {:?}",
            reported.device_events
        );
    };
    let default_ns = || NamespaceScope::Namespaced("default".to_owned());
    let ev = client
        .get_typed::<Kube<Event>>(&ctx, default_ns(), &name, &GetOptions::default())
        .await
        .unwrap_or_else(|e| panic!("{e}"))
        .0;
    assert_eq!(
        (ev.type_.as_str(), ev.reason.as_str(), ev.count),
        ("Warning", REASON_POD_OVERLAY_DEVICE_NOT_OWNED, 1)
    );
    assert_eq!(
        (
            ev.involved_object.kind.as_str(),
            ev.involved_object.name.as_str()
        ),
        ("Node", "n1")
    );
    assert!(
        ev.message.contains("vxlan device rk.vxlan")
            && ev.message.contains("`ip link del rk.vxlan`"),
        "{}",
        ev.message
    );
    // It clears (the administrator removed it), then comes back.
    report(&client, &ctx, &cfg, "", pass(false), &mut reported).await;
    for _ in 0..2 {
        report(&client, &ctx, &cfg, "", pass(true), &mut reported).await;
    }
    assert_eq!(calls(MockVerb::Create), 1, "a repeat is not a new Event");
    assert_eq!(calls(MockVerb::Patch), 1, "a repeat bumps the count once");
    let target = ObjectRef::new(Kube::<Event>::gvr(), default_ns(), name.as_str());
    let patched = client
        .get(&ctx, &target, &GetOptions::default())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let patched: serde_json::Value =
        serde_json::from_slice(patched.body.as_slice()).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        patched.get("count"),
        Some(&serde_json::json!(2)),
        "{patched}"
    );
}

/// Waits up to 5 s for `done`.
async fn f276_wait(what: &str, done: impl Fn() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !done() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "F-276: {what} within 5 s"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// F-276 (audit2 nit on F-273): the between-pass FORWARD recheck is wired.
/// The task [`run`] spawns checks nothing before the first pass, then on
/// every tick the ranges [`Reported::note_pass`] recorded (the shared list,
/// not a copy), follows a later pass's ranges, and ends on shutdown.
#[tokio::test]
async fn f276_the_forward_recheck_follows_note_pass_and_stops_on_shutdown() {
    let seen: Arc<Mutex<Vec<Vec<Ipv4Cidr>>>> = Arc::default();
    let record = {
        let seen = Arc::clone(&seen);
        move |r: &[Ipv4Cidr]| {
            seen.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(r.to_vec());
        }
    };
    let count = || seen.lock().unwrap_or_else(PoisonError::into_inner).len();
    let last = || {
        seen.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last()
            .cloned()
    };
    let cidr = |s: &str| -> Ipv4Cidr { s.parse().unwrap_or_else(|e| panic!("{s}: {e}")) };
    let cfg = |masquerade: Masquerade| NodeNetworkConfig {
        node_name: "n1".to_owned(),
        data_dir: PathBuf::from("/nonexistent"),
        conflist: ConflistMode::Off,
        routes: true,
        masquerade,
        pod_network: None,
        component: "rustkube-agent",
        backend: PodNetworkBackend::HostGw,
        vxlan: VxlanSettings::default(),
        underlay: None,
        advert: None,
        add_gate: None,
    };

    let reported = Reported::default();
    let stop = rk_informer::ShutdownController::new();
    let every = Duration::from_millis(20);
    let task = spawn_recheck_every(&reported, stop.signal(), every, record);
    tokio::time::sleep(every * 10).await;
    assert_eq!(
        count(),
        0,
        "F-276: nothing is checked before the first pass"
    );

    reported.note_pass(&cfg(Masquerade::Cluster(cidr("10.244.0.0/16"))), &[]);
    f276_wait("three checks of the first pass's ranges", || count() >= 3).await;
    assert_eq!(last(), Some(vec![cidr("10.244.0.0/16")]));

    let peers = [
        peer("a", "10.244.1.0/24", Some("192.0.2.11")),
        peer("b", "10.244.2.0/24", Some("192.0.2.12")),
    ];
    reported.note_pass(&cfg(Masquerade::NodePodCidrs), &peers);
    let want = vec![cidr("10.244.1.0/24"), cidr("10.244.2.0/24")];
    f276_wait("a check of the later pass's ranges", || {
        last().as_ref() == Some(&want)
    })
    .await;

    stop.shutdown();
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .unwrap_or_else(|_| panic!("F-276: the recheck task must end on shutdown"))
        .unwrap_or_else(|e| panic!("recheck task: {e}"));
    let n = count();
    tokio::time::sleep(every * 5).await;
    assert_eq!(count(), n, "F-276: nothing is checked after shutdown");
}

/// A peer as the informer delivers it: from a Node object, so
/// [`PeerNode::claims`] comes from both fields.
fn from_fields(name: &str, scalar: &str, list: &[&str], addr: &str) -> PeerNode {
    let mut n = Node::default();
    n.metadata.name = name.to_owned();
    n.spec.pod_cidr = scalar.to_owned();
    n.spec.pod_cidrs = list.iter().map(|c| (*c).to_owned()).collect();
    n.status.addresses = vec![rk_api_core::NodeAddress {
        type_: "InternalIP".to_owned(),
        address: addr.to_owned(),
    }];
    PeerNode::from_node(&n)
}

/// F-326 D6: the routed range stays the primary, but every collision check
/// (this node's own block, the pinned claim, and peer routes) counts every
/// IPv4 range a Node names: an IPv4 secondary behind an IPv6 primary, a
/// secondary entry, a disagreeing scalar, and a range with host bits.
/// Unrelated Nodes stay routed; no ambiguous range is served.
#[test]
fn every_named_ipv4_range_collides_but_only_the_primary_is_routed() {
    let peers = [
        from_fields(
            "v6first",
            "",
            &["fd00:1::/64", "10.244.1.0/24"],
            "192.0.2.21",
        ),
        from_fields(
            "second",
            "",
            &["10.244.0.0/24", "10.244.3.0/24"],
            "192.0.2.22",
        ),
        from_fields("scalar", "10.244.2.0/24", &["10.244.9.0/24"], "192.0.2.23"),
        from_fields("hostbits", "", &["10.244.4.9/24"], "192.0.2.24"),
        from_fields("plain", "10.244.6.0/24", &["10.244.6.0/24"], "192.0.2.25"),
    ];
    assert_eq!(
        peers.first().map(|p| (p.pod_cidr.as_str(), p.claims.len())),
        Some(("fd00:1::/64", 1)),
        "the IPv6 primary is routed (refused: IPv4 only); its IPv4 entry collides"
    );
    // Explicit claims of this node's own (or pinned) block, one per field.
    for (own, holder) in [
        ("10.244.1.0/24", "v6first"),
        ("10.244.3.0/24", "second"),
        ("10.244.2.0/24", "scalar"),
        ("10.244.9.0/24", "scalar"),
        ("10.244.4.0/24", "hostbits"),
    ] {
        let why = own_block_problem("me", own, Some(policy()), &peers)
            .unwrap_or_else(|| panic!("{own} collides with {holder}"));
        assert!(why.contains(holder), "{own}: {why}");
        let pinned = pinned_block_problem("me", own, Some(own), Some(policy()), &peers)
            .unwrap_or_else(|| panic!("pinned {own} collides with {holder}"));
        assert!(pinned.contains(holder), "{own}: {pinned}");
    }
    assert_eq!(
        own_block_problem("me", "10.244.5.0/24", Some(policy()), &peers),
        None
    );
    assert_eq!(
        pinned_block_problem(
            "me",
            "10.244.5.0/24",
            Some("10.244.5.0/24"),
            Some(policy()),
            &peers
        ),
        None
    );

    // Pre-existing collisions between peers: a Node whose primary another
    // Node names in any field is not routed; unrelated Nodes are.
    let mut all = peers.to_vec();
    all.push(from_fields(
        "me",
        "10.244.5.0/24",
        &["10.244.5.0/24"],
        "192.0.2.10",
    ));
    all.push(from_fields(
        "on-second",
        "10.244.3.0/24",
        &["10.244.3.0/24"],
        "192.0.2.26",
    ));
    all.push(from_fields(
        "on-scalar",
        "",
        &["10.244.9.0/24"],
        "192.0.2.27",
    ));
    all.push(from_fields(
        "on-v6first",
        "",
        &["10.244.1.0/24"],
        "192.0.2.28",
    ));
    all.push(from_fields(
        "on-hostbits",
        "10.244.4.0/24",
        &["10.244.4.0/24"],
        "192.0.2.29",
    ));
    // This node's own secondary collides with a peer's primary too.
    all.retain(|p| p.name != "me");
    all.push(from_fields(
        "me",
        "",
        &["10.244.5.0/24", "10.244.7.0/24"],
        "192.0.2.10",
    ));
    all.push(from_fields(
        "on-own",
        "10.244.7.0/24",
        &["10.244.7.0/24"],
        "192.0.2.30",
    ));
    let own = parse_pod_cidr("10.244.5.0/24");
    let (want, problems) = desired_routes("me", own, Some(policy()), &all, &host());
    let routed: Vec<String> = want
        .iter()
        .map(|r| format!("{}/{}", r.dst, r.dst_len))
        .collect();
    // `second` (10.244.0.0/24) and `plain` (10.244.6.0/24) only.
    assert_eq!(routed, ["10.244.0.0/24", "10.244.6.0/24"], "{problems:?}");
    let flagged: BTreeSet<&str> = problems.iter().map(|(p, _)| p.as_str()).collect();
    // `scalar` names no routed range at all (inconsistent: skipped).
    for name in [
        "v6first",
        "hostbits",
        "on-second",
        "on-scalar",
        "on-v6first",
        "on-hostbits",
        "on-own",
    ] {
        assert!(flagged.contains(name), "{name} refused: {problems:?}");
    }
    assert!(
        !flagged.contains("plain") && !flagged.contains("second"),
        "{problems:?}"
    );
}
