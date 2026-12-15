use rk_cni::overlay::{LinkDetails, NTF_SELF, NUD_NOARP, VxlanInfo};

use super::*;

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn cidr(s: &str) -> Ipv4Cidr {
    s.parse().unwrap()
}

#[test]
fn backend_and_settings_flags_parse_strictly() {
    assert_eq!("auto".parse(), Ok(PodNetworkBackend::Auto));
    assert_eq!("vxlan".parse(), Ok(PodNetworkBackend::Vxlan));
    assert_eq!("host-gw".parse(), Ok(PodNetworkBackend::HostGw));
    assert!("wireguard".parse::<PodNetworkBackend>().is_err());
    assert_eq!(PodNetworkBackend::default(), PodNetworkBackend::HostGw);
    assert!(PodNetworkBackend::Auto.uses_overlay() && !PodNetworkBackend::HostGw.uses_overlay());
    assert_eq!(parse_vni("4096"), Ok(4096));
    assert!(parse_vni("0").is_err() && parse_vni("16777216").is_err() && parse_vni("x").is_err());
    assert_eq!(parse_port("8473"), Ok(8473));
    assert!(parse_port("0").is_err() && parse_port("70000").is_err());
    assert_eq!(parse_device("rk.vx2"), Ok("rk.vx2".to_owned()));
    for bad in ["", "sixteen-chars-xx", "a/b", "a b", "a:b", ".."] {
        assert!(parse_device(bad).is_err(), "{bad:?}");
    }
    assert_eq!(
        VxlanSettings::default(),
        VxlanSettings {
            device: "rk.vxlan".to_owned(),
            vni: 1,
            port: 8472
        }
    );
}

#[test]
fn vtep_mac_is_local_unicast_stable_and_round_trips() {
    let m = vtep_mac(ip("192.0.2.2"));
    assert_eq!(m, [0x0e, 0x6b, 192, 0, 2, 2]);
    assert_eq!(m[0] & 0b11, 0b10, "locally administered unicast");
    assert_eq!(vtep_mac(ip("192.0.2.2")), m);
    assert_ne!(vtep_mac(ip("192.0.2.3")), m);
    assert_eq!(format_mac(m), "0e:6b:c0:00:02:02");
    assert_eq!(parse_mac("0E:6B:C0:00:02:02"), Some(m));
    for bad in [
        "",
        "0e:6b:c0:00:02",
        "0e:6b:c0:00:02:02:00",
        "01:00:5e:00:00:01",
        "00:00:00:00:00:00",
        "0e:6b:c0:00:02:2",
    ] {
        assert_eq!(parse_mac(bad), None, "{bad:?}");
    }
}

#[test]
fn overlay_mtu_subtracts_the_vxlan_header_and_clamps_tailscale() {
    assert_eq!(overlay_mtu("eth0", 1500), 1450);
    assert_eq!(overlay_mtu("eth0", 9000), 8950);
    assert_eq!(overlay_mtu("tailscale0", 1280), 1230);
    assert_eq!(overlay_mtu("tailscale0", 1500), 1230);
    assert_eq!(overlay_mtu("tiny", 300), 576);
}

fn vxlan_link(
    name: &str,
    index: u32,
    vni: u32,
    port: u16,
    local: &str,
    mac: MacAddr,
) -> LinkDetails {
    LinkDetails {
        index,
        flags: 1,
        name: name.to_owned(),
        mtu: Some(1450),
        mac: Some(mac),
        kind: Some("vxlan".to_owned()),
        vxlan: Some(VxlanInfo {
            vni: Some(vni),
            port: Some(port),
            local: Some(ip(local)),
            underlay_index: Some(2),
            learning: Some(false),
        }),
    }
}

#[test]
fn device_plan_creates_adopts_recreates_and_refuses() {
    let s = VxlanSettings::default();
    let want = DeviceWant {
        settings: &s,
        local: ip("192.0.2.2"),
        underlay_index: 2,
        mtu: 1450,
    };
    let mac = vtep_mac(want.local);
    assert_eq!(plan_device(&want, &[]), DevicePlan::Create);
    let ours = vxlan_link("rk.vxlan", 7, 1, 8472, "192.0.2.2", mac);
    assert_eq!(
        plan_device(&want, std::slice::from_ref(&ours)),
        DevicePlan::Keep(7)
    );
    assert!(is_owned_device(&ours, "rk.vxlan"));
    // The node's address moved: recreate.
    let moved = vxlan_link("rk.vxlan", 7, 1, 8472, "192.0.2.9", mac);
    assert_eq!(plan_device(&want, &[moved]), DevicePlan::Recreate(7));
    let mut mtu = ours.clone();
    mtu.mtu = Some(1500);
    assert_eq!(plan_device(&want, &[mtu]), DevicePlan::Recreate(7));
    // K3s Flannel holds VNI 1 / 8472.
    let flannel = vxlan_link("flannel.1", 4, 1, 8472, "192.0.2.2", [2, 0, 0, 0, 0, 1]);
    let DevicePlan::Refuse(msg) = plan_device(&want, std::slice::from_ref(&flannel)) else {
        panic!("flannel.1 must be refused");
    };
    assert!(
        msg.contains("flannel.1") && msg.contains("--vxlan-port"),
        "{msg}"
    );
    assert!(!is_owned_device(&flannel, "flannel.1"));
    // Another VNI on the same port shares the kernel's UDP socket: no
    // clash (rc6's rule, an upgrade must keep working), so it is created.
    let other = vxlan_link("flannel.1", 4, 4096, 8472, "192.0.2.2", [2, 0, 0, 0, 0, 1]);
    assert_eq!(plan_device(&want, &[other]), DevicePlan::Create);
    let elsewhere = vxlan_link("flannel.1", 4, 1, 8473, "192.0.2.2", [2, 0, 0, 0, 0, 1]);
    assert_eq!(plan_device(&want, &[elsewhere]), DevicePlan::Create);
    // Something else under our name is never taken over.
    let dummy = LinkDetails {
        index: 9,
        flags: 1,
        name: "rk.vxlan".to_owned(),
        mtu: Some(1500),
        mac: Some(vtep_mac(want.local)),
        kind: Some("dummy".to_owned()),
        vxlan: None,
    };
    assert!(matches!(
        plan_device(&want, std::slice::from_ref(&dummy)),
        DevicePlan::Refuse(_)
    ));
    assert!(!is_owned_device(&dummy, "rk.vxlan"));
    assert_eq!(want.spec().mac, mac);
}

/// F-198: a vxlan device under our name without our MAC prefix (an
/// administrator's) is refused, never deleted to make room, even on our
/// exact VNI and port.
#[test]
fn a_same_named_vxlan_device_that_is_not_ours_is_refused_not_recreated() {
    let s = VxlanSettings::default();
    let want = DeviceWant {
        settings: &s,
        local: ip("192.0.2.2"),
        underlay_index: 2,
        mtu: 1450,
    };
    for vni in [1, 42] {
        let theirs = vxlan_link("rk.vxlan", 7, vni, 8472, "192.0.2.2", [2, 0, 0, 0, 0, 9]);
        let DevicePlan::RefuseForeign(msg) = plan_device(&want, std::slice::from_ref(&theirs))
        else {
            panic!("VNI {vni}: a foreign rk.vxlan must be refused");
        };
        assert!(
            msg.contains("ip link del rk.vxlan") && msg.contains("0e:6b"),
            "{msg}"
        );
    }
    let mut no_mac = vxlan_link("rk.vxlan", 7, 1, 8472, "192.0.2.2", vtep_mac(want.local));
    no_mac.mac = None;
    assert!(matches!(
        plan_device(&want, &[no_mac]),
        DevicePlan::RefuseForeign(_)
    ));
}

/// An operator changes `--vxlan-vni` (1 -> 7) and restarts: our own device
/// from the previous run (our name, kind vxlan) still holds our port with the
/// old VNI. It is recreated, never refused as "another device", and the
/// startup port probe does not count the socket it holds as a clash.
#[test]
fn our_own_device_with_the_old_vni_is_recreated_not_refused() {
    let s = VxlanSettings {
        vni: 7,
        ..VxlanSettings::default()
    };
    let want = DeviceWant {
        settings: &s,
        local: ip("192.0.2.2"),
        underlay_index: 2,
        mtu: 1450,
    };
    let old = vxlan_link("rk.vxlan", 7, 1, 8472, "192.0.2.2", vtep_mac(want.local));
    assert_eq!(
        plan_device(&want, std::slice::from_ref(&old)),
        DevicePlan::Recreate(7)
    );
    assert_eq!(
        clash_from_tables(&s, std::slice::from_ref(&old), &[&udp_table(&[8472])]),
        None
    );
    // The same leftover under another name on ANOTHER VNI is no collision
    // (D 1/7: the kernel runs several VNIs on one UDP port): ours is created.
    let renamed = LinkDetails {
        name: "rk.old".to_owned(),
        ..old
    };
    assert_eq!(
        plan_device(&want, std::slice::from_ref(&renamed)),
        DevicePlan::Create
    );
    // On OUR VNI and port it is a true collision: refused, with the `ip link
    // del` hint since the MAC is ours.
    let renamed = vxlan_link("rk.old", 8, 7, 8472, "192.0.2.2", vtep_mac(want.local));
    let DevicePlan::Refuse(msg) = plan_device(&want, &[renamed]) else {
        panic!("a renamed leftover on our VNI and port must be refused");
    };
    assert!(msg.contains("ip link del rk.old"), "{msg}");
}

/// A `/proc/net/udp` table: kernel vxlan sockets are bound with inode 0
/// and no owner process.
fn udp_table(ports: &[u16]) -> String {
    use std::fmt::Write as _;
    let mut t = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   \
                 uid  timeout inode ref pointer drops\n"
        .to_owned();
    for (i, p) in ports.iter().enumerate() {
        writeln!(
            t,
            "  {i}: 00000000:{p:04X} 00000000:0000 07 00000000:00000000 00:00000000 00000000     \
             0        0 0 2 0000000000000000 0"
        )
        .unwrap_or_else(|e| panic!("{e}"));
    }
    t
}

#[test]
fn proc_net_udp_tables_parse_to_bound_ports() {
    assert_eq!(
        parse_udp_ports(&udp_table(&[8472, 53])),
        BTreeSet::from([53, 8472])
    );
    let v6 = "  sl  local_address                         remote_address  st\n   0: \
              00000000000000000000000000000000:2118 00000000000000000000000000000000:0000 07\n";
    assert_eq!(parse_udp_ports(v6), BTreeSet::from([8472]));
    assert!(parse_udp_ports("").is_empty());
    assert!(parse_udp_ports("header only\n  0: garbage\n").is_empty());
}

#[test]
fn port_clash_flags_a_bound_port_and_a_foreign_device_but_not_our_stale_one() {
    let s = VxlanSettings::default();
    let flannel = vxlan_link("flannel.1", 4, 1, 8472, "192.0.2.2", [2, 0, 0, 0, 0, 1]);
    let stale_ours = vxlan_link(
        "rk.vxlan",
        7,
        1,
        8472,
        "192.0.2.9",
        vtep_mac(ip("192.0.2.9")),
    );
    let bound = udp_table(&[8472]);
    let free = udp_table(&[53]);
    // Bound by a non-vxlan program (no device explains it): clash.
    let e = clash_from_tables(&s, &[], &[&bound]).unwrap_or_else(|| panic!("bound port"));
    assert!(
        e.contains("UDP port 8472 is already bound") && e.contains("--vxlan-port"),
        "{e}"
    );
    // flannel.1 on our port: clash, whatever is bound.
    let e = clash_from_tables(&s, std::slice::from_ref(&flannel), &[&bound])
        .unwrap_or_else(|| panic!("flannel"));
    assert!(
        e.contains("flannel.1") && e.contains("--vxlan-port 8473"),
        "{e}"
    );
    // ... and the hint's own fix works: flannel.1 stays, we move to 8473.
    let moved = VxlanSettings {
        port: 8473,
        ..VxlanSettings::default()
    };
    assert_eq!(clash_from_tables(&moved, &[flannel], &[&bound]), None);
    // Our own device from a previous run holds the port: not a clash.
    assert_eq!(
        clash_from_tables(&s, std::slice::from_ref(&stale_ours), &[&bound]),
        None
    );
    // An earlier RustKube device under another --vxlan-device name is named.
    let renamed = VxlanSettings {
        device: "rk.vx2".to_owned(),
        ..VxlanSettings::default()
    };
    let e =
        clash_from_tables(&renamed, &[stale_ours], &[&bound]).unwrap_or_else(|| panic!("renamed"));
    assert!(e.contains("ip link del rk.vxlan"), "{e}");
    // Nothing on our port.
    assert_eq!(clash_from_tables(&s, &[], &[&free]), None);
}

/// D 1/7: only a true collision is refused. K3s Flannel's flannel.1 on
/// VNI 1 / 8472 (its socket bound) beside our device on 8472 with VNI 7301
/// (an rc6 node's `--vxlan-vni`) is allowed at startup and planned as a
/// create; our defaults (VNI 1 / 8472) beside it still are refused.
#[test]
fn another_vni_on_flannels_port_is_allowed_the_same_vni_is_refused() {
    let flannel = vxlan_link("flannel.1", 4, 1, 8472, "192.0.2.2", [2, 0, 0, 0, 0, 1]);
    let bound = udp_table(&[8472]);
    let ours = VxlanSettings {
        vni: 7301,
        ..VxlanSettings::default()
    };
    assert_eq!(
        clash_from_tables(&ours, std::slice::from_ref(&flannel), &[&bound]),
        None
    );
    let want = DeviceWant {
        settings: &ours,
        local: ip("192.0.2.2"),
        underlay_index: 2,
        mtu: 1450,
    };
    assert_eq!(
        plan_device(&want, std::slice::from_ref(&flannel)),
        DevicePlan::Create
    );
    let same = VxlanSettings::default();
    let e = clash_from_tables(&same, std::slice::from_ref(&flannel), &[&bound])
        .unwrap_or_else(|| panic!("same VNI and port"));
    assert!(
        e.contains("VNI 1 on UDP port 8472") && e.contains("--vxlan-vni 4096"),
        "{e}"
    );
}

fn peer(name: &str, cidr_s: &str, node: &str) -> OverlayPeer {
    let c = cidr(cidr_s);
    OverlayPeer {
        dst: c.addr,
        dst_len: c.prefix,
        node_ip: ip(node),
        mac: vtep_mac(ip(node)),
        name: name.to_owned(),
    }
}

fn neigh(family: u8, ifindex: u32, dst: &str, mac: MacAddr, state: u16) -> KernelNeigh {
    KernelNeigh {
        family,
        ifindex,
        state,
        flags: if family == AF_BRIDGE { NTF_SELF } else { 0 },
        dst: Some(IpAddr::V4(ip(dst))),
        lladdr: Some(mac),
    }
}

fn table_route(table: u32, proto: u8, dst: &str, gw: &str, oif: u32) -> HostRoute {
    HostRoute {
        table,
        protocol: proto,
        route_type: 1,
        dst: Some(ip(dst)),
        dst_len: 32,
        gateway: Some(ip(gw)),
        oif: Some(oif),
        onlink: true,
        prefsrc: None,
    }
}

fn rule(src: &str, len: u8, prio: u32, table: u32, proto: Option<u8>) -> KernelRule {
    KernelRule {
        family: AF_INET,
        src_len: len,
        dst_len: 0,
        action: FR_ACT_TO_TBL,
        table,
        src: Some(ip(src)),
        priority: Some(prio),
        protocol: proto,
    }
}

fn kernel<'a>(
    neighs: &'a [KernelNeigh],
    fdb: &'a [KernelNeigh],
    routes: &'a [HostRoute],
    rules: &'a [KernelRule],
) -> OverlayKernel<'a> {
    OverlayKernel {
        neighs,
        fdb,
        routes,
        rules,
    }
}

#[test]
fn overlay_diff_converges_and_touches_only_owned_entries() {
    const DEV: u32 = 3;
    let own = Some(cidr("10.244.0.0/24"));
    let peers = [
        peer("b", "10.244.1.0/24", "198.51.100.3"),
        peer("c", "10.244.2.0/24", "203.0.113.4"),
    ];
    // Fresh device: everything installed.
    let d = diff_overlay(&peers, Some(DEV), own, &OverlayKernel::default(), 82);
    assert_eq!(d.neigh_set.len(), 2);
    assert_eq!(
        d.fdb_set,
        [
            (peers[0].mac, peers[0].node_ip),
            (peers[1].mac, peers[1].node_ip)
        ]
    );
    assert_eq!(d.reply_set, [ip("198.51.100.3"), ip("203.0.113.4")]);
    assert_eq!(d.rule_add, Some(reply_rule(cidr("10.244.0.0/24"))));
    assert!(
        d.neigh_del.is_empty()
            && d.fdb_del.is_empty()
            && d.reply_del.is_empty()
            && d.rule_del.is_empty()
    );

    // Converged kernel (plus foreign state that must survive) -> no-op.
    let perm = NUD_PERMANENT;
    let mut neighs = vec![
        neigh(AF_INET, DEV, "198.51.100.3", peers[0].mac, perm),
        neigh(AF_INET, DEV, "203.0.113.4", peers[1].mac, perm),
        // Someone else's device.
        neigh(AF_INET, 2, "192.0.2.1", [2, 1, 1, 1, 1, 1], 2),
        // A transient entry on ours.
        neigh(AF_INET, DEV, "10.9.9.9", [0; 6], 0x20),
    ];
    let mut fdb = vec![
        neigh(
            AF_BRIDGE,
            DEV,
            "198.51.100.3",
            peers[0].mac,
            perm | NUD_NOARP,
        ),
        neigh(
            AF_BRIDGE,
            DEV,
            "203.0.113.4",
            peers[1].mac,
            perm | NUD_NOARP,
        ),
        neigh(AF_BRIDGE, 4, "203.0.113.50", [2, 2, 2, 2, 2, 2], perm),
    ];
    let mut routes = vec![
        table_route(82, 82, "198.51.100.3", "198.51.100.3", DEV),
        table_route(82, 82, "203.0.113.4", "203.0.113.4", DEV),
        // Foreign table-82 route and a main-table route: untouched.
        table_route(82, 4, "198.51.100.99", "198.51.100.99", DEV),
        table_route(254, 82, "10.244.1.0", "198.51.100.3", DEV),
    ];
    let mut rules = vec![
        rule("10.244.0.0", 24, 82, 82, Some(82)),
        // Same table, other priority: not ours.
        rule("10.244.0.0", 24, 100, 82, Some(82)),
        rule("0.0.0.0", 0, 32766, 254, Some(2)),
    ];
    let d = diff_overlay(
        &peers,
        Some(DEV),
        own,
        &kernel(&neighs, &fdb, &routes, &rules),
        82,
    );
    assert!(d.is_empty(), "{d:?}");

    // Peer c left, b changed its MAC, an old pod CIDR rule lingers.
    let b2 = OverlayPeer {
        mac: [0x0e, 0x6b, 1, 2, 3, 4],
        ..peers[0].clone()
    };
    rules.push(rule("10.244.7.0", 24, 82, 82, None));
    let d = diff_overlay(
        std::slice::from_ref(&b2),
        Some(DEV),
        own,
        &kernel(&neighs, &fdb, &routes, &rules),
        82,
    );
    assert_eq!(d.neigh_set, [(b2.node_ip, b2.mac)]);
    assert_eq!(d.neigh_del, [(ip("203.0.113.4"), peers[1].mac)]);
    assert_eq!(d.fdb_set, [(b2.mac, b2.node_ip)]);
    assert_eq!(
        d.fdb_del,
        [
            (peers[0].mac, peers[0].node_ip),
            (peers[1].mac, peers[1].node_ip)
        ]
    );
    assert!(d.reply_set.is_empty());
    assert_eq!(d.reply_del, [(ip("203.0.113.4"), 32)]);
    assert_eq!(d.rule_add, None);
    assert_eq!(d.rule_del, [reply_rule(cidr("10.244.7.0/24"))]);

    // No pods on this node (route-only): no reply path at all.
    let d = diff_overlay(
        &peers,
        Some(DEV),
        None,
        &kernel(&neighs, &fdb, &routes, &rules),
        82,
    );
    assert!(d.reply_set.is_empty() && d.rule_add.is_none());
    assert_eq!(d.reply_del.len(), 2);
    assert_eq!(d.rule_del.len(), 2);

    // Teardown (no device): owned rules and reply routes only.
    neighs.clear();
    fdb.clear();
    routes.truncate(3);
    let d = diff_overlay(
        &peers,
        None,
        own,
        &kernel(&neighs, &fdb, &routes, &rules),
        82,
    );
    assert!(d.neigh_set.is_empty() && d.fdb_set.is_empty() && d.reply_set.is_empty());
    assert_eq!(
        d.reply_del,
        [(ip("198.51.100.3"), 32), (ip("203.0.113.4"), 32)]
    );
    assert_eq!(d.rule_del.len(), 2);
}

#[test]
fn underlay_is_the_device_holding_the_node_address() {
    let routes = [
        HostRoute {
            table: RT_TABLE_LOCAL,
            protocol: 2,
            route_type: RTN_LOCAL,
            dst: Some(ip("192.0.2.2")),
            dst_len: 32,
            gateway: None,
            oif: Some(2),
            onlink: false,
            prefsrc: None,
        },
        table_route(254, 2, "192.0.2.0", "192.0.2.1", 5),
    ];
    assert_eq!(underlay_index(ip("192.0.2.2"), &routes), Some(2));
    assert_eq!(underlay_index(ip("192.0.2.3"), &routes), None);
}

#[test]
fn annotation_patch_publishes_and_removes() {
    let vx = VxlanSettings {
        vni: 4096,
        port: 4789,
        ..VxlanSettings::default()
    };
    let p = annotation_patch(PodNetworkBackend::Auto, &vx, Some(vtep_mac(ip("10.0.0.1"))));
    let v: serde_json::Value = serde_json::from_str(&p).unwrap();
    assert_eq!(
        v["metadata"]["annotations"][ANNOTATION_VTEP_MAC],
        "0e:6b:0a:00:00:01"
    );
    assert_eq!(v["metadata"]["annotations"][ANNOTATION_BACKEND], "auto");
    assert_eq!(v["metadata"]["annotations"][ANNOTATION_VXLAN], "4096/4789");
    let v: serde_json::Value =
        serde_json::from_str(&annotation_patch(PodNetworkBackend::HostGw, &vx, None)).unwrap();
    assert!(v["metadata"]["annotations"][ANNOTATION_VTEP_MAC].is_null());
    assert!(v["metadata"]["annotations"][ANNOTATION_VXLAN].is_null());
}

#[test]
fn vxlan_id_round_trips_and_rejects_garbage() {
    assert_eq!(format_vxlan_id(&VxlanSettings::default()), "1/8472");
    assert_eq!(parse_vxlan_id("1/8472"), Some((1, 8472)));
    assert_eq!(parse_vxlan_id(" 4096/4789 "), Some((4096, 4789)));
    for bad in [
        "", "1", "1/", "/8472", "0/8472", "1/0", "1/70000", "x/y", "1/8472/9",
    ] {
        assert_eq!(parse_vxlan_id(bad), None, "{bad:?}");
    }
}

/// D 6/7 (b): the server probes for a UDP port clash at startup only as an
/// embedded `vxlan` node that writes the default network; `auto`, host-gw,
/// `--disable-agent`, no agent join and a kept CNI config never refuse.
#[test]
fn the_startup_port_check_runs_only_for_an_embedded_vxlan_default_network() {
    use crate::config::{AgentJoin, CniSettings, ServerConfig};
    use crate::default_cni::Plan;
    let write = Plan::Write(CniSettings {
        conf_dir: "/x/cni/net.d".into(),
        bin_dirs: Vec::new(),
        default_config: true,
    });
    let base = || {
        let mut c = ServerConfig::new("/x");
        c.pod_overlay.backend = PodNetworkBackend::Vxlan;
        c.agent_join = Some(AgentJoin::default());
        c
    };
    assert!(startup_port_check_due(&base(), &write));
    assert!(!startup_port_check_due(&base(), &Plan::Keep));
    assert!(!startup_port_check_due(
        &base(),
        &Plan::MissingPlugins(vec!["ptp"])
    ));
    for (name, cfg) in [
        ("auto", {
            let mut c = base();
            c.pod_overlay.backend = PodNetworkBackend::Auto;
            c
        }),
        ("host-gw", {
            let mut c = base();
            c.pod_overlay.backend = PodNetworkBackend::HostGw;
            c
        }),
        ("no agent join", {
            let mut c = base();
            c.agent_join = None;
            c
        }),
        ("--disable-agent", {
            let mut c = base();
            c.disable_agent = true;
            c
        }),
    ] {
        assert!(!startup_port_check_due(&cfg, &write), "{name}");
    }
}
