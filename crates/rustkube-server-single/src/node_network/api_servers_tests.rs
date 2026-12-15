//! F-209: API servers without a Node on the overlay.

use std::net::{IpAddr, Ipv4Addr};

use rk_api_core::{EndpointAddress, EndpointSubset, Endpoints};
use rk_cni::overlay::{AF_BRIDGE, KernelNeigh, NUD_PERMANENT};

use super::*;
use crate::config::{Ipv4Cidr, ServerConfig};
use crate::node_network::overlay::overlay_local;
use crate::node_network::{
    ConflistMode, Masquerade, RT_TABLE_LOCAL, RT_TABLE_MAIN, route_only_config,
};
use crate::pod_overlay::{
    ANNOTATION_VXLAN_VTEPS, OverlayKernel, PodNetworkBackend, REPLY_TABLE, VtepRecord,
    VxlanSettings, diff_overlay, vtep_mac,
};

const DEV: u32 = 7;
/// The default VNI / port every test node runs.
const R: VtepRecord = VtepRecord { vni: 1, port: 8472 };

/// An API server advertising `vtep`.
fn api(addr: &str, vtep: Option<VtepRecord>) -> ApiServer {
    ApiServer {
        ip: ip(addr),
        vtep,
        routes_back: RoutesBack::Unlisted,
    }
}

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap_or_else(|e| panic!("{s}: {e}"))
}

fn route(table: u32, ty: u8, dst: &str, len: u8, gw: Option<&str>) -> HostRoute {
    HostRoute {
        table,
        protocol: 2,
        route_type: ty,
        dst: (len != 0).then(|| ip(dst)),
        dst_len: len,
        gateway: gw.map(ip),
        oif: Some(2),
        onlink: false,
        prefsrc: None,
    }
}

/// A worker on 192.0.2.10/24 (default via 192.0.2.1).
fn host() -> Vec<HostRoute> {
    vec![
        route(RT_TABLE_MAIN, 1, "0.0.0.0", 0, Some("192.0.2.1")),
        route(RT_TABLE_MAIN, 1, "192.0.2.0", 24, None),
        route(RT_TABLE_LOCAL, 2, "192.0.2.10", 32, None),
    ]
}

fn cfg(node: &str, backend: PodNetworkBackend, underlay: Option<&str>) -> NodeNetworkConfig {
    NodeNetworkConfig {
        node_name: node.to_owned(),
        data_dir: "/nonexistent".into(),
        conflist: ConflistMode::Off,
        routes: true,
        masquerade: Masquerade::Off,
        pod_network: None,
        component: "test",
        backend,
        vxlan: VxlanSettings::default(),
        underlay: underlay.map(ip),
        add_gate: None,
        advert: None,
    }
}

fn node(name: &str, addr: &str) -> PeerNode {
    PeerNode {
        name: name.to_owned(),
        pod_cidr: String::new(),
        claims: Vec::new(),
        internal_ip: Some(ip(addr)),
        vtep_mac: None,
        backend: None,
        vxlan: None,
    }
}

fn endpoints(addrs: &[&str]) -> Endpoints {
    Endpoints {
        subsets: vec![EndpointSubset {
            addresses: addrs
                .iter()
                .map(|a| EndpointAddress {
                    ip: (*a).to_owned(),
                    ..EndpointAddress::default()
                })
                .collect(),
            ..EndpointSubset::default()
        }],
        ..Endpoints::default()
    }
}

fn annotated(addrs: &[&str], vteps: &str) -> Endpoints {
    let mut ep = endpoints(addrs);
    ep.metadata.annotations = Some(
        [(ANNOTATION_VXLAN_VTEPS.to_owned(), vteps.to_owned())]
            .into_iter()
            .collect(),
    );
    ep
}

const UP: Option<Onlink> = Some(Onlink {
    oif: DEV,
    src: Ipv4Addr::new(192, 0, 2, 10),
});

#[test]
fn published_api_servers_are_the_ipv4_addresses_deduped_with_their_own_records() {
    let addrs = ["198.51.100.3", "fd00::1", "192.0.2.21", "198.51.100.3"];
    assert_eq!(
        published_api_servers(&endpoints(&addrs)),
        [api("192.0.2.21", None), api("198.51.100.3", None)]
    );
    assert!(published_api_servers(&Endpoints::default()).is_empty());
    // A record is trusted only for an address the object lists: one for an
    // address that is not (stale, forged) is ignored, never planned.
    let ep = annotated(
        &addrs,
        "192.0.2.21=1:8472,203.0.113.9=1:8472,198.51.100.3=x",
    );
    assert_eq!(
        published_api_servers(&ep),
        [api("192.0.2.21", Some(R)), api("198.51.100.3", None)]
    );
}

/// F-248 (RC7-07): a worker uses a voter's overlay only once that voter
/// lists it among the Nodes it routes back to. A voter publishing a list
/// that misses it (empty: pending for everyone) stays on the underlay
/// without a problem; one publishing no list (an older binary) is trusted
/// on its record alone, as before.
#[test]
fn a_voter_is_an_overlay_peer_only_once_it_routes_back_to_this_node() {
    let rt = host();
    let peers = [node("w1", "192.0.2.10")];
    let vx = cfg("w1", PodNetworkBackend::Vxlan, None);
    let me = ip("192.0.2.10");
    let addrs = ["198.51.100.3", "198.51.100.4", "198.51.100.5"];
    let mut ep = annotated(
        &addrs,
        "198.51.100.3=1:8472,198.51.100.4=1:8472,198.51.100.5=1:8472",
    );
    if let Some(a) = ep.metadata.annotations.as_mut() {
        a.insert(
            crate::pod_overlay::ANNOTATION_VXLAN_VTEP_PEERS.to_owned(),
            "198.51.100.3=192.0.2.10+192.0.2.20,198.51.100.4=".to_owned(),
        );
    }
    let got = published_api_servers_for(&ep, Some(me));
    let back: Vec<RoutesBack> = got.iter().map(|s| s.routes_back).collect();
    assert_eq!(
        back,
        [RoutesBack::Yes, RoutesBack::No, RoutesBack::Unlisted]
    );
    // Unknown InternalIP: never listed.
    let unknown = published_api_servers_for(&ep, None);
    assert_eq!(unknown[0].routes_back, RoutesBack::No);
    let (entries, problems) = plan_api_servers(&vx, &got, &peers, &rt, UP);
    let to: Vec<Ipv4Addr> = entries.iter().map(|e| e.node_ip).collect();
    assert_eq!(to, [ip("198.51.100.3"), ip("198.51.100.5")]);
    assert!(problems.is_empty(), "{problems:?}");
    // Listed later: an overlay peer from then on.
    let listed = [ApiServer {
        routes_back: RoutesBack::Yes,
        ..got[1]
    }];
    assert_eq!(plan_api_servers(&vx, &listed, &peers, &rt, UP).0.len(), 1);
}

/// F-258 (RC8-02): a voter whose routed-peer list overflowed the published
/// annotation (or every voter, when the value is the marker alone) is never
/// read as an older voter: its return path is unconfirmed, so it stays on
/// the underlay without a problem, while a voter that fit and lists this
/// node is an overlay peer.
#[test]
fn an_overflowed_voter_list_keeps_that_voter_on_the_underlay() {
    let rt = host();
    let peers = [node("w1", "192.0.2.10")];
    let vx = cfg("w1", PodNetworkBackend::Vxlan, None);
    let me = ip("192.0.2.10");
    let addrs = ["198.51.100.3", "198.51.100.4", "198.51.100.5"];
    let with_peers = |value: &str| {
        let mut ep = annotated(
            &addrs,
            "198.51.100.3=1:8472,198.51.100.4=1:8472,198.51.100.5=1:8472",
        );
        if let Some(a) = ep.metadata.annotations.as_mut() {
            a.insert(
                crate::pod_overlay::ANNOTATION_VXLAN_VTEP_PEERS.to_owned(),
                value.to_owned(),
            );
        }
        ep
    };
    let ep = with_peers("198.51.100.3=192.0.2.10,198.51.100.4=*,198.51.100.5=*");
    let got = published_api_servers_for(&ep, Some(me));
    let back: Vec<RoutesBack> = got.iter().map(|s| s.routes_back).collect();
    assert_eq!(
        back,
        [
            RoutesBack::Yes,
            RoutesBack::Unconfirmed,
            RoutesBack::Unconfirmed
        ]
    );
    let (entries, problems) = plan_api_servers(&vx, &got, &peers, &rt, UP);
    let to: Vec<Ipv4Addr> = entries.iter().map(|e| e.node_ip).collect();
    assert_eq!(to, [ip("198.51.100.3")], "overflowed voters planned");
    assert!(problems.is_empty(), "{problems:?}");

    let all = published_api_servers_for(&with_peers("*"), Some(me));
    assert!(
        all.iter().all(|s| s.routes_back == RoutesBack::Unconfirmed),
        "{all:?}"
    );
    assert!(plan_api_servers(&vx, &all, &peers, &rt, UP).0.is_empty());
}

#[test]
fn workers_take_api_servers_without_a_node_as_overlay_peers() {
    let rt = host();
    // .10 is this worker, .11 a Node (its annotation is the source of
    // truth), .21 an on-link voter and 198.51.100.3 a voter behind a router.
    let api = ["192.0.2.10", "192.0.2.11", "192.0.2.21", "198.51.100.3"].map(|a| api(a, Some(R)));
    let peers = [node("w1", "192.0.2.10"), node("cp-node", "192.0.2.11")];
    let names = |v: &[OverlayPeer]| v.iter().map(|p| p.node_ip).collect::<Vec<_>>();
    let vx = cfg("w1", PodNetworkBackend::Vxlan, None);
    let (got, problems) = plan_api_servers(&vx, &api, &peers, &rt, UP);
    assert_eq!(names(&got), [ip("192.0.2.21"), ip("198.51.100.3")]);
    assert!(problems.is_empty(), "{problems:?}");
    let far = got.get(1).unwrap_or_else(|| panic!("{got:?}"));
    assert_eq!(far.mac, vtep_mac(ip("198.51.100.3")));
    assert_eq!((far.dst, far.dst_len), (ip("198.51.100.3"), 32));
    // auto: only the voter that is not on-link.
    let auto = cfg("w1", PodNetworkBackend::Auto, None);
    let (got, _) = plan_api_servers(&auto, &api, &peers, &rt, UP);
    assert_eq!(names(&got), [ip("198.51.100.3")]);
    // No device this pass, a route-only API server itself, or host-gw: none.
    let none = |c: &NodeNetworkConfig, o| {
        let (e, p) = plan_api_servers(c, &api, &peers, &rt, o);
        e.is_empty() && p.is_empty()
    };
    assert!(none(&vx, None));
    assert!(none(
        &cfg("", PodNetworkBackend::Vxlan, Some("192.0.2.10")),
        UP
    ));
    assert!(none(&cfg("w1", PodNetworkBackend::HostGw, None), UP));
}

#[test]
fn api_servers_without_a_matching_record_stay_on_the_underlay_with_a_problem() {
    let rt = host();
    let peers = [node("w1", "192.0.2.10")];
    let vx = cfg("w1", PodNetworkBackend::Vxlan, None);
    let plan = |vtep| plan_api_servers(&vx, &[api("198.51.100.3", vtep)], &peers, &rt, UP);
    // Matching VNI and port: an overlay peer, no problem.
    let (entries, problems) = plan(Some(R));
    assert_eq!(entries.len(), 1);
    assert!(problems.is_empty());
    // No record (not up, refused, another backend), another VNI, another
    // port: no entries at all (pod to API stays on the underlay), and a
    // problem naming the API server (a deduped Warning Event).
    let cases = [
        (None, "advertises no VXLAN overlay"),
        (
            Some(VtepRecord { vni: 4096, ..R }),
            "VNI 4096 UDP port 8472",
        ),
        (Some(VtepRecord { port: 8473, ..R }), "VNI 1 UDP port 8473"),
    ];
    for (vtep, why) in cases {
        let (entries, problems) = plan(vtep);
        assert!(entries.is_empty(), "{vtep:?}: {entries:?}");
        let [(peer, msg)] = problems.as_slice() else {
            panic!("{vtep:?}: {problems:?}");
        };
        assert_eq!(peer, "api-server 198.51.100.3");
        assert!(
            msg.contains(why) && msg.contains("stays on the underlay"),
            "{msg}"
        );
    }
}

#[test]
fn a_route_only_api_server_advertises_only_a_ready_overlay() {
    let ready = Applied {
        overlay_ready: true,
        ..Applied::default()
    };
    let voter = cfg("", PodNetworkBackend::Vxlan, Some("192.0.2.10"));
    assert_eq!(advert_record(&voter, &ready), Some(R));
    let mut other = voter.clone();
    other.vxlan.vni = 4096;
    assert_eq!(advert_record(&other, &ready).map(|r| r.vni), Some(4096));
    // Device down, or its entries / routes failed: withdrawn.
    assert_eq!(advert_record(&voter, &Applied::default()), None);
    // Never for a node with a Node, nor for host-gw.
    let w = cfg("w1", PodNetworkBackend::Vxlan, None);
    assert_eq!(advert_record(&w, &ready), None);
    let gw = cfg("", PodNetworkBackend::HostGw, Some("192.0.2.10"));
    assert_eq!(advert_record(&gw, &ready), None);
}

/// F-248: a voter advertises the Nodes it routes back to with its record,
/// and none without one (a worker is never listed by a voter whose overlay
/// is not ready).
#[test]
fn a_route_only_api_server_advertises_its_routed_peers_only_with_its_record() {
    let routed = vec![ip("192.0.2.20"), ip("192.0.2.30")];
    let ready = Applied {
        overlay_ready: true,
        routed_peers: routed.clone(),
        ..Applied::default()
    };
    let not_ready = Applied {
        routed_peers: routed.clone(),
        ..Applied::default()
    };
    let mut voter = cfg("", PodNetworkBackend::Vxlan, Some("192.0.2.10"));
    assert_eq!(advert_peers(&voter, &ready), routed);
    assert!(advert_peers(&voter, &not_ready).is_empty());
    let w = cfg("w1", PodNetworkBackend::Vxlan, None);
    assert!(advert_peers(&w, &ready).is_empty());
    let adv = crate::pod_overlay::VtepAdvert::new();
    voter.advert = Some(adv.clone());
    advertise(&voter, &ready);
    assert_eq!((adv.wanted(), adv.wanted_peers()), (Some(R), routed));
    advertise(&voter, &not_ready);
    assert_eq!((adv.wanted(), adv.wanted_peers()), (None, Vec::new()));
}

#[test]
fn an_api_server_leaving_or_losing_its_record_loses_its_entries_and_regains_them() {
    let rt = host();
    let peers = [node("w1", "192.0.2.10")];
    let vx = cfg("w1", PodNetworkBackend::Vxlan, None);
    let own = Some(Ipv4Cidr {
        addr: ip("10.244.1.0"),
        prefix: 24,
    });
    let voter = ip("198.51.100.3");
    let mac = vtep_mac(voter);
    let plan = |api: &[ApiServer]| plan_api_servers(&vx, api, &peers, &rt, UP).0;
    let up = [ApiServer {
        ip: voter,
        vtep: Some(R),
        routes_back: RoutesBack::Unlisted,
    }];
    // Added: neighbour, FDB and the reply route.
    let d = diff_overlay(&plan(&up), Some(DEV), own, &OverlayKernel::default(), 82);
    assert_eq!(d.neigh_set, [(voter, mac)]);
    assert_eq!(d.fdb_set, [(mac, voter)]);
    assert_eq!(d.reply_set, [voter]);
    // Installed; then it leaves default/kubernetes: all three go.
    let neigh = |family: u8| KernelNeigh {
        family,
        ifindex: DEV,
        state: NUD_PERMANENT,
        flags: 0,
        dst: Some(IpAddr::V4(voter)),
        lladdr: Some(mac),
    };
    let neighs = [neigh(2)];
    let fdb = [neigh(AF_BRIDGE)];
    let reply = [HostRoute {
        table: u32::from(REPLY_TABLE),
        protocol: RTPROT_RUSTKUBE,
        route_type: 1,
        dst: Some(voter),
        dst_len: 32,
        gateway: Some(voter),
        oif: Some(DEV),
        onlink: true,
        prefsrc: None,
    }];
    let k = OverlayKernel {
        neighs: &neighs,
        fdb: &fdb,
        routes: &reply,
        rules: &[],
    };
    let d = diff_overlay(&plan(&up), Some(DEV), own, &k, 82);
    assert!(d.neigh_set.is_empty() && d.fdb_set.is_empty() && d.reply_set.is_empty());
    // It leaves default/kubernetes (lease expired), withdraws its record, or
    // turns up on another VNI: all three entries go (back to the underlay).
    let withdrawn = [ApiServer {
        vtep: None,
        ..up[0]
    }];
    let moved = [ApiServer {
        vtep: Some(VtepRecord { vni: 4096, ..R }),
        ..up[0]
    }];
    for gone in [&[][..], &withdrawn, &moved] {
        let d = diff_overlay(&plan(gone), Some(DEV), own, &k, 82);
        assert_eq!(d.neigh_del, [(voter, mac)], "{gone:?}");
        assert_eq!(d.fdb_del, [(mac, voter)], "{gone:?}");
        assert_eq!(d.reply_del, [(voter, 32)], "{gone:?}");
    }
    // Back again: re-installed.
    let d = diff_overlay(&plan(&up), Some(DEV), own, &OverlayKernel::default(), 82);
    assert_eq!(d.reply_set, [voter]);
}

/// F-237: an API server's entries coming or going moves its pod flows
/// between the overlay and the underlay: the pass names it, and conntrack
/// forgets this node's pod flows answered by it (also behind the
/// `kubernetes` Service VIP), never other pods' or other peers' flows.
#[test]
fn an_api_server_entries_transition_evicts_its_pod_flows_only() {
    use rk_proxy::rk_proxy_nft::{CtEntry, CtTuple};

    use crate::node_network::overlay::{moved_flow, reply_path_moves};

    let rt = host();
    let peers = [node("w1", "192.0.2.10")];
    let vx = cfg("w1", PodNetworkBackend::Vxlan, None);
    let pods = Ipv4Cidr {
        addr: ip("10.244.1.0"),
        prefix: 24,
    };
    let own = Some(pods);
    let voter = ip("198.51.100.3");
    let plan = |api: &[ApiServer]| plan_api_servers(&vx, api, &peers, &rt, UP).0;
    let up = [ApiServer {
        ip: voter,
        vtep: Some(R),
        routes_back: RoutesBack::Unlisted,
    }];
    // Added: moved.
    let d = diff_overlay(&plan(&up), Some(DEV), own, &OverlayKernel::default(), 82);
    assert_eq!(reply_path_moves(&d), [voter]);
    let reply = [HostRoute {
        table: u32::from(REPLY_TABLE),
        protocol: RTPROT_RUSTKUBE,
        route_type: 1,
        dst: Some(voter),
        dst_len: 32,
        gateway: Some(voter),
        oif: Some(DEV),
        onlink: true,
        prefsrc: None,
    }];
    let k = OverlayKernel {
        routes: &reply,
        ..OverlayKernel::default()
    };
    // Installed and unchanged (also after a restart): nothing moves.
    let d = diff_overlay(&plan(&up), Some(DEV), own, &k, 82);
    assert!(reply_path_moves(&d).is_empty());
    // Withdrawn (record gone), or the device gone: moved.
    let withdrawn = [ApiServer {
        vtep: None,
        ..up[0]
    }];
    let d = diff_overlay(&plan(&withdrawn), Some(DEV), own, &k, 82);
    assert_eq!(reply_path_moves(&d), [voter]);
    let d = diff_overlay(&plan(&up), None, own, &k, 82);
    assert_eq!(reply_path_moves(&d), [voter]);
    // Replaced (the device was recreated under another index): moved.
    let d = diff_overlay(&plan(&up), Some(DEV + 1), own, &k, 82);
    assert_eq!(reply_path_moves(&d), [voter]);

    let tcp = |src: &str, dst: &str, reply_src: &str| CtEntry {
        family: 2,
        orig: CtTuple {
            src_ip: IpAddr::V4(ip(src)),
            dst_ip: IpAddr::V4(ip(dst)),
            proto: 6,
            src_port: 40_000,
            dst_port: 443,
        },
        reply: CtTuple {
            src_ip: IpAddr::V4(ip(reply_src)),
            dst_ip: IpAddr::V4(ip(src)),
            proto: 6,
            src_port: 6443,
            dst_port: 40_000,
        },
        id: None,
    };
    let moved = [voter];
    // A pod here to the voter, directly or through the Service VIP.
    assert!(moved_flow(
        &tcp("10.244.1.5", "198.51.100.3", "198.51.100.3"),
        pods,
        &moved
    ));
    assert!(moved_flow(
        &tcp("10.244.1.5", "10.96.0.1", "198.51.100.3"),
        pods,
        &moved
    ));
    // Another node's pod, the host itself, or another API server: kept.
    assert!(!moved_flow(
        &tcp("10.244.2.5", "10.96.0.1", "198.51.100.3"),
        pods,
        &moved
    ));
    assert!(!moved_flow(
        &tcp("192.0.2.10", "10.96.0.1", "198.51.100.3"),
        pods,
        &moved
    ));
    assert!(!moved_flow(
        &tcp("10.244.1.5", "10.96.0.1", "198.51.100.4"),
        pods,
        &moved
    ));
}

#[test]
fn a_route_only_api_server_runs_the_overlay_only_on_its_own_published_address() {
    let mut rt = host();
    let peers = [node("w1", "198.51.100.20")];
    // Its published address is local: that is the VTEP.
    let voter = cfg("", PodNetworkBackend::Vxlan, Some("192.0.2.10"));
    assert_eq!(overlay_local(&voter, &peers, &rt), Ok(ip("192.0.2.10")));
    // A VIP / NAT address is refused, never replaced by a guess.
    let vip = cfg("", PodNetworkBackend::Vxlan, Some("192.0.2.200"));
    let e = overlay_local(&vip, &peers, &rt).err().unwrap_or_default();
    assert!(
        e.contains("192.0.2.200") && e.contains("not an address of this host"),
        "{e}"
    );
    assert!(e.contains("overlay to workers disabled"), "{e}");
    // None published (unset or IPv6 --advertise-host): refused.
    let none = cfg("", PodNetworkBackend::Vxlan, None);
    let e = overlay_local(&none, &peers, &rt).err().unwrap_or_default();
    assert!(e.contains("IPv4-only"), "{e}");
    // A node with a Node keeps its InternalIP.
    rt.push(route(RT_TABLE_LOCAL, 2, "198.51.100.20", 32, None));
    let w = cfg("w1", PodNetworkBackend::Vxlan, None);
    assert_eq!(overlay_local(&w, &peers, &rt), Ok(ip("198.51.100.20")));
}

#[test]
fn route_only_config_takes_the_published_address_and_others_their_node() {
    let mut c = ServerConfig::new("/d");
    c.advertise_host = Some("192.0.2.50".to_owned());
    assert_eq!(route_only_config(&c).underlay, Some(ip("192.0.2.50")));
    assert_eq!(route_only_config(&c).underlay, c.kubernetes_endpoint_ip());
    assert_eq!(
        crate::node_network::embedded_config(&c, None).underlay,
        None
    );
    // A host-gw API server does nothing on the overlay (byte-identical):
    // apply() only runs it for vxlan / auto, and no worker plans it.
    assert_eq!(route_only_config(&c).backend, PodNetworkBackend::HostGw);
    assert!(!route_only_config(&c).backend.uses_overlay());
}
