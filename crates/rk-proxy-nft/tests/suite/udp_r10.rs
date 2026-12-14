//! RC16FC-07-R10: audit2 r9's blockers as scenarios, through the same
//! shim as [`super::udp_r9`] so they also run against r9:
//! * R9-1 / R9-2: each entry is judged by the frontend the committed
//!   dataplane dispatches its original destination to;
//! * R9-3: a family whose cleanups fail never starves the other one.

#![allow(clippy::panic, clippy::unwrap_used)]

use std::sync::Arc;
use std::time::Duration;

use rk_api_core::{LoadBalancerIngress, LoadBalancerStatus, ServiceStatus};

use super::udp_r9::{READY, flow_from, fresh, shared, state, svc};
use super::udp_r9_shim as shim;
use super::*;

/// One family's addresses for a scenario.
pub(super) struct Fam {
    pub(super) client: (&'static str, u16),
    pub(super) node: &'static str,
    /// Two VIPs: an external IP and a LoadBalancer ingress IP.
    pub(super) ext: &'static str,
    pub(super) lb: &'static str,
    pub(super) cluster_ips: [&'static str; 3],
    pub(super) pods: [&'static str; 5],
}

pub(super) const V4: Fam = Fam {
    client: ("203.0.113.9", 4000),
    node: shim::NODE,
    ext: "198.51.100.81",
    lb: "203.0.113.81",
    cluster_ips: ["10.96.110.1", "10.96.110.2", "10.96.110.3"],
    pods: [
        "10.244.110.1",
        "10.244.110.2",
        "10.244.110.3",
        "10.244.110.4",
        "10.244.110.9",
    ],
};

pub(super) const V6: Fam = Fam {
    client: ("2001:db8:1::9", 4000),
    node: shim::NODE6,
    ext: "2001:db8:81::81",
    lb: "2001:db8:82::81",
    cluster_ips: ["fd00:96::110:1", "fd00:96::110:2", "fd00:96::110:3"],
    pods: [
        "fd00:244::110:1",
        "fd00:244::110:2",
        "fd00:244::110:3",
        "fd00:244::110:4",
        "fd00:244::110:9",
    ],
};

pub(super) fn with_lb(mut svc: Service, ip: &str) -> Service {
    svc.spec.type_ = "LoadBalancer".to_owned();
    svc.status = ServiceStatus {
        load_balancer: LoadBalancerStatus {
            ingress: vec![LoadBalancerIngress {
                ip: ip.to_owned(),
                ..LoadBalancerIngress::default()
            }],
        },
        ..ServiceStatus::default()
    };
    svc
}

/// R9-1: an exact external or LoadBalancer VIP on UDP port 30553 that
/// translates to two ready backends B1 and B2, while another Service's
/// NodePort 30553 serves A. VIP NAT runs before NodePort NAT, so the VIP
/// owns every packet to it: both live sessions survive, whichever backend
/// the next datagram would pick, in both families. Genuine stale entries
/// still go: the VIP to a backend it does not serve, and a node address on
/// 30553 to a backend the NodePort does not serve.
#[test]
fn r10_r9_1_translating_external_or_lb_vip_is_never_judged_by_a_node_port() {
    for f in [V4, V6] {
        let [a, b1, b2, _, gone] = f.pods;
        for (kind, vip) in [("ext", f.ext), ("lb", f.lb)] {
            let exact = r6_make_svc("vip", f.cluster_ips[1], "UDP", 30_553, 5353, 0, "None");
            let exact = if kind == "ext" {
                super::udp_r9::with_ext(exact, vip)
            } else {
                with_lb(exact, vip)
            };
            let st = state(
                &[svc("np", f.cluster_ips[0], 30_553, None), exact],
                &[("np", &[(a, READY)]), ("vip", &[(b1, READY), (b2, READY)])],
            );
            let to_b1 = flow_from(f.client, (vip, 30_553), (b1, 5353));
            let to_b2 = flow_from(f.client, (vip, 30_553), (b2, 5353));
            let to_gone = flow_from(f.client, (vip, 30_553), (gone, 5353));
            let node_to_b1 = flow_from(f.client, (f.node, 30_553), (b1, 5353));
            let node_to_a = flow_from(f.client, (f.node, 30_553), (a, 5353));
            let all = [to_b1, to_b2, to_gone, node_to_b1, node_to_a];
            let cleaner = shim::cleaner();
            for e in all {
                cleaner.insert_entry(e);
            }
            fresh(&cleaner).sync_full(&st).unwrap();
            assert_eq!(
                rc16fc07_order(&all, &cleaner.entries()),
                vec![to_b1, to_b2, node_to_a],
                "{kind} {vip}"
            );
        }
    }
}

/// R9-2: the exact VIP X:30553 (X a node address) is filter-only: its
/// Service has only a serving-but-not-ready endpoint A, or no slice at all,
/// so it installs a reject set and no NAT rule. Another Service's NodePort
/// 30553 translates to B (and B2), so the NodePort takes the packet first
/// and B is live. Each entry is judged by the NodePort alone: the flows to
/// B and B2 survive, the flow to A (no NodePort backend) and to a backend
/// nobody serves are deleted. With `node_port_addresses` excluding X the
/// NodePort cannot translate there, nothing is live on X:30553 and
/// cleanup.go's rules apply unchanged: the flow to B goes too.
#[test]
fn r10_r9_2_filter_only_vip_is_judged_by_the_node_port_that_translates() {
    let (t, f_) = (true, false);
    for f in [V4, V6] {
        let [a, b, b2, _, gone] = f.pods;
        let x = f.node;
        let ext = super::udp_r9::with_ext(
            r6_make_svc("ext", f.cluster_ips[0], "UDP", 30_553, 5353, 0, "None"),
            x,
        );
        let np = r6_make_svc("np", f.cluster_ips[1], "UDP", 53, 5353, 30_553, "None");
        let via = |be: &str| flow_from(f.client, (x, 30_553), (be, 5353));
        let (via_a, via_b, via_b2, via_gone) = (via(a), via(b), via(b2), via(gone));
        let all = [via_a, via_b, via_b2, via_gone];
        for (case, np_eps, ext_slice) in [
            ("one NodePort backend", vec![b], true),
            ("two NodePort backends", vec![b, b2], true),
            ("ext without a slice", vec![b, b2], false),
        ] {
            let mut slices = vec![rc16fc07_eps(
                "np",
                "UDP",
                5353,
                &np_eps.iter().map(|&ip| (ip, t, t, f_)).collect::<Vec<_>>(),
            )];
            if ext_slice {
                slices.push(rc16fc07_eps("ext", "UDP", 5353, &[(a, f_, t, f_)]));
            }
            for (cfg_case, np_addrs) in
                [("any address", vec![]), ("X excluded", vec!["192.0.2.99"])]
            {
                let mut cfg = ProxyConfig::for_node("node-a");
                cfg.node_port_addresses = np_addrs.iter().filter_map(|a| a.parse().ok()).collect();
                let st = ProxyState::from_snapshots(&cfg, &[ext.clone(), np.clone()], &slices);
                let cleaner = shim::cleaner();
                for e in all {
                    cleaner.insert_entry(e);
                }
                fresh(&cleaner).sync_full(&st).unwrap();
                let want = if cfg_case == "any address" {
                    let mut w = vec![via_b];
                    if np_eps.len() == 2 {
                        w.push(via_b2);
                    }
                    w
                } else {
                    // X's own set (A, or none) judges first (cleanup.go:143-146),
                    // then NodePort 30553 by port alone (cleanup.go:149-155):
                    // nothing reaches X:30553 here, and nothing survives.
                    vec![]
                };
                assert_eq!(
                    rc16fc07_order(&all, &cleaner.entries()),
                    want,
                    "{x}: {case}, {cfg_case}"
                );
            }
        }
    }
}

/// R9-3: dual-stack, a stale entry in each family before the first sync,
/// and one recoverable IPv4 cleanup error. The IPv6 cleanup still runs in
/// that pass (its stale entry goes, one IPv6 dump); only IPv4 stays due,
/// and its retry does not dump IPv6 again. With IPv4 cleanups failing every
/// time, IPv6 is cleaned once and IPv4 stays due after every spaced retry.
#[test]
fn r10_r9_3_ipv4_cleanup_errors_never_starve_ipv6() {
    let svcs = [
        svc("dns4", "10.96.111.1", 0, None),
        svc("dns6", "fd00:96::111:1", 0, None),
    ];
    let st = state(
        &svcs,
        &[
            ("dns4", &[("10.244.111.1", READY)]),
            ("dns6", &[("fd00:244::111:1", READY)]),
        ],
    );
    let stale4 = flow_from(
        ("203.0.113.9", 7),
        ("10.96.111.1", 53),
        ("10.244.111.9", 5353),
    );
    let stale6 = flow_from(
        ("2001:db8:1::9", 7),
        ("fd00:96::111:1", 53),
        ("fd00:244::111:9", 5353),
    );

    // One recoverable error.
    let cleaner = shim::cleaner();
    cleaner.insert_entry(stale4);
    cleaner.insert_entry(stale6);
    shim::space_cleanups(&cleaner);
    let mut applier = fresh(&cleaner);
    shim::fail_next_dump(&cleaner);
    let err = applier.sync_full(&st).expect_err("the IPv4 cleanup fails");
    assert!(err.nft_committed(), "{err}");
    assert_eq!(shim::dumps(&cleaner), vec![true], "IPv6 still cleaned");
    assert_eq!(cleaner.entries(), vec![stale4]);
    assert!(applier.has_pending_udp_evictions(), "IPv4 stays due");
    shim::advance(&cleaner, Duration::from_secs(1));
    applier.apply_diff(&diff(&st, &st), &st).unwrap();
    assert_eq!(shim::dumps(&cleaner), vec![true, false], "IPv6 not again");
    assert!(cleaner.entries().is_empty());
    assert!(!applier.has_pending_udp_evictions());

    // IPv4 cleanups fail every time.
    let backend = Arc::new(FakeNftBackend::new());
    let cleaner = shim::cleaner();
    cleaner.insert_entry(stale4);
    cleaner.insert_entry(stale6);
    shim::fail_family(&cleaner, false);
    shim::space_cleanups(&cleaner);
    let mut applier = shared(&backend, &cleaner);
    assert!(applier.sync_full(&st).is_err());
    for retry in 0..3 {
        assert_eq!(shim::dumps(&cleaner), vec![true], "retry {retry}");
        assert_eq!(cleaner.entries(), vec![stale4], "retry {retry}");
        assert!(applier.has_pending_udp_evictions(), "retry {retry}");
        shim::advance(&cleaner, Duration::from_secs(1));
        assert!(applier.apply_diff(&diff(&st, &st), &st).is_err());
    }
}
