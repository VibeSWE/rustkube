//! RC16FC-07-R11: audit2 r10's blockers as scenarios, through the same
//! shim as [`super::udp_r9`] so they also run against r10:
//! * R10-1: under the default `node_port_addresses` a filter-only VIP is
//!   judged by the NodePort only if its address is local in the pass's
//!   route snapshot; without a snapshot nothing of the family is judged;
//! * R10-2: a NodePort judges a VIP only if its owner has a serving set,
//!   and a superseded duplicate endpoint (pod IP reuse) never routes.

#![allow(clippy::panic, clippy::unwrap_used)]

use std::time::Duration;

use super::udp_r9::{READY, flow_from, fresh, state, svc, with_ext};
use super::udp_r9_shim as shim;
use super::udp_r10::{Fam, V4, V6, with_lb};
use super::*;

/// The exact VIP `X:30553` (`kind`: an external IP or a LoadBalancer
/// ingress) of Service `vip`, and Service `np` with NodePort 30553, both
/// UDP to 5353.
fn overlap(f: &Fam, kind: &str, x: &str) -> [Service; 2] {
    let vip = r6_make_svc("vip", f.cluster_ips[1], "UDP", 30_553, 5353, 0, "None");
    let vip = if kind == "ext" {
        with_ext(vip, x)
    } else {
        with_lb(vip, x)
    };
    [svc("np", f.cluster_ips[0], 30_553, None), vip]
}

/// R10-1: a routed (nonlocal) external or LoadBalancer VIP X shares UDP
/// port 30553 with another Service's NodePort; both serve B. X's last
/// endpoint is withdrawn: X now only rejects, and the default NodePort rule
/// (`fib daddr type local`) never takes a packet to a nonlocal X, so the
/// existing X -> B translation is stale (cleanup.go:89-97,143-146) and is
/// deleted. Were X local, the NodePort would take its packets and the
/// session to its live backend B survives. Both families, both VIP kinds.
#[test]
fn r11_r10_1_nonlocal_vip_with_its_last_endpoint_gone_is_judged_as_a_vip() {
    for f in [V4, V6] {
        let b = f.pods[1];
        for (kind, x) in [("ext", f.ext), ("lb", f.lb)] {
            let svcs = overlap(&f, kind, x);
            let both = state(&svcs, &[("np", &[(b, READY)]), ("vip", &[(b, READY)])]);
            let withdrawn = state(&svcs, &[("np", &[(b, READY)])]);
            for x_local in [false, true] {
                let cleaner = shim::cleaner();
                if x_local {
                    shim::set_local(&cleaner, &[f.node, x]);
                }
                let mut applier = fresh(&cleaner);
                applier.sync_full(&both).unwrap();
                let to_b = flow_from(f.client, (x, 30_553), (b, 5353));
                cleaner.insert_entry(to_b);
                applier
                    .apply_diff(&diff(&both, &withdrawn), &withdrawn)
                    .unwrap();
                let want = if x_local { vec![to_b] } else { vec![] };
                assert_eq!(cleaner.entries(), want, "{kind} {x}: local={x_local}");
            }
        }
    }
}

/// R10-1: the pass's route snapshot fails. Nothing of that family is
/// judged (not even an unrelated stale `ClusterIP` flow), the error is
/// reported after the commit and the family stays due; the next pass takes
/// a new snapshot and cleans.
#[test]
fn r11_r10_1_failed_route_snapshot_judges_nothing_and_stays_due() {
    let f = V4;
    let [a, b, _, _, gone] = f.pods;
    let x = f.node;
    let ext = with_ext(
        r6_make_svc("ext", f.cluster_ips[1], "UDP", 30_553, 5353, 0, "None"),
        x,
    );
    let svcs = [svc("np", f.cluster_ips[0], 30_553, None), ext];
    let before = state(&svcs, &[("np", &[(a, READY)]), ("ext", &[(a, READY)])]);
    let after = state(&svcs, &[("np", &[(b, READY)])]);
    let via_gone = flow_from(f.client, (x, 30_553), (gone, 5353));
    let cluster_stale = flow_from(f.client, (f.cluster_ips[0], 53), (gone, 5353));
    let cleaner = shim::cleaner();
    let mut applier = fresh(&cleaner);
    applier.sync_full(&before).unwrap();
    cleaner.insert_entry(via_gone);
    cleaner.insert_entry(cluster_stale);
    shim::fail_next_local_routes(&cleaner);
    let err = applier
        .apply_diff(&diff(&before, &after), &after)
        .expect_err("no route snapshot");
    assert!(err.nft_committed(), "{err}");
    assert_eq!(
        cleaner.entries(),
        vec![via_gone, cluster_stale],
        "judged nothing"
    );
    assert!(applier.has_pending_udp_evictions(), "stays due");
    shim::advance(&cleaner, Duration::from_secs(1));
    applier.apply_diff(&diff(&after, &after), &after).unwrap();
    assert!(cleaner.entries().is_empty());
    assert!(!applier.has_pending_udp_evictions());
}

/// The state of `svcs` with `slices`, `node_port_addresses` = `np_addrs`.
fn state_with(svcs: &[Service], slices: &[EndpointSlice], np_addrs: &[&str]) -> ProxyState {
    let mut cfg = ProxyConfig::for_node("node-a");
    cfg.node_port_addresses = np_addrs.iter().filter_map(|a| a.parse().ok()).collect();
    ProxyState::from_snapshots(&cfg, svcs, slices)
}

/// R10-2 (pod IP reuse, rk-proxy-model `suite.rs` duplicate case, with an
/// overlap): Service `np`'s only endpoint B:5353 is listed twice, by two
/// slices: a terminating serving copy and a newer non-terminating,
/// non-serving one. Upstream keeps the non-terminating copy
/// (endpointslicecache.go:235-249), so `np` has neither a route nor a
/// serving set, whatever the slice order. The filter-only external IP X (a
/// node address `node_port_addresses` lists) is then judged as a VIP with
/// no serving endpoint: every flow to it goes, the one to B as well as one
/// to a retired backend.
#[test]
fn r11_r10_2_ip_reuse_duplicate_never_makes_a_node_port_judge_a_vip() {
    let (t, f_) = (true, false);
    for f in [V4, V6] {
        let [_, b, _, _, gone] = f.pods;
        let x = f.node;
        let ext = with_ext(
            r6_make_svc("ext", f.cluster_ips[1], "UDP", 30_553, 5353, 0, "None"),
            x,
        );
        let svcs = [svc("np", f.cluster_ips[0], 30_553, None), ext];
        let draining = rc16fc07_eps("np", "UDP", 5353, &[(b, f_, t, t)]);
        let mut reused = rc16fc07_eps("np", "UDP", 5353, &[(b, f_, f_, f_)]);
        reused.metadata.name = "np-eps-reused".to_owned();
        let via_b = flow_from(f.client, (x, 30_553), (b, 5353));
        let via_gone = flow_from(f.client, (x, 30_553), (gone, 5353));
        for slices in [
            [draining.clone(), reused.clone()],
            [reused.clone(), draining.clone()],
        ] {
            let st = state_with(&svcs, &slices, &[x]);
            let np = st.services.values().find(|r| r.id.name == "np").unwrap();
            assert!(
                np.cluster_endpoints.is_empty(),
                "{x}: the superseded copy never routes"
            );
            let cleaner = shim::cleaner();
            cleaner.insert_entry(via_b);
            cleaner.insert_entry(via_gone);
            fresh(&cleaner).sync_full(&st).unwrap();
            assert_eq!(
                cleaner.entries(),
                vec![],
                "{x}: {}",
                slices[0].metadata.name
            );
        }
    }
}

/// R10-2 defence in depth, apart from address eligibility: the NodePort's
/// owner translates but (by any future mismatch, forced here) has no
/// serving set the cleanup could judge by. The filter-only external IP X
/// (listed in `node_port_addresses`) is then judged as a VIP, as upstream
/// does when it omits an empty NodePort (cleanup.go:112-122,143-146): the
/// flows to B and to a retired backend both go, as neither is in X's set.
#[test]
fn r11_r10_2_node_port_without_a_serving_set_never_judges_a_vip() {
    let (t, f_) = (true, false);
    for f in [V4, V6] {
        let [a, b, _, _, gone] = f.pods;
        let x = f.node;
        let ext = with_ext(
            r6_make_svc("ext", f.cluster_ips[1], "UDP", 30_553, 5353, 0, "None"),
            x,
        );
        let svcs = [svc("np", f.cluster_ips[0], 30_553, None), ext];
        let slices = [
            rc16fc07_eps("np", "UDP", 5353, &[(b, t, t, f_)]),
            rc16fc07_eps("ext", "UDP", 5353, &[(a, f_, t, f_)]),
        ];
        let mut st = state_with(&svcs, &slices, &[x]);
        let np = st
            .services
            .values_mut()
            .find(|r| r.id.name == "np")
            .unwrap();
        assert!(!np.cluster_endpoints.is_empty(), "np translates");
        np.serving_endpoints.clear();
        let via_a = flow_from(f.client, (x, 30_553), (a, 5353));
        let via_b = flow_from(f.client, (x, 30_553), (b, 5353));
        let via_gone = flow_from(f.client, (x, 30_553), (gone, 5353));
        let cleaner = shim::cleaner();
        for e in [via_a, via_b, via_gone] {
            cleaner.insert_entry(e);
        }
        fresh(&cleaner).sync_full(&st).unwrap();
        assert_eq!(cleaner.entries(), vec![via_a], "{x}: X's own set judges");
    }
}
