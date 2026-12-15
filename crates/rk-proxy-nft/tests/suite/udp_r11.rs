//! RC16FC-07-R11: audit2 r10's R10-2(a) as a scenario, through the same
//! shim as [`super::udp_r9`] so it also runs against r10: a superseded
//! duplicate endpoint (pod IP reuse) never routes, and its Service's
//! NodePort never judges a VIP. (R10-1 and R10-2(b) are superseded by R12;
//! see [`super::udp_r12`].)

#![allow(clippy::panic, clippy::unwrap_used)]

use super::udp_r9::{flow_from, fresh, svc, with_ext};
use super::udp_r9_shim as shim;
use super::udp_r10::{V4, V6};
use super::*;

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
            let np = st
                .services
                .values()
                .find(|r| r.id.name.as_ref() == "np")
                .unwrap();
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
