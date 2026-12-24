//! Upstream v1.38 (kubernetes#141371): the UDP flows to the `ip:port`
//! frontends of a deleted Service port are cleared with it.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use super::udp_r9::{READY, flow_from, fresh, state, svc, with_ext};
use super::udp_r9_shim as shim;
use super::udp_r10::{Fam, V4, V6};
use super::*;

const DNS: &str = "del";
const NODE_PORT: i32 = 30_880;

/// The Service under test: `ClusterIP`, external IP and LoadBalancer VIP at
/// port 53, NodePort 30880.
fn service(f: &Fam) -> Service {
    let [vip, _, _] = f.cluster_ips;
    with_ext(svc(DNS, vip, NODE_PORT, Some((f.lb, &[]))), f.ext)
}

/// A flow to each `ip:port` frontend, translated to the first pod.
fn frontend_flows(f: &Fam) -> [CtEntry; 3] {
    let [vip, _, _] = f.cluster_ips;
    [vip, f.ext, f.lb].map(|dst| flow_from(f.client, (dst, 53), (f.pods[0], 5353)))
}

/// A flow to the NodePort, translated to the first pod.
fn node_port_flow(f: &Fam) -> CtEntry {
    flow_from(f.client, (f.node, 30_880), (f.pods[0], 5353))
}

/// Upstream `TestDeletedUDPServices` and
/// `TestDeletedUDPServicesWithLingeringEndpoints`: the frontend flows go,
/// whether or not the EndpointSlice is still there; the NodePort's stays, and
/// so do a flow to another port of a frontend and a TCP one.
#[test]
fn deleted_udp_services() {
    for f in [V4, V6] {
        let [pod, ..] = f.pods;
        let ready = state(&[service(&f)], &[(DNS, &[(pod, READY)])]);
        for (case, deleted) in [
            ("no endpoints", state(&[], &[])),
            ("lingering endpoints", state(&[], &[(DNS, &[(pod, READY)])])),
        ] {
            let cleaner = shim::cleaner();
            let mut applier = fresh(&cleaner);
            applier.sync_full(&ready).unwrap();
            for flow in frontend_flows(&f) {
                cleaner.insert_entry(flow);
            }
            let other_port = flow_from(f.client, (f.ext, 9999), (pod, 5353));
            let tcp = rc16fc07_flow(6, f.client, (f.ext, 53), (pod, 5353));
            let kept = [node_port_flow(&f), other_port, tcp];
            for flow in kept {
                cleaner.insert_entry(flow);
            }
            applier
                .apply_diff(&diff(&ready, &deleted), &deleted)
                .unwrap();
            assert_eq!(cleaner.entries(), kept, "{case}, {}", f.ext);
            assert!(!applier.has_pending_udp_evictions(), "{case}");
        }
    }
}

/// Upstream `TestDeletedUDPServicesIPReuse`: a live Service that already took
/// the deleted one's address keeps the flows to its own endpoints.
#[test]
fn deleted_udp_services_ip_reuse() {
    for f in [V4, V6] {
        let [vip, _, _] = f.cluster_ips;
        let [old, new, ..] = f.pods;
        let before = state(&[service(&f)], &[(DNS, &[(old, READY)])]);
        let after = state(&[svc("next", vip, 0, None)], &[("next", &[(new, READY)])]);
        let cleaner = shim::cleaner();
        let mut applier = fresh(&cleaner);
        applier.sync_full(&before).unwrap();
        let to_old = flow_from(f.client, (vip, 53), (old, 5353));
        let to_new = flow_from((f.node, 4001), (vip, 53), (new, 5353));
        cleaner.insert_entry(to_old);
        cleaner.insert_entry(to_new);
        applier.apply_diff(&diff(&before, &after), &after).unwrap();
        assert_eq!(cleaner.entries(), [to_new], "{vip}");
    }
}

/// Only a deleted port counts: one that changed its number or lost an address
/// keeps its flows, and triggers no cleanup (upstream filters the change by
/// port name, servicechangetracker.go:193-197).
#[test]
fn a_changed_service_port_is_not_deleted() {
    let f = V4;
    let [pod, ..] = f.pods;
    let pods = [(pod, READY)];
    let before = state(&[service(&f)], &[(DNS, &pods)]);
    let mut renumbered = service(&f);
    renumbered.spec.ports[0].port = 54;
    let mut withdrawn = service(&f);
    withdrawn.spec.external_ips.clear();
    for (case, changed) in [("port number", renumbered), ("external IP", withdrawn)] {
        let after = state(&[changed], &[(DNS, &pods)]);
        let cleaner = shim::cleaner();
        let mut applier = fresh(&cleaner);
        applier.sync_full(&before).unwrap();
        for flow in frontend_flows(&f) {
            cleaner.insert_entry(flow);
        }
        let dumps = shim::dumps(&cleaner).len();
        applier.apply_diff(&diff(&before, &after), &after).unwrap();
        assert_eq!(cleaner.entries(), frontend_flows(&f), "{case}");
        assert_eq!(shim::dumps(&cleaner).len(), dumps, "{case}");
    }
}

/// A failed cleanup keeps the deleted frontends for the next one, even when
/// another state was committed in between.
#[test]
fn a_failed_cleanup_keeps_the_deleted_frontends() {
    let f = V4;
    let [pod, ..] = f.pods;
    let ready = state(&[service(&f)], &[(DNS, &[(pod, READY)])]);
    let deleted = state(&[], &[]);
    let later = state(&[svc("next", f.cluster_ips[1], 0, None)], &[]);
    let cleaner = shim::cleaner();
    let mut applier = fresh(&cleaner);
    applier.sync_full(&ready).unwrap();
    for flow in frontend_flows(&f) {
        cleaner.insert_entry(flow);
    }
    shim::fail_next_dump(&cleaner);
    applier
        .apply_diff(&diff(&ready, &deleted), &deleted)
        .unwrap_err();
    assert_eq!(cleaner.entries(), frontend_flows(&f));
    assert!(applier.has_pending_udp_evictions());
    applier.apply_diff(&diff(&deleted, &later), &later).unwrap();
    assert!(cleaner.entries().is_empty(), "{:?}", cleaner.entries());
    assert!(!applier.has_pending_udp_evictions());
}
