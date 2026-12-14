//! RC16FC-07-R13 (coordinator ruling r13, verifier release-binary pair
//! 49396135323, `udp_reject_vip_nodeport_collision`): the Service-IP
//! exception keeps an entry only when its backend is a CURRENT endpoint of
//! that Service IP's Service; every other entry gets upstream's cleanup.

#![allow(clippy::panic, clippy::unwrap_used)]

use rk_proxy_model::{DispatchKey, IpFamily};

use super::udp_r9::{READY, flow_from, fresh, state};
use super::udp_r9_shim as shim;
use super::udp_r10::{V4, V6};
use super::udp_r12::{SERVING_ONLY, family_of, overlap};
use super::*;

/// (a) The verifier's collision: Service `np`'s NodePort 30553 translated a
/// flow to the node address X:30553 to A. A Service `vip` claims X:30553
/// (an external IP or LoadBalancer ingress) with only a serving-but-not-
/// ready A: reject-only, it routes nothing. The NodePort then moves A -> B.
/// The flow to A is in X's serving set, but X routes nothing, so it falls
/// through to the NodePort, which no longer serves A, and is deleted, as
/// upstream (cleanup.go:143-156) and r9/r11 delete it. The next datagram to
/// X:30553 is not translated by X (filter-only) and reaches the NodePort,
/// which translates it to B. Both families.
#[test]
fn r13_reject_only_vip_nodeport_collision_entry_is_deleted() {
    for f in [V4, V6] {
        let [a, b, _, _, _] = f.pods;
        let x = f.node;
        let family = family_of(x);
        for kind in ["ext", "lb"] {
            let svcs = overlap(&f, kind, x);
            let before = state(
                &svcs,
                &[("np", &[(a, READY)]), ("vip", &[(a, SERVING_ONLY)])],
            );
            let after = state(
                &svcs,
                &[("np", &[(b, READY)]), ("vip", &[(a, SERVING_ONLY)])],
            );
            let via_a = flow_from(f.client, (x, 30_553), (a, 5353));
            let cleaner = shim::cleaner();
            let mut applier = fresh(&cleaner);
            applier.sync_full(&before).unwrap();
            cleaner.insert_entry(via_a);
            applier.apply_diff(&diff(&before, &after), &after).unwrap();
            assert_eq!(
                cleaner.entries(),
                vec![],
                "{kind} {x}: the NodePort-translated flow to the retired A"
            );

            // The next datagram: X only rejects, the NodePort translates to B.
            let dispatch = match family {
                IpFamily::V4 => &after.dispatch_v4,
                IpFamily::V6 => &after.dispatch_v6,
            };
            let routes = |key: DispatchKey| {
                dispatch.get(&key).map(|target| {
                    after.services[&target.service]
                        .endpoints_for(target.traffic_class)
                        .iter()
                        .map(|e| e.ip.to_string())
                        .collect::<Vec<_>>()
                })
            };
            let vip_key = DispatchKey::Vip {
                ip: x.parse().unwrap(),
                protocol: Protocol::Udp,
                port: 30_553,
            };
            let np_key = DispatchKey::NodePort {
                family,
                protocol: Protocol::Udp,
                port: 30_553,
            };
            assert_eq!(routes(vip_key), Some(vec![]), "{kind} {x}: X rejects");
            assert_eq!(
                routes(np_key),
                Some(vec![b.parse::<IpAddr>().unwrap().to_string()]),
                "{kind} {x}: the NodePort translates to B"
            );
        }
    }
}

/// (b) R9-1 guard (`udp_overlap_externalip_falls_through` as ruled in r13):
/// Service `vip` translates its exact VIP X:30553 (an external IP or
/// LoadBalancer ingress; a routed or a node address) and its `ClusterIP` at
/// 30553 to V, which stays selected, while another Service's NodePort 30553
/// moves A -> A2. Both flows to V are kept (V is a current endpoint of the
/// Service owning the address); the node-address flow the NodePort
/// translated to A goes. Both families.
#[test]
fn r13_service_ip_with_a_still_selected_backend_is_kept() {
    for f in [V4, V6] {
        let [a, v, a2, _, _] = f.pods;
        for kind in ["ext", "lb"] {
            let routed_vip = if kind == "ext" { f.ext } else { f.lb };
            for x in [routed_vip, f.node] {
                let svcs = overlap(&f, kind, x);
                let before = state(&svcs, &[("np", &[(a, READY)]), ("vip", &[(v, READY)])]);
                let after = state(&svcs, &[("np", &[(a2, READY)]), ("vip", &[(v, READY)])]);
                let to_vip = flow_from(f.client, (x, 30_553), (v, 5353));
                let to_cluster_ip = flow_from(f.client, (f.cluster_ips[1], 30_553), (v, 5353));
                let mut all = vec![to_vip, to_cluster_ip];
                if x != f.node {
                    all.push(flow_from(f.client, (f.node, 30_553), (a, 5353)));
                }
                let cleaner = shim::cleaner();
                let mut applier = fresh(&cleaner);
                applier.sync_full(&before).unwrap();
                for e in &all {
                    cleaner.insert_entry(*e);
                }
                applier.apply_diff(&diff(&before, &after), &after).unwrap();
                assert_eq!(
                    rc16fc07_order(&all, &cleaner.entries()),
                    vec![to_vip, to_cluster_ip],
                    "{kind} {x}"
                );
            }
        }
    }
}

/// (c) Service `vip` translates its exact external or LoadBalancer VIP
/// X:30553 to V1 and V2; another Service's NodePort 30553 serves A. V1
/// leaves `vip`'s endpoints:
/// * "removed": V1 is gone from the slice: its flow is deleted by the
///   `ip:port` check (cleanup.go:139-147);
/// * "serving only": V1 stays as serving but not ready (no longer
///   routed): its flow falls through to the NodePort, which lacks V1, and
///   is deleted, as upstream deletes it.
///
/// The flow to V2 (still selected) survives. Both families.
#[test]
fn r13_service_ip_whose_backend_left_its_endpoints_is_deleted() {
    for f in [V4, V6] {
        let [a, v1, v2, _, _] = f.pods;
        for kind in ["ext", "lb"] {
            let x = if kind == "ext" { f.ext } else { f.lb };
            let svcs = overlap(&f, kind, x);
            let before = state(
                &svcs,
                &[("np", &[(a, READY)]), ("vip", &[(v1, READY), (v2, READY)])],
            );
            for (case, vip_after) in [
                ("removed", vec![(v2, READY)]),
                ("serving only", vec![(v1, SERVING_ONLY), (v2, READY)]),
            ] {
                let after = state(
                    &svcs,
                    &[("np", &[(a, READY)]), ("vip", vip_after.as_slice())],
                );
                let to_v1 = flow_from(f.client, (x, 30_553), (v1, 5353));
                let to_v2 = flow_from(f.client, (x, 30_553), (v2, 5353));
                let all = [to_v1, to_v2];
                let cleaner = shim::cleaner();
                let mut applier = fresh(&cleaner);
                applier.sync_full(&before).unwrap();
                for e in all {
                    cleaner.insert_entry(e);
                }
                applier.apply_diff(&diff(&before, &after), &after).unwrap();
                assert_eq!(
                    rc16fc07_order(&all, &cleaner.entries()),
                    vec![to_v2],
                    "{kind} {x}: {case}"
                );
            }
        }
    }
}
