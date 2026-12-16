//! RC16FC-07-R13 (coordinator ruling r13, verifier release-binary pair
//! 49396135323, `udp_reject_vip_nodeport_collision`): the Service-IP
//! exception keeps an entry only when its backend is a CURRENT endpoint of
//! that Service IP (R13b: of the dispatch of that exact address, by its
//! traffic class); every other entry gets upstream's cleanup.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use rk_proxy_model::{DispatchKey, IpFamily};

use super::udp_r9::{READY, flow_from, fresh, state};
use super::udp_r9_shim as shim;
use super::udp_r10::Fam;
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

/// One endpoint: `(ip, (ready, serving, terminating), node)`.
type NodeEp<'a> = (&'a str, (bool, bool, bool), &'a str);

/// Terminating and still serving (not ready).
const DRAINING: (bool, bool, bool) = (false, true, true);

/// The UDP slice (port 5353) of `svc` with `eps` on their nodes.
fn slice_on(svc: &str, eps: &[NodeEp<'_>]) -> EndpointSlice {
    let flat: Vec<(&str, bool, bool, bool)> = eps
        .iter()
        .map(|&(ip, (ready, serving, terminating), _)| (ip, ready, serving, terminating))
        .collect();
    let mut slice = rc16fc07_eps(svc, "UDP", 5353, &flat);
    if let Some(list) = slice.endpoints.as_mut() {
        for (ep, &(_, _, node)) in list.iter_mut().zip(eps) {
            ep.node_name = Some(node.to_owned());
        }
    }
    slice
}

/// [`overlap`] with `vip`'s traffic policies Local where set (Cluster otherwise).
fn overlap_with(f: &Fam, kind: &str, x: &str, itp_local: bool, etp_local: bool) -> [Service; 2] {
    let [np, mut vip] = overlap(f, kind, x);
    if itp_local {
        vip.spec.internal_traffic_policy = Some("Local".to_owned());
    }
    if etp_local {
        "Local".clone_into(&mut vip.spec.external_traffic_policy);
    }
    [np, vip]
}

/// Runs a cleanup triggered by Service `np`'s NodePort 30553 moving A -> A2
/// (`vip`'s endpoints unchanged) over `flows`; returns the survivors.
fn after_node_port_move(
    f: &Fam,
    svcs: &[Service; 2],
    vip_eps: &[NodeEp<'_>],
    flows: &[CtEntry],
) -> (ProxyState, Vec<CtEntry>) {
    let [a, _, a2, _, _] = f.pods;
    let cfg = ProxyConfig::for_node("node-a");
    let before = ProxyState::from_snapshots(
        &cfg,
        svcs,
        &[
            slice_on("np", &[(a, READY, "node-b")]),
            slice_on("vip", vip_eps),
        ],
    );
    let after = ProxyState::from_snapshots(
        &cfg,
        svcs,
        &[
            slice_on("np", &[(a2, READY, "node-b")]),
            slice_on("vip", vip_eps),
        ],
    );
    let cleaner = shim::cleaner();
    let mut applier = fresh(&cleaner);
    applier.sync_full(&before).unwrap();
    for e in flows {
        cleaner.insert_entry(*e);
    }
    applier.apply_diff(&diff(&before, &after), &after).unwrap();
    let left = rc16fc07_order(flows, &cleaner.entries());
    (after, left)
}

/// The `vip` rule of `st`.
fn vip_rule(st: &ProxyState) -> &rk_proxy_model::ServicePortRule {
    st.services
        .values()
        .find(|r| r.id.name.as_ref() == "vip")
        .unwrap()
}

/// The addresses of `eps`.
fn targets(eps: &[rk_proxy_model::BackendEndpoint]) -> Vec<String> {
    eps.iter().map(|e| e.ip.to_string()).collect()
}

/// R13b (audit2 R13-1 proof): Service `vip` (`ClusterIP` and an external or
/// LoadBalancer VIP X, both UDP 30553) translates to a remote Ready V under
/// Cluster policy; flows to the `ClusterIP` and to X reach V. Its
/// `internalTrafficPolicy` then becomes Local, with no local endpoint: the
/// `ClusterIP` routes nothing while X still routes to V. Service `np`'s
/// NodePort 30553 moves A -> A2. Only the flow to X survives: the
/// `ClusterIP` flow's V is no backend of the `ClusterIP`'s dispatch, so it
/// falls through to the NodePort, which lacks V, and is deleted, as
/// upstream deletes it. Both families.
#[test]
fn r13b_cluster_ip_without_its_own_endpoint_shields_no_flow() {
    for f in [V4, V6] {
        let [a, v, a2, _, _] = f.pods;
        for kind in ["ext", "lb"] {
            let x = if kind == "ext" { f.ext } else { f.lb };
            let cluster = overlap_with(&f, kind, x, false, false);
            let local = overlap_with(&f, kind, x, true, false);
            let cfg = ProxyConfig::for_node("node-a");
            let st = |svcs: &[Service; 2], np: &str| {
                ProxyState::from_snapshots(
                    &cfg,
                    svcs,
                    &[
                        slice_on("np", &[(np, READY, "node-b")]),
                        slice_on("vip", &[(v, READY, "node-b")]),
                    ],
                )
            };
            let before = st(&cluster, a);
            let after = st(&local, a2);
            let ctx = format!("{kind} {x}");
            assert!(vip_rule(&after).internal_endpoints.is_empty(), "{ctx}");
            assert_eq!(
                targets(&vip_rule(&after).external_endpoints),
                targets_of(&[v]),
                "{ctx}"
            );
            let to_cluster_ip = flow_from(f.client, (f.cluster_ips[1], 30_553), (v, 5353));
            let to_vip = flow_from(f.client, (x, 30_553), (v, 5353));
            let all = [to_cluster_ip, to_vip];
            let cleaner = shim::cleaner();
            let mut applier = fresh(&cleaner);
            applier.sync_full(&before).unwrap();
            for e in all {
                cleaner.insert_entry(e);
            }
            applier.apply_diff(&diff(&before, &after), &after).unwrap();
            assert_eq!(
                rc16fc07_order(&all, &cleaner.entries()),
                vec![to_vip],
                "{ctx}"
            );
        }
    }
}

/// R13b, the inverse: Service `vip` has `internalTrafficPolicy: Local`,
/// `externalTrafficPolicy: Cluster`, a local serving terminating T (the
/// internal Local fallback only) and a remote Ready B. Its external or
/// LoadBalancer VIP X routes to B alone; its `ClusterIP` to T alone. A flow
/// to X reaching T falls through to the NodePort, which lacks T, and is
/// deleted, as upstream deletes it; the `ClusterIP` flow to T and the X
/// flow to B survive. Both families.
#[test]
fn r13b_internal_local_fallback_shields_no_external_flow() {
    for f in [V4, V6] {
        let [_, b, _, t, _] = f.pods;
        for kind in ["ext", "lb"] {
            let x = if kind == "ext" { f.ext } else { f.lb };
            let svcs = overlap_with(&f, kind, x, true, false);
            let vip_eps = [(t, DRAINING, "node-a"), (b, READY, "node-b")];
            let to_vip_t = flow_from(f.client, (x, 30_553), (t, 5353));
            let to_cluster_ip_t = flow_from(f.client, (f.cluster_ips[1], 30_553), (t, 5353));
            let to_vip_b = flow_from(f.client, (x, 30_553), (b, 5353));
            let all = [to_vip_t, to_cluster_ip_t, to_vip_b];
            let (after, left) = after_node_port_move(&f, &svcs, &vip_eps, &all);
            let ctx = format!("{kind} {x}");
            let rule = vip_rule(&after);
            assert_eq!(targets(&rule.internal_endpoints), targets_of(&[t]), "{ctx}");
            assert_eq!(targets(&rule.external_endpoints), targets_of(&[b]), "{ctx}");
            assert_eq!(left, vec![to_cluster_ip_t, to_vip_b], "{ctx}");
        }
    }
}

/// R13b, a terminating fallback on the external side: a LoadBalancer
/// Service `vip` with `externalTrafficPolicy: Local` has a local serving
/// terminating D (the external Local fallback) and a remote Ready B. Its
/// VIP X routes external traffic to D and short-circuits pod and host
/// traffic to B; its `ClusterIP` routes to B alone. Flows to X reaching D
/// or B survive, as does the `ClusterIP` flow to B; the `ClusterIP` flow
/// to D falls through to the NodePort, which lacks D, and is deleted, as
/// upstream deletes it. Both families.
#[test]
fn r13b_external_local_fallback_shields_only_its_vip() {
    for f in [V4, V6] {
        let [_, b, _, d, _] = f.pods;
        let x = f.lb;
        let svcs = overlap_with(&f, "lb", x, false, true);
        let vip_eps = [(d, DRAINING, "node-a"), (b, READY, "node-b")];
        let to_vip_d = flow_from(f.client, (x, 30_553), (d, 5353));
        let to_vip_b = flow_from(f.client, (x, 30_553), (b, 5353));
        let to_cluster_ip_d = flow_from(f.client, (f.cluster_ips[1], 30_553), (d, 5353));
        let to_cluster_ip_b = flow_from(f.client, (f.cluster_ips[1], 30_553), (b, 5353));
        let all = [to_vip_d, to_vip_b, to_cluster_ip_d, to_cluster_ip_b];
        let (after, left) = after_node_port_move(&f, &svcs, &vip_eps, &all);
        let rule = vip_rule(&after);
        assert_eq!(targets(&rule.external_endpoints), targets_of(&[d]), "{x}");
        assert_eq!(targets(&rule.cluster_endpoints), targets_of(&[b]), "{x}");
        assert_eq!(targets(&rule.internal_endpoints), targets_of(&[b]), "{x}");
        assert_eq!(left, vec![to_vip_d, to_vip_b, to_cluster_ip_b], "{x}");
    }
}

/// `ips` as [`targets`] prints them.
fn targets_of(ips: &[&str]) -> Vec<String> {
    ips.iter()
        .map(|ip| ip.parse::<IpAddr>().unwrap().to_string())
        .collect()
}
