//! RC16FC-07-R12 (coordinator ruling r12): the UDP stale filter is
//! upstream's `CleanStaleEntries` (cleanup.go:60-160) with ONE exception:
//! an entry that the exact `ip:port` check of a `ClusterIP`, LoadBalancer
//! VIP or external IP KEEPS is never matched against a NodePort (R9-1),
//! when (R13) its backend is one the Service still routes to.
//! Everything else deletes what upstream deletes (R9-2, R9-5). Run through
//! the same shim as [`super::udp_r9`], so the R9-1 scenario also runs
//! against r9 (where it fails).

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use rk_proxy_model::{DispatchKey, IpFamily};

use super::udp_r9::{READY, flow_from, fresh, state, svc, with_ext};
use super::udp_r9_shim as shim;
use super::udp_r10::{Fam, V4, V6, with_lb};
use super::*;

/// Serving but not ready (and not terminating): in the serving set, never
/// routed.
pub(super) const SERVING_ONLY: (bool, bool, bool) = (false, true, false);

/// Service `vip` with the exact VIP `X:30553` (`kind`: an external IP or a
/// LoadBalancer ingress), and Service `np` with NodePort 30553, both UDP to
/// 5353.
pub(super) fn overlap(f: &Fam, kind: &str, x: &str) -> [Service; 2] {
    let vip = r6_make_svc("vip", f.cluster_ips[1], "UDP", 30_553, 5353, 0, "None");
    let vip = if kind == "ext" {
        with_ext(vip, x)
    } else {
        with_lb(vip, x)
    };
    [svc("np", f.cluster_ips[0], 30_553, None), vip]
}

/// The family of the address `ip`.
pub(super) fn family_of(ip: &str) -> IpFamily {
    if ip.contains(':') {
        IpFamily::V6
    } else {
        IpFamily::V4
    }
}

/// R9-1, the exact-match rule: an exact external or LoadBalancer VIP X on
/// UDP port 30553 shares the port with another Service's NodePort, which
/// serves A. An entry to X whose backend X still routes to is kept and
/// never matched against the NodePort:
/// * "translating": X (a routed address) translates to B1 and B2: both
///   live sessions survive; a backend X does not serve goes;
/// * "filter-only" (R13): X is a node address whose Service has only a
///   serving-but-not-ready endpoint S (a reject set, no NAT rule): the
///   flow to S is in X's serving set but X routes nothing, so it falls
///   through to the NodePort, which lacks S, and is deleted, as upstream
///   deletes it; so is the one to a backend nobody serves.
///
/// Flows to the node address on 30553 are judged by the NodePort as
/// upstream: its own backend A survives, B1 goes. Both families.
#[test]
fn r12_r9_1_entry_an_exact_vip_keeps_is_never_judged_by_a_node_port() {
    for f in [V4, V6] {
        let [a, b1, b2, s, gone] = f.pods;
        for kind in ["ext", "lb"] {
            for (case, x, vip_eps) in [
                (
                    "translating",
                    if kind == "ext" { f.ext } else { f.lb },
                    vec![(b1, READY), (b2, READY)],
                ),
                ("filter-only", f.node, vec![(s, SERVING_ONLY)]),
            ] {
                let st = state(
                    &overlap(&f, kind, x),
                    &[("np", &[(a, READY)]), ("vip", vip_eps.as_slice())],
                );
                let via = |be: &str| flow_from(f.client, (x, 30_553), (be, 5353));
                let node = |be: &str| flow_from(f.client, (f.node, 30_553), (be, 5353));
                let mut all: Vec<CtEntry> = vip_eps.iter().map(|&(be, _)| via(be)).collect();
                all.push(via(gone));
                let kept: Vec<CtEntry> = if case == "translating" {
                    vip_eps.iter().map(|&(be, _)| via(be)).collect()
                } else {
                    Vec::new()
                };
                if x != f.node {
                    all.extend([node(b1), node(a)]);
                }
                let cleaner = shim::cleaner();
                for e in &all {
                    cleaner.insert_entry(*e);
                }
                fresh(&cleaner).sync_full(&st).unwrap();
                let mut want = kept;
                if x != f.node {
                    want.push(node(a));
                }
                assert_eq!(
                    rc16fc07_order(&all, &cleaner.entries()),
                    want,
                    "{kind} {x}: {case}"
                );
            }
        }
    }
}

/// Guard of the r12 rule (supersedes R10-1, R11-3): an external or
/// LoadBalancer VIP X shares UDP port 30553 with another Service's
/// NodePort; both serve B. X's last endpoint is withdrawn, so X's set is
/// empty and the existing X -> B translation is deleted
/// (cleanup.go:89-97,143-146), whether X is a routed address or a node
/// address. No route snapshot is taken. Both families.
#[test]
fn r12_vip_with_its_last_endpoint_gone_is_deleted_local_or_not() {
    for f in [V4, V6] {
        let b = f.pods[1];
        for (kind, x) in [
            ("ext", f.ext),
            ("lb", f.lb),
            ("ext", f.node),
            ("lb", f.node),
        ] {
            let svcs = overlap(&f, kind, x);
            let both = state(&svcs, &[("np", &[(b, READY)]), ("vip", &[(b, READY)])]);
            let withdrawn = state(&svcs, &[("np", &[(b, READY)])]);
            let cleaner = shim::cleaner();
            let mut applier = fresh(&cleaner);
            applier.sync_full(&both).unwrap();
            let to_b = flow_from(f.client, (x, 30_553), (b, 5353));
            cleaner.insert_entry(to_b);
            applier
                .apply_diff(&diff(&both, &withdrawn), &withdrawn)
                .unwrap();
            assert_eq!(cleaner.entries(), vec![], "{kind} {x}");
        }
    }
}

/// Guard of the r12 rule (supersedes R10-2(b), R11-2; R9-2 accepted
/// parity): the external or LoadBalancer VIP X:30553 (X a node address) is
/// filter-only: its Service has only a serving-but-not-ready S, or no
/// slice at all. Another Service's NodePort 30553 translates to B (and B2)
/// on X, whether `node_port_addresses` is unset or lists X. X's own set
/// judges every flow to X:30553: the flows the NodePort translated (to B
/// and B2) and one to a backend nobody serves are deleted, as upstream
/// deletes them. The flow to S is in X's serving set, but X routes nothing,
/// so (R13) it falls through to the NodePort, which lacks S, and is deleted
/// too, as upstream deletes it. The committed dataplane still
/// translates the next datagram to X:30553 via the NodePort, so the new
/// entry it makes stays until the next change.
#[test]
fn r12_filter_only_vip_flow_a_same_port_node_port_translated_is_deleted() {
    let (t, f_) = (true, false);
    for f in [V4, V6] {
        let [_, b, b2, s, gone] = f.pods;
        let x = f.node;
        let family = family_of(x);
        for kind in ["ext", "lb"] {
            let svcs = overlap(&f, kind, x);
            let via = |be: &str| flow_from(f.client, (x, 30_553), (be, 5353));
            let all = [via(s), via(b), via(b2), via(gone)];
            for (case, np_eps, vip_slice) in [
                ("one NodePort backend", vec![b], true),
                ("two NodePort backends", vec![b, b2], true),
                ("no slice for X", vec![b, b2], false),
            ] {
                let mut slices = vec![rc16fc07_eps(
                    "np",
                    "UDP",
                    5353,
                    &np_eps.iter().map(|&ip| (ip, t, t, f_)).collect::<Vec<_>>(),
                )];
                if vip_slice {
                    slices.push(rc16fc07_eps("vip", "UDP", 5353, &[(s, f_, t, f_)]));
                }
                for (cfg_case, np_addrs) in [("any address", vec![]), ("X listed", vec![x])] {
                    let mut cfg = ProxyConfig::for_node("node-a");
                    cfg.node_port_addresses =
                        np_addrs.iter().filter_map(|a| a.parse().ok()).collect();
                    let st = ProxyState::from_snapshots(&cfg, &svcs, &slices);
                    let ctx = format!("{kind} {x}: {case}, {cfg_case}");
                    // The dataplane: X itself only rejects; the NodePort
                    // translates.
                    let dispatch = match family {
                        IpFamily::V4 => &st.dispatch_v4,
                        IpFamily::V6 => &st.dispatch_v6,
                    };
                    let routes = |key: DispatchKey| {
                        dispatch.get(&key).map(|target| {
                            !st.services[&target.service]
                                .endpoints_for(target.traffic_class)
                                .is_empty()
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
                    assert_eq!(routes(vip_key), Some(false), "{ctx}: X is filter-only");
                    assert_eq!(routes(np_key), Some(true), "{ctx}: the NodePort translates");

                    let cleaner = shim::cleaner();
                    for e in all {
                        cleaner.insert_entry(e);
                    }
                    let mut applier = fresh(&cleaner);
                    applier.sync_full(&st).unwrap();
                    assert_eq!(rc16fc07_order(&all, &cleaner.entries()), vec![], "{ctx}");
                    // The next datagram is translated again: its entry stays
                    // until the next change.
                    cleaner.insert_entry(via(b));
                    applier.apply_diff(&diff(&st, &st), &st).unwrap();
                    assert!(cleaner.entries().contains(&via(b)), "{ctx}: re-translated");
                }
            }
        }
    }
}
