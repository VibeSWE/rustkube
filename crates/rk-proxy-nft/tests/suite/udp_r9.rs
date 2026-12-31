//! RC16FC-07-R9: the UDP conntrack cleanup is a port of upstream kube-proxy's
//! stateless `CleanStaleEntries` (Kubernetes v1.37.3
//! `pkg/proxy/conntrack/cleanup.go`), run on upstream's trigger (a UDP
//! EndpointSlice change of the family) and at every applier's start.
//!
//! These tests check that after a successful sync the conntrack table holds
//! exactly what upstream's filter leaves:
//! * the upstream `cleanup_test.go` cases, run through an applier's first sync;
//! * the trigger rules;
//! * the restart, adoption and audit2 r8 scenarios (R8-1, R8-2, R8-3, R8-8),
//!   each with live flows that must survive.
//!
//! Flows go from [`CLIENT`]; [`shim::NODE`] is a node address, `198.51.100.77`
//! a remote host another system translates, `10.0.0.5` a backend RustKube
//! never had.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use rk_api_core::{LoadBalancerIngress, LoadBalancerStatus, ServiceStatus};

use super::udp_r9_shim as shim;
use super::*;

const CLIENT: (&str, u16) = ("203.0.113.9", 4000);

pub(super) fn flow(dst: (&str, u16), be: (&str, u16)) -> CtEntry {
    rc16fc07_flow(17, CLIENT, dst, be)
}

pub(super) fn flow_from(src: (&str, u16), dst: (&str, u16), be: (&str, u16)) -> CtEntry {
    rc16fc07_flow(17, src, dst, be)
}

pub(super) fn fresh(
    cleaner: &rk_proxy_nft::FakeConntrackCleaner,
) -> ProxyNftApplier<FakeNftBackend> {
    ProxyNftApplier::new(FakeNftBackend::new())
        .unwrap()
        .with_conntrack_cleaner(cleaner.clone())
}

pub(super) fn shared(
    b: &Arc<FakeNftBackend>,
    cleaner: &rk_proxy_nft::FakeConntrackCleaner,
) -> ProxyNftApplier<Arc<FakeNftBackend>> {
    ProxyNftApplier::new(Arc::clone(b))
        .unwrap()
        .with_conntrack_cleaner(cleaner.clone())
}

/// The entries of `all` still in `cleaner`, in `all`'s order.
fn left(all: &[CtEntry], cleaner: &rk_proxy_nft::FakeConntrackCleaner) -> Vec<CtEntry> {
    rc16fc07_order(all, &cleaner.entries())
}

/// A UDP Service `name` (`ClusterIP` `vip`, port 53 -> 5353, NodePort
/// `node_port` when non-zero); with `lb`, a LoadBalancer at that ingress IP
/// admitting `ranges` (empty: any source).
pub(super) fn svc(name: &str, vip: &str, node_port: i32, lb: Option<(&str, &[&str])>) -> Service {
    let mut svc = r6_make_svc(name, vip, "UDP", 53, 5353, node_port, "None");
    if let Some((ip, ranges)) = lb {
        "LoadBalancer".clone_into(&mut svc.spec.type_);
        svc.spec.load_balancer_source_ranges = ranges.iter().map(|r| (*r).to_owned()).collect();
        svc.status = ServiceStatus {
            load_balancer: LoadBalancerStatus {
                ingress: vec![LoadBalancerIngress {
                    ip: ip.to_owned(),
                    ..LoadBalancerIngress::default()
                }],
            },
            ..ServiceStatus::default()
        };
    }
    svc
}

pub(super) fn with_ext(mut svc: Service, ip: &str) -> Service {
    svc.spec.external_ips = vec![ip.to_owned()];
    svc
}

#[test]
fn load_balancer_udp_port_change_replaces_only_the_published_frontend() {
    let vip = Ipv4Addr::new(203, 0, 113, 4);
    let mut service = svc(
        "dns",
        "10.96.30.1",
        30_553,
        Some(("203.0.113.4", &["192.0.2.0/24"])),
    );
    let eps: &[(&str, Eps<'_>)] = &[("dns", &[("10.244.75.4", READY)])];
    let before = state(&[service.clone()], eps);
    service.spec.ports[0].port = 54;
    let after = state(&[service.clone()], eps);
    service.spec.type_ = "ClusterIP".to_owned();
    service.spec.ports[0].node_port = 0;
    service.status = ServiceStatus::default();
    let released = state(&[service], eps);

    let mut applier = fresh(&shim::cleaner());
    let mut previous = None;
    for (current, published) in [(&before, Some(53)), (&after, Some(54)), (&released, None)] {
        if let Some(prior) = previous {
            applier.apply_diff(&diff(prior, current), current).unwrap();
        } else {
            applier.sync_full(current).unwrap();
        }
        let snap = applier.backend().state_snapshot();
        let table = &snap.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())];
        let map = &table.sets[SET_SVC_VMAP_V4].elements;
        for port in [53, 54] {
            let key = encode_svc_key_v4(vip, Protocol::Udp, port).to_vec();
            if Some(port) == published {
                assert!(
                    matches!(map.get(&key), Some(rk_proxy_nft::SetElemData::Verdict {
                    chain: Some(chain), ..
                }) if chain.starts_with("fw_"))
                );
            } else {
                assert!(!map.contains_key(&key));
            }
        }
        previous = Some(current);
    }
}

/// One Service's `(ip, (ready, serving, terminating))` endpoints.
pub(super) type Eps<'a> = &'a [(&'a str, (bool, bool, bool))];

pub(super) const READY: (bool, bool, bool) = (true, true, false);
/// Terminating but still serving.
const DRAINING: (bool, bool, bool) = (false, true, true);
/// Terminating and no longer serving.
const GONE: (bool, bool, bool) = (false, false, true);

/// The state of `svcs` with one UDP slice (port 5353) per `eps` entry.
pub(super) fn state(svcs: &[Service], eps: &[(&str, Eps<'_>)]) -> ProxyState {
    let cfg = ProxyConfig::for_node("node-a");
    let slices: Vec<EndpointSlice> = eps
        .iter()
        .map(|(svc, list)| {
            let flat: Vec<(&str, bool, bool, bool)> = list
                .iter()
                .map(|&(ip, (ready, serving, terminating))| (ip, ready, serving, terminating))
                .collect();
            rc16fc07_eps(svc, "UDP", 5353, &flat)
        })
        .collect();
    ProxyState::from_snapshots(&cfg, svcs, &slices)
}

// --- upstream cleanup_test.go (v1.37.3), through an applier's first sync ---

/// Upstream's `testClusterIP`, `testExternalIP` and `testLoadBalancerIP`
/// (and its endpoint addresses), mapped to cluster and documentation
/// ranges.
const UP_CLUSTER_IP: &str = "10.96.30.1";
const UP_EXTERNAL_IP: &str = "198.51.100.100";
const UP_LB_IP: &str = "203.0.113.4";
const UP_SERVING: &str = "10.240.0.4";
const UP_NON_SERVING: &str = "10.240.1.5";
const UP_DELETED: &str = "10.240.2.6";
const UP_OLD_EP_PORT: u16 = 8080;
const UP_EP_PORT: u16 = 9090;
const UP_SVC_PORT: u16 = 8000;
const UP_NODE_PORT: u16 = 32_000;
const UP_NON_SVC_PORT: u16 = 3000;
/// Upstream builds `*:NodePort` entries with no destination address; any
/// address that is no frontend stands in for it.
const UP_ANY_DST: &str = "198.51.100.200";

/// `cleanup-test` in namespace `test`: `ClusterIP`, one external IP and one
/// LoadBalancer VIP, port 8000 for each `(name, protocol, node_port)`.
fn upstream_svc(ports: &[(&str, &str, u16)]) -> Service {
    Service {
        metadata: ObjectMeta {
            namespace: "test".to_owned(),
            name: "cleanup-test".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "LoadBalancer".to_owned(),
            cluster_ip: UP_CLUSTER_IP.to_owned(),
            external_ips: vec![UP_EXTERNAL_IP.to_owned()],
            ports: ports
                .iter()
                .map(|&(name, protocol, node_port)| ServicePort {
                    name: name.to_owned(),
                    protocol: protocol.to_owned(),
                    port: i32::from(UP_SVC_PORT),
                    target_port: IntOrString::from_int(i32::from(UP_EP_PORT)),
                    node_port: i32::from(node_port),
                    ..ServicePort::default()
                })
                .collect(),
            ..ServiceSpec::default()
        },
        status: ServiceStatus {
            load_balancer: LoadBalancerStatus {
                ingress: vec![LoadBalancerIngress {
                    ip: UP_LB_IP.to_owned(),
                    ..LoadBalancerIngress::default()
                }],
            },
            ..ServiceStatus::default()
        },
        ..Service::default()
    }
}

/// The upstream slice labelled for `service`: a serving and a non-serving
/// endpoint, port 9090 for each `(name, protocol)`.
fn upstream_eps(service: &str, ports: &[(&str, &str)]) -> EndpointSlice {
    let mut labels = BTreeMap::new();
    labels.insert(LABEL_SERVICE_NAME.to_owned(), service.to_owned());
    let ep = |ip: &str, serving: bool| Endpoint {
        addresses: Some(vec![ip.to_owned()]),
        conditions: EndpointConditions {
            serving: Some(serving),
            ..EndpointConditions::default()
        },
        ..Endpoint::default()
    };
    EndpointSlice {
        metadata: ObjectMeta {
            namespace: "test".to_owned(),
            name: "cleanup-test-0".to_owned(),
            labels: Some(labels),
            ..ObjectMeta::default()
        },
        address_type: "IPv4".to_owned(),
        endpoints: Some(vec![ep(UP_SERVING, true), ep(UP_NON_SERVING, false)]),
        ports: Some(
            ports
                .iter()
                .map(|&(name, protocol)| EndpointPort {
                    name: Some(name.to_owned()),
                    protocol: Some(protocol.to_owned()),
                    port: Some(i32::from(UP_EP_PORT)),
                    app_protocol: None,
                })
                .collect(),
        ),
        ..EndpointSlice::default()
    }
}

/// An upstream `generateConntrackEntry(origDst, origPortDst, replySrc,
/// replyPortSrc, proto)`.
fn up_entry(dst: &str, dst_port: u16, be: &str, be_port: u16, proto: u8) -> CtEntry {
    rc16fc07_flow(
        proto,
        ("10.244.40.5", 40_000),
        (dst, dst_port),
        (be, be_port),
    )
}

/// Seeds `entries`, runs a fresh applier's first sync of `state` and returns
/// what is left, in `entries`' order.
fn first_sync_leaves(state: &ProxyState, entries: &[CtEntry]) -> Vec<CtEntry> {
    let cleaner = shim::cleaner();
    for e in entries {
        cleaner.insert_entry(*e);
    }
    fresh(&cleaner).sync_full(state).unwrap();
    left(entries, &cleaner)
}

/// Upstream `TestCleanStaleEntries` (cleanup_test.go:89-347): the entries
/// before and after the cleanup, built by the same loops.
#[test]
fn r9_upstream_clean_stale_entries() {
    let (tcp, udp, sctp) = (6, 17, 132);
    let ports = [
        ("test-tcp", "TCP", 0),
        ("test-udp", "UDP", UP_NODE_PORT),
        ("test-sctp", "SCTP", UP_NODE_PORT),
    ];
    let state = ProxyState::from_snapshots(
        &ProxyConfig::for_node("test-worker"),
        &[upstream_svc(&ports)],
        &[upstream_eps(
            "cleanup-test",
            &[
                ("test-tcp", "TCP"),
                ("test-udp", "UDP"),
                ("test-sctp", "SCTP"),
            ],
        )],
    );
    let (mut before, mut after) = (Vec::new(), Vec::new());
    // Endpoints that changed port but not IP (cleanup_test.go:256-261).
    for dst in [UP_CLUSTER_IP, UP_LB_IP, UP_EXTERNAL_IP] {
        before.push(up_entry(dst, UP_SVC_PORT, UP_SERVING, UP_OLD_EP_PORT, udp));
    }
    // cleanup_test.go:263-288.
    for dnat in [UP_SERVING, UP_NON_SERVING, UP_DELETED] {
        for proto in [tcp, udp, sctp] {
            for dst in [UP_CLUSTER_IP, UP_LB_IP, UP_EXTERNAL_IP] {
                for port in [UP_SVC_PORT, UP_NON_SVC_PORT] {
                    let e = up_entry(dst, port, dnat, UP_EP_PORT, proto);
                    before.push(e);
                    if !(proto == udp && port == UP_SVC_PORT && dnat != UP_SERVING) {
                        after.push(e);
                    }
                }
            }
            let e = up_entry(UP_ANY_DST, UP_NODE_PORT, dnat, UP_EP_PORT, proto);
            before.push(e);
            if !(proto == udp && dnat != UP_SERVING) {
                after.push(e);
            }
        }
    }
    // Untranslated entries (cleanup_test.go:290-316): reply source = the
    // original destination, port 0.
    for ip in [UP_CLUSTER_IP, UP_LB_IP, UP_EXTERNAL_IP] {
        for port in [UP_SVC_PORT, UP_NON_SVC_PORT] {
            let mut e = up_entry(ip, port, ip, 0, udp);
            e.orig.src_port = 0;
            before.push(e);
            if port != UP_SVC_PORT {
                after.push(e);
            }
        }
    }
    assert_eq!(before.len(), 3 + 63 + 6);
    assert_eq!(first_sync_leaves(&state, &before), after);
}

/// Upstream `TestPerformanceCleanStaleEntries` (cleanup_test.go:349-445): a
/// valid and a stale entry among 1M entries to the external IP on random
/// ports; every entry on the Service port that is not DNATed to the serving
/// endpoint goes, in one dump.
#[test]
fn r9_upstream_performance_clean_stale_entries() {
    let state = ProxyState::from_snapshots(
        &ProxyConfig::for_node("test-worker"),
        &[upstream_svc(&[("test-udp", "UDP", 0)])],
        &[upstream_eps("cleanup-test", &[("test-udp", "UDP")])],
    );
    let cleaner = shim::cleaner();
    let valid = up_entry(UP_EXTERNAL_IP, UP_SVC_PORT, UP_SERVING, UP_EP_PORT, 17);
    cleaner.insert_entry(valid);
    cleaner.insert_entry(up_entry(
        UP_EXTERNAL_IP,
        UP_SVC_PORT,
        UP_DELETED,
        UP_EP_PORT,
        17,
    ));
    let (mut expected_left, mut expected_deleted) = (1usize, 1usize);
    let mut x: u64 = 0x5eed;
    for _ in 0..1_000_000 {
        x = x
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let port = u16::try_from((x >> 48) % 65_535).unwrap();
        if port == UP_SVC_PORT {
            expected_deleted += 1;
        } else {
            expected_left += 1;
        }
        cleaner.insert_entry(up_entry(UP_EXTERNAL_IP, port, UP_DELETED, UP_EP_PORT, 17));
    }
    fresh(&cleaner).sync_full(&state).unwrap();
    let entries = cleaner.entries();
    assert_eq!(entries.len(), expected_left, "deleted {expected_deleted}");
    assert!(entries.contains(&valid));
    assert_eq!(shim::dumps(&cleaner), vec![false], "one dump");
}

/// Upstream `TestServiceWithoutEndpoints` (cleanup_test.go:447-567): the
/// slice belongs to another Service, so every UDP entry to the Service's
/// frontends goes, whatever its backend; another port, TCP and the NodePort
/// (skipped without serving endpoints, cleanup.go:112-122) survive.
#[test]
fn r9_upstream_service_without_endpoints() {
    let state = ProxyState::from_snapshots(
        &ProxyConfig::for_node("test-worker"),
        &[upstream_svc(&[("test-udp", "UDP", UP_NODE_PORT)])],
        &[upstream_eps("non-existing-service", &[("test-udp", "UDP")])],
    );
    let mut before = Vec::new();
    for dst in [UP_CLUSTER_IP, UP_LB_IP, UP_EXTERNAL_IP] {
        for dnat in [UP_SERVING, UP_DELETED] {
            before.push(up_entry(dst, UP_SVC_PORT, dnat, UP_EP_PORT, 17));
        }
    }
    let after = vec![
        up_entry(UP_EXTERNAL_IP, UP_NON_SVC_PORT, UP_DELETED, UP_EP_PORT, 17),
        up_entry(UP_EXTERNAL_IP, UP_SVC_PORT, UP_DELETED, UP_EP_PORT, 6),
        up_entry(UP_ANY_DST, UP_NODE_PORT, UP_DELETED, UP_EP_PORT, 17),
    ];
    before.extend(&after);
    assert_eq!(first_sync_leaves(&state, &before), after);
}

/// The coordinator-accepted narrowing (verifier `udp_overlap_clusterip_kept`)
/// and R10 (audit2 R9-1): a kept entry whose original destination is exactly
/// a UDP `ClusterIP:port`, or an external IP the dataplane translates (VIP
/// NAT runs before NodePort NAT), is not matched against a NodePort on the
/// same number. An entry to a node address on that port follows upstream's
/// fall-through (cleanup.go:143-156): deleted because NodePort 30553's set
/// lacks the backend.
#[test]
fn r9_exact_vip_match_skips_only_its_own_node_port_fall_through() {
    let (a, b) = (("10.244.81.1", 5353), ("10.244.81.2", 5353));
    let st = state(
        &[
            svc("np", "10.96.81.1", 30_553, None),
            with_ext(
                r6_make_svc("vip", "10.96.81.2", "UDP", 30_553, 5353, 0, "None"),
                "198.51.100.81",
            ),
        ],
        &[("np", &[(a.0, READY)]), ("vip", &[(b.0, READY)])],
    );
    let to_cluster_ip = flow(("10.96.81.2", 30_553), b);
    let to_ext = flow(("198.51.100.81", 30_553), b);
    let to_node = flow((shim::NODE, 30_553), b);
    let to_node_a = flow((shim::NODE, 30_553), a);
    let cluster_ip_stale = flow(("10.96.81.2", 30_553), ("10.244.81.9", 5353));
    let all = [to_cluster_ip, to_ext, to_node, to_node_a, cluster_ip_stale];
    assert_eq!(
        first_sync_leaves(&st, &all),
        vec![to_cluster_ip, to_ext, to_node_a]
    );
}

// --- the trigger ---

/// A Service-only edit of a populated UDP Service (a new port number, same
/// slice) is no trigger (endpointschangetracker.go:211-229), so nothing is
/// dumped: another system's same-port DNAT on a live NodePort's number and
/// the flow to the old `ClusterIP` port both survive.
#[test]
fn r9_service_only_change_does_not_trigger() {
    let np = svc("np", "10.96.97.6", 30_553, None);
    let other = svc("other", "10.96.97.7", 0, None);
    let mut moved = other.clone();
    moved.spec.ports[0].port = 54;
    let eps: &[(&str, Eps<'_>)] = &[
        ("np", &[("10.244.75.1", READY)]),
        ("other", &[("10.244.75.4", READY)]),
    ];
    let before = state(&[np.clone(), other], eps);
    let after = state(&[np, moved], eps);
    let unrelated = flow(("198.51.100.77", 30_553), ("10.0.0.5", 30_553));
    let old_port = flow(("10.96.97.7", 53), ("10.244.75.4", 5353));

    let cleaner = shim::cleaner();
    let mut applier = fresh(&cleaner);
    applier.sync_full(&before).unwrap();
    let dumps = shim::dumps(&cleaner).len();
    cleaner.insert_entry(unrelated);
    cleaner.insert_entry(old_port);
    applier.apply_diff(&diff(&before, &after), &after).unwrap();
    assert_eq!(shim::dumps(&cleaner).len(), dumps, "no trigger");
    assert_eq!(cleaner.entries(), vec![unrelated, old_port]);
}

/// An IPv6-only endpoint change triggers the IPv6 cleanup only (each family's
/// proxier tracks its own slices, endpointschangetracker.go:80-83): another
/// system's IPv4 same-port DNAT on a live IPv4 NodePort's number survives.
#[test]
fn r9_other_family_change_does_not_trigger() {
    let svcs = [
        svc("np4", "10.96.97.8", 30_553, None),
        svc("dns6", "fd00:96::7", 0, None),
    ];
    let st = |v6: &str| {
        state(
            &svcs,
            &[("np4", &[("10.244.76.1", READY)]), ("dns6", &[(v6, READY)])],
        )
    };
    let (before, after) = (st("fd00:244::71"), st("fd00:244::72"));
    let unrelated = flow(("198.51.100.77", 30_553), ("10.0.0.5", 30_553));
    let stale6 = flow_from(
        ("fd00:244::9", 7),
        ("fd00:96::7", 53),
        ("fd00:244::71", 5353),
    );

    let cleaner = shim::cleaner();
    let mut applier = fresh(&cleaner);
    applier.sync_full(&before).unwrap();
    let dumps = shim::dumps(&cleaner).len();
    cleaner.insert_entry(unrelated);
    cleaner.insert_entry(stale6);
    applier.apply_diff(&diff(&before, &after), &after).unwrap();
    assert_eq!(shim::dumps(&cleaner).get(dumps..).unwrap(), [true]);
    assert_eq!(cleaner.entries(), vec![unrelated]);
}

/// A sync that fails before anything is committed keeps its trigger: the
/// retry that commits B cleans up. Upstream would lose it (its changes are
/// checked out before the transaction, nftables/proxier.go:1202-1216); this
/// retry is the deliberate closure of that gap.
#[test]
fn r9_failed_sync_keeps_the_trigger_for_its_retry() {
    let svcs = [svc("dns", "10.96.91.1", 0, None)];
    let (a, b) = ("10.244.91.1", "10.244.91.2");
    let (st_a, st_b) = (
        state(&svcs, &[("dns", &[(a, READY)])]),
        state(&svcs, &[("dns", &[(b, READY)])]),
    );
    let (fa, fb) = (
        flow(("10.96.91.1", 53), (a, 5353)),
        flow_from(("203.0.113.10", 9), ("10.96.91.1", 53), (b, 5353)),
    );
    let backend = Arc::new(FakeNftBackend::new());
    let cleaner = shim::cleaner();
    let mut applier = shared(&backend, &cleaner);
    applier.sync_full(&st_a).unwrap();
    cleaner.insert_entry(fa);
    cleaner.insert_entry(fb);
    let dumps = shim::dumps(&cleaner).len();

    backend.inject_probe_error(NftError::new(NftErrorKind::Io, "probe", "injected"));
    let err = applier
        .apply_diff(&diff(&st_a, &st_b), &st_b)
        .expect_err("the owner probe fails");
    assert!(!err.nft_committed(), "nothing was sent: {err}");
    assert!(!applier.needs_full_resync(), "a definite failure");
    assert_eq!(
        cleaner.entries(),
        vec![fa, fb],
        "no cleanup without a commit"
    );

    applier.apply_diff(&diff(&st_a, &st_b), &st_b).unwrap();
    assert_eq!(shim::dumps(&cleaner).len(), dumps + 1);
    assert_eq!(cleaner.entries(), vec![fb]);
    assert!(!applier.has_pending_udp_evictions());
}

/// A dump that fails keeps the cleanup due; with a restart before any retry,
/// the new applier's first sync cleans up (R8-2: nothing about the old
/// applier's obligation survives the restart, and none is needed).
#[test]
fn r9_r8_2_restart_after_a_failed_cleanup_cleans_on_its_first_sync() {
    let svcs = [svc("dns", "10.96.94.1", 30_594, None)];
    let (a, b) = ("10.244.94.1", "10.244.94.2");
    let (st_a, st_b) = (
        state(&svcs, &[("dns", &[(a, READY)])]),
        state(&svcs, &[("dns", &[(b, READY)])]),
    );
    let to_a = [
        flow(("10.96.94.1", 53), (a, 5353)),
        flow((shim::NODE, 30_594), (a, 5353)),
    ];
    let to_b = flow_from(("203.0.113.11", 9), ("10.96.94.1", 53), (b, 5353));
    let unrelated = flow(("198.51.100.77", 5000), ("10.0.0.5", 5000));
    let all = [to_a[0], to_a[1], to_b, unrelated];

    for incremental in [false, true] {
        let backend = Arc::new(FakeNftBackend::new());
        let cleaner = shim::cleaner();
        let mut first = shared(&backend, &cleaner);
        first.sync_full(&st_a).unwrap();
        for e in all {
            cleaner.insert_entry(e);
        }
        if incremental {
            // A running applier commits B incrementally; its dump fails.
            shim::fail_next_dump(&cleaner);
            let err = first.apply_diff(&diff(&st_a, &st_b), &st_b).unwrap_err();
            assert!(err.nft_committed(), "B is live: {err}");
            assert!(first.has_pending_udp_evictions());
            drop(first);
        } else {
            // The applier stops; its successor's adoption commits B and
            // its first dump fails.
            drop(first);
            let mut adopting = adopt_live_marker(shared(&backend, &cleaner), &backend);
            shim::fail_next_dump(&cleaner);
            let err = adopting.sync_full(&st_b).unwrap_err();
            assert!(err.nft_committed(), "B is live: {err}");
            drop(adopting);
        }
        assert_eq!(left(&all, &cleaner), all, "nothing cleaned yet");
        // The process restarts before any retry.
        let mut next = adopt_live_marker(shared(&backend, &cleaner), &backend);
        next.sync_full(&st_b).unwrap();
        assert_eq!(
            left(&all, &cleaner),
            vec![to_b, unrelated],
            "incremental={incremental}"
        );
        assert!(!next.has_pending_udp_evictions());
    }
}

/// A restart cleans up each family that has UDP frontends, on its first
/// sync, whatever its predecessor did. A family without any is not dumped
/// (no entry of it could be stale). A UDP Service with no EndpointSlice at
/// all is cleaned at a restart too, where upstream (no slice, no trigger)
/// would not: every flow to it is stale (cleanup.go:89-97).
#[test]
fn r9_restart_cleans_each_family_with_udp_frontends() {
    let tcp = r6_make_svc("web", "10.96.95.20", "TCP", 80, 8080, 0, "None");
    let dns = svc("dns", "10.96.95.21", 0, None);
    let cfg = ProxyConfig::for_node("node-a");
    let web_eps = r6_make_eps("web", "TCP", 8080, &["10.244.95.9"]);
    let tcp_only = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&tcp),
        std::slice::from_ref(&web_eps),
    );
    let with_dns = state(
        &[tcp.clone(), dns.clone()],
        &[("dns", &[("10.244.95.1", READY)])],
    );
    let dns_no_slice = ProxyState::from_snapshots(&cfg, &[tcp, dns], &[web_eps]);
    let stale = flow(("10.96.95.21", 53), ("10.244.95.7", 5353));

    for (st, dumps, kept) in [
        (&tcp_only, vec![], vec![stale]),
        (&with_dns, vec![false], vec![]),
        (&dns_no_slice, vec![false], vec![]),
    ] {
        let backend = Arc::new(FakeNftBackend::new());
        let cleaner = shim::cleaner();
        shared(&backend, &cleaner).sync_full(st).unwrap();
        cleaner.insert_entry(stale);
        let before = shim::dumps(&cleaner).len();
        let mut next = adopt_live_marker(shared(&backend, &cleaner), &backend);
        next.sync_full(st).unwrap();
        assert_eq!(shim::dumps(&cleaner).get(before..).unwrap(), dumps);
        assert_eq!(cleaner.entries(), kept);
    }
}

// --- audit2 r8 and earlier scenarios, upstream style ---

/// R8-1: a kept table sends a flow to A while the proxy is stopped; the next
/// proxy adopts it with A draining and B ready (A's flows survive, R5-2),
/// stops again, A is removed while it is stopped, and the third adopts B
/// only. Its first sync deletes A's flows on every frontend; B's and an
/// unrelated DNAT survive.
#[test]
fn r9_r8_1_drained_backend_removed_while_stopped_loses_its_flows_at_adoption() {
    let svcs = [with_ext(svc("dns", "10.96.92.1", 0, None), "198.51.100.92")];
    let (a, b) = ("10.244.92.1", "10.244.92.2");
    let a_ready = state(&svcs, &[("dns", &[(a, READY)])]);
    let draining = state(&svcs, &[("dns", &[(a, DRAINING), (b, READY)])]);
    let b_only = state(&svcs, &[("dns", &[(b, READY)])]);
    let to_a = [
        flow(("10.96.92.1", 53), (a, 5353)),
        flow(("198.51.100.92", 53), (a, 5353)),
    ];
    let to_b = [
        flow_from(("203.0.113.12", 9), ("10.96.92.1", 53), (b, 5353)),
        flow_from(("203.0.113.12", 9), ("198.51.100.92", 53), (b, 5353)),
    ];
    let unrelated = flow(("198.51.100.77", 5000), ("10.0.0.5", 5000));
    let all = [to_a[0], to_a[1], to_b[0], to_b[1], unrelated];

    let backend = Arc::new(FakeNftBackend::new());
    let cleaner = shim::cleaner();
    shared(&backend, &cleaner).sync_full(&a_ready).unwrap();
    for e in to_a {
        cleaner.insert_entry(e);
    }
    let mut second = adopt_live_marker(shared(&backend, &cleaner), &backend);
    second.sync_full(&draining).unwrap();
    for e in [to_b[0], to_b[1], unrelated] {
        cleaner.insert_entry(e);
    }
    assert_eq!(left(&all, &cleaner), all, "A drains: its flows survive");
    drop(second);

    let mut third = adopt_live_marker(shared(&backend, &cleaner), &backend);
    third.sync_full(&b_only).unwrap();
    assert_eq!(
        left(&all, &cleaner),
        vec![to_b[0], to_b[1], unrelated],
        "A is gone"
    );
}

/// R8-3: a proxy re-enabled over a retired table with the same UDP
/// `ClusterIP` and no endpoints. Its first sync deletes the flow a sustained
/// sender keeps to A (an empty Service's frontends keep no flow,
/// cleanup.go:89-97), with or without an empty slice; once B serves, B's
/// flow survives.
#[test]
fn r9_r8_3_reenabled_without_endpoints_deletes_the_old_translation() {
    let svcs = [svc("dns", "10.96.93.1", 0, None)];
    let (a, b) = ("10.244.93.1", "10.244.93.2");
    let a_ready = state(&svcs, &[("dns", &[(a, READY)])]);
    let empty_slice = state(&svcs, &[("dns", &[])]);
    let no_slice = state(&svcs, &[]);
    let b_ready = state(&svcs, &[("dns", &[(b, READY)])]);
    let to_a = flow(("10.96.93.1", 53), (a, 5353));
    let to_b = flow(("10.96.93.1", 53), (b, 5353));

    for empty in [&empty_slice, &no_slice] {
        let backend = Arc::new(FakeNftBackend::new());
        let cleaner = shim::cleaner();
        shared(&backend, &cleaner).sync_full(&a_ready).unwrap();
        cleaner.insert_entry(to_a);
        // The proxy-disabled start retires the table; the flow outlives it.
        backend.simulate_external_delete_table(NFPROTO_INET, RUSTKUBE_TABLE);

        let mut enabled = shared(&backend, &cleaner);
        enabled.sync_full(empty).unwrap();
        assert!(cleaner.entries().is_empty(), "the flow to A is deleted");
        enabled
            .apply_diff(&diff(empty, &b_ready), &b_ready)
            .unwrap();
        cleaner.insert_entry(to_b);
        enabled
            .apply_diff(&diff(&b_ready, &b_ready), &b_ready)
            .unwrap();
        assert_eq!(cleaner.entries(), vec![to_b]);
    }
}

/// R8-8: an exact UDP VIP whose selectorless backends are two node
/// addresses on port 30553, while another Service's UDP NodePort 30553 has
/// no endpoints (rejected) or another backend. Upstream judges the VIP's
/// flows by its own serving set only (cleanup.go:143-147), and the NodePort
/// check matches the original destination port (53), never the backend
/// port, so both flows survive adoption and every later cleanup, whichever
/// interface the packets came in on.
#[test]
fn r9_r8_8_exact_vip_to_local_backend_on_a_rejected_node_port_number_survives() {
    let vip = r6_make_svc("vip", "10.96.94.10", "UDP", 53, 30_553, 0, "None");
    let np = r6_make_svc("np", "10.96.94.11", "UDP", 9000, 5353, 30_553, "None");
    let cfg = ProxyConfig::for_node("node-a");
    let local_eps = r6_make_eps("vip", "UDP", 30_553, &[shim::NODE, "192.0.2.11"]);
    let st = |np_ips: &[&str]| {
        ProxyState::from_snapshots(
            &cfg,
            &[vip.clone(), np.clone()],
            &[local_eps.clone(), r6_make_eps("np", "UDP", 5353, np_ips)],
        )
    };
    let (rejected, served) = (st(&[]), st(&["10.244.94.3"]));
    let vip_flows = [
        flow(("10.96.94.10", 53), (shim::NODE, 30_553)),
        flow_from(
            ("203.0.113.13", 9),
            ("10.96.94.10", 53),
            ("192.0.2.11", 30_553),
        ),
    ];
    let np_stale = flow((shim::NODE, 30_553), ("10.244.94.9", 5353));

    let backend = Arc::new(FakeNftBackend::new());
    let cleaner = shim::cleaner();
    shared(&backend, &cleaner).sync_full(&rejected).unwrap();
    for e in vip_flows {
        cleaner.insert_entry(e);
    }
    let mut next = adopt_live_marker(shared(&backend, &cleaner), &backend);
    next.sync_full(&rejected).unwrap();
    assert_eq!(cleaner.entries(), vip_flows.to_vec(), "adoption keeps both");
    cleaner.insert_entry(np_stale);
    next.apply_diff(&diff(&rejected, &served), &served).unwrap();
    assert_eq!(
        cleaner.entries(),
        vip_flows.to_vec(),
        "the NodePort judges its own port only"
    );
}

/// Upstream-equivalent (formerly R6-1): A drains while B is ready (both keep
/// their flows), then both are removed. The `ClusterIP` keeps no flow (an
/// empty Service, cleanup.go:89-97), but a NodePort without serving
/// endpoints is skipped (cleanup.go:112-122), so its flows survive until
/// the NodePort serves again.
#[test]
fn r9_drained_then_removed_endpoints_leave_only_node_port_flows() {
    let svcs = [svc("dr", "10.96.97.1", 30_701, None)];
    let (a, b) = ("10.244.71.1", "10.244.71.2");
    let ready = state(&svcs, &[("dr", &[(a, READY)])]);
    let drained = state(&svcs, &[("dr", &[(a, DRAINING), (b, READY)])]);
    let removed = state(&svcs, &[("dr", &[])]);
    let refilled = state(&svcs, &[("dr", &[("10.244.71.3", READY)])]);
    let vip_a = flow(("10.96.97.1", 53), (a, 5353));
    let np_a = flow_from(("198.51.100.60", 4001), (shim::NODE, 30_701), (a, 5353));
    let vip_b = flow_from(("10.244.40.10", 4000), ("10.96.97.1", 53), (b, 5353));
    let np_b = flow_from(("198.51.100.61", 4001), (shim::NODE, 30_701), (b, 5353));

    let cleaner = shim::cleaner();
    let mut applier = fresh(&cleaner);
    applier.sync_full(&ready).unwrap();
    cleaner.insert_entry(vip_a);
    cleaner.insert_entry(np_a);
    applier
        .apply_diff(&diff(&ready, &drained), &drained)
        .unwrap();
    assert_eq!(
        cleaner.entries(),
        vec![vip_a, np_a],
        "draining A keeps its flows"
    );
    cleaner.insert_entry(vip_b);
    cleaner.insert_entry(np_b);
    applier
        .apply_diff(&diff(&drained, &removed), &removed)
        .unwrap();
    assert_eq!(cleaner.entries(), vec![np_a, np_b]);
    applier
        .apply_diff(&diff(&removed, &refilled), &refilled)
        .unwrap();
    assert!(cleaner.entries().is_empty(), "{:?}", cleaner.entries());
}

/// Upstream v1.38 (cleanup.go:70-84, kubernetes#141371; until v1.37 every one
/// of these flows survived): a deleted Service's `ip:port` frontends have no
/// serving endpoint left, so the flows to them are stale. Its NodePort stays
/// unjudged (cleanup.go:130-141).
#[test]
fn r9_deleted_service_keeps_only_its_node_port_flows() {
    let svcs = [svc(
        "del",
        "10.96.97.2",
        30_702,
        Some(("198.51.100.202", &[])),
    )];
    let a = "10.244.72.1";
    let ready = state(&svcs, &[("del", &[(a, READY)])]);
    let deleted = state(&[], &[]);
    let flows = [
        flow(("10.96.97.2", 53), (a, 5353)),
        flow((shim::NODE, 30_702), (a, 5353)),
        flow(("198.51.100.202", 53), (a, 5353)),
    ];
    let cleaner = shim::cleaner();
    let mut applier = fresh(&cleaner);
    applier.sync_full(&ready).unwrap();
    for f in flows {
        cleaner.insert_entry(f);
    }
    applier
        .apply_diff(&diff(&ready, &deleted), &deleted)
        .unwrap();
    assert_eq!(cleaner.entries(), [flows[1]]);
}

/// Upstream-equivalent (formerly R6-1, R6-3): `loadBalancerSourceRanges`
/// are not judged (cleanup.go matches destinations and backends only). A
/// narrowing that comes with an endpoint change keeps every flow to a
/// serving backend, an excluded source's included.
#[test]
fn r9_source_ranges_are_not_judged() {
    let lb = "198.51.100.203";
    let open = [svc("nar", "10.96.97.3", 0, Some((lb, &[])))];
    let narrow = [svc("nar", "10.96.97.3", 0, Some((lb, &["203.0.113.0/24"])))];
    let (a, b) = ("10.244.73.1", "10.244.73.2");
    let ready = state(&open, &[("nar", &[(a, READY)])]);
    let narrowed = state(&narrow, &[("nar", &[(a, DRAINING), (b, READY)])]);
    let excluded = flow_from(("198.51.100.70", 4000), (lb, 53), (a, 5353));
    let admitted = flow_from(("203.0.113.5", 4000), (lb, 53), (a, 5353));
    let stopped = flow_from(("203.0.113.6", 4000), (lb, 53), ("10.244.73.9", 5353));

    let cleaner = shim::cleaner();
    let mut applier = fresh(&cleaner);
    applier.sync_full(&ready).unwrap();
    for f in [excluded, admitted, stopped] {
        cleaner.insert_entry(f);
    }
    let dumps = shim::dumps(&cleaner).len();
    applier
        .apply_diff(&diff(&ready, &narrowed), &narrowed)
        .unwrap();
    assert_eq!(shim::dumps(&cleaner).len(), dumps + 1, "an endpoint change");
    assert_eq!(cleaner.entries(), vec![excluded, admitted]);
}

/// A backend that stops serving loses its flows once the slice says so
/// (`IsServing()`, cleanup.go:83-86), on one applier.
#[test]
fn r9_backend_that_stops_serving_loses_its_flows() {
    let svcs = [svc("st", "10.96.97.4", 0, None)];
    let (a, b) = ("10.244.74.1", "10.244.74.2");
    let draining = state(&svcs, &[("st", &[(a, DRAINING), (b, READY)])]);
    let stopped = state(&svcs, &[("st", &[(a, GONE), (b, READY)])]);
    let (fa, fb) = (
        flow(("10.96.97.4", 53), (a, 5353)),
        flow_from(("203.0.113.14", 9), ("10.96.97.4", 53), (b, 5353)),
    );
    let cleaner = shim::cleaner();
    let mut applier = fresh(&cleaner);
    applier.sync_full(&draining).unwrap();
    cleaner.insert_entry(fa);
    cleaner.insert_entry(fb);
    applier
        .apply_diff(&diff(&draining, &stopped), &stopped)
        .unwrap();
    assert_eq!(cleaner.entries(), vec![fb]);
}

// --- IPv6, cleanup spacing and SCTP (paths the dataplane venue cannot run) ---

const CLIENT6: (&str, u16) = ("2001:db8:1::9", 4000);

/// The IPv6 twin of [`r9_service_only_change_does_not_trigger`]: a
/// Service-only edit is no trigger in the IPv6 family either.
#[test]
fn r9_v6_service_only_change_does_not_trigger() {
    let np = svc("np6", "fd00:96::97:6", 30_553, None);
    let other = svc("other6", "fd00:96::97:7", 0, None);
    let mut moved = other.clone();
    moved.spec.ports[0].port = 54;
    let eps: &[(&str, Eps<'_>)] = &[
        ("np6", &[("fd00:244::75:1", READY)]),
        ("other6", &[("fd00:244::75:4", READY)]),
    ];
    let before = state(&[np.clone(), other], eps);
    let after = state(&[np, moved], eps);
    let unrelated = flow_from(CLIENT6, ("2001:db8:ff::77", 30_553), ("fd00:10::5", 30_553));
    let old_port = flow_from(CLIENT6, ("fd00:96::97:7", 53), ("fd00:244::75:4", 5353));

    let cleaner = shim::cleaner();
    let mut applier = fresh(&cleaner);
    applier.sync_full(&before).unwrap();
    let dumps = shim::dumps(&cleaner).len();
    cleaner.insert_entry(unrelated);
    cleaner.insert_entry(old_port);
    applier.apply_diff(&diff(&before, &after), &after).unwrap();
    assert_eq!(shim::dumps(&cleaner).len(), dumps, "no trigger");
    assert_eq!(cleaner.entries(), vec![unrelated, old_port]);
}

/// The IPv6 twin of
/// [`r9_exact_vip_match_skips_only_its_own_node_port_fall_through`]:
/// an entry to exactly a UDP `ClusterIP:port` or a translating external IP
/// skips the NodePort fall-through; a node address on that port follows
/// upstream (cleanup.go:143-156).
#[test]
fn r9_v6_exact_vip_match_skips_only_its_own_node_port_fall_through() {
    let (a, b) = (("fd00:244::81:1", 5353), ("fd00:244::81:2", 5353));
    let st = state(
        &[
            svc("np6", "fd00:96::81:1", 30_553, None),
            with_ext(
                r6_make_svc("vip6", "fd00:96::81:2", "UDP", 30_553, 5353, 0, "None"),
                "2001:db8:81::81",
            ),
        ],
        &[("np6", &[(a.0, READY)]), ("vip6", &[(b.0, READY)])],
    );
    let to_cluster_ip = flow_from(CLIENT6, ("fd00:96::81:2", 30_553), b);
    let to_ext = flow_from(CLIENT6, ("2001:db8:81::81", 30_553), b);
    let to_node = flow_from(CLIENT6, (shim::NODE6, 30_553), b);
    let to_node_a = flow_from(CLIENT6, (shim::NODE6, 30_553), a);
    let cluster_ip_stale = flow_from(CLIENT6, ("fd00:96::81:2", 30_553), ("fd00:244::81:9", 5353));
    let all = [to_cluster_ip, to_ext, to_node, to_node_a, cluster_ip_stale];
    assert_eq!(
        first_sync_leaves(&st, &all),
        vec![to_cluster_ip, to_ext, to_node_a]
    );
}

/// Cleanups run at least [`shim::SPACING`] (upstream's 1 s `minSyncPeriod`,
/// `nftables/proxier.go:302`) apart, in each family. A trigger inside that
/// window is not lost: the cleanup stays due (the controller keeps
/// reconciling while it is) and runs on the first sync after the window.
#[test]
fn r9_cleanups_are_spaced_and_a_skipped_one_stays_due_in_each_family() {
    use std::time::Duration;

    assert_eq!(shim::SPACING, Duration::from_secs(1));
    for (vip, a, b, client) in [
        ("10.96.95.1", "10.244.95.1", "10.244.95.2", CLIENT),
        ("fd00:96::95:1", "fd00:244::95:1", "fd00:244::95:2", CLIENT6),
    ] {
        let svcs = [svc("dns", vip, 0, None)];
        let (st_a, st_b) = (
            state(&svcs, &[("dns", &[(a, READY)])]),
            state(&svcs, &[("dns", &[(b, READY)])]),
        );
        let fa = flow_from(client, (vip, 53), (a, 5353));
        let cleaner = shim::cleaner();
        shim::space_cleanups(&cleaner);
        let mut applier = fresh(&cleaner);
        applier.sync_full(&st_a).unwrap();
        assert_eq!(
            shim::dumps(&cleaner).len(),
            1,
            "{vip}: the start-up cleanup"
        );
        cleaner.insert_entry(fa);

        shim::advance(&cleaner, Duration::from_millis(900));
        applier.apply_diff(&diff(&st_a, &st_b), &st_b).unwrap();
        assert_eq!(shim::dumps(&cleaner).len(), 1, "{vip}: inside the window");
        assert!(applier.has_pending_udp_evictions(), "{vip}: still due");
        assert_eq!(cleaner.entries(), vec![fa]);

        shim::advance(&cleaner, Duration::from_millis(100));
        applier.apply_diff(&diff(&st_b, &st_b), &st_b).unwrap();
        assert_eq!(shim::dumps(&cleaner).len(), 2, "{vip}: after the window");
        assert!(!applier.has_pending_udp_evictions());
        assert!(cleaner.entries().is_empty(), "{vip}");
    }
}

/// Upstream cleans UDP only (cleanup.go:68-71 skips other Services,
/// :127-129 other entries), in both families: an SCTP flow to a removed
/// SCTP backend survives a UDP cleanup, and an SCTP-only EndpointSlice
/// change triggers none ([parity] with upstream).
#[test]
fn r9_sctp_is_never_judged_and_never_triggers_in_either_family() {
    let cfg = ProxyConfig::for_node("node-a");
    for (sctp_vip, dns_vip, pods, client) in [
        (
            "10.96.98.1",
            "10.96.98.2",
            ["10.244.98.1", "10.244.98.2", "10.244.98.3"],
            CLIENT,
        ),
        (
            "fd00:96::98:1",
            "fd00:96::98:2",
            ["fd00:244::98:1", "fd00:244::98:2", "fd00:244::98:3"],
            CLIENT6,
        ),
    ] {
        let services = [
            r6_make_svc("sctp", sctp_vip, "SCTP", 3868, 3868, 0, "None"),
            svc("dns", dns_vip, 0, None),
        ];
        let st = |sctp_pod: &str, dns_pod: &str| {
            ProxyState::from_snapshots(
                &cfg,
                &services,
                &[
                    rc16fc07_eps("sctp", "SCTP", 3868, &[(sctp_pod, true, true, false)]),
                    rc16fc07_eps("dns", "UDP", 5353, &[(dns_pod, true, true, false)]),
                ],
            )
        };
        let [p1, p2, p3] = pods;
        let (s1, s2, s3) = (st(p1, p1), st(p2, p2), st(p3, p2));
        let sctp_stale = rc16fc07_flow(132, client, (sctp_vip, 3868), (p1, 3868));
        let udp_stale = flow_from(client, (dns_vip, 53), (p1, 5353));

        let cleaner = shim::cleaner();
        let mut applier = fresh(&cleaner);
        applier.sync_full(&s1).unwrap();
        cleaner.insert_entry(sctp_stale);
        cleaner.insert_entry(udp_stale);
        let dumps = shim::dumps(&cleaner).len();
        applier.apply_diff(&diff(&s1, &s2), &s2).unwrap();
        assert_eq!(
            shim::dumps(&cleaner).len(),
            dumps + 1,
            "{sctp_vip}: UDP trigger"
        );
        assert_eq!(cleaner.entries(), vec![sctp_stale], "{sctp_vip}");
        applier.apply_diff(&diff(&s2, &s3), &s3).unwrap();
        assert_eq!(
            shim::dumps(&cleaner).len(),
            dumps + 1,
            "{sctp_vip}: SCTP-only"
        );
        assert_eq!(cleaner.entries(), vec![sctp_stale], "{sctp_vip}");
    }
}

/// Exercise the kernel dataplane in a new, loopback-only network namespace.
/// Run explicitly on Linux where unprivileged user namespaces and nftables are available.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires unshare -Urn, iproute2 and nftables"]
fn linux_load_balancer_udp_dataplane() {
    use std::net::UdpSocket;
    use std::process::Command;
    use std::time::Duration;

    let netns = std::fs::read_link("/proc/self/ns/net").unwrap();
    let Some(parent) = std::env::var_os("RK_LB_PARENT_NETNS") else {
        let status = Command::new("unshare")
            .arg("-Urn")
            .arg(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact"])
            .arg(std::thread::current().name().expect("libtest test name"))
            .env("RK_LB_PARENT_NETNS", netns)
            .status()
            .unwrap();
        assert!(status.success());
        return;
    };
    assert_ne!(netns.as_os_str(), parent);
    let devices = std::fs::read_to_string("/proc/net/dev").unwrap();
    let interfaces: Vec<_> = devices
        .lines()
        .skip(2)
        .map(|line| line.split_once(':').unwrap().0.trim())
        .collect();
    assert_eq!(interfaces, ["lo"]);
    for args in [
        "link set lo up",
        "addr add 10.244.75.4/32 dev lo",
        "addr add 192.0.2.1/32 dev lo",
        "addr add 192.0.2.2/32 dev lo",
        "addr add 203.0.113.4/32 dev lo",
    ] {
        assert!(
            Command::new("ip")
                .args(args.split_whitespace())
                .status()
                .unwrap()
                .success()
        );
    }
    let backend = UdpSocket::bind("10.244.75.4:5353").unwrap();
    backend
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    #[derive(Clone, Copy)]
    enum Delivery {
        Forward,
        Unpublished,
        Drop,
    }
    use Delivery::{Drop, Forward, Unpublished};
    let probe = |src: &str, port: u16, expected: Delivery| {
        let client = UdpSocket::bind((src, 0)).unwrap();
        let payload = client.local_addr().unwrap().port().to_be_bytes();
        let sent = client.send_to(&payload, ("203.0.113.4", port));
        // A local OUTPUT drop returns EPERM. An unpublished port still accepts
        // sendto, but must never deliver the packet to our backend.
        if matches!(expected, Drop) {
            assert_eq!(sent.unwrap_err().raw_os_error(), Some(1));
        } else {
            assert_eq!(sent.unwrap(), payload.len());
        }
        let mut buf = [0; 16];
        let result = backend.recv_from(&mut buf);
        if matches!(expected, Forward) {
            assert_eq!(result.unwrap().0, payload.len());
            assert_eq!(&buf[..2], &payload);
        } else {
            assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
        }
    };
    let mut applier = ProxyNftApplier::open_netlink().unwrap();
    let mut service = svc("dns", "10.96.30.1", 30_553, Some(("203.0.113.4", &[])));
    let snapshot = |s: &Service| {
        state(
            std::slice::from_ref(s),
            &[("dns", &[("10.244.75.4", READY)])],
        )
    };
    let initial = snapshot(&service);
    applier.sync_full(&initial).unwrap();
    probe("192.0.2.2", 53, Forward);
    probe("192.0.2.2", 30_553, Forward);
    service.spec.ports[0].node_port = 30_554;
    service.spec.ports[0].port = 54;
    service.spec.load_balancer_source_ranges = vec!["192.0.2.1/32".to_owned()];
    let limited = snapshot(&service);
    applier
        .apply_diff(&diff(&initial, &limited), &limited)
        .unwrap();
    probe("192.0.2.1", 54, Forward);
    probe("192.0.2.1", 30_554, Forward);
    probe("192.0.2.1", 30_553, Unpublished);
    probe("192.0.2.1", 53, Unpublished);
    probe("192.0.2.2", 54, Drop);
    service.spec.load_balancer_source_ranges = vec!["0.0.0.0/1".into(), "128.0.0.0/1".into()];
    let reopened = snapshot(&service);
    applier
        .apply_diff(&diff(&limited, &reopened), &reopened)
        .unwrap();
    probe("192.0.2.2", 54, Forward);
}
