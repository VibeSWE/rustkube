//! RC16FC-07-R8: the UDP conntrack reconcile scenarios of audit2 r7 (R7-1 ..
//! R7-7), the restored r13 local/remote pairs, and the r8 scope rules (route
//! history, absent table, NULL-NAT), each with live flows that must survive.
//!
//! Node addresses are [`shim::NODE`]; `198.51.100.50` is a remote destination
//! another system translates on the same port numbers, `10.0.0.5` a backend
//! RustKube never had.

#![allow(clippy::panic, clippy::unwrap_used)]

use std::sync::Arc;

use super::udp_r8_shim as shim;
use super::*;

const REMOTE: &str = "198.51.100.50";
const CLIENT: (&str, u16) = ("203.0.113.9", 4000);

fn flow(dst: (&str, u16), be: (&str, u16)) -> CtEntry {
    rc16fc07_flow(17, CLIENT, dst, be)
}

fn flow_from(src: (&str, u16), dst: (&str, u16), be: (&str, u16)) -> CtEntry {
    rc16fc07_flow(17, src, dst, be)
}

fn fresh(cleaner: &rk_proxy_nft::FakeConntrackCleaner) -> ProxyNftApplier<FakeNftBackend> {
    ProxyNftApplier::new(FakeNftBackend::new())
        .unwrap()
        .with_conntrack_cleaner(cleaner.clone())
}

fn shared(
    b: &Arc<FakeNftBackend>,
    cleaner: &rk_proxy_nft::FakeConntrackCleaner,
) -> ProxyNftApplier<Arc<FakeNftBackend>> {
    ProxyNftApplier::new(Arc::clone(b))
        .unwrap()
        .with_conntrack_cleaner(cleaner.clone())
}

fn left(cleaner: &rk_proxy_nft::FakeConntrackCleaner, all: &[CtEntry]) -> Vec<CtEntry> {
    rc16fc07_order(all, &cleaner.entries())
}

/// RC16FC-07-R7-1: deleting a populated UDP Service (its EndpointSlice
/// unchanged) and creating it again over that slice each owe one scoped
/// IPv4 reconcile, never a port-only sweep: the old frontend's flow goes,
/// another system's same-port DNATs (remote destination, and a local one to
/// a backend RustKube never had) on the live NodePort number survive, and so
/// does the NodePort's own flow.
#[test]
fn r8_r7_1_service_delete_and_recreate_spare_same_port_dnats() {
    let cfg = ProxyConfig::for_node("node-a");
    let np = r7_svc("np", "10.96.97.6", 30_553, None);
    let other = r7_svc("other", "10.96.97.7", 0, None);
    let eps: &[(&str, R7Eps<'_>)] = &[
        ("np", &[("10.244.75.1", R7_READY)]),
        ("other", &[("10.244.75.4", R7_READY)]),
    ];
    let both = r7_state(&cfg, &[np.clone(), other], eps);
    let np_only = r7_state(&cfg, &[np], eps);
    let unrelated = flow((REMOTE, 30_553), ("10.0.0.5", 30_553));
    let unrelated_local = flow(("192.0.2.10", 30_553), ("10.0.0.5", 30_553));
    let own = flow(("192.0.2.10", 30_553), ("10.244.75.1", 5353));
    let old = flow(("10.96.97.7", 53), ("10.244.75.4", 5353));
    let all = [unrelated, unrelated_local, own, old];

    let cleaner = shim::cleaner(&[]);
    let mut applier = fresh(&cleaner);
    applier.sync_full(&both).unwrap();
    for f in all {
        cleaner.insert_entry(f);
    }
    let before = shim::dumps(&cleaner);
    applier
        .apply_diff(&diff(&both, &np_only), &np_only)
        .unwrap();
    assert_eq!(
        left(&cleaner, &all),
        vec![unrelated, unrelated_local, own],
        "only the deleted Service's flow goes"
    );
    assert_eq!(shim::dumps(&cleaner), before + 1, "one scoped dump");
    applier.apply_diff(&diff(&np_only, &both), &both).unwrap();
    assert_eq!(
        left(&cleaner, &all),
        vec![unrelated, unrelated_local, own],
        "recreating the Service over its slice deletes nothing"
    );
    assert!(!applier.has_pending_udp_evictions());
}

/// RC16FC-07-R7-2 (restores r13 P2-2): a NONLOCAL external IP X and a
/// `ClusterIP` on port 30053, and NodePort 30053, all serve A. Removing X
/// and the `ClusterIP` Service deletes their flows to A: a new packet to
/// either cannot reach the NodePort (X is not a node address, the guard is
/// `fib daddr type local`). The paired NodePort flow to the same backend at
/// a local address survives.
#[test]
fn r8_r7_2_removed_nonlocal_vip_is_not_kept_by_a_same_number_node_port() {
    let cfg = ProxyConfig::for_node("node-a");
    let x = "198.51.100.60";
    let a = ("10.244.98.1", 5353);
    let np = r6_make_svc("np", "10.96.98.1", "UDP", 53, 5353, 30_053, "None");
    let mut ext = r6_make_svc("ext", "10.96.98.2", "UDP", 30_053, 5353, 0, "None");
    ext.spec.external_ips = vec![x.to_owned()];
    let cip = r6_make_svc("cip", "10.96.98.3", "UDP", 30_053, 5353, 0, "None");
    let mut ext_gone = ext.clone();
    ext_gone.spec.external_ips.clear();
    let eps = [
        r6_make_eps("np", "UDP", 5353, &[a.0]),
        r6_make_eps("ext", "UDP", 5353, &[a.0]),
        r6_make_eps("cip", "UDP", 5353, &[a.0]),
    ];
    let before = ProxyState::from_snapshots(&cfg, &[np.clone(), ext, cip], &eps);
    let after = ProxyState::from_snapshots(&cfg, &[np, ext_gone], &eps);
    let via_x = flow((x, 30_053), a);
    let via_cip = flow(("10.96.98.3", 30_053), a);
    let via_np = flow(("192.0.2.20", 30_053), a);
    let all = [via_x, via_cip, via_np];

    let cleaner = shim::cleaner(&[]);
    let mut applier = fresh(&cleaner);
    applier.sync_full(&before).unwrap();
    for f in all {
        cleaner.insert_entry(f);
    }
    applier.apply_diff(&diff(&before, &after), &after).unwrap();
    assert_eq!(left(&cleaner, &all), vec![via_np]);
}

/// RC16FC-07-R7-3 (restores r13 P2-1): NodePort 30053 serves A, and another
/// system translates remote `198.51.100.50:30053` to the same A. Turning the
/// Service into a `ClusterIP` (slice unchanged), or removing its last
/// endpoint, deletes the NodePort flow at the node address and leaves the
/// remote translation alone (a NodePort never served that destination). An
/// untranslated flow to a host listener on the NodePort number survives too.
#[test]
fn r8_r7_3_node_port_retirement_spares_remote_translations_to_the_same_backend() {
    let cfg = ProxyConfig::for_node("node-a");
    let a = ("10.244.99.1", 5353);
    let np = r6_make_svc("np", "10.96.99.1", "UDP", 53, 5353, 30_053, "None");
    let cip = r6_make_svc("np", "10.96.99.1", "UDP", 53, 5353, 0, "None");
    let with_a = |svc: &Service, ips: &[&str]| {
        ProxyState::from_snapshots(
            &cfg,
            std::slice::from_ref(svc),
            &[r6_make_eps("np", "UDP", 5353, ips)],
        )
    };
    let start = with_a(&np, &[a.0]);
    let local = flow(("192.0.2.10", 30_053), a);
    let remote = flow((REMOTE, 30_053), a);
    let listener = flow(("192.0.2.10", 30_053), ("192.0.2.10", 30_053));
    let cluster = flow(("10.96.99.1", 53), a);
    let all = [local, remote, listener, cluster];

    for (end, kept) in [
        (with_a(&cip, &[a.0]), vec![remote, listener, cluster]),
        (with_a(&np, &[]), vec![remote, listener]),
    ] {
        let cleaner = shim::cleaner(&[]);
        let mut applier = fresh(&cleaner);
        applier.sync_full(&start).unwrap();
        for f in all {
            cleaner.insert_entry(f);
        }
        applier.apply_diff(&diff(&start, &end), &end).unwrap();
        assert_eq!(left(&cleaner, &all), kept);
    }
}

/// RC16FC-07-R7-4: local external IP X:30553 has only a serving-but-not-ready
/// A (a reject-only frontend, filtered after NAT); NodePort 30553 of another
/// Service serves A, so X:30553 reaches A through it. Removing that
/// NodePort's last endpoint, or the NodePort itself, deletes the flow: new
/// packets are rejected now. A real draining `ClusterIP` session to A (its
/// Service still translates, with B ready) survives.
#[test]
fn r8_r7_4_reject_only_external_ip_does_not_protect_a_retired_node_port_flow() {
    let (t, f) = (true, false);
    let cfg = ProxyConfig::for_node("node-a");
    let x = "192.0.2.10";
    let a = ("10.244.31.1", 5353);
    let mut ext = r6_make_svc("ext", "10.96.96.1", "UDP", 30_553, 5353, 0, "None");
    ext.spec.external_ips = vec![x.to_owned()];
    let np = r6_make_svc("np", "10.96.96.2", "UDP", 53, 5353, 30_553, "None");
    let np_cip = r6_make_svc("np", "10.96.96.2", "UDP", 53, 5353, 0, "None");
    let drain = r6_make_svc("drain", "10.96.96.5", "UDP", 53, 5353, 0, "None");
    let st = |np: &Service, np_eps: &[(&str, bool, bool, bool)]| {
        ProxyState::from_snapshots(
            &cfg,
            &[ext.clone(), np.clone(), drain.clone()],
            &[
                rc16fc07_eps("ext", "UDP", 5353, &[(a.0, f, t, f)]),
                rc16fc07_eps("np", "UDP", 5353, np_eps),
                rc16fc07_eps(
                    "drain",
                    "UDP",
                    5353,
                    &[(a.0, f, t, t), ("10.244.31.2", t, t, f)],
                ),
            ],
        )
    };
    let start = st(&np, &[(a.0, t, t, f)]);
    let via_x = flow((x, 30_553), a);
    let draining = flow(("10.96.96.5", 53), a);
    let all = [via_x, draining];

    for end in [st(&np, &[]), st(&np_cip, &[(a.0, t, t, f)])] {
        let cleaner = shim::cleaner(&[]);
        let mut applier = fresh(&cleaner);
        applier.sync_full(&start).unwrap();
        for e in all {
            cleaner.insert_entry(e);
        }
        applier.apply_diff(&diff(&start, &end), &end).unwrap();
        assert_eq!(left(&cleaner, &all), vec![draining]);
    }
}

/// RC16FC-07-R7-5: an older reconcile is owed (A -> B committed, its dump
/// failed). Adding external IP X fails at the ownership probe, before any
/// write, and the edit is reverted. The retry runs the owed reconcile (the
/// flow to A goes) and never judges X, which no committed model owned: an
/// independent flow to X:53 survives.
#[test]
fn r8_r7_5_failed_probe_for_a_speculative_vip_add_cleans_nothing() {
    let cfg = ProxyConfig::for_node("node-a");
    let x = "198.51.100.70";
    let svc = r6_make_svc("dns", "10.96.99.11", "UDP", 53, 5353, 0, "None");
    let mut with_x = svc.clone();
    with_x.spec.external_ips = vec![x.to_owned()];
    let st = |svc: &Service, ip: &str| {
        ProxyState::from_snapshots(
            &cfg,
            std::slice::from_ref(svc),
            &[r6_make_eps("dns", "UDP", 5353, &[ip])],
        )
    };
    let (on_a, on_b, b_with_x) = (
        st(&svc, "10.244.99.21"),
        st(&svc, "10.244.99.22"),
        st(&with_x, "10.244.99.22"),
    );
    let to_a = flow(("10.96.99.11", 53), ("10.244.99.21", 5353));
    let independent = flow((x, 53), ("10.244.99.22", 5353));
    let all = [to_a, independent];

    let cleaner = shim::cleaner(&[]);
    let mut applier = fresh(&cleaner);
    applier.sync_full(&on_a).unwrap();
    cleaner.insert_entry(to_a);
    shim::fail_next_dump(&cleaner);
    let err = applier
        .apply_diff(&diff(&on_a, &on_b), &on_b)
        .expect_err("the dump failure is reported");
    assert!(err.nft_committed());
    assert!(applier.has_pending_udp_evictions());
    cleaner.insert_entry(independent);

    applier.backend().inject_probe_error(NftError::new(
        NftErrorKind::Io,
        "nft probe",
        "transient probe failure",
    ));
    let err = applier
        .apply_diff(&diff(&on_b, &b_with_x), &b_with_x)
        .expect_err("the probe failure is reported");
    assert!(!err.nft_committed(), "nothing was written");
    applier.apply_diff(&diff(&on_b, &on_b), &on_b).unwrap();
    assert_eq!(left(&cleaner, &all), vec![independent]);
    assert!(!applier.has_pending_udp_evictions());
}

/// RC16FC-07-R7-6: the first cutover that adds NodePort 30553 to A loses its
/// ACK (on a fresh applier, and on the first sync of an adopting one), a
/// session starts through the possibly live NodePort, and the Service goes
/// back to `ClusterIP` only before the retry: the retry deletes the NodePort
/// session and keeps the `ClusterIP` one and another system's remote
/// same-port translation.
#[test]
fn r8_r7_6_ambiguous_first_cutover_keeps_its_node_port_exposure_owed() {
    let cfg = ProxyConfig::for_node("node-a");
    let a = ("10.244.99.31", 5353);
    let eps = [r6_make_eps("tmp", "UDP", 5353, &[a.0])];
    let st = |node_port: i32| {
        let svc = r6_make_svc("tmp", "10.96.99.31", "UDP", 53, 5353, node_port, "None");
        ProxyState::from_snapshots(&cfg, &[svc], &eps)
    };
    let (cluster, with_np) = (st(0), st(30_553));
    let np_flow = flow(("192.0.2.10", 30_553), a);
    let cluster_flow = flow(("10.96.99.31", 53), a);
    // Another system's remote same-port translation to a backend RustKube
    // never had. (The retry adopts a table whose committed prepare batches
    // hold the NodePort map, so one to A would be judged: the adoption cost.)
    let remote = flow((REMOTE, 30_553), ("10.0.0.6", 30_553));
    let all = [np_flow, cluster_flow, remote];
    let lost_ack = || NftError::new(NftErrorKind::AmbiguousCommit, "nft batch recv", "lost ACK");

    // The applier on `b`, after a first applier synced `cluster` if `adopt`,
    // and the number of batches written so far.
    let start =
        |b: &Arc<FakeNftBackend>, cleaner: &rk_proxy_nft::FakeConntrackCleaner, adopt: bool| {
            let applier = if adopt {
                let mut first = shared(b, cleaner);
                first.sync_full(&cluster).unwrap();
                drop(first);
                adopt_live_marker(shared(b, cleaner), b)
            } else {
                shared(b, cleaner)
            };
            (applier, b.history().len())
        };
    for adopt in [false, true] {
        // A dry run finds the cutover batch (the base chains' jump swap).
        let dry = Arc::new(FakeNftBackend::new());
        let (mut probe, from) = start(&dry, &shim::cleaner(&[]), adopt);
        probe.sync_full(&with_np).unwrap();
        let cutover = dry
            .history()
            .iter()
            .skip(from)
            .position(|r| {
                r.transaction.ops.iter().any(
                    |op| matches!(op, NftOp::FlushChain { chain, .. } if chain == "prerouting"),
                )
            })
            .unwrap();

        let b = Arc::new(FakeNftBackend::new());
        let cleaner = shim::cleaner(&[]);
        let (mut applier, _) = start(&b, &cleaner, adopt);
        b.inject_error_after(cutover, lost_ack());
        let err = applier
            .sync_full(&with_np)
            .expect_err("the lost ACK is reported");
        assert!(err.is_ambiguous_commit(), "adopt={adopt}: {err}");
        for f in all {
            cleaner.insert_entry(f);
        }
        applier.sync_full(&cluster).unwrap();
        assert_eq!(
            left(&cleaner, &all),
            vec![cluster_flow, remote],
            "adopt={adopt}"
        );
        assert!(!applier.has_pending_udp_evictions());
    }
}

/// RC16FC-07-R7-7: a NodePort flow to A outlives the stop; the adopting
/// applier commits B but its first dump fails; before the retry the NodePort
/// loses B (no endpoints) or the Service loses the NodePort. The retry still
/// judges the kept table's NodePort: the flow to A goes; other systems'
/// same-port translations (remote and local destinations) to backends
/// RustKube never had survive.
#[test]
fn r8_r7_7_failed_adoption_dump_keeps_the_old_node_port_scope() {
    let cfg = ProxyConfig::for_node("node-a");
    let a = ("10.244.99.41", 5353);
    let st = |node_port: i32, ips: &[&str]| {
        let svc = r6_make_svc("np", "10.96.99.41", "UDP", 53, 5353, node_port, "None");
        ProxyState::from_snapshots(&cfg, &[svc], &[r6_make_eps("np", "UDP", 5353, ips)])
    };
    let on_a = st(30_553, &[a.0]);
    let on_b = st(30_553, &["10.244.99.42"]);
    let np_a = flow(("192.0.2.10", 30_553), a);
    // Another system's translations to backends RustKube never had, at a
    // remote and at a local destination on the NodePort number. (One at a
    // remote destination to the kept backend A would be judged at adoption,
    // where the kept table's guard is unknown: a documented cost.)
    let remote = flow((REMOTE, 30_553), ("10.0.0.6", 30_553));
    let foreign_local = flow(("192.0.2.20", 30_553), ("10.0.0.5", 30_553));
    let all = [np_a, remote, foreign_local];

    for end in [st(30_553, &[]), st(0, &["10.244.99.42"])] {
        let b = Arc::new(FakeNftBackend::new());
        let cleaner = shim::cleaner(&[]);
        let mut first = shared(&b, &cleaner);
        first.sync_full(&on_a).unwrap();
        drop(first);
        for f in all {
            cleaner.insert_entry(f);
        }
        let mut next = adopt_live_marker(shared(&b, &cleaner), &b);
        shim::fail_next_dump(&cleaner);
        let err = next
            .sync_full(&on_b)
            .expect_err("the failed dump is reported");
        assert!(err.nft_committed());
        assert!(next.has_pending_udp_evictions());
        assert_eq!(left(&cleaner, &all), all.to_vec(), "nothing judged yet");
        next.apply_diff(&diff(&on_b, &end), &end).unwrap();
        assert_eq!(left(&cleaner, &all), vec![remote, foreign_local]);
        assert!(!next.has_pending_udp_evictions());
    }
}

/// RC16FC-07-R8 (R4-3, on a running applier): secondary node address X
/// answers NodePort 30553 when the first reconcile reads the routes, then is
/// withdrawn; A -> B commits later. The flow X:30553 -> A is still judged
/// (X was local in a route table read since the last successful reconcile)
/// and deleted; a remote same-port translation to A survives.
#[test]
fn r8_r4_3_flow_through_an_address_withdrawn_before_the_change_is_judged() {
    let cfg = ProxyConfig::for_node("node-a");
    let x = "192.0.2.30";
    let a = ("10.244.99.51", 5353);
    let st = |ip: &str| {
        let svc = r6_make_svc("np", "10.96.99.51", "UDP", 53, 5353, 30_553, "None");
        ProxyState::from_snapshots(&cfg, &[svc], &[r6_make_eps("np", "UDP", 5353, &[ip])])
    };
    let (on_a, on_b) = (st(a.0), st("10.244.99.52"));
    let via_x = flow((x, 30_553), a);
    let remote = flow((REMOTE, 30_553), a);
    let all = [via_x, remote];

    let cleaner = shim::cleaner(&[x]);
    let mut applier = fresh(&cleaner);
    applier.sync_full(&on_a).unwrap();
    for f in all {
        cleaner.insert_entry(f);
    }
    shim::set_local(&cleaner, &[]);
    applier.apply_diff(&diff(&on_a, &on_b), &on_b).unwrap();
    assert_eq!(left(&cleaner, &all), vec![remote]);
}

/// RC16FC-07-R8 (R4-4): the first commit over a table that is conclusively
/// absent (here a fresh one, as after a retired table) judges the target's
/// frontends with ANY backend: the flows to A through the `ClusterIP` and the
/// local NodePort go, B's stay. A remote same-port translation to A and a
/// flow to a VIP that is not ours survive. A failed owner probe is no
/// "absent": it fails the attempt, deletes nothing, and the retry judges.
#[test]
fn r8_r4_4_absent_table_scopes_any_backend_behind_the_guard() {
    let cfg = ProxyConfig::for_node("node-a");
    let svc = r6_make_svc("np", "10.96.99.61", "UDP", 53, 5353, 30_553, "None");
    let on_b = ProxyState::from_snapshots(
        &cfg,
        &[svc],
        &[r6_make_eps("np", "UDP", 5353, &["10.244.99.62"])],
    );
    let a = ("10.244.99.61", 5353);
    let b = ("10.244.99.62", 5353);
    let cip_a = flow(("10.96.99.61", 53), a);
    let np_a = flow(("192.0.2.10", 30_553), a);
    let cip_b = flow(("10.96.99.61", 53), b);
    let remote = flow((REMOTE, 30_553), a);
    let not_ours = flow(("10.96.200.1", 53), a);
    let all = [cip_a, np_a, cip_b, remote, not_ours];

    let cleaner = shim::cleaner(&[]);
    for f in all {
        cleaner.insert_entry(f);
    }
    let mut applier = fresh(&cleaner);
    applier.backend().inject_probe_error(NftError::new(
        NftErrorKind::Io,
        "nft probe",
        "transient probe failure",
    ));
    applier
        .sync_full(&on_b)
        .expect_err("the probe failure fails it");
    assert_eq!(left(&cleaner, &all), all.to_vec(), "nothing judged");
    applier.sync_full(&on_b).unwrap();
    assert_eq!(left(&cleaner, &all), vec![cip_b, remote, not_ours]);
}

/// RC16FC-07-R8 (NULL-NAT): an untranslated UDP entry to a VIP `ip:port` of
/// ours (made while no rule translated it) is deleted when the committed
/// rules would translate a new packet; once the VIP has no frontend in the
/// committed model, such an entry survives (the rules leave it alone).
#[test]
fn r8_null_nat_entry_is_judged_only_where_the_rules_act() {
    let cfg = ProxyConfig::for_node("node-a");
    let svc = r6_make_svc("nn", "10.96.99.71", "UDP", 53, 5353, 0, "None");
    let up = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc),
        &[r6_make_eps("nn", "UDP", 5353, &["10.244.99.71"])],
    );
    let moved = ProxyState::from_snapshots(
        &cfg,
        std::slice::from_ref(&svc),
        &[r6_make_eps("nn", "UDP", 5353, &["10.244.99.72"])],
    );
    let gone = ProxyState::from_snapshots(&cfg, &[], &[]);
    let vip = ("10.96.99.71", 53);
    let null_nat = flow_from(("10.244.40.71", 9), vip, vip);
    let to_b = flow_from(("10.244.40.72", 9), vip, ("10.244.99.72", 5353));

    let cleaner = shim::cleaner(&[]);
    let mut applier = fresh(&cleaner);
    applier.sync_full(&up).unwrap();
    cleaner.insert_entry(null_nat);
    applier.apply_diff(&diff(&up, &moved), &moved).unwrap();
    assert!(cleaner.entries().is_empty(), "the rules translate it now");

    cleaner.insert_entry(null_nat);
    cleaner.insert_entry(to_b);
    applier.apply_diff(&diff(&moved, &gone), &gone).unwrap();
    assert_eq!(
        cleaner.entries(),
        vec![null_nat],
        "no frontend: the untranslated entry survives, the DNATed one goes"
    );
}

/// RC16FC-07-R8: a failed local route read fails the reconcile before any
/// dump; the obligation stays and the next apply deletes the stale flow.
#[test]
fn r8_failed_route_read_keeps_the_obligation() {
    let cfg = ProxyConfig::for_node("node-a");
    let svc = r6_make_svc("rt", "10.96.99.81", "UDP", 53, 5353, 0, "None");
    let st = |ip: &str| {
        ProxyState::from_snapshots(
            &cfg,
            std::slice::from_ref(&svc),
            &[r6_make_eps("rt", "UDP", 5353, &[ip])],
        )
    };
    let (on_a, on_b) = (st("10.244.99.81"), st("10.244.99.82"));
    let to_a = flow(("10.96.99.81", 53), ("10.244.99.81", 5353));

    let cleaner = shim::cleaner(&[]);
    let mut applier = fresh(&cleaner);
    applier.sync_full(&on_a).unwrap();
    cleaner.insert_entry(to_a);
    let dumps = shim::dumps(&cleaner);
    shim::fail_next_route_read(&cleaner);
    let err = applier
        .apply_diff(&diff(&on_a, &on_b), &on_b)
        .expect_err("the route read failure is reported");
    assert!(err.nft_committed());
    assert!(applier.has_pending_udp_evictions());
    assert_eq!(shim::dumps(&cleaner), dumps, "no dump without routes");
    assert_eq!(cleaner.entries(), vec![to_a]);
    applier.apply_diff(&diff(&on_b, &on_b), &on_b).unwrap();
    assert!(cleaner.entries().is_empty());
    assert!(!applier.has_pending_udp_evictions());
}

/// RC16FC-07-R8: a failed read of the kept table at adoption fails the sync
/// before anything is written (the kept rules stay live); the retry reads
/// it and deletes the kept NodePort's flow to A.
#[test]
fn r8_failed_kept_table_read_fails_the_adoption_before_any_write() {
    let cfg = ProxyConfig::for_node("node-a");
    let st = |ip: &str| {
        let svc = r6_make_svc("kt", "10.96.99.91", "UDP", 53, 5353, 30_553, "None");
        ProxyState::from_snapshots(&cfg, &[svc], &[r6_make_eps("kt", "UDP", 5353, &[ip])])
    };
    let (on_a, on_b) = (st("10.244.99.91"), st("10.244.99.92"));
    let np_a = flow(("192.0.2.10", 30_553), ("10.244.99.91", 5353));

    let b = Arc::new(FakeNftBackend::new());
    let cleaner = shim::cleaner(&[]);
    let mut first = shared(&b, &cleaner);
    first.sync_full(&on_a).unwrap();
    drop(first);
    cleaner.insert_entry(np_a);
    let batches = b.history().len();
    let mut next = adopt_live_marker(shared(&b, &cleaner), &b);
    b.inject_list_elems_error(NftError::new(NftErrorKind::Io, "nft", "set dump failed"));
    let err = next
        .sync_full(&on_b)
        .expect_err("the read failure is reported");
    assert!(!err.nft_committed());
    assert_eq!(b.history().len(), batches, "nothing written");
    next.sync_full(&on_b).unwrap();
    assert!(cleaner.entries().is_empty());
    assert!(!next.has_pending_udp_evictions());
}

/// RC16FC-07-R8: the route history keeps at most `UDP_ROUTE_HISTORY_CAP`
/// distinct tables between successful reconciles. Below the cap a NodePort
/// flow at an address that was never local stays out of scope; one more
/// table drops nothing and widens the scope instead (every destination
/// counts as having been local), so the successful reconcile judges that
/// flow too, then resets the history.
#[test]
fn r8_route_history_cap_widens_instead_of_truncating() {
    let cfg = ProxyConfig::for_node("node-a");
    let st = |ip: &str| {
        let svc = r6_make_svc("rh", "10.96.99.95", "UDP", 53, 5353, 30_553, "None");
        ProxyState::from_snapshots(&cfg, &[svc], &[r6_make_eps("rh", "UDP", 5353, &[ip])])
    };
    let (on_a, on_b) = (st("10.244.99.95"), st("10.244.99.96"));
    let never_local = flow(("192.0.2.250", 30_553), ("10.244.99.95", 5353));
    let remote_survivor = flow((REMOTE, 30_553), ("10.0.0.5", 30_553));

    for (failed_reads, deleted) in [
        (rk_proxy_nft::UDP_ROUTE_HISTORY_CAP - 1, false),
        (rk_proxy_nft::UDP_ROUTE_HISTORY_CAP, true),
    ] {
        let cleaner = shim::cleaner(&[]);
        let mut applier = fresh(&cleaner);
        applier.sync_full(&on_a).unwrap();
        cleaner.insert_entry(never_local);
        cleaner.insert_entry(remote_survivor);
        // Each failed dump follows a route read of a distinct table.
        let addrs: Vec<String> = (0..failed_reads)
            .map(|i| format!("198.18.{}.{}", i / 200, i % 200 + 1))
            .collect();
        for (i, addr) in addrs.iter().enumerate() {
            shim::set_local(&cleaner, &[addr.as_str()]);
            shim::fail_next_dump(&cleaner);
            let res = if i == 0 {
                applier.apply_diff(&diff(&on_a, &on_b), &on_b)
            } else {
                applier.apply_diff(&diff(&on_b, &on_b), &on_b)
            };
            assert!(res.is_err(), "read {i} fails its dump");
        }
        shim::set_local(&cleaner, &[]);
        applier.apply_diff(&diff(&on_b, &on_b), &on_b).unwrap();
        let mut want = vec![remote_survivor];
        if !deleted {
            want.insert(0, never_local);
        }
        assert_eq!(
            rc16fc07_order(&[never_local, remote_survivor], &cleaner.entries()),
            want,
            "failed_reads={failed_reads}"
        );
        assert!(!applier.has_pending_udp_evictions());
    }
}

/// RC16FC-07-R8: an `NFT_MSG_GETSETELEM` dump reply keeps each element's
/// data: a verdict with its chain (a Service verdict map) and a map value (a
/// single-DNAT map), so the kept-table reader can follow both.
#[test]
fn r8_setelem_dump_reply_keeps_verdicts_and_values() {
    use rk_proxy_nft::{
        NFT_MSG_NEWSETELEM, SetElemData, nft_msg_type, parse_setelem_entries_dump_datagram,
        wire::NFT_GOTO,
    };

    // Kernel uapi attribute numbers (linux/netfilter/nf_tables.h).
    const LIST_TABLE: u16 = 1;
    const LIST_SET: u16 = 2;
    const LIST_ELEMENTS: u16 = 3;
    const LIST_ELEM: u16 = 1;
    const ELEM_KEY: u16 = 1;
    const ELEM_DATA: u16 = 2;
    const DATA_VALUE: u16 = 1;
    const DATA_VERDICT: u16 = 2;
    const VERDICT_CODE: u16 = 1;
    const VERDICT_CHAIN: u16 = 2;
    const NESTED: u16 = 0x8000;
    fn nla(kind: u16, payload: &[u8]) -> Vec<u8> {
        let len = u16::try_from(4 + payload.len()).unwrap();
        let mut out = [len.to_ne_bytes(), kind.to_ne_bytes()].concat();
        out.extend_from_slice(payload);
        out.resize(out.len().div_ceil(4) * 4, 0);
        out
    }
    fn msg(kind: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
        let len = u32::try_from(16 + payload.len()).unwrap();
        let mut out = len.to_ne_bytes().to_vec();
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(&2u16.to_ne_bytes()); // NLM_F_MULTI
        out.extend_from_slice(&seq.to_ne_bytes());
        out.extend_from_slice(&0u32.to_ne_bytes());
        out.extend_from_slice(payload);
        out
    }
    let key1 = vec![10, 96, 0, 1, 17, 0, 0, 0, 0, 53, 0, 0];
    let key2 = vec![10, 96, 0, 2, 17, 0, 0, 0, 0, 53, 0, 0];
    let value = vec![10, 244, 0, 7, 0x14, 0xe9, 0, 0];
    let verdict = [
        nla(VERDICT_CODE, &NFT_GOTO.to_be_bytes()),
        nla(VERDICT_CHAIN, b"svc_abc\0"),
    ]
    .concat();
    let elem1 = [
        nla(ELEM_KEY | NESTED, &nla(DATA_VALUE, &key1)),
        nla(ELEM_DATA | NESTED, &nla(DATA_VERDICT | NESTED, &verdict)),
    ]
    .concat();
    let elem2 = [
        nla(ELEM_KEY | NESTED, &nla(DATA_VALUE, &key2)),
        nla(ELEM_DATA | NESTED, &nla(DATA_VALUE, &value)),
    ]
    .concat();
    let elems = [
        nla(LIST_ELEM | NESTED, &elem1),
        nla(LIST_ELEM | NESTED, &elem2),
    ]
    .concat();
    let mut payload = vec![1, 0, 0, 0]; // nfgenmsg: NFPROTO_INET, version 0
    payload.extend(nla(LIST_TABLE, b"rk\0"));
    payload.extend(nla(LIST_SET, b"svc_vmap_v4\0"));
    payload.extend(nla(LIST_ELEMENTS | NESTED, &elems));
    let seq = 9;
    let mut dgram = msg(nft_msg_type(NFT_MSG_NEWSETELEM), seq, &payload);
    dgram.extend(msg(
        rk_proxy_nft::wire::NLMSG_DONE,
        seq,
        &0i32.to_ne_bytes(),
    ));

    let mut out = Vec::new();
    let done =
        parse_setelem_entries_dump_datagram(&dgram, seq, None, "rk", "svc_vmap_v4", &mut out)
            .unwrap();
    assert!(done);
    assert_eq!(
        out,
        vec![
            (
                key1,
                SetElemData::Verdict {
                    code: NFT_GOTO,
                    chain: Some("svc_abc".to_owned()),
                },
            ),
            (key2, SetElemData::Value(value)),
        ]
    );
}

/// RC16FC-07-R8: the scope read from a kept table: each UDP VIP with the
/// backends its maps hold (single DNAT and a verdict-map chain), each UDP
/// NodePort at ANY destination limited to its kept backends (R4-3), nothing
/// for TCP; a backend the table never had stays out everywhere.
#[test]
fn r8_kept_table_scope_follows_the_maps_of_every_frontend() {
    use rk_proxy_nft::{NodePortGuard, kept_table_udp_scope};

    let cfg = ProxyConfig::for_node("node-a");
    let svcs = [
        r6_make_svc("one", "10.96.90.1", "UDP", 53, 5353, 0, "None"),
        r6_make_svc("two", "10.96.90.2", "UDP", 53, 5353, 30_553, "None"),
        r6_make_svc("web", "10.96.90.3", "TCP", 80, 8080, 0, "None"),
    ];
    let state = ProxyState::from_snapshots(
        &cfg,
        &svcs,
        &[
            r6_make_eps("one", "UDP", 5353, &["10.244.90.1"]),
            r6_make_eps("two", "UDP", 5353, &["10.244.90.2", "10.244.90.3"]),
            r6_make_eps("web", "TCP", 8080, &["10.244.90.4"]),
        ],
    );
    let b = Arc::new(FakeNftBackend::new());
    let mut applier = ProxyNftApplier::new(Arc::clone(&b)).unwrap();
    applier.sync_full(&state).unwrap();
    let scope = kept_table_udp_scope(&*b, applier.table_name(), &NodePortGuard::of(&cfg)).unwrap();
    let nothing_local = |_: IpAddr| false;
    let tcp = rc16fc07_flow(6, CLIENT, ("10.96.90.3", 80), ("10.244.90.4", 8080));
    for (entry, want) in [
        (flow(("10.96.90.1", 53), ("10.244.90.1", 5353)), true),
        (flow(("10.96.90.1", 53), ("10.244.90.2", 5353)), false),
        (flow(("10.96.90.2", 53), ("10.244.90.3", 5353)), true),
        (flow((REMOTE, 30_553), ("10.244.90.2", 5353)), true),
        (flow((REMOTE, 30_553), ("10.0.0.5", 30_553)), false),
        (flow(("192.0.2.10", 30_554), ("10.244.90.2", 5353)), false),
        (tcp, false),
    ] {
        assert_eq!(scope.contains(&nothing_local, &entry), want, "{entry:?}");
    }
}
