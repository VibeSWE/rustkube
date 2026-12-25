//! R3 regression tests for the Phase-2 workload controllers: one targeted
//! scenario per Astra 6.2 R2 finding (NodeLifecycle, DaemonSet,
//! StatefulSet, Job, Disruption), on the manual runtime clock where time
//! matters. Pure-logic findings (P1-J10, P1-P2, P2-1..3, P1-N3) are also
//! covered by unit tests next to the code.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::time::Duration;

use rk_api_apps::{
    DaemonSet, RollingUpdateDaemonSet, StatefulSet, StatefulSetPersistentVolumeClaimRetentionPolicy,
};
use rk_api_batch::{
    Job, JobCondition, PodFailurePolicy, PodFailurePolicyOnExitCodesRequirement,
    PodFailurePolicyRule, SuccessPolicy, SuccessPolicyRule,
};
use rk_api_coordination::{Lease, LeaseSpec};
use rk_api_core::{Node, PersistentVolumeClaim, Pod};
use rk_api_meta::{IntOrString, MicroTime, OwnerReference, Time};
use rk_api_policy::PodDisruptionBudget;
use rk_controller_manager::ControllerName;
use rk_controller_manager::ResourceInfo;
use rk_controller_manager::workloads::common::{
    NO_EXECUTE, NO_SCHEDULE, TAINT_NOT_READY, TAINT_UNREACHABLE,
};
use rk_controller_manager::workloads::disruption::REASON_UNMANAGED_PODS;
use rk_controller_manager::workloads::job::{
    COMPLETE, CONTROLLER_UID_LABEL, FAILED, FAILURE_TARGET, JOB_COMPLETION_INDEX,
    JOB_INDEX_FAILURE_COUNT, JOB_TRACKING_FINALIZER, REASON_BACKOFF_LIMIT, REASON_DEADLINE,
    REASON_FAILED_INDEXES, SUCCESS_CRITERIA_MET,
};
use rk_controller_manager::workloads::nodelifecycle::{
    EXCLUDE_DISRUPTION_LABEL, NODE_LEASE_NAMESPACE,
};

use super::super::fake::{FAKE_NODE, FakeServer};
use super::super::{
    base_config, consistently, eventually, labels, make_ns, meta, start, stop, template,
};
use super::{
    Peer, SHORT, ZONE, alive, claim_refs, claim_template, cond_of, config_with, controller_ref_to,
    daemonset, image, job, job_cond, job_has, manual_clock, mark_all_ready, mark_ready,
    no_execute_count, node, node_cond, node_has, owned_pod, pdb, pdb_view, pod_on, pods_of,
    post_status, set_pod_not_ready, start_lifecycle, statefulset, sts_status, terminate,
    terminate_at, tolerate, tracked, update_retry, view, wall,
};

const HOLD: &str = "test.rustkube.io/hold";

fn hold(server: &FakeServer, ns: &str, name: &str) {
    update_retry::<Pod, _>(server, ns, name, |p| {
        if !p.metadata.finalizers.iter().any(|f| f == HOLD) {
            p.metadata.finalizers.push(HOLD.to_owned());
        }
    });
}

fn release(server: &FakeServer, ns: &str, name: &str) {
    update_retry::<Pod, _>(server, ns, name, |p| {
        p.metadata.finalizers.retain(|f| f != HOLD);
    });
}

// ---------------------------------------------------------------------------
// NodeLifecycle
// ---------------------------------------------------------------------------

fn node_lease(node: &str, renew: i64) -> Lease {
    Lease {
        metadata: meta(NODE_LEASE_NAMESPACE, node),
        spec: LeaseSpec {
            holder_identity: Some(node.to_owned()),
            renew_time: Some(MicroTime::from_unix(renew, 0)),
            ..LeaseSpec::default()
        },
        ..Lease::default()
    }
}

fn healthy(server: &FakeServer, node: &str) -> bool {
    cond_of(server, node, "Ready").is_some_and(|(s, _)| s == "True")
        && !node_has(server, node, TAINT_UNREACHABLE, NO_SCHEDULE)
        && !node_has(server, node, TAINT_UNREACHABLE, NO_EXECUTE)
}

/// Astra R2 P0: before an expired CACHED heartbeat marks a node `Unknown`,
/// a live `GET` of its Lease is consulted. (1) Renewals the stalled Lease
/// informer never delivered keep the node healthy; (2) a failing read is
/// retried, never judged; (3) a live Lease newer than the cache (same
/// renewal) suspends the decision until the informer catches up — and only
/// then is the silent node marked `Unknown` and tainted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_node_lifecycle_lease_circuit_breaker() {
    let server = FakeServer::new();
    make_ns(&server, NODE_LEASE_NAMESPACE).await;
    let clock = manual_clock();
    for n in ["n1", "n2"] {
        let mut node = node(n, &[(ZONE, "z1")]);
        node.status.conditions = vec![node_cond("Ready", "True", wall(&clock))];
        server.create_now(node);
    }
    server.create_now(node_lease("n1", 1_000));
    let h = start_lifecycle(&server, &clock, |_| {}).await;
    let mut peer = Peer {
        server: &server,
        clock: &clock,
        node: "n2",
        pressure: false,
    };
    peer.heartbeat().await;
    let gets = || server.gets_of("coordination.k8s.io", "leases", "n1");

    // (1) The Lease informer stalls while the kubelet keeps renewing: the
    // first live GET sees a newer RV, trips the controller-wide consistency
    // gate (`node_lifecycle_controller.go:850,972`), and suspends health
    // decisions until the informer catches up.
    server.hold_watch_events("coordination.k8s.io", "leases");
    for i in 1..=10 {
        server.mutate_lease(NODE_LEASE_NAMESPACE, "n1", |l| {
            l.spec.renew_time = Some(MicroTime::from_unix(1_000 + i * 10, 0));
        });
        peer.advance(10).await;
    }
    eventually(
        &server,
        "",
        "live Lease read tripped consistency gate",
        || gets() >= 1,
    )
    .await;
    consistently("renewing node stays healthy", SHORT, || {
        healthy(&server, "n1")
    })
    .await;
    // Release watch events so the Lease informer catches up and clears the gate.
    server.release_watch_events("coordination.k8s.io", "leases");
    peer.advance(5).await;
    consistently("caught-up renewal keeps node healthy", SHORT, || {
        healthy(&server, "n1")
    })
    .await;

    // (2) Renewals stop and live reads fail: retried, never judged.
    let hits = server.fail_gets_of("coordination.k8s.io", "leases", "n1");
    peer.advance(60).await;
    eventually(&server, "", "failed reads retried", || {
        hits.load(Ordering::SeqCst) >= 2
    })
    .await;
    consistently("never marked Unknown on a failed read", SHORT, || {
        healthy(&server, "n1")
    })
    .await;

    // (3) Reads recover, then the Lease changes WITHOUT a renewal while the
    // informer stalls.
    server.clear_get_faults();
    server.hold_watch_events("coordination.k8s.io", "leases");
    server.mutate_lease(NODE_LEASE_NAMESPACE, "n1", |l| {
        l.spec.holder_identity = Some("n1-restarted".to_owned());
    });
    let g0 = gets();
    peer.advance(60).await;
    eventually(&server, "", "live read saw lagging RV", || gets() > g0).await;
    consistently("lagging informer: decision suspended", SHORT, || {
        healthy(&server, "n1")
    })
    .await;
    // The informer catches up: no newer renewal, the node is silent.
    server.release_watch_events("coordination.k8s.io", "leases");
    peer.advance(5).await;
    eventually(&server, "", "Unknown + unreachable once confirmed", || {
        cond_of(&server, "n1", "Ready").is_some_and(|(s, _)| s == "Unknown")
            && node_has(&server, "n1", TAINT_UNREACHABLE, NO_SCHEDULE)
            && node_has(&server, "n1", TAINT_UNREACHABLE, NO_EXECUTE)
    })
    .await;
    stop(h).await;
}

fn swap_evictee(server: &FakeServer, name: &str, not_ready: i64, unreachable: i64) {
    let mut p = pod_on(
        "nl3",
        name,
        "n1",
        vec![
            tolerate(TAINT_NOT_READY, Some(not_ready)),
            tolerate(TAINT_UNREACHABLE, Some(unreachable)),
        ],
    );
    p.metadata.finalizers = vec![HOLD.to_owned()];
    server.create_now(p);
}

async fn seen(server: &FakeServer, ns: &str, name: &str) {
    eventually(server, ns, &format!("{name} observed"), || {
        server.get::<Pod>(ns, name).is_some_and(|p| {
            p.status
                .conditions
                .iter()
                .any(|c| c.type_ == "Ready" && c.status == "False")
        })
    })
    .await;
}

/// Astra R2 P1-N1: a scheduled eviction keeps its deadline across a
/// bounded-to-bounded taint swap in BOTH directions (`not-ready` 30s →
/// `unreachable` 300s still evicts at T0+30; `not-ready` 300s →
/// `unreachable` 30s still waits until T0+300).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_node_lifecycle_taint_swap_keeps_scheduled_deadlines() {
    let server = FakeServer::new();
    make_ns(&server, "nl3").await;
    let clock = manual_clock();
    for n in ["n1", "n2"] {
        let mut node = node(n, &[(ZONE, "z1")]);
        node.status.conditions = vec![node_cond("Ready", "True", wall(&clock))];
        server.create_now(node);
    }
    swap_evictee(&server, "fast", 30, 300);
    swap_evictee(&server, "slow", 300, 30);
    let h = start_lifecycle(&server, &clock, |_| {}).await;
    let mut peer = Peer {
        server: &server,
        clock: &clock,
        node: "n2",
        pressure: false,
    };
    // T0: not-ready.
    post_status(&server, "n1", &[("Ready", "False")], wall(&clock));
    eventually(&server, "nl3", "not-ready NoExecute", || {
        node_has(&server, "n1", TAINT_NOT_READY, NO_EXECUTE)
    })
    .await;
    seen(&server, "nl3", "fast").await;
    seen(&server, "nl3", "slow").await;
    peer.advance(10).await;
    // T0+10: the node goes Unknown → `unreachable` replaces `not-ready`.
    post_status(&server, "n1", &[("Ready", "Unknown")], wall(&clock));
    eventually(&server, "nl3", "swapped to unreachable", || {
        node_has(&server, "n1", TAINT_UNREACHABLE, NO_EXECUTE)
            && !node_has(&server, "n1", TAINT_NOT_READY, NO_EXECUTE)
    })
    .await;
    peer.advance(19).await;
    consistently("both tolerated until T0+30", SHORT, || {
        alive(&server, "nl3", "fast") && alive(&server, "nl3", "slow")
    })
    .await;
    peer.advance(1).await;
    eventually(&server, "nl3", "fast evicted at its original T0+30", || {
        !alive(&server, "nl3", "fast")
    })
    .await;
    consistently("slow keeps its original T0+300", SHORT, || {
        alive(&server, "nl3", "slow")
    })
    .await;
    peer.advance(260).await;
    consistently("slow still tolerated at T0+290", SHORT, || {
        alive(&server, "nl3", "slow")
    })
    .await;
    peer.advance(10).await;
    eventually(&server, "nl3", "slow evicted at T0+300", || {
        !alive(&server, "nl3", "slow")
    })
    .await;
    release(&server, "nl3", "fast");
    release(&server, "nl3", "slow");
    stop(h).await;
}

/// Astra R2 P1-N2: a zone whose nodes are ALL excluded from disruption
/// checks still exists — its token bucket survives syncs, so its
/// not-ready nodes are NoExecute-tainted one per `1 / evictionRate`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_node_lifecycle_excluded_only_zone_keeps_its_rate_limiter() {
    let server = FakeServer::new();
    let clock = manual_clock();
    let mut n0 = node("n0", &[(ZONE, "z1")]);
    n0.status.conditions = vec![node_cond("Ready", "True", wall(&clock))];
    server.create_now(n0);
    for x in ["x1", "x2"] {
        let mut n = node(x, &[(ZONE, "z2"), (EXCLUDE_DISRUPTION_LABEL, "")]);
        n.status.conditions = vec![node_cond("Ready", "False", wall(&clock))];
        server.create_now(n);
    }
    let h = start_lifecycle(&server, &clock, |_| {}).await;
    eventually(&server, "", "first excluded node tainted", || {
        no_execute_count(&server, &["x1", "x2"]) >= 1
    })
    .await;
    consistently("the second waits for the zone's next token", SHORT, || {
        no_execute_count(&server, &["x1", "x2"]) == 1
    })
    .await;
    let mut peer = Peer {
        server: &server,
        clock: &clock,
        node: "n0",
        pressure: false,
    };
    peer.advance(10).await;
    peer.heartbeat().await;
    eventually(&server, "", "second tainted after 1/evictionRate", || {
        no_execute_count(&server, &["x1", "x2"]) == 2
    })
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// DaemonSet
// ---------------------------------------------------------------------------

/// Astra R2 P1-D1: with `maxSurge`, an old pod that is no longer Ready is
/// deleted as soon as its replacement exists — it must not keep pinning a
/// `hostPort` the (never Ready) new pod needs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_daemonset_surge_replaces_unready_old_pod_once_new_exists() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "ds4").await;
    server.delete_now::<Node>("", FAKE_NODE);
    server.create_now(node("h1", &[]));
    let h = start(&server, base_config(&[ControllerName::DaemonSet])).await;
    let mut ds = daemonset("ds4", "agent", "v1");
    ds.spec.update_strategy.rolling_update = Some(Box::new(RollingUpdateDaemonSet {
        max_unavailable: Some(IntOrString::from(0)),
        max_surge: Some(IntOrString::from(1)),
    }));
    server.create_now(ds);
    eventually(&server, "ds4", "one pod", || {
        pods_of(&server, "ds4", "agent").len() == 1
    })
    .await;
    mark_all_ready(&server, &pods_of(&server, "ds4", "agent"));
    let old = pods_of(&server, "ds4", "agent").remove(0);
    set_pod_not_ready(&server, "ds4", &old.metadata.name);
    update_retry::<DaemonSet, _>(&server, "ds4", "agent", |d| {
        d.spec.template = template("agent", "v2");
    });
    eventually(&server, "ds4", "unready old pod replaced", || {
        let pods = pods_of(&server, "ds4", "agent");
        !pods.iter().any(|p| p.metadata.uid == old.metadata.uid)
            && pods
                .iter()
                .any(|p| image(p) == "v2" && p.status.phase.is_empty())
    })
    .await;
    consistently("the surge pod stays", SHORT, || {
        let pods = pods_of(&server, "ds4", "agent");
        pods.len() == 1 && pods.iter().all(|p| image(p) == "v2")
    })
    .await;
    stop(h).await;
}

/// Astra R2 P1-D2: the failed-pod backoff is keyed by DaemonSet UID AND
/// generation: fixing the template replaces a failed pod at once, without
/// waiting out the previous generation's backoff (`OnDelete`, so no
/// rolling update interferes).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_daemonset_template_fix_resets_failed_pod_backoff() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "ds5").await;
    server.delete_now::<Node>("", FAKE_NODE);
    server.create_now(node("f1", &[]));
    let clock = manual_clock();
    let h = start(&server, config_with(&[ControllerName::DaemonSet], &clock)).await;
    let mut ds = daemonset("ds5", "agent", "v1");
    "OnDelete".clone_into(&mut ds.spec.update_strategy.type_);
    ds.spec.update_strategy.rolling_update = None;
    server.create_now(ds);
    eventually(&server, "ds5", "first pod", || {
        pods_of(&server, "ds5", "agent").len() == 1
    })
    .await;
    let p1 = pods_of(&server, "ds5", "agent").remove(0);
    terminate(&server, "ds5", &p1.metadata.name, "Failed", 1);
    eventually(&server, "ds5", "first failure replaced at once", || {
        let pods = pods_of(&server, "ds5", "agent");
        pods.len() == 1 && pods.iter().all(|p| p.metadata.uid != p1.metadata.uid)
    })
    .await;
    let p2 = pods_of(&server, "ds5", "agent").remove(0);
    terminate(&server, "ds5", &p2.metadata.name, "Failed", 1);
    consistently("second failure backs off (clock paused)", SHORT, || {
        server.get::<Pod>("ds5", &p2.metadata.name).is_some()
    })
    .await;
    update_retry::<DaemonSet, _>(&server, "ds5", "agent", |d| {
        d.spec.template = template("agent", "v2");
    });
    eventually(&server, "ds5", "fixed generation replaces at once", || {
        let pods = pods_of(&server, "ds5", "agent");
        server.get::<Pod>("ds5", &p2.metadata.name).is_none()
            && pods.len() == 1
            && pods.iter().all(|p| image(p) == "v2")
    })
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// StatefulSet
// ---------------------------------------------------------------------------

/// Astra R2 P1-S1 (reproduction): a 1-replica `Parallel` set whose only
/// (old-revision) pod never becomes Ready must still roll to the fixed
/// template — an already unavailable old pod is replaced without
/// spending `maxUnavailable`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_statefulset_parallel_unready_old_pod_is_repaired() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "sts5").await;
    let h = start(&server, base_config(&[ControllerName::StatefulSet])).await;
    let mut sts = statefulset("sts5", "web", 1, "broken");
    "Parallel".clone_into(&mut sts.spec.pod_management_policy);
    server.create_now(sts);
    eventually(&server, "sts5", "web-0 created", || {
        server.get::<Pod>("sts5", "web-0").is_some()
    })
    .await;
    update_retry::<StatefulSet, _>(&server, "sts5", "web", |s| {
        s.spec.template = template("web", "fixed");
    });
    eventually(
        &server,
        "sts5",
        "web-0 repaired at the fixed revision",
        || {
            server
                .get::<Pod>("sts5", "web-0")
                .is_some_and(|p| image(&p) == "fixed")
        },
    )
    .await;
    stop(h).await;
}

/// Astra R2 P1-S2: a claim referencing a STALE incarnation of the set
/// (same name, other UID) is never re-owned: the stale ref is preserved
/// for the garbage collector and the new set adds none. A stale SET ref
/// does not block pod creation (only a stale POD ref does).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_statefulset_stale_set_ref_is_preserved() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "sts6").await;
    let stale_ref = OwnerReference {
        api_version: "apps/v1".to_owned(),
        kind: "StatefulSet".to_owned(),
        name: "web".to_owned(),
        uid: "previous-set".to_owned(),
        controller: Some(true),
        block_owner_deletion: Some(true),
    };
    let mut claim = PersistentVolumeClaim {
        metadata: meta("sts6", "data-web-0"),
        ..PersistentVolumeClaim::default()
    };
    claim.metadata.owner_references = vec![stale_ref.clone()];
    server.create_now(claim);
    let h = start(&server, base_config(&[ControllerName::StatefulSet])).await;
    let mut sts = statefulset("sts6", "web", 1, "v1");
    sts.spec.volume_claim_templates = vec![claim_template("data")];
    sts.spec.persistent_volume_claim_retention_policy =
        Some(Box::new(StatefulSetPersistentVolumeClaimRetentionPolicy {
            when_deleted: "Delete".to_owned(),
            when_scaled: "Retain".to_owned(),
        }));
    server.create_now(sts);
    eventually(&server, "sts6", "web-0 created", || {
        server.get::<Pod>("sts6", "web-0").is_some()
    })
    .await;
    consistently("stale ref preserved, never re-owned", SHORT, || {
        claim_refs(&server, "sts6", "data-web-0") == vec![stale_ref.clone()]
    })
    .await;
    stop(h).await;
}

/// Astra R2 P1-S3: with `OnDelete`, `currentRevision` advances to
/// `updateRevision` once every desired replica runs Ready at it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_statefulset_on_delete_promotes_current_revision() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "sts7").await;
    let h = start(&server, base_config(&[ControllerName::StatefulSet])).await;
    let mut sts = statefulset("sts7", "web", 2, "v1");
    "Parallel".clone_into(&mut sts.spec.pod_management_policy);
    "OnDelete".clone_into(&mut sts.spec.update_strategy.type_);
    sts.spec.update_strategy.rolling_update = None;
    server.create_now(sts);
    eventually(&server, "sts7", "2 ready pods", || {
        let pods = pods_of(&server, "sts7", "web");
        mark_all_ready(&server, &pods);
        sts_status(&server, "sts7", "web").is_some_and(|s| s.ready_replicas == 2)
    })
    .await;
    let rev0 = sts_status(&server, "sts7", "web")
        .map(|s| s.current_revision)
        .unwrap_or_default();
    update_retry::<StatefulSet, _>(&server, "sts7", "web", |s| {
        s.spec.template = template("web", "v2");
    });
    eventually(&server, "sts7", "new update revision", || {
        sts_status(&server, "sts7", "web").is_some_and(|s| s.update_revision != rev0)
    })
    .await;
    consistently("OnDelete: nothing replaced on its own", SHORT, || {
        pods_of(&server, "sts7", "web")
            .iter()
            .all(|p| image(p) == "v1")
    })
    .await;
    for p in ["web-0", "web-1"] {
        server.delete_now::<Pod>("sts7", p);
    }
    eventually(&server, "sts7", "current revision promoted", || {
        let pods = pods_of(&server, "sts7", "web");
        mark_all_ready(&server, &pods);
        sts_status(&server, "sts7", "web").is_some_and(|s| {
            s.ready_replicas == 2
                && s.updated_replicas == 2
                && s.current_revision == s.update_revision
                && s.current_replicas == 2
        })
    })
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// Job
// ---------------------------------------------------------------------------

fn indexed(ns: &str, name: &str, completions: i32, parallelism: i32) -> Job {
    let mut j = job(ns, name, Some(completions), parallelism);
    j.spec.completion_mode = Some("Indexed".to_owned());
    j
}

/// Live (not terminating, not terminal) pods of `app` by completion index.
fn by_index(server: &FakeServer, ns: &str, app: &str) -> BTreeMap<u32, Pod> {
    pods_of(server, ns, app)
        .into_iter()
        .filter(|p| p.status.phase != "Succeeded" && p.status.phase != "Failed")
        .filter_map(|p| {
            p.metadata
                .label(JOB_COMPLETION_INDEX)
                .and_then(|v| v.parse().ok())
                .map(|i| (i, p.clone()))
        })
        .collect()
}

fn keys(server: &FakeServer, ns: &str, app: &str) -> Vec<u32> {
    by_index(server, ns, app).keys().copied().collect()
}

/// Every pod of `app`, terminating ones included.
fn all_pods(server: &FakeServer, ns: &str, app: &str) -> Vec<Pod> {
    server
        .list::<Pod>(Some(ns))
        .into_iter()
        .filter(|p| p.metadata.label("app") == Some(app))
        .collect()
}

fn job_of(server: &FakeServer, ns: &str, name: &str) -> Job {
    server.get::<Job>(ns, name).unwrap_or_default()
}

fn failure_count(p: &Pod) -> Option<&str> {
    p.metadata.annotation(JOB_INDEX_FAILURE_COUNT)
}

/// Astra R2 P1-J1 (reproduction): Indexed, `parallelism: 1`,
/// `podReplacementPolicy: Failed`: a terminating index-0 pod still
/// occupies the only slot — index 1 is NOT started next to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_job_indexed_failed_replacement_respects_parallelism() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "jr1").await;
    let clock = manual_clock();
    let h = start(&server, config_with(&[ControllerName::Job], &clock)).await;
    let mut j = indexed("jr1", "one", 3, 1);
    j.spec.pod_replacement_policy = Some("Failed".to_owned());
    server.create_now(j);
    eventually(&server, "jr1", "index 0", || {
        keys(&server, "jr1", "one") == [0]
    })
    .await;
    let p0 = by_index(&server, "jr1", "one")[&0].clone();
    hold(&server, "jr1", &p0.metadata.name);
    server.delete_now::<Pod>("jr1", &p0.metadata.name);
    consistently("terminating pod holds the only slot", SHORT, || {
        all_pods(&server, "jr1", "one").len() == 1
    })
    .await;
    // It finally fails: index 0 is retried (after the 10s backoff) and
    // still one pod at a time.
    terminate(&server, "jr1", &p0.metadata.name, "Failed", 1);
    release(&server, "jr1", &p0.metadata.name);
    eventually(&server, "jr1", "failed pod finalized", || {
        server.get::<Pod>("jr1", &p0.metadata.name).is_none()
    })
    .await;
    clock.advance(Duration::from_secs(10));
    eventually(&server, "jr1", "index 0 retried alone", || {
        keys(&server, "jr1", "one") == [0] && all_pods(&server, "jr1", "one").len() == 1
    })
    .await;
    stop(h).await;
}

/// Astra R2 P1-J2 (reproduction): with `backoffLimitPerIndex`, the failed
/// pod of a retryable index keeps its tracking finalizer — surviving a
/// pod-GC deletion — until its replacement (carrying the failure count)
/// exists; only then is it released and counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_job_per_index_failed_pod_finalizer_waits_for_replacement() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "jr2").await;
    let clock = manual_clock();
    let h = start(&server, config_with(&[ControllerName::Job], &clock)).await;
    let mut j = indexed("jr2", "pi", 2, 2);
    j.spec.backoff_limit_per_index = Some(3);
    server.create_now(j);
    eventually(&server, "jr2", "indexes 0,1", || {
        keys(&server, "jr2", "pi") == [0, 1]
    })
    .await;
    let p0 = by_index(&server, "jr2", "pi")[&0].clone();
    terminate_at(&server, "jr2", &p0.metadata.name, "Failed", 1, wall(&clock));
    eventually(&server, "jr2", "failure observed", || {
        job_of(&server, "jr2", "pi").status.active == 1
    })
    .await;
    consistently("failed pod keeps its finalizer", SHORT, || {
        server
            .get::<Pod>("jr2", &p0.metadata.name)
            .is_some_and(|p| tracked(&p))
    })
    .await;
    // Pod garbage collection deletes it: the finalizer keeps it around.
    server.delete_now::<Pod>("jr2", &p0.metadata.name);
    consistently("deleted failed pod still held", SHORT, || {
        server
            .get::<Pod>("jr2", &p0.metadata.name)
            .is_some_and(|p| tracked(&p) && p.metadata.deletion_timestamp.is_some())
    })
    .await;
    clock.advance(Duration::from_secs(10));
    eventually(&server, "jr2", "replacement carries the count", || {
        by_index(&server, "jr2", "pi")
            .get(&0)
            .is_some_and(|p| failure_count(p) == Some("1"))
    })
    .await;
    eventually(&server, "jr2", "old pod released and counted", || {
        server.get::<Pod>("jr2", &p0.metadata.name).is_none()
            && job_of(&server, "jr2", "pi").status.failed == 1
    })
    .await;
    stop(h).await;
}

/// Astra R2 P1-J3: per-index backoff is computed from each index's own
/// failure (index 0 retried at T0+10 although index 1 failed at T0+8),
/// and an explicit global `backoffLimit` still fails the Job.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_job_per_index_backoff_is_independent_and_global_limit_enforced() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "jr3").await;
    let clock = manual_clock();
    let h = start(&server, config_with(&[ControllerName::Job], &clock)).await;
    let mut j = indexed("jr3", "ib", 2, 2);
    j.spec.backoff_limit_per_index = Some(5);
    server.create_now(j);
    eventually(&server, "jr3", "indexes 0,1", || {
        keys(&server, "jr3", "ib") == [0, 1]
    })
    .await;
    let pods = by_index(&server, "jr3", "ib");
    terminate_at(
        &server,
        "jr3",
        &pods[&0].metadata.name,
        "Failed",
        1,
        wall(&clock),
    );
    eventually(&server, "jr3", "index 0 failure observed", || {
        job_of(&server, "jr3", "ib").status.active == 1
    })
    .await;
    clock.advance(Duration::from_secs(8));
    terminate_at(
        &server,
        "jr3",
        &pods[&1].metadata.name,
        "Failed",
        1,
        wall(&clock),
    );
    eventually(&server, "jr3", "index 1 failure observed", || {
        job_of(&server, "jr3", "ib").status.active == 0
    })
    .await;
    clock.advance(Duration::from_secs(2));
    eventually(&server, "jr3", "index 0 retried at T0+10", || {
        keys(&server, "jr3", "ib") == [0]
    })
    .await;
    consistently("index 1 waits for its own T0+18", SHORT, || {
        keys(&server, "jr3", "ib") == [0]
    })
    .await;
    clock.advance(Duration::from_secs(8));
    eventually(&server, "jr3", "index 1 retried at T0+18", || {
        keys(&server, "jr3", "ib") == [0, 1]
    })
    .await;

    // Explicit global `backoffLimit: 1` next to `backoffLimitPerIndex`.
    let mut g = indexed("jr3", "gl", 2, 2);
    g.spec.backoff_limit_per_index = Some(5);
    g.spec.backoff_limit = Some(1);
    server.create_now(g);
    eventually(&server, "jr3", "gl indexes 0,1", || {
        keys(&server, "jr3", "gl") == [0, 1]
    })
    .await;
    for p in by_index(&server, "jr3", "gl").values() {
        terminate(&server, "jr3", &p.metadata.name, "Failed", 1);
    }
    eventually(&server, "jr3", "gl failures observed", || {
        job_of(&server, "jr3", "gl").status.active == 0
    })
    .await;
    clock.advance(Duration::from_secs(10));
    eventually(&server, "jr3", "global backoff limit exceeded", || {
        job_cond(&job_of(&server, "jr3", "gl"), FAILURE_TARGET)
            .is_some_and(|(s, r)| s == "True" && r == REASON_BACKOFF_LIMIT)
    })
    .await;
    stop(h).await;
}

/// Astra R2 P1-J4: (a) a persisted `SuccessCriteriaMet` is final — a late
/// `FailJob` pod failure never yields `FailureTarget`; (b) a fresh decision
/// checks exhausted failed indexes BEFORE `successPolicy`. P2-2: the
/// matched rule's index is reported.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_job_success_criteria_is_final_and_failed_indexes_win() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "jr4").await;
    // (a) A Job whose success was persisted (rule 1 matched) before this
    // controller ran; its still-tracked index-1 pod then failed with a
    // FailJob exit code.
    let mut j = indexed("jr4", "late", 2, 2);
    j.spec.success_policy = Some(Box::new(SuccessPolicy {
        rules: Some(vec![
            SuccessPolicyRule {
                succeeded_indexes: Some("1".to_owned()),
                succeeded_count: None,
            },
            SuccessPolicyRule {
                succeeded_indexes: Some("0".to_owned()),
                succeeded_count: None,
            },
        ]),
    }));
    j.spec.pod_failure_policy = Some(Box::new(PodFailurePolicy {
        rules: Some(vec![PodFailurePolicyRule {
            action: "FailJob".to_owned(),
            on_exit_codes: Some(Box::new(PodFailurePolicyOnExitCodesRequirement {
                container_name: None,
                operator: "In".to_owned(),
                values: Some(vec![42]),
            })),
            on_pod_conditions: Vec::new(),
            ..PodFailurePolicyRule::default()
        }]),
    }));
    let j = server.create_now(j);
    let mut st = j.clone();
    st.status.start_time = Some(Time::from_unix_seconds(1_000));
    st.status.completed_indexes = "0".to_owned();
    st.status.succeeded = 1;
    st.status.conditions = vec![JobCondition {
        type_: SUCCESS_CRITERIA_MET.to_owned(),
        status: "True".to_owned(),
        reason: "SuccessPolicy".to_owned(),
        message: "Matched rules at index 1".to_owned(),
        ..JobCondition::default()
    }];
    server.update_status_now(st);
    for (ix, phase, code) in [(0u32, "Succeeded", 0), (1, "Failed", 42)] {
        let mut p = owned_pod(
            "jr4",
            &format!("late-{ix}"),
            "late",
            Some(controller_ref_to(
                "Job",
                "batch/v1",
                "late",
                &j.metadata.uid,
            )),
        );
        let lbls = p.metadata.labels.get_or_insert_with(BTreeMap::new);
        lbls.insert(CONTROLLER_UID_LABEL.to_owned(), j.metadata.uid.clone());
        lbls.insert(JOB_COMPLETION_INDEX.to_owned(), ix.to_string());
        p.metadata.annotations = Some(labels(&[(JOB_COMPLETION_INDEX, &ix.to_string())]));
        p.metadata.finalizers = vec![JOB_TRACKING_FINALIZER.to_owned()];
        server.create_now(p);
        terminate(&server, "jr4", &format!("late-{ix}"), phase, code);
    }
    let h = start(&server, base_config(&[ControllerName::Job])).await;
    eventually(&server, "jr4", "late Job completes", || {
        job_has(&server, "jr4", "late", COMPLETE, "True")
    })
    .await;
    let late = job_of(&server, "jr4", "late");
    assert!(
        job_cond(&late, FAILURE_TARGET).is_none() && job_cond(&late, FAILED).is_none(),
        "{:?}",
        late.status.conditions
    );
    assert_eq!(late.status.failed, 1, "the late failure is still counted");

    // (b) Index 0 fails for good, then index 1 succeeds: every index is
    // done and one failed — `FailedIndexes` beats `succeededCount: 1`.
    let mut f = indexed("jr4", "fi", 2, 2);
    f.spec.backoff_limit_per_index = Some(0);
    f.spec.success_policy = Some(Box::new(SuccessPolicy {
        rules: Some(vec![SuccessPolicyRule {
            succeeded_indexes: None,
            succeeded_count: Some(1),
        }]),
    }));
    server.create_now(f);
    eventually(&server, "jr4", "fi indexes 0,1", || {
        keys(&server, "jr4", "fi") == [0, 1]
    })
    .await;
    let pods = by_index(&server, "jr4", "fi");
    terminate(&server, "jr4", &pods[&0].metadata.name, "Failed", 1);
    eventually(&server, "jr4", "index 0 failed", || {
        job_of(&server, "jr4", "fi")
            .status
            .failed_indexes
            .as_deref()
            == Some("0")
    })
    .await;
    terminate(&server, "jr4", &pods[&1].metadata.name, "Succeeded", 0);
    eventually(&server, "jr4", "FailedIndexes wins", || {
        job_cond(&job_of(&server, "jr4", "fi"), FAILURE_TARGET)
            .is_some_and(|(s, r)| s == "True" && r == REASON_FAILED_INDEXES)
    })
    .await;
    assert!(job_cond(&job_of(&server, "jr4", "fi"), SUCCESS_CRITERIA_MET).is_none());

    // P2-2: a fresh successPolicy decision names the matched rule.
    let mut m = indexed("jr4", "rule", 3, 3);
    m.spec.success_policy = Some(Box::new(SuccessPolicy {
        rules: Some(vec![
            SuccessPolicyRule {
                succeeded_indexes: Some("0-1".to_owned()),
                succeeded_count: None,
            },
            SuccessPolicyRule {
                succeeded_indexes: Some("2".to_owned()),
                succeeded_count: None,
            },
        ]),
    }));
    server.create_now(m);
    eventually(&server, "jr4", "rule indexes", || {
        keys(&server, "jr4", "rule") == [0, 1, 2]
    })
    .await;
    let p2 = by_index(&server, "jr4", "rule")[&2].clone();
    terminate(&server, "jr4", &p2.metadata.name, "Succeeded", 0);
    eventually(&server, "jr4", "rule 1 reported", || {
        job_of(&server, "jr4", "rule")
            .status
            .conditions
            .iter()
            .any(|c| c.type_ == SUCCESS_CRITERIA_MET && c.message == "Matched rules at index 1")
    })
    .await;
    stop(h).await;
}

/// Astra R2 P1-J5: the tracking finalizer is removed BEFORE a
/// controller-initiated scale-down deletion. While pod updates fail no pod
/// is deleted; after a leadership change (fresh controller, no memory of
/// the scale-down) the deleted pods are never counted: a `backoffLimit: 0`
/// Job survives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_job_scale_down_survives_leader_change() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "jr5").await;
    let h1 = start(&server, base_config(&[ControllerName::Job])).await;
    let mut j = indexed("jr5", "sd", 3, 3);
    j.spec.backoff_limit = Some(0);
    server.create_now(j);
    eventually(&server, "jr5", "indexes 0..3", || {
        keys(&server, "jr5", "sd") == [0, 1, 2]
    })
    .await;
    let names: Vec<String> = by_index(&server, "jr5", "sd")
        .values()
        .map(|p| p.metadata.name.clone())
        .collect();
    for n in &names {
        hold(&server, "jr5", n);
    }
    let never_tracked_while_terminating = || {
        all_pods(&server, "jr5", "sd")
            .iter()
            .all(|p| p.metadata.deletion_timestamp.is_none() || !tracked(p))
    };
    server.fail_update("", "pods", true);
    update_retry::<Job, _>(&server, "jr5", "sd", |j| j.spec.parallelism = Some(1));
    consistently(
        "no deletion while the finalizer can not be removed",
        SHORT,
        never_tracked_while_terminating,
    )
    .await;
    stop(h1).await;
    server.fail_update("", "pods", false);
    let h2 = start(&server, base_config(&[ControllerName::Job])).await;
    eventually(&server, "jr5", "scaled down to one", || {
        all_pods(&server, "jr5", "sd")
            .iter()
            .filter(|p| p.metadata.deletion_timestamp.is_some())
            .count()
            == 2
    })
    .await;
    consistently("never a failure", SHORT, || {
        let job = job_of(&server, "jr5", "sd");
        never_tracked_while_terminating()
            && job.status.failed == 0
            && job_cond(&job, FAILURE_TARGET).is_none()
            && job_cond(&job, FAILED).is_none()
    })
    .await;
    for n in &names {
        release(&server, "jr5", n);
    }
    stop(h2).await;
}

/// Astra R2 P1-J9: an Indexed scale-down ranks pods like upstream
/// `ActivePods` — the Pending index 1 goes before the Running + Ready
/// highest index 2.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_job_indexed_scale_down_removes_least_ready_first() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "jr6").await;
    let h = start(&server, base_config(&[ControllerName::Job])).await;
    server.create_now(indexed("jr6", "rank", 3, 3));
    eventually(&server, "jr6", "indexes 0..3", || {
        keys(&server, "jr6", "rank") == [0, 1, 2]
    })
    .await;
    let pods = by_index(&server, "jr6", "rank");
    mark_ready(&server, "jr6", &pods[&0].metadata.name);
    mark_ready(&server, "jr6", &pods[&2].metadata.name);
    eventually(&server, "jr6", "ready observed", || {
        job_of(&server, "jr6", "rank").status.ready == Some(2)
    })
    .await;
    update_retry::<Job, _>(&server, "jr6", "rank", |j| j.spec.parallelism = Some(2));
    eventually(&server, "jr6", "Pending index 1 removed", || {
        keys(&server, "jr6", "rank") == [0, 2]
    })
    .await;
    consistently("ready indexes kept", SHORT, || {
        keys(&server, "jr6", "rank") == [0, 2]
    })
    .await;
    stop(h).await;
}

/// Astra R2 P1-J6: once `FailureTarget` (deadline) is set, the expired
/// `activeDeadlineSeconds` no longer re-queues the Job — no hot loop while
/// a pod terminates.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_job_expired_deadline_does_not_hot_loop() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "jr7").await;
    let clock = manual_clock();
    let h = start(&server, config_with(&[ControllerName::Job], &clock)).await;
    let mut j = job("jr7", "dl", Some(1), 1);
    j.spec.active_deadline_seconds = Some(5);
    server.create_now(j);
    eventually(&server, "jr7", "pod", || {
        pods_of(&server, "jr7", "dl").len() == 1
    })
    .await;
    let p = pods_of(&server, "jr7", "dl").remove(0);
    hold(&server, "jr7", &p.metadata.name);
    clock.advance(Duration::from_secs(5));
    eventually(&server, "jr7", "FailureTarget + pod terminating", || {
        job_cond(&job_of(&server, "jr7", "dl"), FAILURE_TARGET)
            .is_some_and(|(s, r)| s == "True" && r == REASON_DEADLINE)
            && server
                .get::<Pod>("jr7", &p.metadata.name)
                .is_some_and(|p| p.metadata.deletion_timestamp.is_some())
    })
    .await;
    let reconciles = || {
        h.stats(ControllerName::Job)
            .map(|s| s.reconciles)
            .unwrap_or_default()
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    let before = reconciles();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let spent = reconciles() - before;
    assert!(spent < 20, "{spent} reconciles in 500ms: hot loop");
    release(&server, "jr7", &p.metadata.name);
    eventually(&server, "jr7", "Failed once the pod is gone", || {
        job_has(&server, "jr7", "dl", FAILED, "True")
    })
    .await;
    stop(h).await;
}

/// Astra R2 P1-J7: tracking finalizers are released by POD identity:
/// (a) a pod whose controller reference was stripped by orphan
/// propagation, (b) a pod of a deleted Job UID even when the same-name
/// replacement Job is managed by another controller. A pod of a LIVE
/// externally managed Job keeps its finalizer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_job_orphan_tracking_finalizers_are_released() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "jr8").await;
    let h = start(&server, base_config(&[ControllerName::Job])).await;
    // (a) Orphan propagation: the Job is deleted with the `orphan`
    // finalizer, the GC strips the pods' owner references, then the Job
    // goes away.
    let mut o = job("jr8", "orph", Some(1), 1);
    o.metadata.finalizers = vec!["orphan".to_owned()];
    server.create_now(o);
    eventually(&server, "jr8", "tracked pod", || {
        pods_of(&server, "jr8", "orph").iter().any(tracked)
    })
    .await;
    let pod = pods_of(&server, "jr8", "orph").remove(0);
    server.delete_now::<Job>("jr8", "orph");
    update_retry::<Pod, _>(&server, "jr8", &pod.metadata.name, |p| {
        p.metadata.owner_references.clear();
    });
    update_retry::<Job, _>(&server, "jr8", "orph", |j| j.metadata.finalizers.clear());
    eventually(&server, "jr8", "stripped pod released", || {
        server
            .get::<Pod>("jr8", &pod.metadata.name)
            .is_some_and(|p| !tracked(&p))
    })
    .await;

    // (b) Deleted Job UID, same-name replacement managed elsewhere.
    let mut ext = job("jr8", "reborn", Some(1), 1);
    ext.spec.managed_by = Some("example.com/other".to_owned());
    let ext = server.create_now(ext);
    let mut ghost = owned_pod(
        "jr8",
        "ghost",
        "ghost",
        Some(controller_ref_to(
            "Job",
            "batch/v1",
            "reborn",
            "dead-job-uid",
        )),
    );
    ghost.metadata.finalizers = vec![JOB_TRACKING_FINALIZER.to_owned()];
    server.create_now(ghost);
    let mut kept = owned_pod(
        "jr8",
        "kept",
        "kept",
        Some(controller_ref_to(
            "Job",
            "batch/v1",
            "reborn",
            &ext.metadata.uid,
        )),
    );
    kept.metadata.finalizers = vec![JOB_TRACKING_FINALIZER.to_owned()];
    server.create_now(kept);
    eventually(&server, "jr8", "deleted-UID pod released", || {
        server
            .get::<Pod>("jr8", "ghost")
            .is_some_and(|p| !tracked(&p))
    })
    .await;
    consistently("live external Job's pod untouched", SHORT, || {
        server
            .get::<Pod>("jr8", "kept")
            .is_some_and(|p| tracked(&p))
    })
    .await;
    stop(h).await;
}

/// Astra R2 P1-J8: `ttlSecondsAfterFinished` applies to a Job managed by
/// another controller once that controller finished it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_job_ttl_applies_to_externally_managed_jobs() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "jr9").await;
    let clock = manual_clock();
    let h = start(&server, config_with(&[ControllerName::Job], &clock)).await;
    let mut j = job("jr9", "ext", Some(1), 1);
    j.spec.managed_by = Some("example.com/other".to_owned());
    j.spec.ttl_seconds_after_finished = Some(30);
    let mut j = server.create_now(j);
    j.status.conditions = vec![JobCondition {
        type_: COMPLETE.to_owned(),
        status: "True".to_owned(),
        reason: "CompletionsReached".to_owned(),
        last_transition_time: wall(&clock),
        ..JobCondition::default()
    }];
    j.status.completion_time = Some(wall(&clock));
    server.update_status_now(j);
    let gone = || {
        server
            .get::<Job>("jr9", "ext")
            .is_none_or(|j| j.metadata.deletion_timestamp.is_some())
    };
    consistently("kept until the TTL expires", SHORT, || !gone()).await;
    clock.advance(Duration::from_secs(30));
    eventually(&server, "jr9", "expired external Job deleted", gone).await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// Disruption
// ---------------------------------------------------------------------------

/// Astra R2 P1-P1: a budget backed by a generic `/scale` owner is
/// re-checked on the runtime clock, so a `/scale` change with NO pod change
/// refreshes `expectedPods` / `disruptionsAllowed`. P1-P2: a flood of
/// unmanaged pods keeps the condition message bounded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_pdb_generic_scale_rechecked_and_unmanaged_message_bounded() {
    let server = FakeServer::new();
    make_ns(&server, "pdb3").await;
    let clock = manual_clock();
    let cfg = config_with(&[ControllerName::Disruption], &clock);
    cfg.registry.register(ResourceInfo::new(
        "example.com",
        "v1",
        "widgets",
        "Widget",
        true,
    ));
    let h = start(&server, cfg).await;
    server.set_scale("example.com", "widgets", "pdb3", "w", "widget-uid", 4);
    for i in 0..3 {
        let owner = controller_ref_to("Widget", "example.com/v1", "w", "widget-uid");
        server.create_now(owned_pod("pdb3", &format!("w-{i}"), "widget", Some(owner)));
    }
    server.create_now(pdb(
        "pdb3",
        "cr",
        "widget",
        None,
        Some(IntOrString::from("50%")),
    ));
    eventually(&server, "pdb3", "scale 4", || {
        pdb_view(&server, "pdb3", "cr") == view(4, 2, 3, 1, true, "SufficientPods")
    })
    .await;
    server.set_scale("example.com", "widgets", "pdb3", "w", "widget-uid", 2);
    consistently("no informer announces a /scale change", SHORT, || {
        pdb_view(&server, "pdb3", "cr") == view(4, 2, 3, 1, true, "SufficientPods")
    })
    .await;
    clock.advance(Duration::from_secs(30));
    eventually(&server, "pdb3", "periodic recheck sees scale 2", || {
        pdb_view(&server, "pdb3", "cr") == view(2, 1, 3, 2, true, "SufficientPods")
    })
    .await;

    for i in 0..60 {
        server.create_now(owned_pod(
            "pdb3",
            &format!("unmanaged-{i:0>50}"),
            "flood",
            None,
        ));
    }
    server.create_now(pdb(
        "pdb3",
        "flood",
        "flood",
        None,
        Some(IntOrString::from(1)),
    ));
    // Upstream `disruption.go:751`: unmanaged pods emit an `UnmanagedPods`
    // Warning Event and keep the `DisruptionAllowed` condition message empty.
    eventually(
        &server,
        "pdb3",
        "UnmanagedPods warning event for flood",
        || {
            server
                .list::<rk_api_core::Event>(Some("pdb3"))
                .iter()
                .any(|e| {
                    e.involved_object.name == "flood"
                        && e.type_ == "Warning"
                        && e.reason == REASON_UNMANAGED_PODS
                })
        },
    )
    .await;
    let msg = server
        .get::<PodDisruptionBudget>("pdb3", "flood")
        .and_then(|b| {
            b.status
                .conditions
                .into_iter()
                .find(|c| c.type_ == "DisruptionAllowed")
        })
        .map(|c| c.message)
        .unwrap_or_default();
    assert!(
        msg.is_empty(),
        "expected empty condition message, got {msg:?}"
    );
    stop(h).await;
}
