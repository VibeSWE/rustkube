//! R2 regression tests for the Phase-2 workload controllers: one targeted
//! scenario per review finding (DaemonSet, StatefulSet, Job, Disruption,
//! NodeLifecycle), all on the manual runtime clock where time matters.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use rk_api_apps::{
    DaemonSet, RollingUpdateDaemonSet, RollingUpdateStatefulSetStrategy, StatefulSet,
    StatefulSetPersistentVolumeClaimRetentionPolicy,
};
use rk_api_batch::{Job, SuccessPolicy, SuccessPolicyRule};
use rk_api_coordination::{Lease, LeaseSpec};
use rk_api_core::{Node, PersistentVolumeClaim, Pod, ReplicationController, Taint};
use rk_api_meta::{IntOrString, MicroTime, OwnerReference};
use rk_api_policy::PodDisruptionBudget;
use rk_controller_manager::ControllerName;
use rk_controller_manager::ResourceInfo;
use rk_controller_manager::workloads::common::{
    NO_EXECUTE, NO_SCHEDULE, TAINT_NOT_READY, TAINT_UNREACHABLE,
};
use rk_controller_manager::workloads::daemonset::target_node;
use rk_controller_manager::workloads::disruption::REASON_UNMANAGED_PODS;
use rk_controller_manager::workloads::job::{
    COMPLETE, FAILED, JOB_COMPLETION_INDEX, JOB_INDEX_FAILURE_COUNT, JOB_TRACKING_FINALIZER,
    SUCCESS_CRITERIA_MET, SUSPENDED,
};
use rk_controller_manager::workloads::nodelifecycle::{
    DISRUPTION_TARGET, EXCLUDE_DISRUPTION_LABEL, NODE_LEASE_NAMESPACE,
    REASON_DELETION_BY_TAINT_MANAGER,
};

use super::super::fake::{FAKE_NODE, FakeServer};
use super::super::{
    base_config, consistently, eventually, labels, make_ns, meta, owned_by, selector, start, stop,
    template,
};
use super::{
    Peer, SHORT, ZONE, active_pods, alive, claim_refs, claim_template, cond_of, config_with,
    controller_ref_to, count_image, daemonset, image, job, job_cond, job_has, manual_clock,
    mark_all_ready, mark_ready_at, node, node_cond, node_has, owned_pod, pdb, pdb_view, pod_on,
    pods_of, post_status, set_pod_not_ready, start_lifecycle, statefulset, sts_status, terminate,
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
// DaemonSet
// ---------------------------------------------------------------------------

fn targets(pods: &[Pod]) -> BTreeMap<String, Pod> {
    pods.iter()
        .filter_map(|p| target_node(p).map(|n| (n.to_owned(), p.clone())))
        .collect()
}

/// `status.numberAvailable` as last written by the DaemonSet controller.
fn ds_available(server: &FakeServer, ns: &str, name: &str) -> Option<i32> {
    server
        .get::<DaemonSet>(ns, name)
        .map(|d| d.status.number_available)
}

/// P1-DS-1: pods are created WITHOUT `nodeName` (the scheduler binds them
/// through the `metadata.name` affinity) and are still tracked per node.
/// P1-DS-2: an unavailable OLD pod consumes `maxUnavailable` — it is
/// replaced first and no available pod is taken down alongside it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_daemonset_unbound_pods_and_unavailable_old_pods_consume_budget() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "ds1").await;
    for n in ["w1", "w2", "w3"] {
        server.create_now(node(n, &[("role", "worker")]));
    }
    let h = start(&server, base_config(&[ControllerName::DaemonSet])).await;
    let mut ds = daemonset("ds1", "agent", "v1");
    ds.spec.template.spec.node_selector = Some(labels(&[("role", "worker")]));
    server.create_now(ds);
    eventually(&server, "ds1", "one pod per node", || {
        targets(&pods_of(&server, "ds1", "agent")).len() == 3
    })
    .await;
    consistently("unbound pods are not duplicated", SHORT, || {
        let pods = pods_of(&server, "ds1", "agent");
        pods.len() == 3 && pods.iter().all(|p| p.spec.node_name.is_empty())
    })
    .await;
    mark_all_ready(&server, &pods_of(&server, "ds1", "agent"));
    // F-205: the controller must SEE these pod statuses before the template
    // changes. Pods and DaemonSets are separate watches; if the update lands
    // first, a stale "w3 still available" cache legitimately spends the
    // budget on w1 (upstream does the same). Its status is computed from its
    // pod cache: 3 available, then 2, proves the cache has w3 NotReady.
    eventually(&server, "ds1", "controller saw all pods available", || {
        ds_available(&server, "ds1", "agent") == Some(3)
    })
    .await;
    let w3 = targets(&pods_of(&server, "ds1", "agent"))["w3"].clone();
    set_pod_not_ready(&server, "ds1", &w3.metadata.name);
    eventually(&server, "ds1", "controller saw w3 unavailable", || {
        ds_available(&server, "ds1", "agent") == Some(2)
    })
    .await;
    update_retry::<DaemonSet, _>(&server, "ds1", "agent", |d| {
        let mut t = template("agent", "v2");
        t.spec.node_selector = Some(labels(&[("role", "worker")]));
        d.spec.template = t;
    });
    eventually(
        &server,
        "ds1",
        "the unavailable old pod is replaced",
        || {
            targets(&pods_of(&server, "ds1", "agent"))
                .get("w3")
                .is_some_and(|p| image(p) == "v2")
        },
    )
    .await;
    consistently("no available pod taken down with it", SHORT, || {
        count_image(&pods_of(&server, "ds1", "agent"), "v1") == 2
    })
    .await;
    for _ in 0..2 {
        mark_all_ready(&server, &pods_of(&server, "ds1", "agent"));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    eventually(&server, "ds1", "rolled to v2", || {
        let pods = pods_of(&server, "ds1", "agent");
        mark_all_ready(&server, &pods);
        count_image(&pods, "v2") == 3 && pods.len() == 3
    })
    .await;
    stop(h).await;
}

/// P1-DS-3: the surge path re-checks `shouldRun`: an unavailable old pod
/// on a node the DaemonSet may no longer schedule to is removed, never
/// "surged" with a pod that cannot run there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_daemonset_surge_rechecks_should_run() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "ds2").await;
    server.delete_now::<Node>("", FAKE_NODE);
    for n in ["s1", "s2"] {
        server.create_now(node(n, &[]));
    }
    let h = start(&server, base_config(&[ControllerName::DaemonSet])).await;
    let mut ds = daemonset("ds2", "agent", "v1");
    ds.spec.update_strategy.rolling_update = Some(Box::new(RollingUpdateDaemonSet {
        max_unavailable: Some(IntOrString::from(0)),
        max_surge: Some(IntOrString::from(1)),
    }));
    server.create_now(ds);
    eventually(&server, "ds2", "2 pods", || {
        targets(&pods_of(&server, "ds2", "agent")).len() == 2
    })
    .await;
    mark_all_ready(&server, &pods_of(&server, "ds2", "agent"));
    let old_s2 = targets(&pods_of(&server, "ds2", "agent"))["s2"].clone();
    set_pod_not_ready(&server, "ds2", &old_s2.metadata.name);
    update_retry::<Node, _>(&server, "", "s2", |n| {
        n.spec.taints = vec![Taint {
            key: "example.com/drain".to_owned(),
            effect: NO_SCHEDULE.to_owned(),
            ..Taint::default()
        }];
    });
    update_retry::<DaemonSet, _>(&server, "ds2", "agent", |d| {
        let mut t = template("agent", "v2");
        t.spec.node_selector = None;
        d.spec.template = t;
    });
    eventually(&server, "ds2", "old s2 pod removed, s1 surged", || {
        let pods = pods_of(&server, "ds2", "agent");
        !pods.iter().any(|p| p.metadata.uid == old_s2.metadata.uid)
            && pods
                .iter()
                .any(|p| target_node(p) == Some("s1") && image(p) == "v2")
    })
    .await;
    consistently("no pod targets the unschedulable node", SHORT, || {
        !pods_of(&server, "ds2", "agent")
            .iter()
            .any(|p| target_node(p) == Some("s2"))
    })
    .await;
    stop(h).await;
}

/// P1-DS-4: `minReadySeconds` wakes the controller for every Ready but
/// not-yet-available pod, surge pods included, so the old pod goes as
/// soon as its replacement becomes available on the runtime clock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_daemonset_min_ready_wakes_for_surge_pods() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "ds3").await;
    server.delete_now::<Node>("", FAKE_NODE);
    server.create_now(node("m1", &[]));
    let clock = manual_clock();
    let h = start(&server, config_with(&[ControllerName::DaemonSet], &clock)).await;
    let mut ds = daemonset("ds3", "agent", "v1");
    ds.spec.min_ready_seconds = 30;
    ds.spec.update_strategy.rolling_update = Some(Box::new(RollingUpdateDaemonSet {
        max_unavailable: Some(IntOrString::from(0)),
        max_surge: Some(IntOrString::from(1)),
    }));
    server.create_now(ds);
    eventually(&server, "ds3", "1 pod", || {
        pods_of(&server, "ds3", "agent").len() == 1
    })
    .await;
    mark_all_ready(&server, &pods_of(&server, "ds3", "agent"));
    update_retry::<DaemonSet, _>(&server, "ds3", "agent", |d| {
        d.spec.template = template("agent", "v2");
    });
    eventually(&server, "ds3", "surge pod", || {
        count_image(&pods_of(&server, "ds3", "agent"), "v2") == 1
    })
    .await;
    let surge = pods_of(&server, "ds3", "agent")
        .into_iter()
        .find(|p| image(p) == "v2")
        .unwrap();
    mark_ready_at(&server, "ds3", &surge.metadata.name, wall(&clock));
    clock.advance(Duration::from_secs(29));
    consistently(
        "old pod kept until the surge pod is available",
        SHORT,
        || count_image(&pods_of(&server, "ds3", "agent"), "v1") == 1,
    )
    .await;
    clock.advance(Duration::from_secs(1));
    eventually(&server, "ds3", "old pod removed by the wake-up", || {
        let pods = pods_of(&server, "ds3", "agent");
        count_image(&pods, "v1") == 0 && count_image(&pods, "v2") == 1
    })
    .await;
    stop(h).await;
}

/// P1-DS-5: failed daemon pods are replaced under a per-(DaemonSet, node)
/// exponential backoff (1s, 2s, …) on the runtime clock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_daemonset_failed_pod_backoff() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "ds4").await;
    server.delete_now::<Node>("", FAKE_NODE);
    server.create_now(node("f1", &[]));
    let clock = manual_clock();
    let h = start(&server, config_with(&[ControllerName::DaemonSet], &clock)).await;
    server.create_now(daemonset("ds4", "agent", "v1"));
    let one = |server: &FakeServer| -> Option<Pod> {
        let pods = pods_of(server, "ds4", "agent");
        (pods.len() == 1).then(|| pods[0].clone())
    };
    eventually(&server, "ds4", "pod", || one(&server).is_some()).await;
    let p1 = one(&server).unwrap();
    terminate(&server, "ds4", &p1.metadata.name, "Failed", 1);
    eventually(&server, "ds4", "first failure replaced at once", || {
        one(&server).is_some_and(|p| p.metadata.uid != p1.metadata.uid && p.status.phase.is_empty())
    })
    .await;
    for wait in [1_u64, 2] {
        let p = one(&server).unwrap();
        terminate(&server, "ds4", &p.metadata.name, "Failed", 1);
        if wait > 1 {
            clock.advance(Duration::from_secs(wait - 1));
        }
        consistently("failed pod kept during the backoff", SHORT, || {
            one(&server).is_some_and(|q| q.metadata.uid == p.metadata.uid)
        })
        .await;
        clock.advance(Duration::from_secs(1));
        eventually(&server, "ds4", "replaced after the backoff", || {
            one(&server).is_some_and(|q| q.metadata.uid != p.metadata.uid)
        })
        .await;
    }
    stop(h).await;
}

// ---------------------------------------------------------------------------
// StatefulSet
// ---------------------------------------------------------------------------

fn retained_sts(ns: &str, name: &str, replicas: i32) -> StatefulSet {
    let mut sts = statefulset(ns, name, replicas, "v1");
    sts.spec.volume_claim_templates = vec![claim_template("data")];
    sts.spec.persistent_volume_claim_retention_policy =
        Some(Box::new(StatefulSetPersistentVolumeClaimRetentionPolicy {
            when_deleted: "Delete".to_owned(),
            when_scaled: "Delete".to_owned(),
        }));
    sts
}

/// P1-STS-1: a claim still owned by a PREVIOUS pod incarnation (stale,
/// `whenScaled: Delete`) blocks the pod's creation until it is gone; the
/// set's claim references are controller references without duplicates.
/// P1-STS-2: a Pending pod whose claim disappeared gets it recreated.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_statefulset_stale_claims_block_and_missing_claims_are_recreated() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "sts1").await;
    let mut stale = PersistentVolumeClaim {
        metadata: meta("sts1", "data-web-0"),
        ..PersistentVolumeClaim::default()
    };
    stale.metadata.owner_references = vec![OwnerReference {
        api_version: "v1".to_owned(),
        kind: "Pod".to_owned(),
        name: "web-0".to_owned(),
        uid: "previous-incarnation".to_owned(),
        controller: None,
        block_owner_deletion: None,
    }];
    server.create_now(stale);
    let h = start(&server, base_config(&[ControllerName::StatefulSet])).await;
    let sts = server.create_now(retained_sts("sts1", "web", 1));
    consistently("stale claim blocks web-0", SHORT, || {
        server.get::<Pod>("sts1", "web-0").is_none()
    })
    .await;
    server.delete_now::<PersistentVolumeClaim>("sts1", "data-web-0");
    eventually(&server, "sts1", "web-0 created with a fresh claim", || {
        server.get::<Pod>("sts1", "web-0").is_some()
            && claim_refs(&server, "sts1", "data-web-0")
                .iter()
                .any(|r| r.uid == sts.metadata.uid)
    })
    .await;
    let refs = claim_refs(&server, "sts1", "data-web-0");
    let uids: BTreeSet<&str> = refs.iter().map(|r| r.uid.as_str()).collect();
    assert_eq!(uids.len(), refs.len(), "duplicate refs: {refs:?}");
    assert!(
        refs.iter()
            .all(|r| r.uid != "previous-incarnation" && r.controller == Some(true)),
        "{refs:?}"
    );

    // Pending pod, claim deleted underneath it: recreated.
    assert!(
        server
            .get::<Pod>("sts1", "web-0")
            .is_some_and(|p| p.status.phase.is_empty())
    );
    server.delete_now::<PersistentVolumeClaim>("sts1", "data-web-0");
    eventually(&server, "sts1", "missing claim recreated", || {
        server
            .get::<PersistentVolumeClaim>("sts1", "data-web-0")
            .is_some()
    })
    .await;
    stop(h).await;
}

/// P1-STS-3: `maxUnavailable` (`MaxUnavailableStatefulSet`) replaces up to
/// that many pods at once and counts every unavailable replica.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_statefulset_max_unavailable_rolls_in_batches() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "sts2").await;
    let h = start(&server, base_config(&[ControllerName::StatefulSet])).await;
    let mut sts = statefulset("sts2", "db", 4, "v1");
    "Parallel".clone_into(&mut sts.spec.pod_management_policy);
    server.create_now(sts);
    eventually(&server, "sts2", "4 pods", || {
        pods_of(&server, "sts2", "db").len() == 4
    })
    .await;
    mark_all_ready(&server, &pods_of(&server, "sts2", "db"));
    eventually(&server, "sts2", "4 ready", || {
        sts_status(&server, "sts2", "db").is_some_and(|s| s.ready_replicas == 4)
    })
    .await;
    update_retry::<StatefulSet, _>(&server, "sts2", "db", |s| {
        s.spec.template = template("db", "v2");
        s.spec.update_strategy.rolling_update = Some(Box::new(RollingUpdateStatefulSetStrategy {
            partition: None,
            max_unavailable: Some(IntOrString::from(2)),
        }));
    });
    eventually(&server, "sts2", "two replaced at once", || {
        count_image(&pods_of(&server, "sts2", "db"), "v2") == 2
    })
    .await;
    consistently("never more than two unavailable", SHORT, || {
        count_image(&pods_of(&server, "sts2", "db"), "v1") == 2
    })
    .await;
    eventually(&server, "sts2", "rolled out", || {
        let pods = pods_of(&server, "sts2", "db");
        mark_all_ready(&server, &pods);
        count_image(&pods, "v2") == 4
            && sts_status(&server, "sts2", "db")
                .is_some_and(|s| s.current_revision == s.update_revision && s.ready_replicas == 4)
    })
    .await;
    stop(h).await;
}

/// P1-STS-4: a rollout completes (`currentRevision = updateRevision`) only
/// once `spec.replicas` pods are updated and ready — not while a replica
/// is still missing (here: blocked by a stale claim).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_statefulset_completion_counts_spec_replicas() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "sts3").await;
    let h = start(&server, base_config(&[ControllerName::StatefulSet])).await;
    let mut sts = retained_sts("sts3", "kv", 1);
    "Parallel".clone_into(&mut sts.spec.pod_management_policy);
    sts.spec.update_strategy.rolling_update = Some(Box::new(RollingUpdateStatefulSetStrategy {
        partition: None,
        max_unavailable: Some(IntOrString::from(2)),
    }));
    server.create_now(sts);
    eventually(&server, "sts3", "kv-0 ready", || {
        mark_all_ready(&server, &pods_of(&server, "sts3", "kv"));
        sts_status(&server, "sts3", "kv").is_some_and(|s| s.ready_replicas == 1)
    })
    .await;
    let mut stale = PersistentVolumeClaim {
        metadata: meta("sts3", "data-kv-1"),
        ..PersistentVolumeClaim::default()
    };
    stale.metadata.owner_references = vec![OwnerReference {
        api_version: "v1".to_owned(),
        kind: "Pod".to_owned(),
        name: "kv-1".to_owned(),
        uid: "previous-incarnation".to_owned(),
        controller: None,
        block_owner_deletion: None,
    }];
    server.create_now(stale);
    update_retry::<StatefulSet, _>(&server, "sts3", "kv", |s| {
        s.spec.template = template("kv", "v2");
        s.spec.replicas = Some(2);
    });
    eventually(&server, "sts3", "kv-0 updated and ready", || {
        let pods = pods_of(&server, "sts3", "kv");
        mark_all_ready(&server, &pods);
        count_image(&pods, "v2") == 1
            && sts_status(&server, "sts3", "kv").is_some_and(|s| {
                s.updated_replicas == 1 && s.ready_replicas == 1 && s.replicas == 1
            })
    })
    .await;
    consistently("rollout incomplete while kv-1 is missing", SHORT, || {
        server.get::<Pod>("sts3", "kv-1").is_none()
            && sts_status(&server, "sts3", "kv")
                .is_some_and(|s| s.current_revision != s.update_revision)
    })
    .await;
    server.delete_now::<PersistentVolumeClaim>("sts3", "data-kv-1");
    eventually(&server, "sts3", "complete once both are ready", || {
        let pods = pods_of(&server, "sts3", "kv");
        mark_all_ready(&server, &pods);
        sts_status(&server, "sts3", "kv")
            .is_some_and(|s| s.current_revision == s.update_revision && s.ready_replicas == 2)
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

fn by_index(server: &FakeServer, ns: &str, app: &str) -> BTreeMap<u32, Pod> {
    active_pods(server, ns, app)
        .into_iter()
        .filter(|p| p.metadata.deletion_timestamp.is_none())
        .filter_map(|p| {
            p.metadata
                .label(JOB_COMPLETION_INDEX)
                .and_then(|v| v.parse().ok())
                .map(|i| (i, p.clone()))
        })
        .collect()
}

fn job_status<T>(
    server: &FakeServer,
    ns: &str,
    name: &str,
    f: impl FnOnce(&Job) -> T,
) -> Option<T> {
    server.get::<Job>(ns, name).map(|j| f(&j))
}

/// P1-JOB-1: a completed index is persisted in `completedIndexes` BEFORE
/// the pod's tracking finalizer goes (a failing status write keeps the
/// finalizer). P1-JOB-8: `spec.managedBy` Jobs are left alone. P1-JOB-9:
/// a huge `completions` never allocates per index.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_job_persists_indexes_before_finalizers_and_skips_managed_by() {
    let server = FakeServer::new();
    make_ns(&server, "j1").await;
    let h = start(&server, base_config(&[ControllerName::Job])).await;
    let mut ext = job("j1", "ext", Some(1), 1);
    ext.spec.managed_by = Some("example.com/other-controller".to_owned());
    server.create_now(ext);
    server.create_now(indexed("j1", "huge", 1_000_000, 2));
    eventually(&server, "j1", "indexes 0,1", || {
        by_index(&server, "j1", "huge")
            .keys()
            .copied()
            .collect::<Vec<_>>()
            == [0, 1]
    })
    .await;
    let pod0 = by_index(&server, "j1", "huge")[&0].clone();
    server.fail_update("batch", "jobs", true);
    terminate(&server, "j1", &pod0.metadata.name, "Succeeded", 0);
    consistently(
        "finalizer kept while the status can not be persisted",
        SHORT,
        || {
            server
                .get::<Pod>("j1", &pod0.metadata.name)
                .is_some_and(|p| tracked(&p))
        },
    )
    .await;
    server.fail_update("batch", "jobs", false);
    eventually(&server, "j1", "index 0 persisted, then finalized", || {
        job_status(&server, "j1", "huge", |j| {
            j.status.completed_indexes == "0" && j.status.succeeded == 1
        }) == Some(true)
            && server
                .get::<Pod>("j1", &pod0.metadata.name)
                .is_some_and(|p| !tracked(&p))
            && by_index(&server, "j1", "huge")
                .keys()
                .copied()
                .collect::<Vec<_>>()
                == [1, 2]
    })
    .await;
    consistently("managedBy Job untouched", SHORT, || {
        pods_of(&server, "j1", "ext").is_empty()
            && job_status(&server, "j1", "ext", |j| {
                j.status.start_time.is_none() && j.status.conditions.is_empty()
            }) == Some(true)
    })
    .await;
    stop(h).await;
}

/// P1-JOB-2: adoption adds the tracking finalizer, release removes it, and
/// a tracked pod of a DELETED Job is released even though a same-name
/// replacement Job exists (UID-checked).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_job_adoption_release_and_uid_checked_orphans() {
    let server = FakeServer::new();
    make_ns(&server, "j2").await;
    let stray = owned_pod("j2", "stray", "adopt", None);
    server.create_now(stray);
    let h = start(&server, base_config(&[ControllerName::Job])).await;
    server.create_now(job("j2", "reborn", Some(1), 1));
    eventually(&server, "j2", "replacement Job running", || {
        active_pods(&server, "j2", "reborn").len() == 1
    })
    .await;
    // A tracked pod of the deleted previous `reborn` (other UID).
    let mut ghost = owned_pod(
        "j2",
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
    eventually(&server, "j2", "old incarnation's pod released", || {
        server
            .get::<Pod>("j2", "ghost")
            .is_some_and(|p| !tracked(&p))
    })
    .await;
    let mut adopt = job("j2", "adopt", Some(1), 1);
    adopt.spec.manual_selector = Some(true);
    adopt.spec.selector = selector("adopt");
    let adopt = server.create_now(adopt);
    eventually(&server, "j2", "orphan adopted and tracked", || {
        server
            .get::<Pod>("j2", "stray")
            .is_some_and(|p| owned_by(&p.metadata, &adopt.metadata.uid) && tracked(&p))
    })
    .await;
    consistently("the adopted pod counts as active", SHORT, || {
        pods_of(&server, "j2", "adopt").len() == 1
    })
    .await;
    update_retry::<Pod, _>(&server, "j2", "stray", |p| {
        p.metadata.labels = Some(labels(&[("app", "elsewhere")]));
    });
    eventually(&server, "j2", "released and untracked", || {
        server
            .get::<Pod>("j2", "stray")
            .is_some_and(|p| !owned_by(&p.metadata, &adopt.metadata.uid) && !tracked(&p))
    })
    .await;
    stop(h).await;
}

/// P1-JOB-3: pods the controller terminates for `suspend` are never
/// failures (a `backoffLimit: 0` Job survives); with
/// `podReplacementPolicy: Failed` a terminating pod is neither a failure
/// nor replaced until it reaches `Failed`. P1-JOB-6: replacements wait out
/// the 10s → 20s pod-failure backoff on the runtime clock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_job_controller_terminations_replacement_policy_and_backoff() {
    let server = FakeServer::new();
    make_ns(&server, "j3").await;
    let clock = manual_clock();
    let h = start(&server, config_with(&[ControllerName::Job], &clock)).await;
    let mut strict = job("j3", "strict", Some(2), 2);
    strict.spec.backoff_limit = Some(0);
    server.create_now(strict);
    eventually(&server, "j3", "2 running", || {
        active_pods(&server, "j3", "strict").len() == 2
    })
    .await;
    update_retry::<Job, _>(&server, "j3", "strict", |j| j.spec.suspend = Some(true));
    eventually(&server, "j3", "suspended, pods gone", || {
        pods_of(&server, "j3", "strict").is_empty()
            && job_has(&server, "j3", "strict", SUSPENDED, "True")
    })
    .await;
    consistently("suspension is not a failure", SHORT, || {
        job_status(&server, "j3", "strict", |j| {
            j.status.failed == 0 && job_cond(j, FAILED).is_none()
        }) == Some(true)
    })
    .await;

    let mut rp = job("j3", "rp", Some(1), 1);
    rp.spec.backoff_limit = Some(5);
    rp.spec.pod_replacement_policy = Some("Failed".to_owned());
    server.create_now(rp);
    eventually(&server, "j3", "rp pod", || {
        active_pods(&server, "j3", "rp").len() == 1
    })
    .await;
    let first = active_pods(&server, "j3", "rp").remove(0);
    hold(&server, "j3", &first.metadata.name);
    server.delete_now::<Pod>("j3", &first.metadata.name);
    eventually(&server, "j3", "terminating counted", || {
        job_status(&server, "j3", "rp", |j| j.status.terminating == Some(1)) == Some(true)
    })
    .await;
    consistently("terminating: not failed, not replaced", SHORT, || {
        pods_of(&server, "j3", "rp").is_empty()
            && job_status(&server, "j3", "rp", |j| j.status.failed == 0) == Some(true)
    })
    .await;
    terminate(&server, "j3", &first.metadata.name, "Failed", 1);
    eventually(&server, "j3", "failure counted once terminal", || {
        job_status(&server, "j3", "rp", |j| j.status.failed == 1) == Some(true)
    })
    .await;
    clock.advance(Duration::from_secs(9));
    consistently("10s backoff", SHORT, || {
        pods_of(&server, "j3", "rp").is_empty()
    })
    .await;
    clock.advance(Duration::from_secs(1));
    eventually(&server, "j3", "replaced after 10s", || {
        pods_of(&server, "j3", "rp").len() == 1
    })
    .await;
    let second = pods_of(&server, "j3", "rp").remove(0);
    terminate(&server, "j3", &second.metadata.name, "Failed", 1);
    eventually(&server, "j3", "second failure counted", || {
        job_status(&server, "j3", "rp", |j| j.status.failed == 2) == Some(true)
    })
    .await;
    clock.advance(Duration::from_secs(10));
    consistently("backoff doubled to 20s", SHORT, || {
        active_pods(&server, "j3", "rp").is_empty()
    })
    .await;
    clock.advance(Duration::from_secs(10));
    eventually(&server, "j3", "replaced after 20s", || {
        active_pods(&server, "j3", "rp").len() == 1
    })
    .await;
    release(&server, "j3", &first.metadata.name);
    stop(h).await;
}

/// P1-JOB-4: no terminal condition while a pod is still terminating, and
/// `ready` never exceeds `active`. P1-JOB-7: `successPolicy` and Indexed
/// parallelism scale-down (upstream `ActivePods` ranking: the not-Ready
/// indexes go first).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_job_terminal_condition_waits_for_terminating_pods() {
    let server = FakeServer::new();
    make_ns(&server, "j4").await;
    let h = start(&server, base_config(&[ControllerName::Job])).await;
    let mut sp = indexed("j4", "sp", 2, 2);
    sp.spec.success_policy = Some(Box::new(SuccessPolicy {
        rules: Some(vec![SuccessPolicyRule {
            succeeded_indexes: Some("0".to_owned()),
            succeeded_count: None,
        }]),
    }));
    server.create_now(sp);
    eventually(&server, "j4", "indexes 0,1", || {
        by_index(&server, "j4", "sp").len() == 2
    })
    .await;
    let pods = by_index(&server, "j4", "sp");
    hold(&server, "j4", &pods[&1].metadata.name);
    terminate(&server, "j4", &pods[&0].metadata.name, "Succeeded", 0);
    eventually(
        &server,
        "j4",
        "SuccessCriteriaMet, index 1 terminating",
        || {
            job_status(&server, "j4", "sp", |j| {
                job_cond(j, SUCCESS_CRITERIA_MET)
                    == Some(("True".to_owned(), "SuccessPolicy".to_owned()))
                    && j.status.terminating == Some(1)
            }) == Some(true)
        },
    )
    .await;
    consistently(
        "no Complete while a pod terminates; ready <= active",
        SHORT,
        || {
            job_status(&server, "j4", "sp", |j| {
                job_cond(j, COMPLETE).is_none()
                    && j.status.ready.unwrap_or(0) <= j.status.active
                    && j.status.active == 0
            }) == Some(true)
        },
    )
    .await;
    release(&server, "j4", &pods[&1].metadata.name);
    eventually(&server, "j4", "Complete once nothing terminates", || {
        job_has(&server, "j4", "sp", COMPLETE, "True")
    })
    .await;

    server.create_now(indexed("j4", "shrink", 6, 4));
    eventually(&server, "j4", "indexes 0..4", || {
        by_index(&server, "j4", "shrink")
            .keys()
            .copied()
            .collect::<Vec<_>>()
            == [0, 1, 2, 3]
    })
    .await;
    let shrink = by_index(&server, "j4", "shrink");
    for ix in [2, 3] {
        set_pod_not_ready(&server, "j4", &shrink[&ix].metadata.name);
    }
    eventually(&server, "j4", "readiness observed", || {
        job_status(&server, "j4", "shrink", |j| j.status.ready == Some(2)) == Some(true)
    })
    .await;
    update_retry::<Job, _>(&server, "j4", "shrink", |j| j.spec.parallelism = Some(2));
    eventually(&server, "j4", "not-Ready indexes removed", || {
        by_index(&server, "j4", "shrink")
            .keys()
            .copied()
            .collect::<Vec<_>>()
            == [0, 1]
    })
    .await;
    consistently("Ready indexes kept", SHORT, || {
        by_index(&server, "j4", "shrink")
            .keys()
            .copied()
            .collect::<Vec<_>>()
            == [0, 1]
            && job_status(&server, "j4", "shrink", |j| j.status.failed == 0) == Some(true)
    })
    .await;
    stop(h).await;
}

/// P1-JOB-5: the TTL controller recomputes the expiry from the LIVE Job:
/// a TTL extended after the cache went stale is honoured.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_job_ttl_rechecks_the_live_job() {
    let server = FakeServer::new();
    make_ns(&server, "j5").await;
    let clock = manual_clock();
    let h = start(&server, config_with(&[ControllerName::Job], &clock)).await;
    let mut j = job("j5", "short", Some(1), 1);
    j.spec.ttl_seconds_after_finished = Some(10);
    server.create_now(j);
    eventually(&server, "j5", "pod", || {
        active_pods(&server, "j5", "short").len() == 1
    })
    .await;
    let p = active_pods(&server, "j5", "short").remove(0);
    terminate(&server, "j5", &p.metadata.name, "Succeeded", 0);
    eventually(&server, "j5", "Complete", || {
        job_has(&server, "j5", "short", COMPLETE, "True")
    })
    .await;
    server.hold_watch_events("batch", "jobs");
    update_retry::<Job, _>(&server, "j5", "short", |j| {
        j.spec.ttl_seconds_after_finished = Some(1000);
    });
    clock.advance(Duration::from_secs(10));
    consistently("extended TTL honoured despite a stale cache", SHORT, || {
        server
            .get::<Job>("j5", "short")
            .is_some_and(|j| j.metadata.deletion_timestamp.is_none())
    })
    .await;
    server.release_watch_events("batch", "jobs");
    clock.advance(Duration::from_secs(990));
    eventually(&server, "j5", "deleted at the extended expiry", || {
        server
            .get::<Job>("j5", "short")
            .is_none_or(|j| j.metadata.deletion_timestamp.is_some())
    })
    .await;
    stop(h).await;
}

/// P1-JOB-7: `backoffLimitPerIndex` (failure count carried on the pod
/// annotation; the failed pod is counted once its replacement exists),
/// `failedIndexes`, `maxFailedIndexes`, and `completedIndexes` trimmed
/// when `completions` shrinks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_job_per_index_backoff_and_completed_index_trim() {
    let server = FakeServer::new();
    make_ns(&server, "j6").await;
    let clock = manual_clock();
    let h = start(&server, config_with(&[ControllerName::Job], &clock)).await;
    let mut pi = indexed("j6", "pi", 3, 3);
    pi.spec.backoff_limit_per_index = Some(1);
    pi.spec.max_failed_indexes = Some(0);
    server.create_now(pi);
    eventually(&server, "j6", "3 indexes", || {
        by_index(&server, "j6", "pi").len() == 3
    })
    .await;
    let first = by_index(&server, "j6", "pi")[&1].clone();
    terminate_at(
        &server,
        "j6",
        &first.metadata.name,
        "Failed",
        1,
        wall(&clock),
    );
    eventually(&server, "j6", "first failure of index 1 observed", || {
        job_status(&server, "j6", "pi", |j| j.status.active == 2) == Some(true)
    })
    .await;
    clock.advance(Duration::from_secs(10));
    eventually(
        &server,
        "j6",
        "index 1 retried with failure count 1",
        || {
            by_index(&server, "j6", "pi").get(&1).is_some_and(|p| {
                p.metadata.uid != first.metadata.uid
                    && p.metadata
                        .annotations
                        .as_ref()
                        .and_then(|a| a.get(JOB_INDEX_FAILURE_COUNT))
                        .map(String::as_str)
                        == Some("1")
            })
        },
    )
    .await;
    eventually(&server, "j6", "first failure counted", || {
        job_status(&server, "j6", "pi", |j| j.status.failed == 1) == Some(true)
    })
    .await;
    let retry = by_index(&server, "j6", "pi")[&1].clone();
    terminate(&server, "j6", &retry.metadata.name, "Failed", 1);
    eventually(
        &server,
        "j6",
        "index 1 failed; maxFailedIndexes exceeded",
        || {
            job_status(&server, "j6", "pi", |j| {
                j.status.failed_indexes.as_deref() == Some("1")
                    && job_cond(j, FAILED)
                        == Some(("True".to_owned(), "MaxFailedIndexesExceeded".to_owned()))
            }) == Some(true)
        },
    )
    .await;

    server.create_now(indexed("j6", "trim", 4, 4));
    eventually(&server, "j6", "4 indexes", || {
        by_index(&server, "j6", "trim").len() == 4
    })
    .await;
    let top = by_index(&server, "j6", "trim")[&3].clone();
    terminate(&server, "j6", &top.metadata.name, "Succeeded", 0);
    eventually(&server, "j6", "index 3 completed", || {
        job_status(&server, "j6", "trim", |j| j.status.completed_indexes == "3") == Some(true)
    })
    .await;
    update_retry::<Job, _>(&server, "j6", "trim", |j| {
        j.spec.completions = Some(2);
        j.spec.parallelism = Some(2);
    });
    eventually(&server, "j6", "completedIndexes trimmed", || {
        job_status(&server, "j6", "trim", |j| {
            j.status.completed_indexes.is_empty() && j.status.succeeded == 0
        }) == Some(true)
            && by_index(&server, "j6", "trim")
                .keys()
                .copied()
                .collect::<Vec<_>>()
                == [0, 1]
    })
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// Disruption
// ---------------------------------------------------------------------------

/// P1-PDB-1: unmanaged pods are skipped and reported (not a sync
/// failure); ReplicationControllers and any `/scale`-serving kind
/// (resolved through the registry, UID-checked) provide the scale.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_pdb_unmanaged_pods_replication_controllers_and_generic_scale() {
    let server = FakeServer::new();
    make_ns(&server, "pdb2").await;
    let cfg = base_config(&[ControllerName::Disruption]);
    cfg.registry.register(ResourceInfo::new(
        "example.com",
        "v1",
        "widgets",
        "Widget",
        true,
    ));
    let h = start(&server, cfg).await;
    let mut rc = ReplicationController {
        metadata: meta("pdb2", "legacy"),
        ..ReplicationController::default()
    };
    rc.spec.replicas = Some(3);
    let rc = server.create_now(rc);
    let rc_ref = || controller_ref_to("ReplicationController", "v1", "legacy", &rc.metadata.uid);
    for i in 0..2 {
        server.create_now(owned_pod(
            "pdb2",
            &format!("legacy-{i}"),
            "legacy",
            Some(rc_ref()),
        ));
    }
    server.set_scale("example.com", "widgets", "pdb2", "w", "widget-uid", 4);
    server.set_scale("example.com", "widgets", "pdb2", "moved", "new-uid", 9);
    for i in 0..3 {
        let owner = controller_ref_to("Widget", "example.com/v1", "w", "widget-uid");
        server.create_now(owned_pod("pdb2", &format!("w-{i}"), "widget", Some(owner)));
    }
    let stale = controller_ref_to("Widget", "example.com/v1", "moved", "old-uid");
    server.create_now(owned_pod("pdb2", "stale-0", "stale", Some(stale)));
    server.create_now(owned_pod("pdb2", "mix-0", "mix", Some(rc_ref())));
    server.create_now(owned_pod("pdb2", "mix-1", "mix", None));
    let budgets = [
        ("rc", "legacy", IntOrString::from(1)),
        ("cr", "widget", IntOrString::from("50%")),
        ("stale", "stale", IntOrString::from(1)),
        ("mixed", "mix", IntOrString::from(1)),
    ];
    for (name, app, max) in budgets {
        server.create_now(pdb("pdb2", name, app, None, Some(max)));
    }
    let expect = [
        ("rc", view(3, 2, 2, 0, false, "InsufficientPods")),
        ("cr", view(4, 2, 3, 1, true, "SufficientPods")),
        (
            "stale",
            Some((0, 0, 0, 0, "False".to_owned(), "SyncFailed".to_owned())),
        ),
        ("mixed", view(3, 2, 2, 0, false, "InsufficientPods")),
    ];
    for (name, want) in &expect {
        eventually(&server, "pdb2", &format!("{name} status"), || {
            pdb_view(&server, "pdb2", name) == *want
        })
        .await;
    }
    // Upstream `disruption.go:751`: unmanaged pods emit an `UnmanagedPods`
    // Warning Event rather than stuffing text into the condition message.
    let msg = server
        .get::<PodDisruptionBudget>("pdb2", "mixed")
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
    eventually(&server, "pdb2", "UnmanagedPods warning event", || {
        server
            .list::<rk_api_core::Event>(Some("pdb2"))
            .iter()
            .any(|e| {
                e.involved_object.name == "mixed"
                    && e.type_ == "Warning"
                    && e.reason == REASON_UNMANAGED_PODS
            })
    })
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// NodeLifecycle
// ---------------------------------------------------------------------------

fn lease(node: &str, renew: i64) -> Lease {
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

/// P0: `kube-node-lease` renewals are heartbeats. A node whose kubelet
/// posts its `Ready` condition only rarely (here: never for 120s) but
/// renews its Lease every 10s stays `Ready` and untainted; once renewals
/// stop it goes `Unknown` + `unreachable` after the grace period.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_node_lifecycle_lease_renewals_are_heartbeats() {
    let server = FakeServer::new();
    make_ns(&server, NODE_LEASE_NAMESPACE).await;
    let clock = manual_clock();
    for n in ["n1", "n2"] {
        let mut node = node(n, &[(ZONE, "z1")]);
        node.status.conditions = vec![node_cond("Ready", "True", wall(&clock))];
        server.create_now(node);
    }
    server.create_now(lease("n1", 1_000));
    let h = start_lifecycle(&server, &clock, |_| {}).await;
    let mut peer = Peer {
        server: &server,
        clock: &clock,
        node: "n2",
        pressure: false,
    };
    for i in 1..=12 {
        server.mutate_lease(NODE_LEASE_NAMESPACE, "n1", |l| {
            l.spec.renew_time = Some(MicroTime::from_unix(1_000 + i * 10, 0));
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        peer.heartbeat().await;
        clock.advance(Duration::from_secs(10));
    }
    consistently("lease-renewing node stays Ready", SHORT, || {
        cond_of(&server, "n1", "Ready").is_some_and(|(s, _)| s == "True")
            && !node_has(&server, "n1", TAINT_UNREACHABLE, NO_SCHEDULE)
            && !node_has(&server, "n1", TAINT_UNREACHABLE, NO_EXECUTE)
    })
    .await;
    // Renewals stop: 10s already elapsed since the last one.
    peer.advance(29).await;
    consistently("still within the grace period", SHORT, || {
        cond_of(&server, "n1", "Ready").is_some_and(|(s, _)| s == "True")
    })
    .await;
    peer.advance(20).await;
    eventually(&server, "", "Unknown + unreachable after the grace", || {
        cond_of(&server, "n1", "Ready").is_some_and(|(s, _)| s == "Unknown")
            && node_has(&server, "n1", TAINT_UNREACHABLE, NO_SCHEDULE)
            && node_has(&server, "n1", TAINT_UNREACHABLE, NO_EXECUTE)
    })
    .await;
    stop(h).await;
}

fn evictee(server: &FakeServer, name: &str, secs: i64) {
    let mut p = pod_on(
        "nl2",
        name,
        "n1",
        vec![
            tolerate(TAINT_NOT_READY, Some(secs)),
            tolerate(TAINT_UNREACHABLE, Some(secs)),
        ],
    );
    p.metadata.finalizers = vec![HOLD.to_owned()];
    server.create_now(p);
}

/// Witness: the controller processed `name` (it marks pods on a not-ready
/// node `Ready=False`).
async fn seen(server: &FakeServer, name: &str) {
    eventually(server, "nl2", &format!("{name} observed"), || {
        server.get::<Pod>("nl2", name).is_some_and(|p| {
            p.status
                .conditions
                .iter()
                .any(|c| c.type_ == "Ready" && c.status == "False")
        })
    })
    .await;
}

/// P1-NL-1: a pod's NoExecute eviction deadline counts from when the taint
/// manager FIRST saw it (kept across `not-ready` → `unreachable` swaps,
/// cancelled when the taints go away). P1-NL-3: evicted pods get
/// `DisruptionTarget=True` (`DeletionByTaintManager`) first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_node_lifecycle_eviction_deadlines_and_disruption_target() {
    let server = FakeServer::new();
    make_ns(&server, "nl2").await;
    let clock = manual_clock();
    for n in ["n1", "n2"] {
        let mut node = node(n, &[(ZONE, "z1")]);
        node.status.conditions = vec![node_cond("Ready", "True", wall(&clock))];
        server.create_now(node);
    }
    evictee(&server, "early", 100);
    let h = start_lifecycle(&server, &clock, |_| {}).await;
    let mut peer = Peer {
        server: &server,
        clock: &clock,
        node: "n2",
        pressure: false,
    };
    // T0: n1 NotReady.
    post_status(&server, "n1", &[("Ready", "False")], wall(&clock));
    eventually(&server, "nl2", "not-ready NoExecute", || {
        node_has(&server, "n1", TAINT_NOT_READY, NO_EXECUTE)
    })
    .await;
    seen(&server, "early").await;
    peer.advance(80).await;
    // T0+80 (the taint swapped to `unreachable` at T0+40 meanwhile).
    evictee(&server, "late", 100);
    seen(&server, "late").await;
    peer.advance(19).await;
    consistently("early tolerated until T0+100", SHORT, || {
        alive(&server, "nl2", "early")
    })
    .await;
    peer.advance(1).await;
    eventually(
        &server,
        "nl2",
        "early evicted with DisruptionTarget",
        || {
            server.get::<Pod>("nl2", "early").is_some_and(|p| {
                p.metadata.deletion_timestamp.is_some()
                    && p.status.conditions.iter().any(|c| {
                        c.type_ == DISRUPTION_TARGET
                            && c.status == "True"
                            && c.reason == REASON_DELETION_BY_TAINT_MANAGER
                    })
            })
        },
    )
    .await;
    peer.advance(79).await;
    consistently("late counts from its own first observation", SHORT, || {
        alive(&server, "nl2", "late")
    })
    .await;
    peer.advance(1).await;
    eventually(&server, "nl2", "late evicted at T0+180", || {
        !alive(&server, "nl2", "late")
    })
    .await;

    // Cancellation: observed at T0+180, taints gone at T0+190, back at
    // T0+200 — the deadline restarts (T0+300, not T0+280).
    evictee(&server, "flap", 100);
    seen(&server, "flap").await;
    peer.advance(10).await;
    post_status(&server, "n1", &[("Ready", "True")], wall(&clock));
    eventually(&server, "nl2", "recovered", || {
        let n = server.get::<Node>("", "n1").unwrap();
        !n.spec.taints.iter().any(|t| t.effect == NO_EXECUTE)
    })
    .await;
    peer.advance(10).await;
    post_status(&server, "n1", &[("Ready", "False")], wall(&clock));
    eventually(&server, "nl2", "not-ready again", || {
        node_has(&server, "n1", TAINT_NOT_READY, NO_EXECUTE)
    })
    .await;
    evictee(&server, "witness", 80);
    seen(&server, "witness").await;
    peer.advance(80).await;
    eventually(&server, "nl2", "witness evicted at T0+280", || {
        !alive(&server, "nl2", "witness")
    })
    .await;
    assert!(
        alive(&server, "nl2", "flap"),
        "cancelled deadline restarted"
    );
    peer.advance(19).await;
    consistently("flap until T0+300", SHORT, || alive(&server, "nl2", "flap")).await;
    peer.advance(1).await;
    eventually(&server, "nl2", "flap evicted at T0+300", || {
        !alive(&server, "nl2", "flap")
    })
    .await;
    for p in ["early", "late", "flap", "witness"] {
        release(&server, "nl2", p);
    }
    stop(h).await;
}

/// P1-NL-2: nodes labelled `node.kubernetes.io/exclude-disruption` count in
/// no zone: a zone whose only counted node is down is fully disrupted
/// (control-plane mode, no NoExecute taint) even with a healthy excluded
/// node next to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_node_lifecycle_excluded_nodes_do_not_count_in_zones() {
    let server = FakeServer::new();
    let clock = manual_clock();
    let mut n1 = node("n1", &[(ZONE, "z1")]);
    n1.status.conditions = vec![node_cond("Ready", "False", wall(&clock))];
    server.create_now(n1);
    let mut n2 = node("n2", &[(ZONE, "z1"), (EXCLUDE_DISRUPTION_LABEL, "")]);
    n2.status.conditions = vec![node_cond("Ready", "True", wall(&clock))];
    server.create_now(n2);
    let h = start_lifecycle(&server, &clock, |_| {}).await;
    eventually(&server, "", "not-ready NoSchedule", || {
        node_has(&server, "n1", TAINT_NOT_READY, NO_SCHEDULE)
    })
    .await;
    clock.advance(Duration::from_secs(5));
    consistently("full disruption: no NoExecute", SHORT, || {
        !node_has(&server, "n1", TAINT_NOT_READY, NO_EXECUTE)
    })
    .await;
    update_retry::<Node, _>(&server, "", "n2", |n| {
        if let Some(l) = n.metadata.labels.as_mut() {
            l.remove(EXCLUDE_DISRUPTION_LABEL);
        }
    });
    // The label change reaches the controller asynchronously: keep the
    // monitor period ticking (with a fresh peer heartbeat) until it does.
    let mut tainted = false;
    for _ in 0..20 {
        post_status(&server, "n1", &[("Ready", "False")], wall(&clock));
        post_status(&server, "n2", &[("Ready", "True")], wall(&clock));
        clock.advance(Duration::from_secs(5));
        for _ in 0..25 {
            if node_has(&server, "n1", TAINT_NOT_READY, NO_EXECUTE) {
                tainted = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        if tainted {
            break;
        }
    }
    assert!(tainted, "counted peer: NoExecute taint");
    stop(h).await;
}

/// D39: an unchanged raw sample must eventually confirm expiry, even when
/// it could never advance the heartbeat high-water mark. Keep another Node
/// healthy so the all-zones disruption guard cannot mask the taints.
async fn d39_expire_static_lease(seed_epoch: bool) {
    let server = FakeServer::new();
    make_ns(&server, NODE_LEASE_NAMESPACE).await;
    let clock = manual_clock();
    for name in ["n1", "n2"] {
        let mut n = node(name, &[(ZONE, "z1")]);
        n.status.conditions = vec![node_cond("Ready", "True", wall(&clock))];
        server.create_now(n);
    }
    if seed_epoch {
        server.create_now(lease("n1", 0));
    }
    let h = start_lifecycle(&server, &clock, |_| {}).await;
    let mut peer = Peer {
        server: &server,
        clock: &clock,
        node: "n2",
        pressure: false,
    };
    // Observe a complete pass (n2 pressure taint) before creating n1's
    // single sample. No further writes to n1 or its Lease.
    peer.heartbeat().await;
    if !seed_epoch {
        server.create_now(lease("n1", 1_000));
    }
    peer.advance(80).await;
    peer.heartbeat().await;
    let status = cond_of(&server, "n1", "Ready").map(|(s, _)| s);
    assert_eq!(
        status.as_deref(),
        Some("Unknown"),
        "D39: unchanged Lease kept n1 Ready, seed_epoch={seed_epoch}"
    );
    eventually(&server, "", "both unreachable taints", || {
        node_has(&server, "n1", TAINT_UNREACHABLE, NO_SCHEDULE)
            && node_has(&server, "n1", TAINT_UNREACHABLE, NO_EXECUTE)
    })
    .await;
    assert!(cond_of(&server, "n2", "Ready").is_some_and(|(s, _)| s == "True"));
    stop(h).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d39_one_lease_sample_after_absence_expires() {
    d39_expire_static_lease(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d39_epoch_lease_at_startup_expires() {
    d39_expire_static_lease(true).await;
}

/// After a clock correction, the informer and live GET may agree on a
/// newer sample below the old high. It must defer expiry for this pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d39_advancing_correction_during_live_get_defers_unknown() {
    let server = FakeServer::new();
    make_ns(&server, NODE_LEASE_NAMESPACE).await;
    let clock = manual_clock();
    for name in ["n1", "n2"] {
        let mut n = node(name, &[(ZONE, "z1")]);
        n.status.conditions = vec![node_cond("Ready", "True", wall(&clock))];
        server.create_now(n);
    }
    server.create_now(lease("n1", 5_000));
    let h = start_lifecycle(&server, &clock, |_| {}).await;
    let mut peer = Peer {
        server: &server,
        clock: &clock,
        node: "n2",
        pressure: false,
    };
    peer.heartbeat().await;
    let set = |t| {
        server.mutate_lease(NODE_LEASE_NAMESPACE, "n1", |l| {
            l.spec.renew_time = Some(MicroTime::from_unix(t, 0));
        });
    };
    set(1_000);
    peer.advance(30).await;
    peer.heartbeat().await;
    // Park before reading, unlike r4's parked stale response.
    let healthy = || {
        cond_of(&server, "n1", "Ready").is_some_and(|(s, _)| s == "True")
            && !node_has(&server, "n1", TAINT_UNREACHABLE, NO_SCHEDULE)
            && !node_has(&server, "n1", TAINT_UNREACHABLE, NO_EXECUTE)
    };
    let release = server.pause_get("coordination.k8s.io", "leases", "n1");
    clock.advance(Duration::from_secs(10));
    eventually(&server, "", "D39 expiry GET parked", || {
        server.hung_gets.load(std::sync::atomic::Ordering::SeqCst) > 0
    })
    .await;
    set(1_010);
    consistently("renewal delivered during GET", SHORT, healthy).await;
    release.notify_one();
    peer.heartbeat().await;
    consistently(
        "D39: corrected renewal lost during expiry GET",
        SHORT,
        healthy,
    )
    .await;
    peer.advance(20).await;
    peer.heartbeat().await;
    assert!(healthy(), "D39: corrected renewal must refresh grace");
    stop(h).await;
}
