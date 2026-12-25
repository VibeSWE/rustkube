//! R5 regression tests for the Phase-2 workload controllers: one targeted
//! scenario per Astra 6.2 R4 P1 finding of the Job controller (P1-1/2/3/
//! 5/6/7/8), on the manual runtime clock where time matters. NodeLifecycle
//! P1-4 (a cache read with no await point in between) and the pure-logic
//! halves are covered by unit tests next to the code. The R5 P1-5
//! follow-up (one shared tracking-finalizer budget per Job sync) and its
//! R6 P1 closers (budgeted selector-mismatch releases; pending uncounted
//! successes never re-launched) follow, and the R7 P1 closers (a deferred
//! release never lets `track` count its pod; per-write release
//! expectations, 404 included) close the file over a directly-run Job
//! controller exposing its in-flight finalizer removals.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rk_api_batch::{
    Job, PodFailurePolicy, PodFailurePolicyOnExitCodesRequirement, PodFailurePolicyRule,
    UncountedTerminatedPods,
};
use rk_api_core::{Container, ContainerState, ContainerStateTerminated, ContainerStatus, Pod};
use rk_api_meta::Time;
use rk_client_api::{ClientWatchEvent, ContentFormat, RawObject, RequestContext, ResourceObject};
use rk_controller_manager::workloads::job::{
    COMPLETE, CONTROLLER_UID_LABEL, FAILED, FAILURE_TARGET, FinalizerExpectations,
    JOB_COMPLETION_INDEX, JOB_INDEX_FAILURE_COUNT, JOB_TRACKING_FINALIZER, JobController,
    JobInformers,
};
use rk_controller_manager::{
    ControllerContext, ControllerManager, ControllerName, Kube, ManagerHandle,
};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerExpectations, LiveWriteSink, RuntimeClock,
};
use rk_informer::{
    InformerConfig, InformerEvent, ObjectKey, OverflowPolicy, SharedIndexInformer,
    ShutdownController, SubscriptionConfig,
};

use super::super::fake::FakeServer;
use super::super::{
    base_config, consistently, eventually, eventually_within, make_ns, start, stop,
};
use super::{
    SHORT, config_with, controller_ref_to, job, job_cond, manual_clock, mark_ready_at, owned_pod,
    terminate_at, tracked, update_retry, wall,
};

const HOLD: &str = "test.rustkube.io/hold";

fn indexed(ns: &str, name: &str, completions: i32, parallelism: i32) -> Job {
    let mut j = job(ns, name, Some(completions), parallelism);
    j.spec.completion_mode = Some("Indexed".to_owned());
    j
}

fn job_of(server: &FakeServer, ns: &str, name: &str) -> Job {
    server.get::<Job>(ns, name).unwrap_or_default()
}

/// Every pod of `app`, terminating ones included.
fn all_pods(server: &FakeServer, ns: &str, app: &str) -> Vec<Pod> {
    server
        .list::<Pod>(Some(ns))
        .into_iter()
        .filter(|p| p.metadata.label("app") == Some(app))
        .collect()
}

fn index_of(p: &Pod) -> Option<u32> {
    p.metadata
        .label(JOB_COMPLETION_INDEX)
        .and_then(|v| v.parse().ok())
}

/// Nonterminal, non-terminating pods of `app` for completion index `idx`.
fn live_at(server: &FakeServer, ns: &str, app: &str, idx: u32) -> Vec<Pod> {
    all_pods(server, ns, app)
        .into_iter()
        .filter(|p| {
            p.metadata.deletion_timestamp.is_none()
                && p.status.phase != "Succeeded"
                && p.status.phase != "Failed"
                && index_of(p) == Some(idx)
        })
        .collect()
}

fn failure_count(p: &Pod) -> Option<&str> {
    p.metadata.annotation(JOB_INDEX_FAILURE_COUNT)
}

/// A tracked pod of `job` (completion index `idx` when `Some`), created
/// directly with `spec` tweaks applied.
fn seed(
    server: &FakeServer,
    job: &Job,
    name: &str,
    idx: Option<u32>,
    tweak: impl FnOnce(&mut Pod),
) -> Pod {
    let ns = job.metadata.namespace.as_str();
    let app = job.metadata.name.as_str();
    let owner = controller_ref_to("Job", "batch/v1", app, &job.metadata.uid);
    let mut p = owned_pod(ns, name, app, Some(owner));
    let labels = p.metadata.labels.get_or_insert_with(BTreeMap::new);
    labels.insert(CONTROLLER_UID_LABEL.to_owned(), job.metadata.uid.clone());
    if let Some(i) = idx {
        labels.insert(JOB_COMPLETION_INDEX.to_owned(), i.to_string());
        p.metadata
            .annotations
            .get_or_insert_with(BTreeMap::new)
            .insert(JOB_COMPLETION_INDEX.to_owned(), i.to_string());
    }
    p.metadata.finalizers = vec![JOB_TRACKING_FINALIZER.to_owned()];
    tweak(&mut p);
    server.create_now(p)
}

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

fn sidecar_spec(p: &mut Pod) {
    p.spec.init_containers = vec![Container {
        name: "sidecar".to_owned(),
        image: "busybox".to_owned(),
        restart_policy: Some("Always".to_owned()),
        ..Container::default()
    }];
}

fn terminated(name: &str, finished_at: Time, restarts: i32) -> ContainerStatus {
    ContainerStatus {
        name: name.to_owned(),
        restart_count: restarts,
        state: ContainerState {
            terminated: Some(Box::new(ContainerStateTerminated {
                exit_code: 1,
                finished_at,
                ..ContainerStateTerminated::default()
            })),
            ..ContainerState::default()
        },
        ..ContainerStatus::default()
    }
}

// ---------------------------------------------------------------------------
// P1-1: a truncated batch never re-launches a completed index
// ---------------------------------------------------------------------------

/// Astra R4 P1-1: 502 completions, `parallelism: 1`, indexes `0..=500`
/// already `Succeeded`. The first sync records `0..=499` (500-pod batch)
/// while index 500's success is still draining: `manage` plans over the
/// projected FULL snapshot, so index 500 is never re-launched — only 501
/// starts, and the Job then completes cleanly.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_job_truncated_batch_never_relaunches_a_completed_index() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "r5a").await;
    let j = server.create_now(indexed("r5a", "big", 502, 1));
    for i in 0..=500_u32 {
        let p = seed(&server, &j, &format!("a-{i:03}"), Some(i), |_| {});
        terminate_at(
            &server,
            "r5a",
            &p.metadata.name,
            "Succeeded",
            0,
            Time::default(),
        );
    }
    // Any controller-created index-500 pod, however short-lived.
    let relaunched = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&relaunched);
    server.set_observer(move |pods| {
        if pods
            .iter()
            .any(|p| index_of(p) == Some(500) && p.metadata.name != "a-500")
        {
            seen.store(true, Ordering::SeqCst);
        }
    });
    let at_500 = || relaunched.load(Ordering::SeqCst);
    let h = start(&server, base_config(&[ControllerName::Job])).await;
    eventually(&server, "r5a", "index 501 started", || {
        live_at(&server, "r5a", "big", 501).len() == 1
    })
    .await;
    assert!(!at_500(), "index 500 re-launched");
    consistently("index 500 never re-launched", SHORT, || !at_500()).await;
    let p501 = live_at(&server, "r5a", "big", 501).remove(0);
    terminate_at(
        &server,
        "r5a",
        &p501.metadata.name,
        "Succeeded",
        0,
        Time::default(),
    );
    eventually(&server, "r5a", "Job complete", || {
        let j = job_of(&server, "r5a", "big");
        job_cond(&j, COMPLETE).is_some_and(|(s, _)| s == "True")
            && j.status.completed_indexes == "0-501"
            && j.status.succeeded == 502
    })
    .await;
    assert!(!at_500(), "index 500 re-launched");
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P1-2: bulk orphan cleanup ignores non-batch/v1 `Job` owners
// ---------------------------------------------------------------------------

/// Astra R4 P1-2: a pod controlled by `example.com/v1, Kind=Job` named `j`
/// (with a tracking finalizer) next to a `batch/v1` Job `j`: the batch
/// Job's bulk orphan cleanup never treats it as a stale-UID pod of its own
/// — the foreign pod keeps its finalizer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_job_bulk_orphan_cleanup_ignores_foreign_job_kinds() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "r5b").await;
    let mut foreign = owned_pod(
        "r5b",
        "foreign",
        "other",
        Some(controller_ref_to(
            "Job",
            "example.com/v1",
            "j",
            "foreign-uid",
        )),
    );
    foreign.metadata.finalizers = vec![JOB_TRACKING_FINALIZER.to_owned()];
    server.create_now(foreign);
    server.create_now(job("r5b", "j", Some(1), 1));
    let h = start(&server, base_config(&[ControllerName::Job])).await;
    eventually(&server, "r5b", "batch Job synced (pod created)", || {
        all_pods(&server, "r5b", "j").len() == 1 && job_of(&server, "r5b", "j").status.active == 1
    })
    .await;
    // Re-sync the batch Job a few times (each runs the bulk cleanup).
    for i in 0..3 {
        update_retry::<Job, _>(&server, "r5b", "j", |j| {
            j.metadata
                .annotations
                .get_or_insert_with(BTreeMap::new)
                .insert("poke".to_owned(), i.to_string());
        });
        consistently("foreign Job's pod keeps its finalizer", SHORT, || {
            server
                .get::<Pod>("r5b", "foreign")
                .is_some_and(|p| tracked(&p))
        })
        .await;
    }
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P1-3: an untracked scale-down victim is no index predecessor
// ---------------------------------------------------------------------------

/// Astra R4 P1-3: under `TerminatingOrFailed` + `backoffLimitPerIndex: 1`,
/// index 0 is scaled down (the controller strips the tracking finalizer,
/// then deletes; a custom finalizer keeps the pod visible) and scaled back
/// up. The untracked victim is no failure: the replacement starts with
/// failure count 0, and its own first failure still gets a retry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_job_untracked_scale_down_victim_is_no_index_failure() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "r5c").await;
    let clock = manual_clock();
    let h = start(&server, config_with(&[ControllerName::Job], &clock)).await;
    let mut j = indexed("r5c", "sc", 1, 1);
    j.spec.backoff_limit_per_index = Some(1);
    server.create_now(j);
    eventually(&server, "r5c", "index 0 started", || {
        live_at(&server, "r5c", "sc", 0).len() == 1
    })
    .await;
    let p0 = live_at(&server, "r5c", "sc", 0).remove(0);
    mark_ready_at(&server, "r5c", &p0.metadata.name, wall(&clock));
    hold(&server, "r5c", &p0.metadata.name);
    update_retry::<Job, _>(&server, "r5c", "sc", |j| j.spec.parallelism = Some(0));
    eventually(&server, "r5c", "victim untracked and deleting", || {
        server
            .get::<Pod>("r5c", &p0.metadata.name)
            .is_some_and(|p| !tracked(&p) && p.metadata.deletion_timestamp.is_some())
    })
    .await;
    update_retry::<Job, _>(&server, "r5c", "sc", |j| j.spec.parallelism = Some(1));
    clock.advance(Duration::from_secs(60));
    eventually(&server, "r5c", "replacement created", || {
        live_at(&server, "r5c", "sc", 0).len() == 1
    })
    .await;
    let p1 = live_at(&server, "r5c", "sc", 0).remove(0);
    assert_ne!(p1.metadata.name, p0.metadata.name);
    assert_eq!(failure_count(&p1), Some("0"), "untracked victim counted");
    // The replacement's own first failure: retried with count 1.
    terminate_at(&server, "r5c", &p1.metadata.name, "Failed", 1, wall(&clock));
    clock.advance(Duration::from_secs(15));
    eventually(&server, "r5c", "retried with failure count 1", || {
        live_at(&server, "r5c", "sc", 0)
            .iter()
            .any(|p| failure_count(p) == Some("1"))
    })
    .await;
    let j = job_of(&server, "r5c", "sc");
    assert!(job_cond(&j, FAILURE_TARGET).is_none(), "{:?}", j.status);
    assert!(job_cond(&j, FAILED).is_none());
    release(&server, "r5c", &p0.metadata.name);
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P1-5: finalize-only removals drain in batches
// ---------------------------------------------------------------------------

/// Astra R4 P1-5: a NonIndexed Job with 600 policy-`Ignore`d failed pods
/// (finalize-only removals, never counted): removals are capped at 500 per
/// sync and the remainder drains on the requeue — every finalizer goes,
/// none counts as a failure, and the Job keeps running.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_job_ignored_failures_drain_in_capped_batches() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "r5d").await;
    let mut j = job("r5d", "ig", Some(1), 1);
    j.spec.pod_failure_policy = Some(Box::new(PodFailurePolicy {
        rules: Some(vec![PodFailurePolicyRule {
            action: "Ignore".to_owned(),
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
    for i in 0..600_u32 {
        let p = seed(&server, &j, &format!("f-{i:03}"), None, |_| {});
        terminate_at(
            &server,
            "r5d",
            &p.metadata.name,
            "Failed",
            42,
            Time::default(),
        );
    }
    let h = start(&server, base_config(&[ControllerName::Job])).await;
    eventually(&server, "r5d", "all 600 finalizers removed", || {
        all_pods(&server, "r5d", "ig")
            .iter()
            .filter(|p| p.status.phase == "Failed" && tracked(p))
            .count()
            == 0
    })
    .await;
    eventually(
        &server,
        "r5d",
        "replacement running, nothing counted",
        || {
            let j = job_of(&server, "r5d", "ig");
            j.status.failed == 0 && j.status.active == 1
        },
    )
    .await;
    assert!(job_cond(&job_of(&server, "r5d", "ig"), FAILED).is_none());
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P1-6: a restartable sidecar's finish time drives the index backoff
// ---------------------------------------------------------------------------

/// Astra R4 P1-6 (upstream v1.37 `backoff_utils.go`): the main container
/// finished 60s ago, the restartable sidecar init container finished NOW:
/// the 10s per-index backoff runs from the sidecar — no immediate retry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_job_sidecar_finish_time_drives_the_index_backoff() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "r5e").await;
    let clock = manual_clock();
    let h = start(&server, config_with(&[ControllerName::Job], &clock)).await;
    let mut j = indexed("r5e", "sd", 1, 1);
    j.spec.backoff_limit_per_index = Some(3);
    sidecar_spec_template(&mut j);
    server.create_now(j);
    eventually(&server, "r5e", "index 0 started", || {
        live_at(&server, "r5e", "sd", 0).len() == 1
    })
    .await;
    let p0 = live_at(&server, "r5e", "sd", 0).remove(0);
    let now = wall(&clock);
    let mut pod = server.get::<Pod>("r5e", &p0.metadata.name).unwrap();
    pod.status.phase = "Failed".to_owned();
    pod.status.container_statuses = vec![terminated(
        "c",
        Time::from_unix_seconds(now.unix_seconds() - 60),
        0,
    )];
    pod.status.init_container_statuses = vec![terminated("sidecar", now, 0)];
    server.update_status_now(pod);
    eventually(&server, "r5e", "failure observed", || {
        job_of(&server, "r5e", "sd").status.active == 0
    })
    .await;
    consistently("no immediate retry", SHORT, || {
        live_at(&server, "r5e", "sd", 0).is_empty()
    })
    .await;
    clock.advance(Duration::from_secs(5));
    consistently("still backing off from the sidecar", SHORT, || {
        live_at(&server, "r5e", "sd", 0).is_empty()
    })
    .await;
    clock.advance(Duration::from_secs(6));
    eventually(&server, "r5e", "retried after 10s", || {
        live_at(&server, "r5e", "sd", 0)
            .iter()
            .any(|p| failure_count(p) == Some("1"))
    })
    .await;
    stop(h).await;
}

fn sidecar_spec_template(j: &mut Job) {
    j.spec.template.spec.init_containers = vec![Container {
        name: "sidecar".to_owned(),
        image: "busybox".to_owned(),
        restart_policy: Some("Always".to_owned()),
        ..Container::default()
    }];
}

// ---------------------------------------------------------------------------
// P1-7: a timestamp-less failed pod's backoff elapses
// ---------------------------------------------------------------------------

/// Astra R4 P1-7: the informer delivers a failed pod carrying NONE of the
/// supported timestamps (no `finishedAt`, condition, `deletionTimestamp`
/// or `creationTimestamp`). Its backoff runs from the controller's FIRST
/// observation — once 10s elapsed the replacement is created (never a
/// fresh `now` at every wake-up, which would stall the index forever).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_job_timestamp_less_failed_pod_never_stalls_its_index() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "r5f").await;
    let clock = manual_clock();
    let h = start(&server, config_with(&[ControllerName::Job], &clock)).await;
    let mut j = indexed("r5f", "ts", 1, 1);
    j.spec.backoff_limit_per_index = Some(3);
    server.create_now(j);
    eventually(&server, "r5f", "index 0 started", || {
        live_at(&server, "r5f", "ts", 0).len() == 1
    })
    .await;
    let p0 = live_at(&server, "r5f", "ts", 0).remove(0);
    // The pod really fails (no finishedAt / condition), but the informer
    // only ever sees a copy without its `creationTimestamp` either: the
    // real watch events are held until the end.
    server.hold_watch_events("", "pods");
    let mut failed = p0.clone();
    failed.status.phase = "Failed".to_owned();
    failed.status.conditions.clear();
    failed.status.container_statuses.clear();
    let mut bare = server.update_status_now(failed);
    bare.metadata.creation_timestamp = Time::default();
    bare.metadata.deletion_timestamp = None;
    let rv = bare.metadata.resource_version.clone();
    let raw = RawObject::from_body(Kube::new(bare).encode(ContentFormat::Json).unwrap())
        .with_resource_version(rv);
    server.push_raw_watch_event("", "v1", "pods", &ClientWatchEvent::Modified(raw));
    eventually(&server, "r5f", "failure observed", || {
        job_of(&server, "r5f", "ts").status.active == 0
    })
    .await;
    // Wake-ups inside the window never restart the wait...
    for _ in 0..3 {
        clock.advance(Duration::from_secs(3));
        consistently("still backing off", SHORT, || {
            live_at(&server, "r5f", "ts", 0).is_empty()
        })
        .await;
    }
    // ...and 10s after the first observation the index is retried.
    clock.advance(Duration::from_secs(2));
    eventually(&server, "r5f", "replacement created", || {
        live_at(&server, "r5f", "ts", 0)
            .iter()
            .any(|p| p.metadata.name != p0.metadata.name && failure_count(p) == Some("1"))
    })
    .await;
    server.release_watch_events("", "pods");
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P1-8: sidecar restarts rank before creation time in `ActivePods`
// ---------------------------------------------------------------------------

/// Two Ready pods (same node, same Ready transition, equal regular
/// restarts) of `job`: `z-crash` (created FIRST — older or equal) with a
/// crash-looping `restartPolicy: Always` sidecar (5 restarts) and
/// `a-healthy` (sorted first) with a healthy one.
fn seed_sidecar_pair(server: &FakeServer, job: &Job, idx: Option<u32>, ready_at: Time) {
    let ns = job.metadata.namespace.as_str();
    for (name, restarts) in [("z-crash", 5), ("a-healthy", 0)] {
        seed(server, job, name, idx, |p| {
            sidecar_spec(p);
            "node-a".clone_into(&mut p.spec.node_name);
        });
        mark_ready_at(server, ns, name, ready_at);
        let mut pod = server.get::<Pod>(ns, name).unwrap();
        pod.status.init_container_statuses = vec![ContainerStatus {
            name: "sidecar".to_owned(),
            restart_count: restarts,
            ready: true,
            ..ContainerStatus::default()
        }];
        server.update_status_now(pod);
    }
}

fn deleting(server: &FakeServer, ns: &str, name: &str) -> bool {
    server
        .get::<Pod>(ns, name)
        .is_none_or(|p| p.metadata.deletion_timestamp.is_some())
}

/// Astra R4 P1-8 (upstream v1.37 `controller_utils.go`
/// `compareMaxContainerRestarts`): on a regular-restart tie, the pod with
/// the crash-looping sidecar goes first — both on a parallelism
/// scale-down and when pruning a duplicated index — never the newer pod
/// with the healthy sidecar.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_job_crash_looping_sidecar_is_removed_first() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    let ready_at = Time::from_unix_seconds(1_000_000);
    // Scale-down (NonIndexed, parallelism 2 -> 1).
    make_ns(&server, "r5g").await;
    let mut sd = job("r5g", "sd", None, 2);
    sidecar_spec_template(&mut sd);
    let sd = server.create_now(sd);
    seed_sidecar_pair(&server, &sd, None, ready_at);
    // Duplicate pruning (Indexed, two pods for index 0).
    make_ns(&server, "r5h").await;
    let mut dup = indexed("r5h", "dup", 1, 1);
    sidecar_spec_template(&mut dup);
    let dup = server.create_now(dup);
    seed_sidecar_pair(&server, &dup, Some(0), ready_at);
    let h = start(&server, base_config(&[ControllerName::Job])).await;
    eventually(&server, "r5g", "scale-down Job observed both pods", || {
        job_of(&server, "r5g", "sd").status.ready == Some(2)
    })
    .await;
    update_retry::<Job, _>(&server, "r5g", "sd", |j| j.spec.parallelism = Some(1));
    for ns in ["r5g", "r5h"] {
        eventually(&server, ns, "crash-looping sidecar pod removed", || {
            deleting(&server, ns, "z-crash")
        })
        .await;
        consistently("healthy sidecar pod kept", SHORT, || {
            !deleting(&server, ns, "a-healthy")
        })
        .await;
    }
    stop(h).await;
}

// ---------------------------------------------------------------------------
// R5 P1-5: ONE tracking-finalizer budget per Job sync
// ---------------------------------------------------------------------------

/// Tracking-finalizer removals in one namespace, bucketed by the ordinal of
/// the (single-worker) Job reconcile in flight when the server applied them.
#[derive(Default)]
struct RemovalLog {
    /// Live pods still holding the finalizer.
    tracked: BTreeSet<String>,
    /// Reconcile ordinal -> removals it issued.
    per_reconcile: BTreeMap<u64, usize>,
    /// A pod was deleted while still holding the tracking finalizer.
    deleted_tracked: bool,
    /// Every pod name ever observed live (a created pod shows up here).
    seen: BTreeSet<String>,
}

struct Counted {
    handle: Arc<Mutex<Option<ManagerHandle>>>,
    log: Arc<Mutex<RemovalLog>>,
}

impl Counted {
    fn job_stats(&self) -> rk_controller_runtime::ControllerStats {
        self.handle
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|h| h.stats(ControllerName::Job))
            .unwrap_or_default()
    }

    fn buckets(&self) -> Vec<usize> {
        self.log
            .lock()
            .unwrap()
            .per_reconcile
            .values()
            .copied()
            .collect()
    }

    fn deleted_tracked(&self) -> bool {
        self.log.lock().unwrap().deleted_tracked
    }

    fn seen(&self) -> BTreeSet<String> {
        self.log.lock().unwrap().seen.clone()
    }

    async fn stop(self, server: &FakeServer) {
        server.set_observer(|_| {});
        let h = self.handle.lock().unwrap().take().unwrap();
        stop(h).await;
    }
}

/// Starts a ONE-worker Job controller whose every tracking-finalizer
/// removal in `ns` is attributed to the reconcile issuing it. The pod LIST
/// is held until the handle is published (workers start only once every
/// cache synced, so no write can precede it) and the Job LIST was served
/// (the seeded pods resolve to their Job, never to orphan-pod keys).
///
/// The observer sees the LIVE (non-terminating) pods after every pod
/// write: a tracked pod still live but untracked lost its finalizer; one
/// that left the live set while tracked was deleted with it.
async fn start_counted(server: &FakeServer, ns: &'static str) -> Counted {
    let handle: Arc<Mutex<Option<ManagerHandle>>> = Arc::default();
    let log = Arc::new(Mutex::new(RemovalLog {
        tracked: server
            .list::<Pod>(Some(ns))
            .into_iter()
            .filter(|p| tracked(p) && p.metadata.deletion_timestamp.is_none())
            .map(|p| p.metadata.name)
            .collect(),
        ..RemovalLog::default()
    }));
    let (obs_handle, obs_log) = (Arc::clone(&handle), Arc::clone(&log));
    server.set_observer(move |pods| {
        let live: BTreeMap<&str, bool> = pods
            .iter()
            .filter(|p| p.metadata.namespace == ns)
            .map(|p| (p.metadata.name.as_str(), tracked(p)))
            .collect();
        let mut log = obs_log.lock().unwrap();
        let (mut released, mut deleted) = (0, false);
        log.tracked.retain(|name| match live.get(name.as_str()) {
            Some(true) => true,
            Some(false) => {
                released += 1;
                false
            }
            None => {
                deleted = true;
                false
            }
        });
        log.deleted_tracked |= deleted;
        for name in live.keys() {
            if !log.seen.contains(*name) {
                log.seen.insert((*name).to_owned());
            }
        }
        for (name, _) in live.iter().filter(|(_, t)| **t) {
            log.tracked.insert((*name).to_owned());
        }
        if released > 0 {
            let ordinal = obs_handle
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|h| h.stats(ControllerName::Job))
                .map_or(0, |s| s.reconciles);
            *log.per_reconcile.entry(ordinal).or_default() += released;
        }
    });
    let (_entered, release_pods) = server.pause_list("", "v1", "pods");
    let mut config = base_config(&[ControllerName::Job]);
    config.workers = 1;
    let h = ControllerManager::new(server.clone(), config)
        .start()
        .unwrap();
    *handle.lock().unwrap() = Some(h);
    eventually(server, ns, "Job LIST served", || {
        !server.list_log("batch", "jobs").is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    release_pods.notify_one();
    Counted { handle, log }
}

fn ignore_exit_42() -> Option<Box<PodFailurePolicy>> {
    Some(Box::new(PodFailurePolicy {
        rules: Some(vec![PodFailurePolicyRule {
            action: "Ignore".to_owned(),
            on_exit_codes: Some(Box::new(PodFailurePolicyOnExitCodesRequirement {
                container_name: None,
                operator: "In".to_owned(),
                values: Some(vec![42]),
            })),
            on_pod_conditions: Vec::new(),
            ..PodFailurePolicyRule::default()
        }]),
    }))
}

/// F-136: budget for each 1000-pod drain wait below. Healthy runs took
/// 20-42 s in total on loaded Colab debug builds (two waits), so the shared
/// 20 s default flaked while the drain was still progressing. Every
/// count/order assertion after the waits is unchanged; only the wall-clock
/// allowance grows.
const BULK_DRAIN: Duration = Duration::from_secs(120);

/// Astra R5 P1-5 (a): a suspended Job with 500 policy-`Ignore`d failed
/// pods AND 500 tracked active pods. Status tracking and the suspend
/// scale-down share ONE 500-removal budget: the first reconcile releases
/// exactly the 500 failed pods' finalizers and deletes no active pod (a
/// tracked pod is never deleted before its finalizer goes), the immediate
/// requeue drains the other 500 and deletes the active pods.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r6_job_suspended_sync_shares_one_finalizer_budget() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "r6a").await;
    let mut j = job("r6a", "sus", Some(1000), 500);
    j.spec.suspend = Some(true);
    j.spec.pod_failure_policy = ignore_exit_42();
    let j = server.create_now(j);
    for i in 0..500_u32 {
        let p = seed(&server, &j, &format!("f-{i:03}"), None, |_| {});
        terminate_at(
            &server,
            "r6a",
            &p.metadata.name,
            "Failed",
            42,
            Time::default(),
        );
    }
    for i in 0..500_u32 {
        seed(&server, &j, &format!("a-{i:03}"), None, |_| {});
    }
    let c = start_counted(&server, "r6a").await;
    eventually_within(
        &server,
        "r6a",
        "every finalizer drained",
        BULK_DRAIN,
        || all_pods(&server, "r6a", "sus").iter().all(|p| !tracked(p)),
    )
    .await;
    eventually_within(&server, "r6a", "active pods deleted", BULK_DRAIN, || {
        all_pods(&server, "r6a", "sus")
            .iter()
            .all(|p| p.status.phase == "Failed")
    })
    .await;
    let buckets = c.buckets();
    assert_eq!(buckets.iter().sum::<usize>(), 1000, "{buckets:?}");
    assert_eq!(
        buckets.first().copied(),
        Some(500),
        "first sync: exactly the failed pods' 500 removals ({buckets:?})"
    );
    assert!(
        buckets.iter().all(|&n| n <= 500),
        "one sync removed more than JOB_BURST finalizers: {buckets:?}"
    );
    assert!(
        !c.deleted_tracked(),
        "an active pod was deleted while still holding its tracking finalizer"
    );
    let stats = c.job_stats();
    assert!(stats.requeued_after >= 1, "no immediate requeue: {stats:?}");
    assert_eq!(stats.errors, 0, "{stats:?}");
    assert_eq!(
        all_pods(&server, "r6a", "sus").len(),
        500,
        "the failed pods stay"
    );
    let j = job_of(&server, "r6a", "sus");
    assert_eq!(j.status.failed, 0, "Ignore'd failures never count");
    c.stop(&server).await;
}

/// Astra R5 P1-5 (b): bulk orphan cleanup of a terminating Job with 600
/// tracked pods respects the per-sync budget: the first reconcile releases
/// exactly 500 and requeues at once, the second the remaining 100.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r6_job_bulk_orphan_cleanup_is_budgeted() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "r6b").await;
    let mut j = job("r6b", "gone", Some(1), 1);
    j.metadata.finalizers = vec![HOLD.to_owned()];
    let j = server.create_now(j);
    for i in 0..600_u32 {
        seed(&server, &j, &format!("o-{i:03}"), None, |p| {
            p.status.phase = "Succeeded".to_owned();
        });
    }
    server.delete_now::<Job>("r6b", "gone");
    assert!(
        job_of(&server, "r6b", "gone")
            .metadata
            .deletion_timestamp
            .is_some()
    );
    let c = start_counted(&server, "r6b").await;
    // The last pod write is visible before the worker publishes Done.
    // Wait for both before inspecting the per-reconcile counts and stats.
    eventually(&server, "r6b", "orphan cleanup finished", || {
        c.job_stats().succeeded >= 1 && all_pods(&server, "r6b", "gone").iter().all(|p| !tracked(p))
    })
    .await;
    // The second reconcile's releases are visible before it returns and is
    // counted: wait for the count, not just the pods.
    eventually(
        &server,
        "r6b",
        "the second reconcile settled to Done",
        || c.job_stats().succeeded >= 1,
    )
    .await;
    let buckets = c.buckets();
    assert_eq!(buckets, vec![500, 100], "removals per reconcile");
    let stats = c.job_stats();
    assert!(stats.requeued_after >= 1, "no immediate requeue: {stats:?}");
    assert_eq!(stats.errors, 0, "{stats:?}");
    update_retry::<Job, _>(&server, "r6b", "gone", |j| j.metadata.finalizers.clear());
    c.stop(&server).await;
}

// ---------------------------------------------------------------------------
// R6 P1 closers
// ---------------------------------------------------------------------------

/// Astra R6 P1-1: 600 tracked pods controlled by a (suspended) Job whose
/// labels no longer match its selector. Each release (controller ref AND
/// tracking finalizer, one write) spends the sync's shared budget: the
/// first reconcile releases exactly 500, the other 100 are deferred WHOLE
/// (still owned, still tracked — never a ref stripped next to a kept
/// finalizer) and drain on the immediate requeue.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_job_selector_mismatch_releases_are_budgeted() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "r7a").await;
    let mut j = job("r7a", "rel", Some(1), 1);
    j.spec.suspend = Some(true);
    let j = server.create_now(j);
    for i in 0..600_u32 {
        seed(&server, &j, &format!("m-{i:03}"), None, |p| {
            if let Some(l) = p.metadata.labels.as_mut() {
                l.remove(CONTROLLER_UID_LABEL);
            }
        });
    }
    let c = start_counted(&server, "r7a").await;
    eventually(&server, "r7a", "every mismatched pod released", || {
        all_pods(&server, "r7a", "rel")
            .iter()
            .all(|p| !tracked(p) && p.metadata.owner_references.is_empty())
    })
    .await;
    let buckets = c.buckets();
    assert_eq!(buckets, vec![500, 100], "releases per reconcile");
    let stats = c.job_stats();
    assert!(stats.requeued_after >= 1, "no immediate requeue: {stats:?}");
    assert_eq!(stats.errors, 0, "{stats:?}");
    assert_eq!(all_pods(&server, "r7a", "rel").len(), 600, "no pod deleted");
    c.stop(&server).await;
}

/// Astra R6 P1-2: a NonIndexed `completions: 1` Job with no active pod and
/// one tracked success already recorded in
/// `uncountedTerminatedPods.succeeded`, next to 500 tracked pods of a
/// previous same-name Job (other UID). Bulk orphan cleanup spends the
/// whole budget, so the success stays pending — yet it still counts: the
/// budget-exhausted sync creates NO replacement pod, and the next one
/// finalizes it and completes the Job with `succeeded == 1`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_job_pending_uncounted_success_is_never_relaunched() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "r7b").await;
    let j = server.create_now(job("r7b", "once", Some(1), 1));
    let mut old = j.clone();
    old.metadata.uid = "r7b-old-uid".to_owned();
    let mut seeded: BTreeSet<String> = BTreeSet::new();
    for i in 0..500_u32 {
        let p = seed(&server, &old, &format!("o-{i:03}"), None, |p| {
            p.status.phase = "Succeeded".to_owned();
        });
        seeded.insert(p.metadata.name);
    }
    let done = seed(&server, &j, "done", None, |_| {});
    seeded.insert(done.metadata.name.clone());
    terminate_at(&server, "r7b", "done", "Succeeded", 0, Time::default());
    let mut cur = job_of(&server, "r7b", "once");
    cur.status.uncounted_terminated_pods = Some(Box::new(UncountedTerminatedPods {
        succeeded: vec![done.metadata.uid.clone()],
        failed: Vec::new(),
    }));
    server.update_status_now(cur);
    let c = start_counted(&server, "r7b").await;
    eventually(&server, "r7b", "Job Complete with succeeded == 1", || {
        let j = job_of(&server, "r7b", "once");
        job_cond(&j, COMPLETE).is_some_and(|(s, _)| s == "True")
            && j.status.succeeded == 1
            && j.status
                .uncounted_terminated_pods
                .as_deref()
                .is_none_or(|u| u.succeeded.is_empty() && u.failed.is_empty())
    })
    .await;
    let buckets = c.buckets();
    assert_eq!(
        buckets.first().copied(),
        Some(500),
        "the first sync's orphan cleanup must exhaust the budget ({buckets:?})"
    );
    assert_eq!(buckets.iter().sum::<usize>(), 501, "{buckets:?}");
    let created: Vec<String> = c.seen().difference(&seeded).cloned().collect();
    assert!(
        created.is_empty(),
        "completed work re-launched: {created:?}"
    );
    assert_eq!(all_pods(&server, "r7b", "once").len(), 501);
    // (Per-pod orphan keys racing the bulk cleanup may conflict on the
    // stale cache and retry: no `errors == 0` claim here.)
    c.stop(&server).await;
}

// ---------------------------------------------------------------------------
// R7 P1 closers (directly-run Job controller)
// ---------------------------------------------------------------------------

type DirectJob = Controller<ObjectKey, JobController<FakeServer, LiveWriteSink<FakeServer>>>;

/// A Job controller run directly over `server` (no manager), exposing its
/// in-flight tracking-finalizer removals.
struct Direct {
    fin: FinalizerExpectations,
    ctrl: Arc<DirectJob>,
    inf_shut: ShutdownController,
    ctrl_shut: ShutdownController,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Direct {
    async fn stop(self) {
        self.ctrl_shut.shutdown();
        self.inf_shut.shutdown();
        for t in self.tasks {
            t.await.unwrap();
        }
    }
}

/// Starts the Job and pod informers over `server`, runs `before` once both
/// synced, then starts the Job controller and enqueues Job `ns/name`.
async fn start_direct(
    server: &FakeServer,
    ns: &str,
    name: &str,
    before: impl FnOnce(&JobInformers),
) -> Direct {
    let jobs = SharedIndexInformer::<Kube<Job>>::new(InformerConfig::new()).unwrap();
    let pods = SharedIndexInformer::<Kube<Pod>>::new(InformerConfig::new()).unwrap();
    let inf_shut = ShutdownController::new();
    let mut tasks = Vec::new();
    let (inf, client, sig) = (jobs.clone(), server.clone(), inf_shut.signal());
    tasks.push(tokio::spawn(async move {
        Box::pin(inf.run(&client, sig)).await.unwrap();
    }));
    let (inf, client, sig) = (pods.clone(), server.clone(), inf_shut.signal());
    tasks.push(tokio::spawn(async move {
        Box::pin(inf.run(&client, sig)).await.unwrap();
    }));
    jobs.wait_for_sync().await.unwrap();
    pods.wait_for_sync().await.unwrap();
    let inf = JobInformers { jobs, pods };
    before(&inf);
    let ctx = ControllerContext::new(
        server.clone(),
        LiveWriteSink::new(server.clone()),
        RequestContext::default(),
        RuntimeClock::default(),
    );
    let r = JobController::new(ctx, &inf, ControllerExpectations::new());
    let fin = r.finalizer_expectations();
    let ctrl = r
        .into_controller(ControllerConfig::new("r8-direct-job"), &inf)
        .unwrap();
    let ctrl_shut = ShutdownController::new();
    let (c, sig) = (Arc::clone(&ctrl), ctrl_shut.signal());
    tasks.push(tokio::spawn(async move {
        c.run(sig).await.unwrap();
    }));
    ctrl.enqueue(ObjectKey::namespaced(ns, name));
    Direct {
        fin,
        ctrl,
        inf_shut,
        ctrl_shut,
        tasks,
    }
}

fn mismatch(p: &mut Pod) {
    if let Some(l) = p.metadata.labels.as_mut() {
        l.remove(CONTROLLER_UID_LABEL);
    }
}

/// Astra R7 P1-1: a NonIndexed `completions: 1` Job whose only success
/// `done` — already recorded in `uncountedTerminatedPods.succeeded` — no
/// longer matches the selector (it still carries the controller ref and the
/// tracking finalizer), next to 500 tracked pods of a previous same-name
/// Job. Bulk orphan cleanup exhausts the budget, so `done`'s release is
/// deferred: that sync must NOT run `track` (which would take the missing
/// pod for finalized). Every Job version written before `done`'s release
/// keeps `succeeded == 0`, no `Complete`, and the UID still uncounted; the
/// next syncs release it and finish with `succeeded == 1`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_job_deferred_release_never_counts_its_pending_success() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "r8c").await;
    let j = server.create_now(job("r8c", "once", Some(1), 1));
    let mut old = j.clone();
    old.metadata.uid = "r8c-old-uid".to_owned();
    for i in 0..500_u32 {
        seed(&server, &old, &format!("o-{i:03}"), None, |p| {
            p.status.phase = "Succeeded".to_owned();
        });
    }
    let done = seed(&server, &j, "done", None, mismatch);
    terminate_at(&server, "r8c", "done", "Succeeded", 0, Time::default());
    let mut cur = job_of(&server, "r8c", "once");
    cur.status.uncounted_terminated_pods = Some(Box::new(UncountedTerminatedPods {
        succeeded: vec![done.metadata.uid.clone()],
        failed: Vec::new(),
    }));
    server.update_status_now(cur);
    let mut sub = None;
    let d = start_direct(&server, "r8c", "once", |inf| {
        sub = Some(
            inf.jobs
                .subscribe(SubscriptionConfig::new(4096).with_overflow_policy(OverflowPolicy::Wait))
                .unwrap(),
        );
    })
    .await;
    let versions: Arc<Mutex<Vec<Job>>> = Arc::default();
    let collector = {
        let (v, mut sub) = (Arc::clone(&versions), sub.unwrap());
        tokio::spawn(async move {
            while let Some(ev) = sub.recv().await {
                if let InformerEvent::Added(o) | InformerEvent::Modified { new: o, .. } = ev {
                    v.lock().unwrap().push(o.0.clone());
                }
            }
        })
    };
    let complete = |j: &Job| job_cond(j, COMPLETE).is_some_and(|(s, _)| s == "True");
    eventually(&server, "r8c", "Job Complete with succeeded == 1", || {
        let j = job_of(&server, "r8c", "once");
        complete(&j)
            && j.status.succeeded == 1
            && j.status
                .uncounted_terminated_pods
                .as_deref()
                .is_none_or(|u| u.succeeded.is_empty() && u.failed.is_empty())
    })
    .await;
    eventually(&server, "r8c", "Complete version observed", || {
        versions.lock().unwrap().iter().any(complete)
    })
    .await;
    let released = server.get::<Pod>("r8c", "done").unwrap();
    assert!(
        !tracked(&released) && released.metadata.owner_references.is_empty(),
        "done never released"
    );
    let released_at: u64 = released.metadata.resource_version.parse().unwrap();
    for v in versions.lock().unwrap().iter() {
        let rv: u64 = v.metadata.resource_version.parse().unwrap();
        if rv < released_at {
            assert_eq!(
                v.status.succeeded, 0,
                "counted at rv {rv}, before done's release at rv {released_at}"
            );
            assert!(!complete(v), "Complete at rv {rv} before done's release");
            assert!(
                v.status
                    .uncounted_terminated_pods
                    .as_deref()
                    .is_some_and(|u| u.succeeded.contains(&done.metadata.uid)),
                "done's UID dropped at rv {rv} before its release"
            );
        }
    }
    collector.abort();
    d.stop().await;
}

/// Astra R7 P1-2 (a): with pod watch events held (a stale cache), tracked
/// pod `a-rel` (selector mismatch) is released cleanly, then adopting the
/// orphan `b-orph` fails (its owner re-check GET errors). `a-rel`'s
/// in-flight removal must survive that failure: every retry skips it (a
/// stale re-release would 409 before reaching the adoption again).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_job_release_expectation_survives_a_later_claim_failure() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "r8a").await;
    let j = server.create_now(job("r8a", "j", Some(1), 1));
    let a = seed(&server, &j, "a-rel", None, mismatch);
    let mut b = owned_pod("r8a", "b-orph", "j", None);
    b.metadata
        .labels
        .get_or_insert_with(BTreeMap::new)
        .insert(CONTROLLER_UID_LABEL.to_owned(), j.metadata.uid.clone());
    server.create_now(b);
    let owner_gets = server.fail_gets_of("batch", "jobs", "j");
    let d = start_direct(&server, "r8a", "j", |_| {
        server.hold_watch_events("", "pods");
    })
    .await;
    let key = ObjectKey::namespaced("r8a", "j");
    eventually(&server, "r8a", "two failed adoption attempts", || {
        owner_gets.load(Ordering::SeqCst) >= 2 || d.ctrl.stats().errors >= 3
    })
    .await;
    assert!(
        owner_gets.load(Ordering::SeqCst) >= 2,
        "a retry never reached the adoption again (stale re-release of a-rel?): {:?}",
        d.ctrl.stats()
    );
    assert!(
        d.fin.pending(&key).contains(&a.metadata.uid),
        "a-rel's in-flight removal was cleared by b-orph's failure"
    );
    let live = server.get::<Pod>("r8a", "a-rel").unwrap();
    assert!(!tracked(&live) && live.metadata.owner_references.is_empty());
    server.clear_get_faults();
    server.release_watch_events("", "pods");
    eventually(&server, "r8a", "b-orph adopted, a-rel observed", || {
        server
            .get::<Pod>("r8a", "b-orph")
            .is_some_and(|b| tracked(&b) && !b.metadata.owner_references.is_empty())
            && d.fin.pending(&key).is_empty()
    })
    .await;
    d.stop().await;
}

/// F-183: `r8_job_release_expectation_survives_a_later_claim_failure` holds
/// pod watch events right after the informers' LIST; an informer watch opened
/// only AFTER the held write (a late watch under load) must not receive that
/// write by replay before the release. It did, so the release observation
/// legitimately cleared the expectation the test then asserted on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f183_a_watch_opened_during_a_hold_gets_held_events_only_on_release() {
    use rk_client_api::{CollectionRef, GroupVersionResource, RkClient, WatchOptions, WatchStream};
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "f183").await;
    let p = server.create_now(owned_pod("f183", "p", "j", None));
    let from = p.metadata.resource_version.clone();
    server.hold_watch_events("", "pods");
    let mut q = p.clone();
    q.metadata
        .labels
        .get_or_insert_with(BTreeMap::new)
        .insert("f183".to_owned(), "held".to_owned());
    let _updated = server.update_now(q);
    let col = CollectionRef::namespaced(GroupVersionResource::core_v1("pods"), "f183");
    let mut w = RkClient::watch(
        &server,
        &RequestContext::default(),
        &col,
        &WatchOptions::new().with_resource_version(from),
    )
    .await
    .unwrap();
    let early = tokio::time::timeout(Duration::from_millis(200), w.next_event()).await;
    assert!(
        early.is_err(),
        "a watch opened during the hold replayed the held write: {:?}",
        early.map(|e| e.map(|e| e.map(|e| matches!(e, ClientWatchEvent::Modified(_)))))
    );
    server.release_watch_events("", "pods");
    let ev = tokio::time::timeout(Duration::from_secs(5), w.next_event())
        .await
        .expect("the held write is delivered on release")
        .expect("stream open")
        .unwrap();
    assert!(matches!(ev, ClientWatchEvent::Modified(_)), "{ev:?}");
}

/// Astra R7 P1-2 (b): the release write of tracked pod `gone` (selector
/// mismatch) returns `404` — the pod vanished and the informer will never
/// deliver it again. Its in-flight removal is cleared at once instead of
/// staying pending forever.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_job_release_not_found_clears_its_expectation() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "r8b").await;
    let mut j = job("r8b", "j", Some(1), 1);
    j.spec.suspend = Some(true);
    let j = server.create_now(j);
    let gone = seed(&server, &j, "gone", None, mismatch);
    let d = start_direct(&server, "r8b", "j", |_| {
        server.remove_silent("", "pods", "r8b", "gone");
    })
    .await;
    let key = ObjectKey::namespaced("r8b", "j");
    eventually(&server, "r8b", "one clean sync", || {
        d.ctrl.stats().succeeded >= 1
    })
    .await;
    assert!(server.get::<Pod>("r8b", "gone").is_none());
    assert!(
        !d.fin.pending(&key).contains(&gone.metadata.uid),
        "a 404 release left its finalizer removal pending forever"
    );
    assert_eq!(d.ctrl.stats().errors, 0, "{:?}", d.ctrl.stats());
    d.stop().await;
}
