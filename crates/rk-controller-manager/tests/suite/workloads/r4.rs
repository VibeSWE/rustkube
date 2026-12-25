//! R4 regression tests for the Phase-2 workload controllers: one targeted
//! scenario per Astra 6.2 R3 P1 finding (NodeLifecycle P1-1, StatefulSet
//! P1-4, Job P1-2/3/5..10), on the manual runtime clock where time
//! matters. Pure-logic halves are also covered by unit tests next to the
//! code.

use std::collections::BTreeMap;
use std::time::Duration;

use rk_api_apps::{StatefulSet, StatefulSetPersistentVolumeClaimRetentionPolicy};
use rk_api_batch::{
    Job, PodFailurePolicy, PodFailurePolicyOnExitCodesRequirement, PodFailurePolicyRule,
    SuccessPolicy, SuccessPolicyRule,
};
use rk_api_coordination::{Lease, LeaseSpec};
use rk_api_core::{Node, PersistentVolumeClaim, Pod};
use rk_api_meta::{MicroTime, OwnerReference, Time};
use rk_client_api::{ClientWatchEvent, ContentFormat, RawObject, ResourceObject};
use rk_controller_manager::workloads::common::{NO_EXECUTE, NO_SCHEDULE, TAINT_UNREACHABLE};
use rk_controller_manager::workloads::job::{
    COMPLETE, CONTROLLER_UID_LABEL, FAILED, FAILURE_TARGET, JOB_COMPLETION_INDEX,
    JOB_INDEX_FAILURE_COUNT, JOB_INDEX_IGNORED_FAILURE_COUNT, JOB_TRACKING_FINALIZER,
    REASON_BACKOFF_LIMIT, REASON_FAILED_INDEXES, SUCCESS_CRITERIA_MET,
};
use rk_controller_manager::workloads::nodelifecycle::NODE_LEASE_NAMESPACE;
use rk_controller_manager::workloads::statefulset::POD_NAME_LABEL;
use rk_controller_manager::{ControllerName, Kube};

use super::super::fake::FakeServer;
use super::super::{base_config, consistently, eventually, make_ns, meta, start, stop};
use super::{
    Peer, SHORT, ZONE, claim_refs, claim_template, cond_of, config_with, controller_ref_to, job,
    job_cond, job_has, manual_clock, mark_ready_at, node, node_cond, node_has, owned_pod, pods_of,
    start_lifecycle, statefulset, terminate_at, tracked, update_retry, wall,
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

/// Astra R3 P1-1: the live Lease GET guarding an `Unknown` decision is
/// paused; a NEWER renewal then reaches the informer cache; the older GET
/// response is released. The post-GET recheck of the cache (against the
/// pre-GET heartbeat and the live response) defers the decision: the node
/// stays `Ready`, never `Unknown`, never tainted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r4_node_lifecycle_renewal_during_live_lease_get_defers_unknown() {
    let server = FakeServer::new();
    make_ns(&server, NODE_LEASE_NAMESPACE).await;
    let clock = manual_clock();
    for n in ["n1", "n2"] {
        let mut node = node(n, &[(ZONE, "z1")]);
        node.status.conditions = vec![node_cond("Ready", "True", wall(&clock))];
        server.create_now(node);
    }
    server.create_now(Lease {
        metadata: meta(NODE_LEASE_NAMESPACE, "n1"),
        spec: LeaseSpec {
            holder_identity: Some("n1".to_owned()),
            renew_time: Some(MicroTime::from_unix(1_000, 0)),
            ..LeaseSpec::default()
        },
        ..Lease::default()
    });
    // The first live read of n1's Lease reads the (old) Lease and parks.
    let (entered, deliver) = server.pause_get_response("coordination.k8s.io", "leases", "n1");
    let h = start_lifecycle(&server, &clock, |_| {}).await;
    let mut peer = Peer {
        server: &server,
        clock: &clock,
        node: "n2",
        pressure: false,
    };
    peer.heartbeat().await;
    let healthy = || {
        cond_of(&server, "n1", "Ready").is_some_and(|(s, _)| s == "True")
            && !node_has(&server, "n1", TAINT_UNREACHABLE, NO_SCHEDULE)
            && !node_has(&server, "n1", TAINT_UNREACHABLE, NO_EXECUTE)
    };
    // 60s > the 40s grace: n1's cached heartbeat expired, the live GET
    // starts (and parks with the OLD renewal).
    peer.advance(60).await;
    tokio::time::timeout(Duration::from_secs(20), entered.notified())
        .await
        .expect("live Lease GET started");
    // The kubelet renews; the informer delivers it while the GET is held.
    server.mutate_lease(NODE_LEASE_NAMESPACE, "n1", |l| {
        l.spec.renew_time = Some(MicroTime::from_unix(1_100, 0));
    });
    consistently("renewal reaches the informer", SHORT, healthy).await;
    // The stale response (renewal 1000) arrives last.
    deliver.notify_one();
    consistently("stale GET response never marks Unknown", SHORT, healthy).await;
    peer.advance(10).await;
    consistently("node stays Ready and untainted", SHORT, healthy).await;
    assert!(server.get::<Node>("", "n1").is_some());
    stop(h).await;
}

// ---------------------------------------------------------------------------
// StatefulSet
// ---------------------------------------------------------------------------

/// Astra R3 P1-4: under `Retain/Retain` a claim referencing the LIVE set
/// AND a previous incarnation of its pod (stale pod UID) is left untouched:
/// the live set ref is never scrubbed (which would leave only the dead pod
/// ref and let the garbage collector delete the retained claim).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r4_statefulset_retain_keeps_live_set_ref_next_to_stale_pod_ref() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "r4s").await;
    let mut sts = statefulset("r4s", "web", 1, "v1");
    sts.spec.volume_claim_templates = vec![claim_template("data")];
    sts.spec.persistent_volume_claim_retention_policy =
        Some(Box::new(StatefulSetPersistentVolumeClaimRetentionPolicy {
            when_deleted: "Retain".to_owned(),
            when_scaled: "Retain".to_owned(),
        }));
    let sts = server.create_now(sts);
    let refs = vec![
        controller_ref_to("StatefulSet", "apps/v1", "web", &sts.metadata.uid),
        OwnerReference {
            api_version: "v1".to_owned(),
            kind: "Pod".to_owned(),
            name: "web-0".to_owned(),
            uid: "previous-pod".to_owned(),
            controller: None,
            block_owner_deletion: Some(true),
        },
    ];
    let mut claim = PersistentVolumeClaim {
        metadata: meta("r4s", "data-web-0"),
        ..PersistentVolumeClaim::default()
    };
    claim.metadata.owner_references = refs.clone();
    let claim = server.create_now(claim);
    let h = start(&server, base_config(&[ControllerName::StatefulSet])).await;
    eventually(&server, "r4s", "web-0 created", || {
        server
            .get::<Pod>("r4s", "web-0")
            .is_some_and(|p| p.metadata.label(POD_NAME_LABEL) == Some("web-0"))
    })
    .await;
    // Running + Ready (long ago): OrderedReady reaches the claim-owner pass.
    mark_ready_at(&server, "r4s", "web-0", Time::from_unix_seconds(1_000_000));
    eventually(&server, "r4s", "web-0 ready observed", || {
        server
            .get::<StatefulSet>("r4s", "web")
            .is_some_and(|s| s.status.ready_replicas == 1)
    })
    .await;
    consistently("claim untouched, live set ref kept", SHORT, || {
        claim_refs(&server, "r4s", "data-web-0") == refs
            && server
                .get::<PersistentVolumeClaim>("r4s", "data-web-0")
                .is_some_and(|c| c.metadata.resource_version == claim.metadata.resource_version)
    })
    .await;
    assert!(server.get::<StatefulSet>("r4s", "web").is_some());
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

/// Every pod of `app`, terminating ones included.
fn all_pods(server: &FakeServer, ns: &str, app: &str) -> Vec<Pod> {
    server
        .list::<Pod>(Some(ns))
        .into_iter()
        .filter(|p| p.metadata.label("app") == Some(app))
        .collect()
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

fn job_of(server: &FakeServer, ns: &str, name: &str) -> Job {
    server.get::<Job>(ns, name).unwrap_or_default()
}

fn ann<'a>(p: &'a Pod, key: &str) -> Option<&'a str> {
    p.metadata.annotation(key)
}

/// A tracked pod of `job` for completion index `idx`, created directly
/// (before the controller runs), then given `phase` (container finished
/// at `finished`, zero: unset).
fn seed_pod(
    server: &FakeServer,
    job: &Job,
    name: &str,
    idx: u32,
    phase: &str,
    finished: Time,
    failures: Option<u32>,
) -> Pod {
    let ns = job.metadata.namespace.as_str();
    let app = job.metadata.name.as_str();
    let owner = controller_ref_to("Job", "batch/v1", app, &job.metadata.uid);
    let mut p = owned_pod(ns, name, app, Some(owner));
    let labels = p.metadata.labels.get_or_insert_with(BTreeMap::new);
    labels.insert(CONTROLLER_UID_LABEL.to_owned(), job.metadata.uid.clone());
    labels.insert(JOB_COMPLETION_INDEX.to_owned(), idx.to_string());
    let annotations = p.metadata.annotations.get_or_insert_with(BTreeMap::new);
    annotations.insert(JOB_COMPLETION_INDEX.to_owned(), idx.to_string());
    if let Some(f) = failures {
        annotations.insert(JOB_INDEX_FAILURE_COUNT.to_owned(), f.to_string());
    }
    p.metadata.finalizers = vec![JOB_TRACKING_FINALIZER.to_owned()];
    server.create_now(p);
    if !phase.is_empty() {
        terminate_at(server, ns, name, phase, 1, finished);
    }
    server.get::<Pod>(ns, name).unwrap()
}

/// Astra R3 P1-2: 501 indexes, `0..499` succeeded and index 500 failed
/// (exhausting `backoffLimitPerIndex: 0`) next to a `successPolicy` on
/// `0-499`. The status batch records only 500 pods per sync, yet the
/// termination decision covers the FULL snapshot: failed-index exhaustion
/// wins over the success policy — the Job fails, never `Complete`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r4_job_full_snapshot_failed_index_beats_success_policy() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "r4a").await;
    let mut j = indexed("r4a", "big", 501, 1);
    j.spec.backoff_limit_per_index = Some(0);
    j.spec.success_policy = Some(Box::new(SuccessPolicy {
        rules: Some(vec![SuccessPolicyRule {
            succeeded_indexes: Some("0-499".to_owned()),
            succeeded_count: None,
        }]),
    }));
    let j = server.create_now(j);
    for i in 0..500_u32 {
        seed_pod(
            &server,
            &j,
            &format!("a-{i:03}"),
            i,
            "Succeeded",
            Time::default(),
            None,
        );
    }
    // Sorted last: beyond the first 500-pod status batch.
    seed_pod(&server, &j, "z-500", 500, "Failed", Time::default(), None);
    let h = start(&server, base_config(&[ControllerName::Job])).await;
    eventually(&server, "r4a", "Job failed on its failed index", || {
        job_cond(&job_of(&server, "r4a", "big"), FAILED)
            .is_some_and(|(s, r)| s == "True" && r == REASON_FAILED_INDEXES)
    })
    .await;
    let done = job_of(&server, "r4a", "big");
    assert!(job_cond(&done, COMPLETE).is_none(), "{:?}", done.status);
    assert!(job_cond(&done, SUCCESS_CRITERIA_MET).is_none());
    assert_eq!(done.status.failed_indexes.as_deref(), Some("500"));
    assert_eq!(done.status.completed_indexes, "0-499");
    stop(h).await;
}

/// Astra R3 P1-3: `backoffLimit: 0` next to `backoffLimitPerIndex: 5`: the
/// failed pod of index 0 (its finalizer delayed for a replacement) counts
/// toward the global limit BEFORE replacements are planned — the Job fails
/// and NO replacement is created, even once the per-index backoff elapsed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r4_job_global_backoff_limit_counts_delayed_failures() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "r4b").await;
    let clock = manual_clock();
    let h = start(&server, config_with(&[ControllerName::Job], &clock)).await;
    let mut j = indexed("r4b", "g0", 1, 1);
    j.spec.backoff_limit = Some(0);
    j.spec.backoff_limit_per_index = Some(5);
    server.create_now(j);
    eventually(&server, "r4b", "index 0 started", || {
        all_pods(&server, "r4b", "g0").len() == 1
    })
    .await;
    let p0 = all_pods(&server, "r4b", "g0").remove(0);
    terminate_at(&server, "r4b", &p0.metadata.name, "Failed", 1, wall(&clock));
    eventually(&server, "r4b", "global backoff limit exceeded", || {
        job_cond(&job_of(&server, "r4b", "g0"), FAILURE_TARGET)
            .is_some_and(|(s, r)| s == "True" && r == REASON_BACKOFF_LIMIT)
    })
    .await;
    clock.advance(Duration::from_secs(30));
    eventually(&server, "r4b", "Job Failed", || {
        job_has(&server, "r4b", "g0", FAILED, "True")
    })
    .await;
    consistently("no replacement pod", SHORT, || {
        all_pods(&server, "r4b", "g0").len() == 1
    })
    .await;
    stop(h).await;
}

/// Astra R3 P1-5: Job `j` (UID `old`) is deleted; the pod informer already
/// holds a pod of the same-name replacement Job (UID `new`, managed
/// elsewhere) that the Job informer has not delivered. The queued sync of
/// the deleted Job routes its bulk orphan cleanup through the per-pod live
/// ownership check: a live GET sees `new` and the pod keeps its tracking
/// finalizer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r4_job_bulk_orphan_cleanup_checks_the_live_owner() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "r4c").await;
    let h = start(&server, base_config(&[ControllerName::Job])).await;
    let mut old = job("r4c", "j", Some(1), 1);
    old.spec.suspend = Some(true);
    let old = server.create_now(old);
    eventually(&server, "r4c", "old Job synced", || {
        job_has(&server, "r4c", "j", "Suspended", "True")
    })
    .await;
    let old = server.get::<Job>("r4c", "j").unwrap_or(old);
    // From here the Job informer lags: the deletion of `old` and the
    // creation of `new` are not delivered.
    server.hold_watch_events("batch", "jobs");
    server.delete_now::<Job>("r4c", "j");
    let mut new = job("r4c", "j", Some(1), 1);
    new.spec.managed_by = Some("example.com/other-controller".to_owned());
    let new = server.create_now(new);
    assert_ne!(new.metadata.uid, old.metadata.uid);
    let mut p = owned_pod(
        "r4c",
        "new-pod",
        "j",
        Some(controller_ref_to("Job", "batch/v1", "j", &new.metadata.uid)),
    );
    p.metadata.finalizers = vec![JOB_TRACKING_FINALIZER.to_owned()];
    server.create_now(p);
    let gets = || server.gets_of("batch", "jobs", "j");
    // The per-pod orphan path already checks the live owner.
    eventually(&server, "r4c", "orphan pod live-checked", || gets() >= 1).await;
    let g0 = gets();
    // Only the deletion of `old` reaches the Job informer: the queued sync
    // of `j` finds no cached Job (bulk cleanup of every UID).
    let mut gone = old.clone();
    let rv: u64 = gone.metadata.resource_version.parse().unwrap_or(0) + 1;
    gone.metadata.resource_version = rv.to_string();
    let raw = RawObject::from_body(Kube::new(gone).encode(ContentFormat::Json).unwrap())
        .with_resource_version(rv.to_string());
    server.push_raw_watch_event("batch", "v1", "jobs", &ClientWatchEvent::Deleted(raw));
    eventually(&server, "r4c", "bulk cleanup read the live Job", || {
        gets() > g0
    })
    .await;
    consistently("replacement Job's pod keeps its finalizer", SHORT, || {
        server
            .get::<Pod>("r4c", "new-pod")
            .is_some_and(|p| tracked(&p))
    })
    .await;
    server.release_watch_events("batch", "jobs");
    stop(h).await;
}

/// Astra R3 P1-6: `parallelism: 2`, `podReplacementPolicy: Failed` and two
/// active pods for index 0: the sync deletes the duplicate and creates
/// NOTHING while it is still nonterminal (never 3 nonterminal pods); once
/// it is gone, index 1 starts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r4_job_duplicate_deletion_ends_the_management_pass() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "r4d").await;
    let mut j = indexed("r4d", "dup", 2, 2);
    j.spec.pod_replacement_policy = Some("Failed".to_owned());
    let j = server.create_now(j);
    for n in ["dup-0-a", "dup-0-b"] {
        seed_pod(&server, &j, n, 0, "", Time::default(), None);
        hold(&server, "r4d", n);
    }
    let h = start(&server, base_config(&[ControllerName::Job])).await;
    eventually(&server, "r4d", "duplicate deleted", || {
        all_pods(&server, "r4d", "dup")
            .iter()
            .any(|p| p.metadata.deletion_timestamp.is_some())
    })
    .await;
    consistently(
        "no index-1 pod next to the terminating duplicate",
        SHORT,
        || all_pods(&server, "r4d", "dup").len() == 2,
    )
    .await;
    let victim = all_pods(&server, "r4d", "dup")
        .into_iter()
        .find(|p| p.metadata.deletion_timestamp.is_some())
        .unwrap();
    let keeper = all_pods(&server, "r4d", "dup")
        .into_iter()
        .find(|p| p.metadata.deletion_timestamp.is_none())
        .unwrap();
    release(&server, "r4d", &victim.metadata.name);
    eventually(
        &server,
        "r4d",
        "index 1 started once the duplicate is gone",
        || {
            by_index(&server, "r4d", "dup")
                .keys()
                .copied()
                .collect::<Vec<_>>()
                == [0, 1]
        },
    )
    .await;
    release(&server, "r4d", &keeper.metadata.name);
    stop(h).await;
}

/// Astra R3 P1-7 (a): under the default `TerminatingOrFailed`, a deleted
/// Running pod failed (the reconciliation predicate): its replacement
/// carries the incremented failure count, and the next such failure trips
/// `backoffLimitPerIndex: 1`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r4_job_terminating_failure_count_transfers() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "r4e").await;
    let clock = manual_clock();
    let h = start(&server, config_with(&[ControllerName::Job], &clock)).await;
    let mut j = indexed("r4e", "tf", 1, 1);
    j.spec.backoff_limit_per_index = Some(1);
    server.create_now(j);
    eventually(&server, "r4e", "index 0 started", || {
        by_index(&server, "r4e", "tf").len() == 1
    })
    .await;
    let p0 = by_index(&server, "r4e", "tf")[&0].clone();
    mark_ready_at(&server, "r4e", &p0.metadata.name, wall(&clock));
    hold(&server, "r4e", &p0.metadata.name);
    server.delete_now::<Pod>("r4e", &p0.metadata.name);
    clock.advance(Duration::from_secs(30));
    eventually(
        &server,
        "r4e",
        "replacement carries failure count 1",
        || {
            by_index(&server, "r4e", "tf")
                .get(&0)
                .is_some_and(|p| ann(p, JOB_INDEX_FAILURE_COUNT) == Some("1"))
        },
    )
    .await;
    let p1 = by_index(&server, "r4e", "tf")[&0].clone();
    hold(&server, "r4e", &p1.metadata.name);
    server.delete_now::<Pod>("r4e", &p1.metadata.name);
    clock.advance(Duration::from_secs(60));
    eventually(&server, "r4e", "backoffLimitPerIndex tripped", || {
        let j = job_of(&server, "r4e", "tf");
        j.status.failed_indexes.as_deref() == Some("0")
            && job_cond(&j, FAILURE_TARGET)
                .is_some_and(|(s, r)| s == "True" && r == REASON_FAILED_INDEXES)
    })
    .await;
    consistently("no third attempt", SHORT, || {
        by_index(&server, "r4e", "tf").is_empty()
    })
    .await;
    release(&server, "r4e", &p0.metadata.name);
    release(&server, "r4e", &p1.metadata.name);
    stop(h).await;
}

/// Astra R3 P1-7 (b): repeated policy-`Ignore` failures increment the
/// ignored-failure count carried to each replacement, and the per-index
/// backoff doubles with it (10s -> 20s -> 40s).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r4_job_ignored_failures_double_the_index_backoff() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "r4f").await;
    let clock = manual_clock();
    let h = start(&server, config_with(&[ControllerName::Job], &clock)).await;
    let mut j = indexed("r4f", "ig", 1, 1);
    j.spec.backoff_limit_per_index = Some(3);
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
    server.create_now(j);
    let current = || by_index(&server, "r4f", "ig").get(&0).cloned();
    eventually(&server, "r4f", "index 0 started", || current().is_some()).await;
    for (ignored, wait) in [(1_u32, 10_u64), (2, 20), (3, 40)] {
        let p = current().unwrap();
        terminate_at(&server, "r4f", &p.metadata.name, "Failed", 42, wall(&clock));
        eventually(&server, "r4f", "Ignore failure observed", || {
            current().is_none() && job_of(&server, "r4f", "ig").status.active == 0
        })
        .await;
        clock.advance(Duration::from_secs(wait / 2));
        consistently("still backing off", SHORT, || current().is_none()).await;
        clock.advance(Duration::from_secs(wait / 2));
        let want = ignored.to_string();
        eventually(&server, "r4f", "retried with the ignored count", || {
            current().is_some_and(|p| {
                ann(&p, JOB_INDEX_IGNORED_FAILURE_COUNT) == Some(want.as_str())
                    && ann(&p, JOB_INDEX_FAILURE_COUNT) == Some("0")
            })
        })
        .await;
    }
    assert!(job_cond(&job_of(&server, "r4f", "ig"), FAILED).is_none());
    stop(h).await;
}

/// Astra R3 P1-8: a cold-started controller finds a failed index whose
/// 600s backoff (7th failure) already elapsed by its PERSISTED finish
/// time: the replacement is created on the first sync, no fresh wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r4_job_cold_start_resumes_an_elapsed_index_backoff() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "r4g").await;
    let clock = manual_clock();
    let mut j = indexed("r4g", "cs", 1, 1);
    j.spec.backoff_limit_per_index = Some(10);
    let j = server.create_now(j);
    let finished = Time::from_unix_seconds(wall(&clock).unix_seconds() - 700);
    let failed = seed_pod(&server, &j, "cs-0-old", 0, "Failed", finished, Some(6));
    let h = start(&server, config_with(&[ControllerName::Job], &clock)).await;
    eventually(
        &server,
        "r4g",
        "replacement created without a new wait",
        || {
            by_index(&server, "r4g", "cs")
                .get(&0)
                .is_some_and(|p| ann(p, JOB_INDEX_FAILURE_COUNT) == Some("7"))
        },
    )
    .await;
    eventually(&server, "r4g", "predecessor released", || {
        server
            .get::<Pod>("r4g", &failed.metadata.name)
            .is_none_or(|p| !tracked(&p))
    })
    .await;
    stop(h).await;
}

/// Astra R3 P1-9: a failed pod and an already `Succeeded` replacement of
/// index 0 are seen together: the succeeded index never delays its failed
/// predecessor — its tracking finalizer goes at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r4_job_succeeded_index_releases_its_failed_predecessor() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "r4h").await;
    let clock = manual_clock();
    let mut j = indexed("r4h", "sp", 2, 1);
    j.spec.backoff_limit_per_index = Some(3);
    let j = server.create_now(j);
    let failed = seed_pod(&server, &j, "sp-0-a", 0, "Failed", wall(&clock), None);
    seed_pod(&server, &j, "sp-0-b", 0, "Succeeded", wall(&clock), Some(1));
    let h = start(&server, config_with(&[ControllerName::Job], &clock)).await;
    eventually(&server, "r4h", "failed predecessor released", || {
        server
            .get::<Pod>("r4h", &failed.metadata.name)
            .is_none_or(|p| !tracked(&p))
    })
    .await;
    eventually(&server, "r4h", "index 0 completed, index 1 running", || {
        let j = job_of(&server, "r4h", "sp");
        j.status.completed_indexes == "0"
            && j.status.failed == 1
            && by_index(&server, "r4h", "sp").contains_key(&1)
    })
    .await;
    stop(h).await;
}

/// Astra R3 P1-10: the Job controller's removal order is upstream
/// `ActivePods` (no node-crowding rank): two long-Ready pods on `node-a`
/// and one newly Ready pod on `node-b` — lowering parallelism removes the
/// newly Ready pod.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r4_job_scale_down_uses_the_active_pods_order() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "r4i").await;
    let clock = manual_clock();
    let h = start(&server, config_with(&[ControllerName::Job], &clock)).await;
    server.create_now(job("r4i", "sd", None, 3));
    eventually(&server, "r4i", "3 pods", || {
        all_pods(&server, "r4i", "sd").len() == 3
    })
    .await;
    let mut pods = all_pods(&server, "r4i", "sd");
    pods.sort_by(|a, b| a.metadata.name.cmp(&b.metadata.name));
    let long_ago = Time::from_unix_seconds(wall(&clock).unix_seconds() - 10_000);
    let placement = [
        ("node-a", long_ago),
        ("node-a", long_ago),
        ("node-b", wall(&clock)),
    ];
    for (p, (node, ready_at)) in pods.iter().zip(placement) {
        update_retry::<Pod, _>(&server, "r4i", &p.metadata.name, |p| {
            node.clone_into(&mut p.spec.node_name);
        });
        mark_ready_at(&server, "r4i", &p.metadata.name, ready_at);
    }
    eventually(&server, "r4i", "3 ready observed", || {
        job_of(&server, "r4i", "sd").status.ready == Some(3)
    })
    .await;
    update_retry::<Job, _>(&server, "r4i", "sd", |j| j.spec.parallelism = Some(2));
    let newest = pods[2].metadata.name.clone();
    eventually(&server, "r4i", "newly Ready node-b pod removed", || {
        server
            .get::<Pod>("r4i", &newest)
            .is_none_or(|p| p.metadata.deletion_timestamp.is_some())
    })
    .await;
    consistently("long-Ready node-a pods kept", SHORT, || {
        pods[..2].iter().all(|p| {
            server
                .get::<Pod>("r4i", &p.metadata.name)
                .is_some_and(|p| p.metadata.deletion_timestamp.is_none())
        })
    })
    .await;
    stop(h).await;
}
