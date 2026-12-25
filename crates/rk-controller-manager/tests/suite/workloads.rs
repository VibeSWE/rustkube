//! Phase-2 workload controllers end-to-end (DaemonSet, StatefulSet, Job,
//! Disruption, NodeLifecycle) inside a real `ControllerManager` against the
//! fake API server. Time-dependent behaviour runs on a manual
//! `RuntimeClock` (no real sleeps beyond the polling in `eventually`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rk_api_apps::{
    ControllerRevision, DaemonSet, Deployment, ReplicaSet, RollingUpdateDaemonSet,
    RollingUpdateStatefulSetStrategy, StatefulSet, StatefulSetPersistentVolumeClaimRetentionPolicy,
};
use rk_api_batch::{
    Job, PodFailurePolicy, PodFailurePolicyOnExitCodesRequirement, PodFailurePolicyRule,
};
use rk_api_core::{
    Affinity, ContainerState, ContainerStateTerminated, ContainerStatus, Node, NodeAffinity,
    NodeCondition, NodeSelector, NodeSelectorRequirement, NodeSelectorTerm, PersistentVolumeClaim,
    Pod, PodCondition, Taint, Toleration,
};
use rk_api_meta::{IntOrString, ObjectMeta, OwnerReference, Time};
use rk_api_policy::PodDisruptionBudget;
use rk_controller_manager::util::now_time;
use rk_controller_manager::workloads::common::{
    NO_EXECUTE, NO_SCHEDULE, TAINT_MEMORY_PRESSURE, TAINT_NOT_READY, TAINT_UNREACHABLE,
    TAINT_UNSCHEDULABLE,
};
use rk_controller_manager::workloads::daemonset::target_node;
use rk_controller_manager::workloads::history::CONTROLLER_REVISION_HASH_LABEL;
use rk_controller_manager::workloads::job::{
    COMPLETE, FAILED, JOB_COMPLETION_INDEX, JOB_TRACKING_FINALIZER, SUCCESS_CRITERIA_MET, SUSPENDED,
};
use rk_controller_manager::workloads::statefulset::{POD_INDEX_LABEL, POD_NAME_LABEL};
use rk_controller_manager::{ControllerManagerConfig, ControllerName, ManagerHandle};
use rk_controller_runtime::{ManualRuntimeClock, RuntimeClock};

use super::fake::{FAKE_NODE, FakeServer};
use super::{
    base_config, consistently, eventually, labels, make_ns, meta, owned_by, selector, start, stop,
    template,
};

mod a2_r2;
mod cd4;
mod conf_workloads;
mod dst;
mod k138;
mod r2;
mod r3;
mod r4;
mod r5;
mod r8;

const ZONE: &str = "topology.kubernetes.io/zone";
const SHORT: Duration = Duration::from_millis(300);

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

/// Paused manual clock whose wall time starts at the real "now" (the fake
/// server stamps creation / deletion / kubelet times with real time).
fn manual_clock() -> Arc<ManualRuntimeClock> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    ManualRuntimeClock::with_offsets(Duration::ZERO, i64::try_from(secs).unwrap())
}

fn config_with(
    controllers: &[ControllerName],
    clock: &Arc<ManualRuntimeClock>,
) -> ControllerManagerConfig {
    let mut cfg = base_config(controllers);
    cfg.clock = RuntimeClock::Manual(Arc::clone(clock));
    cfg
}

fn wall(clock: &Arc<ManualRuntimeClock>) -> Time {
    now_time(&RuntimeClock::Manual(Arc::clone(clock)))
}

fn image(p: &Pod) -> String {
    p.spec
        .containers
        .as_ref()
        .and_then(|c| c.first())
        .map(|c| c.image.clone())
        .unwrap_or_default()
}

fn pods_of(server: &FakeServer, ns: &str, app: &str) -> Vec<Pod> {
    server
        .list::<Pod>(Some(ns))
        .into_iter()
        .filter(|p| p.metadata.deletion_timestamp.is_none())
        .filter(|p| p.metadata.label("app") == Some(app))
        .collect()
}

fn names(pods: &[Pod]) -> BTreeSet<String> {
    pods.iter().map(|p| p.metadata.name.clone()).collect()
}

fn ready_condition(ready: bool, at: Time) -> PodCondition {
    PodCondition {
        type_: "Ready".to_owned(),
        status: if ready { "True" } else { "False" }.to_owned(),
        last_transition_time: at,
        ..PodCondition::default()
    }
}

/// Kubelet stand-in: `Running` + `Ready` (transition at `at`).
fn mark_ready_at(server: &FakeServer, ns: &str, name: &str, at: Time) {
    let mut pod = server.get::<Pod>(ns, name).unwrap();
    "Running".clone_into(&mut pod.status.phase);
    pod.status.conditions = vec![ready_condition(true, at)];
    server.update_status_now(pod);
}

/// Ready since long ago (a zero `lastTransitionTime` is never Available
/// under `minReadySeconds`).
fn mark_ready(server: &FakeServer, ns: &str, name: &str) {
    mark_ready_at(server, ns, name, Time::from_unix_seconds(1_000_000));
}

fn mark_all_ready(server: &FakeServer, pods: &[Pod]) {
    for p in pods.iter().filter(|p| p.status.phase.is_empty()) {
        mark_ready(server, &p.metadata.namespace, &p.metadata.name);
    }
}

fn set_pod_not_ready(server: &FakeServer, ns: &str, name: &str) {
    let mut pod = server.get::<Pod>(ns, name).unwrap();
    pod.status.conditions = vec![ready_condition(false, Time::default())];
    server.update_status_now(pod);
}

/// Terminates `name` in `phase` with container `c` exiting `code`.
fn terminate(server: &FakeServer, ns: &str, name: &str, phase: &str, code: i32) {
    terminate_at(server, ns, name, phase, code, Time::default());
}

/// [`terminate`] with the container's persisted `finishedAt` (and the
/// `Ready=False` transition) at `at` — the per-index Job backoff runs from
/// it (zero: not recorded).
fn terminate_at(server: &FakeServer, ns: &str, name: &str, phase: &str, code: i32, at: Time) {
    let mut pod = server.get::<Pod>(ns, name).unwrap();
    phase.clone_into(&mut pod.status.phase);
    pod.status.conditions = vec![ready_condition(false, at)];
    pod.status.container_statuses = vec![ContainerStatus {
        name: "c".to_owned(),
        state: ContainerState {
            terminated: Some(Box::new(ContainerStateTerminated {
                exit_code: code,
                finished_at: at,
                ..ContainerStateTerminated::default()
            })),
            ..ContainerState::default()
        },
        ..ContainerStatus::default()
    }];
    server.update_status_now(pod);
}

fn node(name: &str, lbls: &[(&str, &str)]) -> Node {
    Node {
        metadata: ObjectMeta {
            name: name.to_owned(),
            labels: Some(labels(lbls)),
            ..ObjectMeta::default()
        },
        ..Node::default()
    }
}

fn taint(key: &str, effect: &str) -> Taint {
    Taint {
        key: key.to_owned(),
        effect: effect.to_owned(),
        ..Taint::default()
    }
}

fn has_taint(n: &Node, key: &str, effect: &str) -> bool {
    n.spec
        .taints
        .iter()
        .any(|t| t.key == key && t.effect == effect)
}

/// Spec update with conflict retries (controllers write concurrently).
fn update_retry<T, F>(server: &FakeServer, ns: &str, name: &str, f: F)
where
    T: rk_controller_manager::ApiKind,
    rk_controller_manager::Kube<T>: super::fake::Obj,
    F: Fn(&mut T),
{
    for _ in 0..1000 {
        let mut cur = server.get::<T>(ns, name).unwrap();
        f(&mut cur);
        if server.try_update_now(cur).is_ok() {
            return;
        }
        std::thread::yield_now();
    }
    panic!("update of {ns}/{name} kept conflicting");
}

fn owned_crs(server: &FakeServer, ns: &str, uid: &str) -> Vec<ControllerRevision> {
    server
        .list::<ControllerRevision>(Some(ns))
        .into_iter()
        .filter(|cr| owned_by(&cr.metadata, uid))
        .collect()
}

#[derive(Default)]
struct LogState {
    live: BTreeSet<String>,
    deleted: Vec<String>,
    created: Vec<String>,
}

/// Records the order in which pods (`name@image`) disappear and appear.
#[derive(Clone, Default)]
struct PodLog {
    inner: Arc<Mutex<LogState>>,
}

impl PodLog {
    fn install(server: &FakeServer, ns: &str) -> Self {
        let log = Self::default();
        let l = log.clone();
        let ns = ns.to_owned();
        server.set_observer(move |pods| {
            let now: BTreeSet<String> = pods
                .iter()
                .filter(|p| p.metadata.namespace == ns)
                .map(|p| format!("{}@{}", p.metadata.name, image(p)))
                .collect();
            let mut g = l.inner.lock().unwrap();
            let gone: Vec<String> = g.live.difference(&now).cloned().collect();
            let new: Vec<String> = now.difference(&g.live).cloned().collect();
            g.deleted.extend(gone);
            g.created.extend(new);
            g.live = now;
        });
        log
    }

    fn deleted(&self) -> Vec<String> {
        self.inner.lock().unwrap().deleted.clone()
    }

    fn created(&self) -> Vec<String> {
        self.inner.lock().unwrap().created.clone()
    }
}

// ---------------------------------------------------------------------------
// DaemonSet
// ---------------------------------------------------------------------------

fn daemonset(ns: &str, name: &str, img: &str) -> DaemonSet {
    let mut ds = DaemonSet {
        metadata: meta(ns, name),
        ..DaemonSet::default()
    };
    ds.spec.selector = selector(name);
    ds.spec.template = template(name, img);
    ds
}

/// `(desired, current, ready, available, updated, misscheduled,
/// unavailable)`.
type DsCounts = (i32, i32, i32, i32, i32, i32, i32);

fn ds_status_is(server: &FakeServer, ns: &str, name: &str, want: DsCounts) -> bool {
    server.get::<DaemonSet>(ns, name).is_some_and(|d| {
        let s = &d.status;
        (
            s.desired_number_scheduled,
            s.current_number_scheduled,
            s.number_ready,
            s.number_available,
            s.updated_number_scheduled,
            s.number_misscheduled,
            s.number_unavailable,
        ) == want
            && s.observed_generation == d.metadata.generation
    })
}

fn nodes_of(pods: &[Pod]) -> BTreeSet<String> {
    pods.iter()
        .filter_map(|p| target_node(p).map(str::to_owned))
        .collect()
}

fn set_of(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

/// Node selector, required node affinity, taints/tolerations, node add /
/// remove, hash + `ControllerRevision`, and every status counter.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemonset_places_pods_by_selector_affinity_taints_and_tracks_nodes() {
    let server = FakeServer::new();
    make_ns(&server, "ds").await;
    server.create_now(node("n1", &[("role", "worker")]));
    let mut n2 = node("n2", &[("role", "worker")]);
    n2.spec.taints = vec![Taint {
        value: "x".to_owned(),
        ..taint("dedicated", NO_SCHEDULE)
    }];
    server.create_now(n2);
    server.create_now(node("n3", &[("role", "worker"), (ZONE, "b")]));
    server.create_now(node("n4", &[("role", "infra")]));
    let h = start(&server, base_config(&[ControllerName::DaemonSet])).await;

    let mut ds = daemonset("ds", "agent", "v1");
    ds.spec.template.spec.node_selector = Some(labels(&[("role", "worker")]));
    let ds = server.create_now(ds);
    eventually(&server, "ds", "agent on n1+n3 with full status", || {
        nodes_of(&pods_of(&server, "ds", "agent")) == set_of(&["n1", "n3"])
            && ds_status_is(&server, "ds", "agent", (2, 2, 2, 2, 2, 0, 0))
    })
    .await;
    let crs = owned_crs(&server, "ds", &ds.metadata.uid);
    assert_eq!(crs.len(), 1);
    let hash = crs[0]
        .metadata
        .label(CONTROLLER_REVISION_HASH_LABEL)
        .unwrap()
        .to_owned();
    assert_eq!(crs[0].revision, 1);
    for p in pods_of(&server, "ds", "agent") {
        assert!(owned_by(&p.metadata, &ds.metadata.uid));
        assert_eq!(
            p.metadata.label(CONTROLLER_REVISION_HASH_LABEL),
            Some(hash.as_str())
        );
        // Upstream `daemonset_util.go:35,115`: `pod-template-generation` is
        // omitted unless `deprecated.daemonset.template.generation` is set.
        assert_eq!(p.metadata.label("pod-template-generation"), None);
        assert!(
            p.spec.tolerations.iter().any(|t| t.key == TAINT_NOT_READY
                && t.effect == NO_EXECUTE
                && t.operator == "Exists")
        );
        let field = p
            .spec
            .affinity
            .as_ref()
            .and_then(|a| a.node_affinity.as_ref())
            .and_then(|n| {
                n.required_during_scheduling_ignored_during_execution
                    .as_ref()
            })
            .and_then(|s| s.node_selector_terms.as_ref())
            .and_then(|t| t.first())
            .and_then(|t| t.match_fields.first())
            .cloned()
            .unwrap();
        assert_eq!(field.key, "metadata.name");
        assert_eq!(field.values, vec![p.spec.node_name]);
    }

    // Required node affinity: only the zone-b node.
    let mut zonal = daemonset("ds", "zonal", "v1");
    zonal.spec.template.spec.affinity = Some(Box::new(Affinity {
        node_affinity: Some(Box::new(NodeAffinity {
            required_during_scheduling_ignored_during_execution: Some(Box::new(NodeSelector {
                node_selector_terms: Some(vec![NodeSelectorTerm {
                    match_expressions: vec![NodeSelectorRequirement {
                        key: ZONE.to_owned(),
                        operator: "In".to_owned(),
                        values: vec!["b".to_owned()],
                    }],
                    match_fields: Vec::new(),
                }]),
            })),
            ..NodeAffinity::default()
        })),
        ..Affinity::default()
    }));
    server.create_now(zonal);
    eventually(&server, "ds", "zonal only on n3", || {
        nodes_of(&pods_of(&server, "ds", "zonal")) == set_of(&["n3"])
            && ds_status_is(&server, "ds", "zonal", (1, 1, 1, 1, 1, 0, 0))
    })
    .await;

    // Node add / remove.
    server.create_now(node("n5", &[("role", "worker")]));
    eventually(&server, "ds", "agent follows the new node", || {
        nodes_of(&pods_of(&server, "ds", "agent")) == set_of(&["n1", "n3", "n5"])
            && ds_status_is(&server, "ds", "agent", (3, 3, 3, 3, 3, 0, 0))
    })
    .await;
    server.delete_now::<Node>("", "n1");
    eventually(&server, "ds", "pod of the removed node is deleted", || {
        nodes_of(&pods_of(&server, "ds", "agent")) == set_of(&["n3", "n5"])
            && ds_status_is(&server, "ds", "agent", (2, 2, 2, 2, 2, 0, 0))
    })
    .await;

    // Tolerating the dedicated taint lands a pod on n2 (new revision).
    update_retry::<DaemonSet, _>(&server, "ds", "agent", |d| {
        d.spec.template.spec.tolerations = vec![Toleration {
            key: "dedicated".to_owned(),
            operator: "Exists".to_owned(),
            effect: NO_SCHEDULE.to_owned(),
            ..Toleration::default()
        }];
    });
    eventually(&server, "ds", "agent tolerates n2 and rolls", || {
        let crs = owned_crs(&server, "ds", &ds.metadata.uid);
        let Some(newest) = crs.iter().max_by_key(|c| c.revision) else {
            return false;
        };
        let Some(nh) = newest.metadata.label(CONTROLLER_REVISION_HASH_LABEL) else {
            return false;
        };
        let pods = pods_of(&server, "ds", "agent");
        nh != hash
            && nodes_of(&pods) == set_of(&["n2", "n3", "n5"])
            && pods
                .iter()
                .all(|p| p.metadata.label(CONTROLLER_REVISION_HASH_LABEL) == Some(nh))
            && ds_status_is(&server, "ds", "agent", (3, 3, 3, 3, 3, 0, 0))
    })
    .await;
    assert_eq!(owned_crs(&server, "ds", &ds.metadata.uid).len(), 2);

    // A NoSchedule taint the pod does not tolerate: keeps running but is
    // misscheduled.
    update_retry::<Node, _>(&server, "", "n3", |n| {
        n.spec.taints.push(taint("maintenance", NO_SCHEDULE));
    });
    eventually(&server, "ds", "n3 pod misscheduled", || {
        nodes_of(&pods_of(&server, "ds", "agent")) == set_of(&["n2", "n3", "n5"])
            && ds_status_is(&server, "ds", "agent", (2, 2, 2, 2, 2, 1, 0))
    })
    .await;
    // A NoExecute taint the pod does not tolerate evicts it.
    update_retry::<Node, _>(&server, "", "n3", |n| {
        n.spec.taints.push(taint("evict", NO_EXECUTE));
    });
    eventually(&server, "ds", "n3 pod removed", || {
        nodes_of(&pods_of(&server, "ds", "agent")) == set_of(&["n2", "n5"])
            && ds_status_is(&server, "ds", "agent", (2, 2, 2, 2, 2, 0, 0))
    })
    .await;
    stop(h).await;
}

/// ControllerRef rules: orphans are adopted (after a live owner re-check),
/// pods controlled by someone else are never hijacked, other namespaces
/// are never touched, and a pod whose labels stop matching is released.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemonset_adopts_orphans_releases_mismatches_and_never_hijacks() {
    let server = FakeServer::new();
    make_ns(&server, "own").await;
    make_ns(&server, "other").await;
    server.create_now(node("o1", &[("role", "worker")]));
    let mut ds = daemonset("own", "agent", "v1");
    ds.spec.template.spec.node_selector = Some(labels(&[("role", "worker")]));
    // DaemonSet pods carry the pod-template hash (upstream `ComputeHash`).
    let hash = rk_controller_manager::util::compute_hash(&ds.spec.template, None);
    let mut orphan = owned_pod("own", "orphan", "agent", None);
    "o1".clone_into(&mut orphan.spec.node_name);
    orphan
        .metadata
        .labels
        .get_or_insert_with(BTreeMap::new)
        .insert(CONTROLLER_REVISION_HASH_LABEL.to_owned(), hash);
    server.create_now(orphan);
    let mut foreign = owned_pod(
        "own",
        "foreign",
        "agent",
        Some(controller_ref_to(
            "ReplicaSet",
            "apps/v1",
            "x",
            "uid-foreign",
        )),
    );
    "o1".clone_into(&mut foreign.spec.node_name);
    server.create_now(foreign);
    let mut cross = owned_pod("other", "cross", "agent", None);
    "o1".clone_into(&mut cross.spec.node_name);
    server.create_now(cross);

    let h = start(&server, base_config(&[ControllerName::DaemonSet])).await;
    let ds = server.create_now(ds);
    let mine = |server: &FakeServer| -> BTreeSet<String> {
        pods_of(server, "own", "agent")
            .iter()
            .filter(|p| owned_by(&p.metadata, &ds.metadata.uid))
            .map(|p| p.metadata.name.clone())
            .collect()
    };
    eventually(
        &server,
        "own",
        "orphan adopted, nothing else created",
        || {
            mine(&server) == set_of(&["orphan"])
                && ds_status_is(&server, "own", "agent", (1, 1, 1, 1, 1, 0, 0))
        },
    )
    .await;
    consistently("no hijack, no cross-namespace adoption", SHORT, || {
        let foreign = server.get::<Pod>("own", "foreign").unwrap();
        let cross = server.get::<Pod>("other", "cross").unwrap();
        mine(&server) == set_of(&["orphan"])
            && foreign.metadata.owner_references.len() == 1
            && foreign.metadata.owner_references[0].uid == "uid-foreign"
            && cross.metadata.owner_references.is_empty()
    })
    .await;
    update_retry::<Pod, _>(&server, "own", "orphan", |p| {
        p.metadata.labels = Some(labels(&[("app", "elsewhere")]));
    });
    eventually(&server, "own", "released and replaced", || {
        let released = server.get::<Pod>("own", "orphan").is_some_and(|p| {
            !p.metadata
                .owner_references
                .iter()
                .any(|r| r.uid == ds.metadata.uid)
        });
        let now = mine(&server);
        released && now.len() == 1 && !now.contains("orphan")
    })
    .await;
    stop(h).await;
}

fn count_image(pods: &[Pod], img: &str) -> usize {
    pods.iter().filter(|p| image(p) == img).count()
}

/// RollingUpdate with `maxUnavailable` (surge 0), with `maxSurge`
/// (unavailable 0), OnDelete, and `minReadySeconds` availability.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemonset_rolling_update_surge_unavailable_on_delete_and_min_ready() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "roll").await;
    for n in ["w1", "w2", "w3", "w4"] {
        server.create_now(node(n, &[("role", "worker")]));
    }
    let clock = manual_clock();
    let h = start(&server, config_with(&[ControllerName::DaemonSet], &clock)).await;
    let mut ds = daemonset("roll", "agent", "v1");
    ds.spec.template.spec.node_selector = Some(labels(&[("role", "worker")]));
    server.create_now(ds);
    eventually(&server, "roll", "4 pods", || {
        pods_of(&server, "roll", "agent").len() == 4
    })
    .await;
    mark_all_ready(&server, &pods_of(&server, "roll", "agent"));
    eventually(&server, "roll", "4 available", || {
        ds_status_is(&server, "roll", "agent", (4, 4, 4, 4, 4, 0, 0))
    })
    .await;

    // maxUnavailable = 1 (default), maxSurge = 0: one node at a time.
    update_retry::<DaemonSet, _>(&server, "roll", "agent", |d| {
        d.spec.template = {
            let mut t = template("agent", "v2");
            t.spec.node_selector = Some(labels(&[("role", "worker")]));
            t
        };
    });
    for k in 1..=4 {
        eventually(&server, "roll", &format!("{k} pods at v2"), || {
            let pods = pods_of(&server, "roll", "agent");
            count_image(&pods, "v2") == k && count_image(&pods, "v1") == 4 - k
        })
        .await;
        consistently("never more than one unavailable", SHORT, || {
            count_image(&pods_of(&server, "roll", "agent"), "v1") == 4 - k
        })
        .await;
        mark_all_ready(&server, &pods_of(&server, "roll", "agent"));
    }
    eventually(&server, "roll", "rolled to v2", || {
        ds_status_is(&server, "roll", "agent", (4, 4, 4, 4, 4, 0, 0))
    })
    .await;

    // maxSurge = 1, maxUnavailable = 0: the new pod starts next to the old.
    update_retry::<DaemonSet, _>(&server, "roll", "agent", |d| {
        let mut t = template("agent", "v3");
        t.spec.node_selector = Some(labels(&[("role", "worker")]));
        d.spec.template = t;
        d.spec.update_strategy.rolling_update = Some(Box::new(RollingUpdateDaemonSet {
            max_unavailable: Some(IntOrString::from(0)),
            max_surge: Some(IntOrString::from(1)),
        }));
    });
    let ready = |pods: &[Pod]| {
        pods.iter()
            .filter(|p| {
                p.status
                    .conditions
                    .iter()
                    .any(|c| c.type_ == "Ready" && c.status == "True")
            })
            .count()
    };
    for k in 1..=4 {
        eventually(&server, "roll", &format!("surge step {k}"), || {
            let pods = pods_of(&server, "roll", "agent");
            count_image(&pods, "v3") == k && count_image(&pods, "v2") == 5 - k
        })
        .await;
        consistently("4 ready pods at all times, one surge pod", SHORT, || {
            let pods = pods_of(&server, "roll", "agent");
            ready(&pods) >= 4 && count_image(&pods, "v3") == k
        })
        .await;
        mark_all_ready(&server, &pods_of(&server, "roll", "agent"));
    }
    eventually(&server, "roll", "rolled to v3 via surge", || {
        let pods = pods_of(&server, "roll", "agent");
        count_image(&pods, "v3") == 4
            && pods.len() == 4
            && ds_status_is(&server, "roll", "agent", (4, 4, 4, 4, 4, 0, 0))
    })
    .await;

    // OnDelete: nothing moves until a pod is deleted.
    update_retry::<DaemonSet, _>(&server, "roll", "agent", |d| {
        let mut t = template("agent", "v4");
        t.spec.node_selector = Some(labels(&[("role", "worker")]));
        d.spec.template = t;
        d.spec.update_strategy.type_ = "OnDelete".to_owned();
        d.spec.update_strategy.rolling_update = None;
    });
    eventually(
        &server,
        "roll",
        "status observes the OnDelete generation",
        || ds_status_is(&server, "roll", "agent", (4, 4, 4, 4, 0, 0, 0)),
    )
    .await;
    consistently("OnDelete leaves pods alone", SHORT, || {
        count_image(&pods_of(&server, "roll", "agent"), "v3") == 4
    })
    .await;
    let victim = pods_of(&server, "roll", "agent")
        .into_iter()
        .find(|p| target_node(p) == Some("w2"))
        .unwrap();
    server.delete_now::<Pod>("roll", &victim.metadata.name);
    eventually(&server, "roll", "w2 recreated at v4", || {
        let pods = pods_of(&server, "roll", "agent");
        pods.iter()
            .any(|p| target_node(p) == Some("w2") && image(p) == "v4")
            && count_image(&pods, "v3") == 3
    })
    .await;

    // minReadySeconds: ready but not yet available until the clock moves.
    update_retry::<DaemonSet, _>(&server, "roll", "agent", |d| d.spec.min_ready_seconds = 30);
    let w2 = pods_of(&server, "roll", "agent")
        .into_iter()
        .find(|p| target_node(p) == Some("w2"))
        .unwrap();
    mark_ready_at(&server, "roll", &w2.metadata.name, wall(&clock));
    eventually(&server, "roll", "w2 ready but unavailable", || {
        ds_status_is(&server, "roll", "agent", (4, 4, 4, 3, 1, 0, 1))
    })
    .await;
    consistently("still unavailable before minReadySeconds", SHORT, || {
        ds_status_is(&server, "roll", "agent", (4, 4, 4, 3, 1, 0, 1))
    })
    .await;
    clock.advance(Duration::from_secs(31));
    eventually(
        &server,
        "roll",
        "w2 available after minReadySeconds",
        || ds_status_is(&server, "roll", "agent", (4, 4, 4, 4, 1, 0, 0)),
    )
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// StatefulSet
// ---------------------------------------------------------------------------

fn statefulset(ns: &str, name: &str, replicas: i32, img: &str) -> StatefulSet {
    let mut s = StatefulSet {
        metadata: meta(ns, name),
        ..StatefulSet::default()
    };
    s.spec.replicas = Some(replicas);
    s.spec.selector = selector(name);
    s.spec.template = template(name, img);
    name.clone_into(&mut s.spec.service_name);
    s
}

fn claim_template(name: &str) -> PersistentVolumeClaim {
    let mut c = PersistentVolumeClaim {
        metadata: ObjectMeta {
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        ..PersistentVolumeClaim::default()
    };
    c.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
    c
}

fn claim_refs(server: &FakeServer, ns: &str, name: &str) -> Vec<OwnerReference> {
    server
        .get::<PersistentVolumeClaim>(ns, name)
        .map(|c| c.metadata.owner_references)
        .unwrap_or_default()
}

fn sts_status(server: &FakeServer, ns: &str, name: &str) -> Option<rk_api_apps::StatefulSetStatus> {
    server
        .get::<StatefulSet>(ns, name)
        .filter(|s| s.status.observed_generation == s.metadata.generation)
        .map(|s| s.status)
}

/// OrderedReady creation, stable identity, claim templates + retention
/// policy, full status, and reverse-ordinal scale-down.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn statefulset_ordered_ready_identity_claims_retention_and_status() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "sts").await;
    let log = PodLog::install(&server, "sts");
    let h = start(&server, base_config(&[ControllerName::StatefulSet])).await;
    let mut sts = statefulset("sts", "web", 3, "v1");
    sts.spec.volume_claim_templates = vec![claim_template("data")];
    sts.spec.persistent_volume_claim_retention_policy =
        Some(Box::new(StatefulSetPersistentVolumeClaimRetentionPolicy {
            when_deleted: "Delete".to_owned(),
            when_scaled: "Delete".to_owned(),
        }));
    let sts = server.create_now(sts);

    for (i, name) in ["web-0", "web-1", "web-2"].into_iter().enumerate() {
        eventually(&server, "sts", &format!("{name} created"), || {
            server.get::<Pod>("sts", name).is_some()
        })
        .await;
        consistently("OrderedReady: the next ordinal waits", SHORT, || {
            pods_of(&server, "sts", "web").len() == i + 1
        })
        .await;
        let pod = server.get::<Pod>("sts", name).unwrap();
        let ord = i.to_string();
        assert_eq!(pod.metadata.label(POD_NAME_LABEL), Some(name));
        assert_eq!(pod.metadata.label(POD_INDEX_LABEL), Some(ord.as_str()));
        assert_eq!(pod.spec.hostname, name);
        assert_eq!(pod.spec.subdomain, "web");
        assert!(owned_by(&pod.metadata, &sts.metadata.uid));
        let claim = format!("data-{name}");
        assert!(pod.spec.volumes.iter().any(|v| {
            v.name == "data"
                && v.volume_source
                    .persistent_volume_claim
                    .as_ref()
                    .is_some_and(|c| c.claim_name == claim)
        }));
        let pvc = server.get::<PersistentVolumeClaim>("sts", &claim).unwrap();
        assert_eq!(pvc.metadata.label("app"), Some("web"));
        assert!(
            claim_refs(&server, "sts", &claim)
                .iter()
                .any(|r| r.uid == sts.metadata.uid && r.controller == Some(true))
        );
        mark_ready(&server, "sts", name);
    }
    eventually(&server, "sts", "full status", || {
        sts_status(&server, "sts", "web").is_some_and(|s| {
            (
                s.replicas,
                s.ready_replicas,
                s.available_replicas,
                s.current_replicas,
                s.updated_replicas,
            ) == (3, 3, 3, 3, 3)
                && !s.update_revision.is_empty()
                && s.current_revision == s.update_revision
                && s.collision_count == Some(0)
        })
    })
    .await;
    let st = sts_status(&server, "sts", "web").unwrap();
    for p in pods_of(&server, "sts", "web") {
        assert_eq!(
            p.metadata.label(CONTROLLER_REVISION_HASH_LABEL),
            Some(st.update_revision.as_str())
        );
    }
    assert_eq!(owned_crs(&server, "sts", &sts.metadata.uid).len(), 1);

    // Scale down: highest ordinal first; whenScaled=Delete hands the claim
    // to the pod (for the garbage collector) before the pod goes.
    let uid2 = server.get::<Pod>("sts", "web-2").unwrap().metadata.uid;
    let uid1 = server.get::<Pod>("sts", "web-1").unwrap().metadata.uid;
    update_retry::<StatefulSet, _>(&server, "sts", "web", |s| s.spec.replicas = Some(1));
    eventually(&server, "sts", "scaled to web-0", || {
        names(&pods_of(&server, "sts", "web")) == set_of(&["web-0"])
            && sts_status(&server, "sts", "web").is_some_and(|s| s.replicas == 1)
    })
    .await;
    let deleted = log.deleted();
    let pos = |n: &str| deleted.iter().position(|d| d.starts_with(n)).unwrap();
    assert!(
        pos("web-2@") < pos("web-1@"),
        "reverse ordinal order: {deleted:?}"
    );
    for (claim, uid) in [("data-web-2", &uid2), ("data-web-1", &uid1)] {
        let refs = claim_refs(&server, "sts", claim);
        assert!(
            refs.iter().any(|r| r.kind == "Pod" && r.uid == *uid),
            "{claim}: {refs:?}"
        );
        assert!(
            !refs.iter().any(|r| r.uid == sts.metadata.uid),
            "{claim}: {refs:?}"
        );
    }
    assert!(
        claim_refs(&server, "sts", "data-web-0")
            .iter()
            .any(|r| r.uid == sts.metadata.uid)
    );
    stop(h).await;
}

/// Parallel pod management, RollingUpdate with partition (reverse ordinal),
/// currentRevision/updateRevision, OnDelete, and revision rollback.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn statefulset_parallel_partitioned_rolling_update_on_delete_and_rollback() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "par").await;
    let log = PodLog::install(&server, "par");
    let h = start(&server, base_config(&[ControllerName::StatefulSet])).await;
    let mut sts = statefulset("par", "db", 3, "v1");
    sts.spec.pod_management_policy = "Parallel".to_owned();
    let sts = server.create_now(sts);
    eventually(&server, "par", "all 3 created without waiting", || {
        names(&pods_of(&server, "par", "db")) == set_of(&["db-0", "db-1", "db-2"])
    })
    .await;
    server.set_kubelet(true);
    mark_all_ready(&server, &pods_of(&server, "par", "db"));
    eventually(&server, "par", "ready at rev 1", || {
        sts_status(&server, "par", "db")
            .is_some_and(|s| s.ready_replicas == 3 && s.current_replicas == 3)
    })
    .await;
    let rev1 = sts_status(&server, "par", "db").unwrap().current_revision;

    update_retry::<StatefulSet, _>(&server, "par", "db", |s| {
        s.spec.template = template("db", "v2");
        s.spec.update_strategy.rolling_update = Some(Box::new(RollingUpdateStatefulSetStrategy {
            partition: Some(1),
            max_unavailable: None,
        }));
    });
    eventually(&server, "par", "ordinals >= partition updated", || {
        let pods = pods_of(&server, "par", "db");
        let img = |n: &str| pods.iter().find(|p| p.metadata.name == n).map(image);
        img("db-2").as_deref() == Some("v2")
            && img("db-1").as_deref() == Some("v2")
            && img("db-0").as_deref() == Some("v1")
            && sts_status(&server, "par", "db").is_some_and(|s| {
                s.updated_replicas == 2
                    && s.current_replicas == 1
                    && s.current_revision == rev1
                    && s.update_revision != rev1
            })
    })
    .await;
    consistently("partition protects db-0", SHORT, || {
        server
            .get::<Pod>("par", "db-0")
            .is_some_and(|p| image(&p) == "v1")
    })
    .await;
    let created = log.created();
    let pos = |n: &str| created.iter().position(|c| c == n).unwrap();
    assert!(
        pos("db-2@v2") < pos("db-1@v2"),
        "reverse ordinal update: {created:?}"
    );
    let rev2 = sts_status(&server, "par", "db").unwrap().update_revision;

    update_retry::<StatefulSet, _>(&server, "par", "db", |s| {
        s.spec.update_strategy.rolling_update = None;
    });
    eventually(&server, "par", "rollout completes", || {
        sts_status(&server, "par", "db").is_some_and(|s| {
            s.current_revision == rev2 && s.update_revision == rev2 && s.current_replicas == 3
        }) && count_image(&pods_of(&server, "par", "db"), "v2") == 3
    })
    .await;
    let crs = owned_crs(&server, "par", &sts.metadata.uid);
    assert_eq!(crs.len(), 2);

    // OnDelete.
    update_retry::<StatefulSet, _>(&server, "par", "db", |s| {
        s.spec.template = template("db", "v3");
        s.spec.update_strategy.type_ = "OnDelete".to_owned();
    });
    eventually(&server, "par", "OnDelete revision observed", || {
        sts_status(&server, "par", "db")
            .is_some_and(|s| s.update_revision != rev2 && s.updated_replicas == 0)
    })
    .await;
    consistently("OnDelete leaves pods alone", SHORT, || {
        count_image(&pods_of(&server, "par", "db"), "v2") == 3
    })
    .await;
    server.delete_now::<Pod>("par", "db-1");
    eventually(
        &server,
        "par",
        "db-1 recreated at the update revision",
        || {
            server
                .get::<Pod>("par", "db-1")
                .is_some_and(|p| image(&p) == "v3")
                && sts_status(&server, "par", "db").is_some_and(|s| s.updated_replicas == 1)
        },
    )
    .await;

    // Rollback to v2 reuses (and renumbers) the existing revision.
    update_retry::<StatefulSet, _>(&server, "par", "db", |s| {
        s.spec.template = template("db", "v2");
    });
    eventually(&server, "par", "rolled back to the v2 revision", || {
        sts_status(&server, "par", "db").is_some_and(|s| s.update_revision == rev2)
    })
    .await;
    let crs = owned_crs(&server, "par", &sts.metadata.uid);
    assert_eq!(crs.len(), 3, "no new revision on rollback");
    let v2 = crs.iter().find(|c| c.metadata.name == rev2).unwrap();
    assert_eq!(v2.revision, 4);
    stop(h).await;
}

/// `minReadySeconds` gates OrderedReady progress and `availableReplicas`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn statefulset_min_ready_seconds_on_the_runtime_clock() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "slow").await;
    let clock = manual_clock();
    let h = start(&server, config_with(&[ControllerName::StatefulSet], &clock)).await;
    let mut sts = statefulset("slow", "slow", 2, "v1");
    sts.spec.min_ready_seconds = 60;
    server.create_now(sts);
    eventually(&server, "slow", "slow-0 created", || {
        server.get::<Pod>("slow", "slow-0").is_some()
    })
    .await;
    mark_ready_at(&server, "slow", "slow-0", wall(&clock));
    eventually(&server, "slow", "ready but unavailable", || {
        sts_status(&server, "slow", "slow")
            .is_some_and(|s| s.ready_replicas == 1 && s.available_replicas == 0)
    })
    .await;
    consistently("slow-1 waits for slow-0 to be available", SHORT, || {
        server.get::<Pod>("slow", "slow-1").is_none()
    })
    .await;
    clock.advance(Duration::from_secs(59));
    consistently("still waiting one second early", SHORT, || {
        server.get::<Pod>("slow", "slow-1").is_none()
    })
    .await;
    clock.advance(Duration::from_secs(1));
    eventually(
        &server,
        "slow",
        "slow-1 created once slow-0 is available",
        || {
            server.get::<Pod>("slow", "slow-1").is_some()
                && sts_status(&server, "slow", "slow").is_some_and(|s| s.available_replicas == 1)
        },
    )
    .await;
    mark_ready_at(&server, "slow", "slow-1", wall(&clock));
    clock.advance(Duration::from_secs(60));
    eventually(&server, "slow", "both available", || {
        sts_status(&server, "slow", "slow")
            .is_some_and(|s| s.available_replicas == 2 && s.ready_replicas == 2)
    })
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// Job
// ---------------------------------------------------------------------------

fn job(ns: &str, name: &str, completions: Option<i32>, parallelism: i32) -> Job {
    let mut j = Job {
        metadata: meta(ns, name),
        ..Job::default()
    };
    j.spec.completions = completions;
    j.spec.parallelism = Some(parallelism);
    j.spec.template = template(name, "busybox");
    "Never".clone_into(&mut j.spec.template.spec.restart_policy);
    j
}

fn active_pods(server: &FakeServer, ns: &str, app: &str) -> Vec<Pod> {
    pods_of(server, ns, app)
        .into_iter()
        .filter(|p| p.status.phase != "Succeeded" && p.status.phase != "Failed")
        .collect()
}

fn job_cond(j: &Job, ty: &str) -> Option<(String, String)> {
    j.status
        .conditions
        .iter()
        .find(|c| c.type_ == ty)
        .map(|c| (c.status.clone(), c.reason.clone()))
}

fn job_has(server: &FakeServer, ns: &str, name: &str, ty: &str, status: &str) -> bool {
    server
        .get::<Job>(ns, name)
        .is_some_and(|j| job_cond(&j, ty).is_some_and(|(s, _)| s == status))
}

fn tracked(p: &Pod) -> bool {
    p.metadata
        .finalizers
        .iter()
        .any(|f| f == JOB_TRACKING_FINALIZER)
}

/// NonIndexed completions + parallelism, pod labels / tracking finalizers,
/// and the full status lifecycle up to `Complete`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn job_non_indexed_completions_parallelism_and_status() {
    let server = FakeServer::new();
    make_ns(&server, "jobs").await;
    let h = start(&server, base_config(&[ControllerName::Job])).await;
    let j = server.create_now(job("jobs", "work", Some(3), 2));
    eventually(&server, "jobs", "2 active", || {
        active_pods(&server, "jobs", "work").len() == 2
            && server.get::<Job>("jobs", "work").is_some_and(|j| {
                j.status.active == 2 && j.status.ready == Some(2) && j.status.start_time.is_some()
            })
    })
    .await;
    consistently("parallelism respected", SHORT, || {
        pods_of(&server, "jobs", "work").len() == 2
    })
    .await;
    for p in pods_of(&server, "jobs", "work") {
        assert!(owned_by(&p.metadata, &j.metadata.uid));
        assert!(tracked(&p));
        assert_eq!(
            p.metadata.label("batch.kubernetes.io/job-name"),
            Some("work")
        );
        assert_eq!(
            p.metadata.label("batch.kubernetes.io/controller-uid"),
            Some(j.metadata.uid.as_str())
        );
    }
    for done in 1..=3 {
        let victim = active_pods(&server, "jobs", "work")
            .into_iter()
            .next()
            .unwrap();
        terminate(&server, "jobs", &victim.metadata.name, "Succeeded", 0);
        let want_active = match done {
            1 => 2,
            2 => 1,
            _ => 0,
        };
        eventually(&server, "jobs", &format!("{done} succeeded"), || {
            server
                .get::<Job>("jobs", "work")
                .is_some_and(|j| j.status.succeeded == done && j.status.active == want_active)
                && server
                    .get::<Pod>("jobs", &victim.metadata.name)
                    .is_some_and(|p| !tracked(&p))
                && active_pods(&server, "jobs", "work").len()
                    == usize::try_from(want_active).unwrap()
        })
        .await;
    }
    eventually(&server, "jobs", "Complete", || {
        server.get::<Job>("jobs", "work").is_some_and(|j| {
            job_cond(&j, COMPLETE).is_some_and(|(s, _)| s == "True")
                && job_cond(&j, SUCCESS_CRITERIA_MET).is_some_and(|(s, _)| s == "True")
                && j.status.completion_time.is_some()
                && j.status.failed == 0
        })
    })
    .await;
    assert!(server.list::<Pod>(Some("jobs")).iter().all(|p| !tracked(p)));
    stop(h).await;
}

/// Indexed completion mode: index label/annotation, hostname, env,
/// `completedIndexes`, and per-index replacement.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn job_indexed_mode_tracks_completed_indexes() {
    let server = FakeServer::new();
    make_ns(&server, "idx").await;
    let clock = manual_clock();
    let h = start(&server, config_with(&[ControllerName::Job], &clock)).await;
    let mut j = job("idx", "idx", Some(3), 3);
    j.spec.completion_mode = Some("Indexed".to_owned());
    server.create_now(j);
    let by_index = |server: &FakeServer| -> BTreeMap<String, Pod> {
        active_pods(server, "idx", "idx")
            .into_iter()
            .map(|p| {
                (
                    p.metadata
                        .label(JOB_COMPLETION_INDEX)
                        .unwrap_or_default()
                        .to_owned(),
                    p,
                )
            })
            .collect()
    };
    eventually(&server, "idx", "indexes 0..3", || {
        by_index(&server).keys().cloned().collect::<Vec<_>>() == ["0", "1", "2"]
    })
    .await;
    for (i, p) in by_index(&server) {
        assert_eq!(p.spec.hostname, format!("idx-{i}"));
        assert!(p.metadata.name.starts_with(&format!("idx-{i}-")));
        assert_eq!(
            p.metadata
                .annotations
                .as_ref()
                .and_then(|a| a.get(JOB_COMPLETION_INDEX)),
            Some(&i)
        );
        let c = p.spec.containers.as_ref().and_then(|c| c.first()).unwrap();
        assert!(c.env.iter().any(|e| e.name == "JOB_COMPLETION_INDEX"));
    }
    let pods = by_index(&server);
    terminate(&server, "idx", &pods["1"].metadata.name, "Succeeded", 0);
    eventually(&server, "idx", "index 1 completed", || {
        server
            .get::<Job>("idx", "idx")
            .is_some_and(|j| j.status.completed_indexes == "1" && j.status.succeeded == 1)
    })
    .await;
    consistently("a completed index is not re-run", SHORT, || {
        !by_index(&server).contains_key("1") && by_index(&server).len() == 2
    })
    .await;
    terminate(&server, "idx", &pods["0"].metadata.name, "Failed", 1);
    eventually(&server, "idx", "index 0 failure counted", || {
        server
            .get::<Job>("idx", "idx")
            .is_some_and(|j| j.status.failed == 1)
    })
    .await;
    // Pod-failure backoff (10s on the runtime clock) before the retry.
    clock.advance(Duration::from_secs(10));
    eventually(&server, "idx", "index 0 replaced after failure", || {
        let now = by_index(&server);
        now.get("0")
            .is_some_and(|p| p.metadata.uid != pods["0"].metadata.uid)
            && server
                .get::<Job>("idx", "idx")
                .is_some_and(|j| j.status.failed == 1)
    })
    .await;
    for p in by_index(&server).values() {
        terminate(&server, "idx", &p.metadata.name, "Succeeded", 0);
    }
    eventually(&server, "idx", "all indexes complete", || {
        server.get::<Job>("idx", "idx").is_some_and(|j| {
            j.status.completed_indexes == "0-2"
                && j.status.succeeded == 3
                && job_cond(&j, COMPLETE).is_some_and(|(s, _)| s == "True")
        })
    })
    .await;
    stop(h).await;
}

fn exit_rule(action: &str, codes: &[i32]) -> PodFailurePolicyRule {
    PodFailurePolicyRule {
        action: action.to_owned(),
        on_exit_codes: Some(Box::new(PodFailurePolicyOnExitCodesRequirement {
            container_name: None,
            operator: "In".to_owned(),
            values: Some(codes.to_vec()),
        })),
        on_pod_conditions: Vec::new(),
        ..PodFailurePolicyRule::default()
    }
}

/// `backoffLimit` (Never and OnFailure restart policies) and
/// `podFailurePolicy` Ignore / FailJob rules.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn job_backoff_limit_restart_policy_and_pod_failure_policy() {
    let server = FakeServer::new();
    make_ns(&server, "fail").await;
    let clock = manual_clock();
    let h = start(&server, config_with(&[ControllerName::Job], &clock)).await;

    let mut flaky = job("fail", "flaky", Some(1), 1);
    flaky.spec.backoff_limit = Some(1);
    server.create_now(flaky);
    for n in 1..=2 {
        eventually(&server, "fail", "a flaky pod runs", || {
            active_pods(&server, "fail", "flaky").len() == 1
        })
        .await;
        let p = active_pods(&server, "fail", "flaky").remove(0);
        terminate(&server, "fail", &p.metadata.name, "Failed", 1);
        if n == 1 {
            eventually(&server, "fail", "first failure counted", || {
                server
                    .get::<Job>("fail", "flaky")
                    .is_some_and(|j| j.status.failed == 1)
            })
            .await;
            consistently("no replacement during the 10s backoff", SHORT, || {
                active_pods(&server, "fail", "flaky").is_empty()
            })
            .await;
            clock.advance(Duration::from_secs(10));
        }
    }
    eventually(
        &server,
        "fail",
        "flaky Failed: BackoffLimitExceeded",
        || {
            server.get::<Job>("fail", "flaky").is_some_and(|j| {
                job_cond(&j, FAILED) == Some(("True".to_owned(), "BackoffLimitExceeded".to_owned()))
                    && j.status.failed == 2
                    && j.status.active == 0
            })
        },
    )
    .await;

    let mut policy = job("fail", "policy", Some(1), 1);
    policy.spec.backoff_limit = Some(0);
    policy.spec.pod_failure_policy = Some(Box::new(PodFailurePolicy {
        rules: Some(vec![exit_rule("Ignore", &[42]), exit_rule("FailJob", &[3])]),
    }));
    server.create_now(policy);
    eventually(&server, "fail", "policy pod runs", || {
        active_pods(&server, "fail", "policy").len() == 1
    })
    .await;
    let first = active_pods(&server, "fail", "policy").remove(0);
    terminate(&server, "fail", &first.metadata.name, "Failed", 42);
    eventually(
        &server,
        "fail",
        "ignored failure replaced, not counted",
        || {
            active_pods(&server, "fail", "policy")
                .first()
                .is_some_and(|p| p.metadata.uid != first.metadata.uid)
                && server
                    .get::<Pod>("fail", &first.metadata.name)
                    .is_some_and(|p| !tracked(&p))
        },
    )
    .await;
    assert!(server.get::<Job>("fail", "policy").is_some_and(
        |j| j.status.failed == 0 && !job_has(&server, "fail", "policy", FAILED, "True")
    ));
    let second = active_pods(&server, "fail", "policy").remove(0);
    terminate(&server, "fail", &second.metadata.name, "Failed", 3);
    eventually(&server, "fail", "FailJob rule fails the Job", || {
        server.get::<Job>("fail", "policy").is_some_and(|j| {
            job_cond(&j, FAILED) == Some(("True".to_owned(), "PodFailurePolicy".to_owned()))
                && job_cond(&j, "FailureTarget").is_some()
        })
    })
    .await;

    let mut restarts = job("fail", "restarts", Some(1), 1);
    restarts.spec.backoff_limit = Some(2);
    "OnFailure".clone_into(&mut restarts.spec.template.spec.restart_policy);
    server.create_now(restarts);
    eventually(&server, "fail", "restarts pod runs", || {
        active_pods(&server, "fail", "restarts").len() == 1
    })
    .await;
    let mut p = active_pods(&server, "fail", "restarts").remove(0);
    p.status.container_statuses = vec![ContainerStatus {
        name: "c".to_owned(),
        restart_count: 2,
        ..ContainerStatus::default()
    }];
    let pod_name = p.metadata.name.clone();
    server.update_status_now(p);
    eventually(
        &server,
        "fail",
        "OnFailure restarts exhaust the backoff limit",
        || {
            job_has(&server, "fail", "restarts", FAILED, "True")
                && server.get::<Pod>("fail", &pod_name).is_none()
        },
    )
    .await;
    stop(h).await;
}

/// `suspend` / resume, `activeDeadlineSeconds` and `ttlSecondsAfterFinished`
/// on the manual clock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn job_suspend_active_deadline_and_ttl_after_finished() {
    let server = FakeServer::new();
    make_ns(&server, "sus").await;
    let clock = manual_clock();
    let h = start(&server, config_with(&[ControllerName::Job], &clock)).await;
    let mut j = job("sus", "sleepy", Some(2), 2);
    j.spec.suspend = Some(true);
    j.spec.active_deadline_seconds = Some(30);
    j.spec.ttl_seconds_after_finished = Some(10);
    server.create_now(j);
    eventually(&server, "sus", "Suspended", || {
        job_has(&server, "sus", "sleepy", SUSPENDED, "True")
    })
    .await;
    consistently("no pods while suspended", SHORT, || {
        pods_of(&server, "sus", "sleepy").is_empty()
    })
    .await;
    assert!(
        server
            .get::<Job>("sus", "sleepy")
            .unwrap()
            .status
            .start_time
            .is_none()
    );

    update_retry::<Job, _>(&server, "sus", "sleepy", |j| j.spec.suspend = Some(false));
    eventually(&server, "sus", "resumed", || {
        active_pods(&server, "sus", "sleepy").len() == 2
            && job_has(&server, "sus", "sleepy", SUSPENDED, "False")
            && server
                .get::<Job>("sus", "sleepy")
                .is_some_and(|j| j.status.start_time.is_some())
    })
    .await;
    // Suspending again removes the running pods.
    update_retry::<Job, _>(&server, "sus", "sleepy", |j| j.spec.suspend = Some(true));
    eventually(&server, "sus", "suspended pods deleted", || {
        active_pods(&server, "sus", "sleepy").is_empty()
            && job_has(&server, "sus", "sleepy", SUSPENDED, "True")
            && server
                .get::<Job>("sus", "sleepy")
                .is_some_and(|j| j.status.active == 0)
    })
    .await;
    clock.advance(Duration::from_secs(5));
    update_retry::<Job, _>(&server, "sus", "sleepy", |j| j.spec.suspend = Some(false));
    let resumed_at = wall(&clock);
    eventually(
        &server,
        "sus",
        "resumed again with a fresh startTime",
        || {
            active_pods(&server, "sus", "sleepy").len() == 2
                && server
                    .get::<Job>("sus", "sleepy")
                    .is_some_and(|j| j.status.start_time == Some(resumed_at))
        },
    )
    .await;

    clock.advance(Duration::from_secs(29));
    consistently("deadline not reached", SHORT, || {
        !job_has(&server, "sus", "sleepy", FAILED, "True")
    })
    .await;
    clock.advance(Duration::from_secs(1));
    eventually(&server, "sus", "DeadlineExceeded", || {
        server.get::<Job>("sus", "sleepy").is_some_and(|j| {
            job_cond(&j, FAILED) == Some(("True".to_owned(), "DeadlineExceeded".to_owned()))
                && j.status.active == 0
        }) && active_pods(&server, "sus", "sleepy").is_empty()
    })
    .await;
    clock.advance(Duration::from_secs(9));
    consistently("TTL not yet expired", SHORT, || {
        server
            .get::<Job>("sus", "sleepy")
            .is_some_and(|j| j.metadata.deletion_timestamp.is_none())
    })
    .await;
    clock.advance(Duration::from_secs(1));
    eventually(&server, "sus", "TTL deleted the finished Job", || {
        server
            .get::<Job>("sus", "sleepy")
            .is_none_or(|j| j.metadata.deletion_timestamp.is_some())
    })
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// Disruption
// ---------------------------------------------------------------------------

fn controller_ref_to(kind: &str, api_version: &str, name: &str, uid: &str) -> OwnerReference {
    OwnerReference {
        api_version: api_version.to_owned(),
        kind: kind.to_owned(),
        name: name.to_owned(),
        uid: uid.to_owned(),
        controller: Some(true),
        block_owner_deletion: None,
    }
}

fn owned_pod(ns: &str, name: &str, app: &str, owner: Option<OwnerReference>) -> Pod {
    let mut p = Pod {
        metadata: meta(ns, name),
        ..Pod::default()
    };
    p.metadata.labels = Some(labels(&[("app", app)]));
    p.metadata.owner_references = owner.into_iter().collect();
    p.spec = template(app, "v1").spec;
    p
}

fn pdb(
    ns: &str,
    name: &str,
    app: &str,
    min: Option<IntOrString>,
    max: Option<IntOrString>,
) -> PodDisruptionBudget {
    let mut b = PodDisruptionBudget {
        metadata: meta(ns, name),
        ..PodDisruptionBudget::default()
    };
    b.spec.selector = selector(app);
    b.spec.min_available = min;
    b.spec.max_unavailable = max;
    b
}

/// `(expectedPods, desiredHealthy, currentHealthy, disruptionsAllowed,
/// condition status, condition reason)`.
type PdbView = (i32, i32, i32, i32, String, String);

/// Status of a budget (the fail-safe path keeps `observedGeneration`, as
/// upstream `failSafe` does, so it is checked separately).
fn pdb_view(server: &FakeServer, ns: &str, name: &str) -> Option<PdbView> {
    let b = server.get::<PodDisruptionBudget>(ns, name)?;
    let c = b
        .status
        .conditions
        .iter()
        .find(|c| c.type_ == "DisruptionAllowed")?;
    Some((
        b.status.expected_pods,
        b.status.desired_healthy,
        b.status.current_healthy,
        b.status.disruptions_allowed,
        c.status.clone(),
        c.reason.clone(),
    ))
}

fn observed(server: &FakeServer, ns: &str, name: &str) -> bool {
    server
        .get::<PodDisruptionBudget>(ns, name)
        .is_some_and(|b| b.status.observed_generation == b.metadata.generation)
}

fn view(e: i32, d: i32, c: i32, a: i32, ok: bool, reason: &str) -> Option<PdbView> {
    Some((
        e,
        d,
        c,
        a,
        if ok { "True" } else { "False" }.to_owned(),
        reason.to_owned(),
    ))
}

/// Integer / percentage `minAvailable` / `maxUnavailable` with upstream
/// rounding, scale lookup through ReplicaSet, Deployment and StatefulSet,
/// the `SyncFailed` fail-safe, and healthy-count tracking.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pdb_budgets_scale_lookup_rounding_and_fail_safe() {
    let server = FakeServer::new();
    make_ns(&server, "pdb").await;
    let h = start(&server, base_config(&[ControllerName::Disruption])).await;

    let mut rs = ReplicaSet {
        metadata: meta("pdb", "front"),
        ..ReplicaSet::default()
    };
    rs.spec.replicas = Some(4);
    rs.spec.selector = selector("front");
    let rs = server.create_now(rs);
    for i in 0..4 {
        let owner = controller_ref_to("ReplicaSet", "apps/v1", "front", &rs.metadata.uid);
        server.create_now(owned_pod(
            "pdb",
            &format!("front-{i}"),
            "front",
            Some(owner),
        ));
    }
    let mut dep = Deployment {
        metadata: meta("pdb", "api"),
        ..Deployment::default()
    };
    dep.spec.replicas = Some(5);
    dep.spec.selector = selector("api");
    let dep = server.create_now(dep);
    let mut api_rs = ReplicaSet {
        metadata: meta("pdb", "api-1"),
        ..ReplicaSet::default()
    };
    api_rs.metadata.owner_references = vec![controller_ref_to(
        "Deployment",
        "apps/v1",
        "api",
        &dep.metadata.uid,
    )];
    api_rs.spec.replicas = Some(3);
    let api_rs = server.create_now(api_rs);
    for i in 0..3 {
        let owner = controller_ref_to("ReplicaSet", "apps/v1", "api-1", &api_rs.metadata.uid);
        server.create_now(owned_pod("pdb", &format!("api-{i}"), "api", Some(owner)));
    }
    let mut sts = statefulset("pdb", "db", 2, "v1");
    sts.spec.selector = selector("db");
    let sts = server.create_now(sts);
    for i in 0..2 {
        let owner = controller_ref_to("StatefulSet", "apps/v1", "db", &sts.metadata.uid);
        server.create_now(owned_pod("pdb", &format!("db-{i}"), "db", Some(owner)));
    }
    server.create_now(owned_pod("pdb", "lonely", "lonely", None));

    let budgets = [
        ("min-int", "front", Some(IntOrString::from(2)), None),
        ("min-pct", "front", Some(IntOrString::from("30%")), None),
        ("max-pct", "front", None, Some(IntOrString::from("30%"))),
        ("max-int-deploy", "api", None, Some(IntOrString::from(1))),
        ("max-pct-sts", "db", None, Some(IntOrString::from("50%"))),
        ("orphans", "lonely", Some(IntOrString::from("50%")), None),
        ("nothing", "none", Some(IntOrString::from(1)), None),
    ];
    for (name, app, min, max) in budgets {
        server.create_now(pdb("pdb", name, app, min, max));
    }
    let expect = [
        ("min-int", view(4, 2, 4, 2, true, "SufficientPods")),
        ("min-pct", view(4, 2, 4, 2, true, "SufficientPods")),
        ("max-pct", view(4, 2, 4, 2, true, "SufficientPods")),
        (
            "max-int-deploy",
            view(5, 4, 3, 0, false, "InsufficientPods"),
        ),
        ("max-pct-sts", view(2, 1, 2, 1, true, "SufficientPods")),
        // Unmanaged pods are skipped (warned), never a sync failure.
        ("orphans", view(0, 0, 1, 0, false, "InsufficientPods")),
        ("nothing", view(0, 1, 0, 0, false, "InsufficientPods")),
    ];
    for (name, want) in &expect {
        eventually(&server, "pdb", &format!("{name} status"), || {
            pdb_view(&server, "pdb", name) == *want && observed(&server, "pdb", name)
        })
        .await;
    }

    // Unready pods drop out of currentHealthy.
    for i in 0..3 {
        set_pod_not_ready(&server, "pdb", &format!("front-{i}"));
    }
    eventually(&server, "pdb", "min-int insufficient", || {
        pdb_view(&server, "pdb", "min-int") == view(4, 2, 1, 0, false, "InsufficientPods")
    })
    .await;
    // Scaling the Deployment re-scales the budget.
    update_retry::<Deployment, _>(&server, "pdb", "api", |d| d.spec.replicas = Some(3));
    eventually(&server, "pdb", "deployment scale followed", || {
        pdb_view(&server, "pdb", "max-int-deploy") == view(3, 2, 3, 1, true, "SufficientPods")
    })
    .await;
    // A spec change bumps observedGeneration.
    update_retry::<PodDisruptionBudget, _>(&server, "pdb", "min-int", |b| {
        b.spec.min_available = Some(IntOrString::from(1));
    });
    eventually(&server, "pdb", "new generation observed", || {
        pdb_view(&server, "pdb", "min-int") == view(4, 1, 1, 0, false, "InsufficientPods")
            && observed(&server, "pdb", "min-int")
            && server
                .get::<PodDisruptionBudget>("pdb", "min-int")
                .is_some_and(|b| b.metadata.generation == 2)
    })
    .await;
    stop(h).await;
}

/// `disruptedPods` entries shield a pod from `currentHealthy` and expire
/// after the 2-minute deletion timeout on the runtime clock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pdb_disrupted_pods_expire_after_two_minutes() {
    let server = FakeServer::new();
    make_ns(&server, "evict").await;
    let clock = manual_clock();
    let h = start(&server, config_with(&[ControllerName::Disruption], &clock)).await;
    let mut rs = ReplicaSet {
        metadata: meta("evict", "web"),
        ..ReplicaSet::default()
    };
    rs.spec.replicas = Some(3);
    let rs = server.create_now(rs);
    for i in 0..3 {
        let owner = controller_ref_to("ReplicaSet", "apps/v1", "web", &rs.metadata.uid);
        server.create_now(owned_pod("evict", &format!("web-{i}"), "web", Some(owner)));
    }
    server.create_now(pdb(
        "evict",
        "budget",
        "web",
        Some(IntOrString::from(1)),
        None,
    ));
    eventually(&server, "evict", "3 healthy", || {
        pdb_view(&server, "evict", "budget") == view(3, 1, 3, 2, true, "SufficientPods")
    })
    .await;
    // The eviction subresource records the disruption.
    let mut b = server
        .get::<PodDisruptionBudget>("evict", "budget")
        .unwrap();
    b.status.disrupted_pods = Some([("web-0".to_owned(), wall(&clock))].into());
    b.status.disruptions_allowed = 1;
    server.update_status_now(b);
    let shielded = || {
        pdb_view(&server, "evict", "budget") == view(3, 1, 2, 1, true, "SufficientPods")
            && server
                .get::<PodDisruptionBudget>("evict", "budget")
                .is_some_and(|b| {
                    b.status
                        .disrupted_pods
                        .is_some_and(|m| m.contains_key("web-0"))
                })
    };
    eventually(&server, "evict", "web-0 shielded", shielded).await;
    clock.advance(Duration::from_secs(119));
    consistently("still shielded one second before expiry", SHORT, shielded).await;
    clock.advance(Duration::from_secs(1));
    eventually(&server, "evict", "entry expired", || {
        pdb_view(&server, "evict", "budget") == view(3, 1, 3, 2, true, "SufficientPods")
            && server
                .get::<PodDisruptionBudget>("evict", "budget")
                .is_some_and(|b| b.status.disrupted_pods.is_none_or(|m| m.is_empty()))
    })
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// NodeLifecycle
// ---------------------------------------------------------------------------

fn node_cond(ty: &str, status: &str, heartbeat: Time) -> NodeCondition {
    NodeCondition {
        type_: ty.to_owned(),
        status: status.to_owned(),
        last_heartbeat_time: heartbeat,
        last_transition_time: heartbeat,
        ..NodeCondition::default()
    }
}

/// Kubelet heartbeat: rewrites the node's conditions (no RV check).
fn post_status(server: &FakeServer, name: &str, conds: &[(&str, &str)], heartbeat: Time) {
    let mut n = server.get::<Node>("", name).unwrap();
    n.status.conditions = conds
        .iter()
        .map(|(t, s)| node_cond(t, s, heartbeat))
        .collect();
    server.update_status_now(n);
}

fn cond_of(server: &FakeServer, node: &str, ty: &str) -> Option<(String, String)> {
    server.get::<Node>("", node).and_then(|n| {
        n.status
            .conditions
            .iter()
            .find(|c| c.type_ == ty)
            .map(|c| (c.status.clone(), c.reason.clone()))
    })
}

fn node_has(server: &FakeServer, node: &str, key: &str, effect: &str) -> bool {
    server
        .get::<Node>("", node)
        .is_some_and(|n| has_taint(&n, key, effect))
}

fn pod_on(ns: &str, name: &str, node: &str, tolerations: Vec<Toleration>) -> Pod {
    let mut p = owned_pod(ns, name, "evictee", None);
    node.clone_into(&mut p.spec.node_name);
    p.spec.tolerations = tolerations;
    p
}

fn tolerate(key: &str, secs: Option<i64>) -> Toleration {
    Toleration {
        key: key.to_owned(),
        operator: "Exists".to_owned(),
        effect: NO_EXECUTE.to_owned(),
        toleration_seconds: secs,
        ..Toleration::default()
    }
}

fn alive(server: &FakeServer, ns: &str, name: &str) -> bool {
    server
        .get::<Pod>(ns, name)
        .is_some_and(|p| p.metadata.deletion_timestamp.is_none())
}

/// A healthy peer's kubelet: posts a fresh heartbeat (flipping
/// `MemoryPressure` so the controller's processing of it is observable
/// through the `memory-pressure` taint) before every `step` of the clock.
struct Peer<'a> {
    server: &'a FakeServer,
    clock: &'a Arc<ManualRuntimeClock>,
    node: &'static str,
    pressure: bool,
}

impl Peer<'_> {
    async fn heartbeat(&mut self) {
        self.pressure = !self.pressure;
        let mp = if self.pressure { "True" } else { "False" };
        post_status(
            self.server,
            self.node,
            &[("Ready", "True"), ("MemoryPressure", mp)],
            wall(self.clock),
        );
        let (server, node, want) = (self.server, self.node, self.pressure);
        eventually(server, "", "peer heartbeat observed", || {
            node_has(server, node, TAINT_MEMORY_PRESSURE, NO_SCHEDULE) == want
        })
        .await;
    }

    /// Advances the clock by `secs`, heartbeating at least every 20s.
    async fn advance(&mut self, secs: u64) {
        let mut left = secs;
        while left > 0 {
            self.heartbeat().await;
            let step = left.min(20);
            self.clock.advance(Duration::from_secs(step));
            left -= step;
        }
    }
}

async fn start_lifecycle(
    server: &FakeServer,
    clock: &Arc<ManualRuntimeClock>,
    tune: impl FnOnce(&mut ControllerManagerConfig),
) -> ManagerHandle {
    // The fake kubelet's node never posts status; keep it out of the way.
    server.delete_now::<Node>("", FAKE_NODE);
    let mut cfg = config_with(&[ControllerName::NodeLifecycle], clock);
    // The scenarios below are timed against an explicit 40s grace period
    // (the controller's default is upstream v1.37's 50s).
    cfg.node_lifecycle.grace_period = Duration::from_secs(40);
    tune(&mut cfg);
    start(server, cfg).await
}

/// Condition taints, the 40s grace period, `Unknown` marking, pods marked
/// not ready, and taint eviction honouring `tolerationSeconds` (0 =
/// immediate, absent = never, default 300s).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_lifecycle_grace_period_condition_taints_and_taint_eviction() {
    let server = FakeServer::new();
    make_ns(&server, "nl").await;
    let clock = manual_clock();
    let mut n1 = node("n1", &[(ZONE, "z1")]);
    n1.spec.unschedulable = true;
    n1.status.conditions = vec![
        node_cond("Ready", "True", wall(&clock)),
        node_cond("MemoryPressure", "True", wall(&clock)),
    ];
    server.create_now(n1);
    let mut n2 = node("n2", &[(ZONE, "z1")]);
    n2.status.conditions = vec![node_cond("Ready", "True", wall(&clock))];
    server.create_now(n2);
    for (name, tol) in [
        ("plain", Vec::new()),
        ("zero", vec![tolerate(TAINT_UNREACHABLE, Some(0))]),
        ("forever", vec![tolerate(TAINT_UNREACHABLE, None)]),
        ("short", vec![tolerate(TAINT_UNREACHABLE, Some(60))]),
    ] {
        server.create_now(pod_on("nl", name, "n1", tol));
    }
    let h = start_lifecycle(&server, &clock, |_| {}).await;
    eventually(&server, "nl", "pressure + unschedulable taints", || {
        node_has(&server, "n1", TAINT_MEMORY_PRESSURE, NO_SCHEDULE)
            && node_has(&server, "n1", TAINT_UNSCHEDULABLE, NO_SCHEDULE)
    })
    .await;
    let hb = wall(&clock);
    post_status(
        &server,
        "n1",
        &[("Ready", "True"), ("MemoryPressure", "False")],
        hb,
    );
    update_retry::<Node, _>(&server, "", "n1", |n| n.spec.unschedulable = false);
    eventually(&server, "nl", "condition taints removed", || {
        !node_has(&server, "n1", TAINT_MEMORY_PRESSURE, NO_SCHEDULE)
            && !node_has(&server, "n1", TAINT_UNSCHEDULABLE, NO_SCHEDULE)
    })
    .await;

    // n2 keeps posting heartbeats (a lone failed node would put every zone
    // into full disruption, which upstream answers by NOT evicting).
    let mut peer = Peer {
        server: &server,
        clock: &clock,
        node: "n2",
        pressure: false,
    };
    peer.advance(39).await;
    consistently("healthy within the grace period", SHORT, || {
        cond_of(&server, "n1", "Ready").is_some_and(|(s, _)| s == "True")
            && !node_has(&server, "n1", TAINT_UNREACHABLE, NO_EXECUTE)
    })
    .await;
    peer.advance(2).await;
    eventually(&server, "nl", "node unreachable", || {
        cond_of(&server, "n1", "Ready")
            == Some(("Unknown".to_owned(), "NodeStatusUnknown".to_owned()))
            && cond_of(&server, "n1", "MemoryPressure").is_some_and(|(s, _)| s == "Unknown")
            && cond_of(&server, "n1", "DiskPressure")
                == Some(("Unknown".to_owned(), "NodeStatusNeverUpdated".to_owned()))
            && node_has(&server, "n1", TAINT_UNREACHABLE, NO_SCHEDULE)
            && node_has(&server, "n1", TAINT_UNREACHABLE, NO_EXECUTE)
            && !alive(&server, "nl", "zero")
    })
    .await;
    let n = server.get::<Node>("", "n1").unwrap();
    let added = n
        .spec
        .taints
        .iter()
        .find(|t| t.key == TAINT_UNREACHABLE && t.effect == NO_EXECUTE)
        .and_then(|t| t.time_added);
    assert_eq!(added, Some(wall(&clock)));
    eventually(&server, "nl", "pods marked not ready", || {
        ["plain", "forever", "short"].iter().all(|p| {
            server.get::<Pod>("nl", p).is_some_and(|p| {
                p.status
                    .conditions
                    .iter()
                    .any(|c| c.type_ == "Ready" && c.status == "False")
            })
        })
    })
    .await;

    peer.advance(59).await;
    consistently("short survives until its toleration ends", SHORT, || {
        alive(&server, "nl", "short")
    })
    .await;
    peer.advance(1).await;
    eventually(&server, "nl", "short evicted at 60s", || {
        !alive(&server, "nl", "short")
    })
    .await;
    peer.advance(239).await;
    consistently("plain survives until the default 300s", SHORT, || {
        alive(&server, "nl", "plain")
    })
    .await;
    peer.advance(1).await;
    eventually(&server, "nl", "plain evicted at 300s", || {
        !alive(&server, "nl", "plain")
    })
    .await;
    consistently("no tolerationSeconds: never evicted", SHORT, || {
        alive(&server, "nl", "forever")
    })
    .await;

    // Recovery removes the taints; Ready=False swaps in not-ready.
    post_status(&server, "n1", &[("Ready", "True")], wall(&clock));
    eventually(&server, "nl", "recovered", || {
        let n = server.get::<Node>("", "n1").unwrap();
        !has_taint(&n, TAINT_UNREACHABLE, NO_EXECUTE)
            && !has_taint(&n, TAINT_UNREACHABLE, NO_SCHEDULE)
    })
    .await;
    peer.advance(1).await;
    post_status(&server, "n1", &[("Ready", "False")], wall(&clock));
    eventually(&server, "nl", "not-ready taints", || {
        node_has(&server, "n1", TAINT_NOT_READY, NO_SCHEDULE)
            && node_has(&server, "n1", TAINT_NOT_READY, NO_EXECUTE)
    })
    .await;
    consistently("forever gets the 300s default for not-ready", SHORT, || {
        alive(&server, "nl", "forever")
    })
    .await;
    stop(h).await;
}

fn no_execute_count(server: &FakeServer, nodes: &[&str]) -> usize {
    nodes
        .iter()
        .filter(|n| node_has(server, n, TAINT_NOT_READY, NO_EXECUTE))
        .count()
}

/// Zone-aware, rate-limited NoExecute tainting: healthy zones at
/// `evictionRate`, small partially-disrupted zones not at all, and the
/// all-zones-down control-plane disruption mode.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_lifecycle_rate_limits_tainting_per_zone_and_detects_full_disruption() {
    let server = FakeServer::new();
    make_ns(&server, "zones").await;
    let clock = manual_clock();
    let a = ["a1", "a2", "a3", "a4"];
    for n in a {
        let mut nd = node(n, &[(ZONE, "za")]);
        nd.status.conditions = vec![node_cond("Ready", "True", wall(&clock))];
        server.create_now(nd);
    }
    let mut b1 = node("b1", &[(ZONE, "zb")]);
    b1.status.conditions = vec![node_cond("Ready", "True", wall(&clock))];
    server.create_now(b1);
    let h = start_lifecycle(&server, &clock, |cfg| {
        cfg.node_lifecycle.grace_period = Duration::from_secs(3600);
        cfg.node_lifecycle.eviction_rate = 0.1;
    })
    .await;

    let hb = wall(&clock);
    post_status(&server, "a1", &[("Ready", "False")], hb);
    post_status(&server, "a2", &[("Ready", "False")], hb);
    eventually(&server, "zones", "one NoExecute, both NoSchedule", || {
        node_has(&server, "a1", TAINT_NOT_READY, NO_SCHEDULE)
            && node_has(&server, "a2", TAINT_NOT_READY, NO_SCHEDULE)
            && no_execute_count(&server, &a) == 1
    })
    .await;
    consistently("one token per 10s", SHORT, || {
        no_execute_count(&server, &a) == 1
    })
    .await;
    clock.advance(Duration::from_secs(10));
    eventually(&server, "zones", "second node tainted after 10s", || {
        no_execute_count(&server, &a) == 2
    })
    .await;

    // 3 of 4 down: partial disruption in a small zone stops tainting.
    post_status(&server, "a3", &[("Ready", "False")], hb);
    eventually(&server, "zones", "a3 NoSchedule", || {
        node_has(&server, "a3", TAINT_NOT_READY, NO_SCHEDULE)
    })
    .await;
    for _ in 0..3 {
        clock.advance(Duration::from_secs(10));
        consistently(
            "partial disruption: no new NoExecute",
            Duration::from_millis(150),
            || !node_has(&server, "a3", TAINT_NOT_READY, NO_EXECUTE),
        )
        .await;
    }

    // Every zone fully disrupted: control-plane disruption mode.
    post_status(&server, "a4", &[("Ready", "False")], hb);
    post_status(&server, "b1", &[("Ready", "False")], hb);
    // Advance only once the controller's cache shows both nodes down.
    eventually(&server, "zones", "a4 + b1 observed down", || {
        node_has(&server, "a4", TAINT_NOT_READY, NO_SCHEDULE)
            && node_has(&server, "b1", TAINT_NOT_READY, NO_SCHEDULE)
    })
    .await;
    clock.advance(Duration::from_secs(5));
    eventually(
        &server,
        "zones",
        "NoExecute taints lifted everywhere",
        || no_execute_count(&server, &["a1", "a2", "a3", "a4", "b1"]) == 0,
    )
    .await;
    assert!(
        a.iter()
            .all(|n| node_has(&server, n, TAINT_NOT_READY, NO_SCHEDULE))
    );

    // zb recovers: za (fully disrupted, not all zones) swaps from 0 QPS to
    // 0.1 QPS with a drained burst-1 bucket (`rate_limited_queue.go:294`), so
    // no token issues during the first 10s, then one node per 10s.
    post_status(&server, "b1", &[("Ready", "True")], wall(&clock));
    eventually(&server, "zones", "b1 observed ready", || {
        !node_has(&server, "b1", TAINT_NOT_READY, NO_SCHEDULE)
    })
    .await;
    clock.advance(Duration::from_secs(5));
    consistently("drained bucket after 0->0.1 QPS swap", SHORT, || {
        no_execute_count(&server, &a) == 0
    })
    .await;
    clock.advance(Duration::from_secs(5));
    eventually(&server, "zones", "tainting resumes after 10s", || {
        no_execute_count(&server, &a) >= 1
    })
    .await;
    for k in 2..=4 {
        clock.advance(Duration::from_secs(10));
        eventually(&server, "zones", &format!("{k} tainted"), || {
            no_execute_count(&server, &a) >= k
        })
        .await;
    }
    assert!(!node_has(&server, "b1", TAINT_NOT_READY, NO_EXECUTE));
    stop(h).await;
}
