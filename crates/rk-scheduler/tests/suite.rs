//! `rk-scheduler` integration suite: `core/v1` translation, every plugin's
//! edge cases through [`SchedulerCore`] (sidecar init containers, `Gt`/`Lt`,
//! `NoExecute`, anti-affinity self-exclusion, topology-spread skew), queue
//! ordering/backoff/event-driven requeue with zero timer polls, an
//! informer-event oracle proptest, and end-to-end async runs over per-resource
//! `MockClient`s (pods/binding, bind-failure `forget_pod` rollback, status
//! patch + Events, priority order).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use proptest::prelude::*;
use rk_api_apps::apps_v1::ReplicaSet;
use rk_api_core::Node;
use rk_api_core::core_v1::{
    Affinity, Container, ContainerPort, ContainerStatus, Namespace, NodeAffinity, NodeSelector,
    NodeSelectorRequirement, NodeSelectorTerm, Pod, PodAffinity, PodAffinityTerm, PodAntiAffinity,
    PodCondition, PodSchedulingGate, PreferredSchedulingTerm, ResourceRequirements, Service, Taint,
    Toleration, TopologySpreadConstraint,
};
use rk_api_meta::{
    LabelSelector, LabelSelectorRequirement, OwnerReference, Quantity, Status, Time,
};
use rk_client_api::mock::{MockClient, MockVerb, MockWatchHandle, MockWatchStream};
use rk_client_api::{
    ClientError, ClientWatchEvent, CollectionRef, ContentFormat, CreateOptions,
    DeleteCollectionOptions, DeleteCollectionResult, DeleteOptions, DeleteResult, EncodedBody,
    GetOptions, GroupVersionResource, Identity, ListOptions, ListResult, MappedWatchStream,
    NamespaceScope, ObjectRef, PatchBody, PatchOptions, PatchType, RawObject, RequestContext,
    ResourceObject, RkClient, Subresource, UpdateOptions, WatchOptions, watch_typed_mapped,
};
use rk_informer::{InformerEvent, ShutdownController};
use rk_scheduler::{
    BackoffPolicy, BindCompletion, BindOutcome, BindVerdict, BindingObject, ClusterEvent,
    CycleOutcome, EventObject, FakeClock, LeaseObject, MAX_ASSUME_TTL, NamespaceObject, NodeGate,
    NodeObject, PodObject, QueueLocation, ReplicaSetObject, RunStats, Scheduler, SchedulerCore,
    SchedulerEvent, SchedulerOptions, SchedulingQueue, ServiceObject, SpreadSourceEvent,
    SpreadSourceKind, bind_error_is_ambiguous, bind_verdict, pod_to_input, quantity_milli,
    report_is_current,
};
use rk_scheduler_core::{
    ClusterSnapshot, Plugin, PluginSet, ResourceScoringStrategy, SchedulerConfig,
};
use tokio::sync::{Semaphore, mpsc};

// ============================================================================
// Object builders
// ============================================================================

fn q(s: &str) -> Quantity {
    Quantity::parse(s).unwrap()
}

fn qmap(pairs: &[(&str, &str)]) -> BTreeMap<String, Quantity> {
    pairs.iter().map(|(k, v)| ((*k).to_owned(), q(v))).collect()
}

fn smap(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

/// Monotonic `resourceVersion` for every built object (above any mock list
/// RV), so later-built objects are always newer for the scheduler's
/// per-key `resourceVersion` admission.
fn next_rv() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static RV: AtomicU64 = AtomicU64::new(1000);
    RV.fetch_add(1, Ordering::Relaxed).to_string()
}

/// Same object, fresh (newer) `resourceVersion`.
fn bump(mut p: Pod) -> Pod {
    p.metadata.resource_version = next_rv();
    p
}

fn node(name: &str, cpu: &str, mem: &str) -> Node {
    let mut n = Node::default();
    n.metadata.name = name.to_owned();
    n.metadata.uid = format!("uid-{name}");
    n.metadata.resource_version = next_rv();
    n.metadata.labels = Some(smap(&[("kubernetes.io/hostname", name)]));
    n.status.allocatable = Some(qmap(&[("cpu", cpu), ("memory", mem), ("pods", "110")]));
    n
}

fn label_node(mut n: Node, k: &str, v: &str) -> Node {
    n.metadata
        .labels
        .get_or_insert_with(BTreeMap::new)
        .insert(k.to_owned(), v.to_owned());
    n
}

fn taint_node(mut n: Node, key: &str, effect: &str) -> Node {
    n.spec.taints.push(Taint {
        key: key.to_owned(),
        value: String::new(),
        effect: effect.to_owned(),
        time_added: None,
    });
    n
}

fn container(name: &str, cpu: &str, mem: &str) -> Container {
    Container {
        name: name.to_owned(),
        image: "img".to_owned(),
        resources: ResourceRequirements {
            requests: Some(qmap(&[("cpu", cpu), ("memory", mem)])),
            ..ResourceRequirements::default()
        },
        ..Container::default()
    }
}

fn pod(ns: &str, name: &str, cpu: &str, mem: &str) -> Pod {
    let mut p = Pod::default();
    p.metadata.namespace = ns.to_owned();
    p.metadata.name = name.to_owned();
    p.metadata.uid = format!("uid-{ns}-{name}");
    p.metadata.resource_version = next_rv();
    p.spec.containers = Some(vec![container("app", cpu, mem)]);
    p.status.phase = "Pending".to_owned();
    p
}

fn labeled(mut p: Pod, k: &str, v: &str) -> Pod {
    p.metadata
        .labels
        .get_or_insert_with(BTreeMap::new)
        .insert(k.to_owned(), v.to_owned());
    p
}

fn on_node(mut p: Pod, n: &str) -> Pod {
    p.metadata.resource_version = next_rv();
    p.spec.node_name = n.to_owned();
    p.status.phase = "Running".to_owned();
    p
}

fn with_priority(mut p: Pod, prio: i32) -> Pod {
    p.spec.priority = Some(prio);
    p
}

fn with_host_port(mut p: Pod, port: i32) -> Pod {
    if let Some(c) = p.spec.containers.as_mut().and_then(|c| c.first_mut()) {
        c.ports.push(ContainerPort {
            container_port: port,
            host_port: port,
            protocol: "TCP".to_owned(),
            ..ContainerPort::default()
        });
    }
    p
}

fn selector(k: &str, v: &str) -> Option<Box<LabelSelector>> {
    Some(Box::new(LabelSelector {
        match_labels: Some(smap(&[(k, v)])),
        match_expressions: Vec::new(),
    }))
}

fn required_node_expr(mut p: Pod, key: &str, op: &str, values: &[&str]) -> Pod {
    p.spec.affinity = Some(Box::new(Affinity {
        node_affinity: Some(Box::new(NodeAffinity {
            required_during_scheduling_ignored_during_execution: Some(Box::new(NodeSelector {
                node_selector_terms: Some(vec![NodeSelectorTerm {
                    match_expressions: vec![NodeSelectorRequirement {
                        key: key.to_owned(),
                        operator: op.to_owned(),
                        values: values.iter().map(|v| (*v).to_owned()).collect(),
                    }],
                    match_fields: Vec::new(),
                }]),
            })),
            preferred_during_scheduling_ignored_during_execution: Vec::new(),
        })),
        ..Affinity::default()
    }));
    p
}

fn added<T>(obj: T) -> InformerEvent<T> {
    InformerEvent::Added(Arc::new(obj))
}

fn deleted<T>(obj: T) -> InformerEvent<T> {
    InformerEvent::Deleted(Arc::new(obj))
}

// ============================================================================
// SchedulerCore helpers
// ============================================================================

type Core = SchedulerCore<Arc<FakeClock>>;

fn core() -> (Core, Arc<FakeClock>) {
    let clock = FakeClock::new();
    (
        SchedulerCore::new(&SchedulerOptions::default(), Arc::clone(&clock)),
        clock,
    )
}

fn add_node(c: &mut Core, n: Node) {
    c.on_node_event(&added(NodeObject(n)));
}

fn add_pod(c: &mut Core, p: Pod) {
    c.on_pod_event(&added(PodObject(p)));
}

/// Runs one cycle; `Some(node)` when assumed (bind reported successful).
fn cycle(c: &mut Core) -> Option<String> {
    match c.schedule_one().expect("a pod to schedule") {
        CycleOutcome::Bind(req) => {
            assert!(c.on_bind_result(&req.key, &req.uid, req.attempt, BindOutcome::Bound));
            Some(req.node)
        }
        CycleOutcome::Preempt(_)
        | CycleOutcome::Unschedulable(_)
        | CycleOutcome::Error(_)
        | CycleOutcome::Skipped(_) => None,
    }
}

fn unschedulable_message(c: &mut Core) -> String {
    match c.schedule_one().expect("a pod to schedule") {
        CycleOutcome::Unschedulable(r) => r.message,
        other => panic!("expected unschedulable, got {other:?}"),
    }
}

// ============================================================================
// Translation
// ============================================================================

#[test]
fn translation_maps_resources_sidecars_ports_affinity_and_spread() {
    let mut p = pod("ns", "web", "250m", "64Mi");
    p.spec.init_containers = vec![
        Container {
            restart_policy: Some("Always".to_owned()),
            ..container("sidecar", "100m", "32Mi")
        },
        container("init", "1", "16Mi"),
    ];
    p.spec.overhead = Some(qmap(&[("cpu", "50m")]));
    p.spec.priority = Some(7);
    p.metadata.deletion_timestamp = Some(Time::from_unix_seconds(1_700_000_000));
    p = with_host_port(p, 8080);
    p = required_node_expr(p, "gen", "Gt", &["3"]);
    p.spec.topology_spread_constraints = vec![TopologySpreadConstraint {
        max_skew: 1,
        topology_key: "zone".to_owned(),
        when_unsatisfiable: "DoNotSchedule".to_owned(),
        label_selector: selector("app", "web"),
        min_domains: Some(2),
        ..TopologySpreadConstraint::default()
    }];
    let input = pod_to_input(&p);
    assert_eq!(input.key(), "ns/web");
    assert_eq!(input.priority, 7);
    assert!(input.terminating);
    assert_eq!(input.containers.len(), 1);
    assert_eq!(
        input.containers[0].requests,
        vec![
            ("cpu".to_owned(), 250),
            ("memory".to_owned(), 64 * 1024 * 1024 * 1000)
        ]
    );
    assert_eq!(input.containers[0].host_ports.len(), 1);
    assert!(input.init_containers[0].sidecar);
    assert!(!input.init_containers[1].sidecar);
    assert_eq!(input.overhead, vec![("cpu".to_owned(), 50)]);
    let terms = input.required_node_affinity.as_ref().unwrap();
    assert_eq!(terms[0].match_expressions[0].operator, "Gt");
    assert_eq!(input.topology_spread[0].min_domains, Some(2));

    let mut snap = ClusterSnapshot::new();
    let info = snap.compile_pod(&input).unwrap();
    // max(app 250 + sidecar 100, init 1000 + sidecar 100) + overhead 50.
    assert_eq!(info.requests.milli_cpu, 1150);

    let n = taint_node(
        label_node(node("n1", "4", "8Gi"), "zone", "a"),
        "k",
        "NoExecute",
    );
    let ni = rk_scheduler::node_to_input(&n);
    assert_eq!(ni.name, "n1");
    assert!(ni.labels.contains(&("zone".to_owned(), "a".to_owned())));
    assert_eq!(ni.taints[0].effect, "NoExecute");
    assert!(ni.allocatable.contains(&("cpu".to_owned(), 4000)));
}

#[test]
fn resource_objects_roundtrip_protobuf_and_json() {
    let p = PodObject(labeled(pod("ns", "a", "1", "1Gi"), "app", "x"));
    for fmt in [ContentFormat::Protobuf, ContentFormat::Json] {
        let body = p.encode(fmt).unwrap();
        let back = PodObject::decode(&body).unwrap();
        assert_eq!(back.0.metadata, p.0.metadata);
        assert_eq!(back.0.spec.containers, p.0.spec.containers);
    }
    let b = rk_scheduler::report::binding_for(&p.0, "node-1");
    let back = BindingObject::decode(&b.encode(ContentFormat::Protobuf).unwrap()).unwrap();
    assert_eq!(back.0.target.kind, "Node");
    assert_eq!(back.0.target.name, "node-1");
    assert_eq!(back.0.metadata.uid, "uid-ns-a");
    assert!(PodObject::decode(&EncodedBody::cbor(Vec::new())).is_err());
}

#[test]
fn status_patch_is_strategic_merge_json_with_escaped_message() {
    let mut p = pod("ns", "a", "1", "1Gi");
    p.metadata.resource_version = "42".to_owned();
    let body = rk_scheduler::report::unschedulable_status_patch(
        &p,
        "0/1 nodes are available: 1 \"quoted\".",
        std::time::UNIX_EPOCH + Duration::from_secs(86_400),
    );
    let s = String::from_utf8(body).unwrap();
    assert_eq!(
        s,
        "{\"metadata\":{\"uid\":\"uid-ns-a\",\"resourceVersion\":\"42\"},\"status\":{\"conditions\":[{\"type\":\"PodScheduled\",\"status\":\"False\",\
         \"reason\":\"Unschedulable\",\"message\":\"0/1 nodes are available: 1 \\\"quoted\\\".\",\
         \"lastProbeTime\":null,\"lastTransitionTime\":\"1970-01-02T00:00:00Z\"}]}}"
    );
}

// ============================================================================
// Plugins through SchedulerCore (real core/v1 objects)
// ============================================================================

#[test]
fn plugin_node_resources_fit_with_sidecar_init_containers() {
    let (mut c, _) = core();
    add_node(&mut c, node("small", "1", "4Gi"));
    // app 600m + sidecar 500m = 1100m > 1000m.
    let mut p = pod("ns", "sc", "600m", "64Mi");
    p.spec.init_containers = vec![Container {
        restart_policy: Some("Always".to_owned()),
        ..container("proxy", "500m", "64Mi")
    }];
    add_pod(&mut c, p.clone());
    assert_eq!(
        unschedulable_message(&mut c),
        "0/1 nodes are available: 1 Insufficient cpu."
    );
    // The same container as a regular init container only needs max(600, 500).
    c.on_pod_event(&deleted(PodObject(p.clone())));
    if let Some(ic) = p.spec.init_containers.first_mut() {
        ic.restart_policy = None;
    }
    p.metadata.name = "regular".to_owned();
    add_pod(&mut c, p);
    assert_eq!(cycle(&mut c).as_deref(), Some("small"));
}

#[test]
fn plugin_node_affinity_gt_lt_and_node_name() {
    let (mut c, _) = core();
    add_node(&mut c, label_node(node("old", "4", "8Gi"), "gen", "3"));
    add_node(&mut c, label_node(node("new", "4", "8Gi"), "gen", "7"));
    add_pod(
        &mut c,
        required_node_expr(pod("ns", "gt", "1", "1Gi"), "gen", "Gt", &["5"]),
    );
    assert_eq!(cycle(&mut c).as_deref(), Some("new"));
    add_pod(
        &mut c,
        required_node_expr(pod("ns", "lt", "1", "1Gi"), "gen", "Lt", &["5"]),
    );
    assert_eq!(cycle(&mut c).as_deref(), Some("old"));
    add_pod(
        &mut c,
        required_node_expr(pod("ns", "none", "1", "1Gi"), "gen", "Gt", &["9"]),
    );
    assert_eq!(
        unschedulable_message(&mut c),
        "0/2 nodes are available: 2 node(s) didn't match Pod's node affinity/selector."
    );
}

#[test]
fn plugin_taint_toleration_no_execute_and_unschedulable() {
    let (mut c, _) = core();
    add_node(
        &mut c,
        taint_node(node("evicting", "4", "8Gi"), "maintenance", "NoExecute"),
    );
    let mut cordoned = node("cordoned", "4", "8Gi");
    cordoned.spec.unschedulable = true;
    add_node(&mut c, cordoned);
    add_pod(&mut c, pod("ns", "plain", "1", "1Gi"));
    assert_eq!(
        unschedulable_message(&mut c),
        "0/2 nodes are available: 1 node(s) had untolerated taint(s), 1 node(s) were unschedulable."
    );
    let mut tolerant = pod("ns", "tolerant", "1", "1Gi");
    tolerant.spec.tolerations = vec![Toleration {
        key: "maintenance".to_owned(),
        operator: "Exists".to_owned(),
        effect: "NoExecute".to_owned(),
        toleration_seconds: Some(30),
        ..Toleration::default()
    }];
    add_pod(&mut c, tolerant);
    assert_eq!(cycle(&mut c).as_deref(), Some("evicting"));
}

#[test]
fn plugin_node_ports_conflict_and_inter_pod_anti_affinity_self_exclusion() {
    let (mut c, _) = core();
    for n in ["n1", "n2"] {
        add_node(&mut c, node(n, "4", "8Gi"));
    }
    let replica = |i: u32| {
        let mut p = labeled(pod("ns", &format!("db-{i}"), "100m", "64Mi"), "app", "db");
        p.spec.affinity = Some(Box::new(Affinity {
            pod_anti_affinity: Some(Box::new(PodAntiAffinity {
                required_during_scheduling_ignored_during_execution: vec![PodAffinityTerm {
                    label_selector: selector("app", "db"),
                    topology_key: "kubernetes.io/hostname".to_owned(),
                    ..PodAffinityTerm::default()
                }],
                preferred_during_scheduling_ignored_during_execution: Vec::new(),
            })),
            ..Affinity::default()
        }));
        p
    };
    add_pod(&mut c, replica(0));
    add_pod(&mut c, replica(1));
    add_pod(&mut c, replica(2));
    let mut placed = vec![cycle(&mut c).unwrap(), cycle(&mut c).unwrap()];
    placed.sort();
    assert_eq!(placed, vec!["n1", "n2"]);
    assert_eq!(
        unschedulable_message(&mut c),
        "0/2 nodes are available: 2 node(s) didn't match pod anti-affinity rules."
    );
    // hostPort conflict on both nodes.
    add_pod(
        &mut c,
        on_node(with_host_port(pod("ns", "p1", "1m", "1Mi"), 80), "n1"),
    );
    add_pod(
        &mut c,
        on_node(with_host_port(pod("ns", "p2", "1m", "1Mi"), 80), "n2"),
    );
    add_pod(&mut c, with_host_port(pod("ns", "p3", "1m", "1Mi"), 80));
    assert_eq!(
        unschedulable_message(&mut c),
        "0/2 nodes are available: 2 node(s) didn't have free ports for the requested pod ports."
    );
}

#[test]
fn plugin_topology_spread_skew() {
    let (mut c, _) = core();
    for (n, z) in [("a1", "a"), ("a2", "a"), ("b1", "b")] {
        add_node(&mut c, label_node(node(n, "8", "16Gi"), "zone", z));
    }
    let spread = |name: &str| {
        let mut p = labeled(pod("ns", name, "100m", "64Mi"), "app", "web");
        p.spec.topology_spread_constraints = vec![TopologySpreadConstraint {
            max_skew: 1,
            topology_key: "zone".to_owned(),
            when_unsatisfiable: "DoNotSchedule".to_owned(),
            label_selector: selector("app", "web"),
            ..TopologySpreadConstraint::default()
        }];
        p
    };
    let zone = |n: &str| if n.starts_with('a') { "a" } else { "b" };
    let mut per_zone = BTreeMap::new();
    for i in 0..6 {
        add_pod(&mut c, spread(&format!("w{i}")));
        let n = cycle(&mut c).unwrap();
        *per_zone.entry(zone(&n)).or_insert(0) += 1;
        let (a, b) = (
            per_zone.get("a").copied().unwrap_or(0),
            per_zone.get("b").copied().unwrap_or(0),
        );
        assert!(i32::abs(a - b) <= 1, "skew violated after {i}: a={a} b={b}");
    }
    assert_eq!(per_zone.get("a"), Some(&3));
    assert_eq!(per_zone.get("b"), Some(&3));
    c.snapshot().verify_indexes().unwrap();
}

// ============================================================================
// Queue: ordering, backoff, event-driven unschedulableQ
// ============================================================================

#[test]
fn active_queue_orders_by_priority_then_timestamp() {
    let clock = FakeClock::new();
    let mut q = SchedulingQueue::new(Arc::clone(&clock), BackoffPolicy::default());
    for (name, prio) in [("low", 1), ("high-old", 100), ("mid", 50)] {
        q.add_or_update(name, prio);
        clock.advance(Duration::from_millis(1));
    }
    q.add_or_update("high-new", 100);
    let order: Vec<String> = std::iter::from_fn(|| q.pop().map(|p| p.key.to_string())).collect();
    assert_eq!(order, vec!["high-old", "high-new", "mid", "low"]);
    // Priority bump while queued re-orders without losing the timestamp.
    let mut q = SchedulingQueue::new(Arc::clone(&clock), BackoffPolicy::default());
    q.add_or_update("a", 1);
    q.add_or_update("b", 2);
    q.add_or_update("a", 3);
    assert_eq!(q.pop().unwrap().key.as_ref(), "a");
    assert_eq!(q.pop().unwrap().key.as_ref(), "b");
    assert!(q.pop().is_none());
}

#[test]
fn backoff_is_exponential_from_1s_capped_at_10s() {
    let p = BackoffPolicy::default();
    let secs: Vec<u64> = (1..=6).map(|a| p.duration(a).as_secs()).collect();
    assert_eq!(secs, vec![1, 2, 4, 8, 10, 10]);
    let clock = FakeClock::new();
    let mut q = SchedulingQueue::new(Arc::clone(&clock), p);
    q.add_or_update("p", 0);
    for attempt in 1..=3u32 {
        assert_eq!(q.pop().unwrap().attempts, attempt);
        assert!(q.requeue_backoff("p"));
        assert_eq!(q.location("p"), Some(QueueLocation::Backoff));
        let expiry = q.next_backoff_expiry().unwrap();
        assert_eq!(expiry, clock.now() + p.duration(attempt));
        clock.advance(p.duration(attempt) - Duration::from_millis(1));
        assert_eq!(q.flush_backoff_completed(), 0);
        clock.advance(Duration::from_millis(1));
        assert_eq!(q.flush_backoff_completed(), 1);
        assert_eq!(q.location("p"), Some(QueueLocation::Active));
    }
}

use rk_scheduler::Clock as _;

#[test]
fn unschedulable_queue_moves_only_on_matching_events_never_on_time() {
    let clock = FakeClock::new();
    let mut q = SchedulingQueue::new(Arc::clone(&clock), BackoffPolicy::default());
    q.add_or_update("fit", 0);
    q.add_or_update("ports", 0);
    q.add_or_update("nothing", 0);
    for (key, plugins) in [
        ("fit", PluginSet::of(&[Plugin::NodeResourcesFit])),
        ("ports", PluginSet::of(&[Plugin::NodePorts])),
        ("nothing", PluginSet::default()),
    ] {
        assert_eq!(q.pop().unwrap().key.as_ref(), key);
        q.done_unschedulable(key, plugins);
    }
    assert_eq!(q.len_unschedulable(), 3);
    // An hour passes: no timer is armed and nothing moves.
    clock.advance(Duration::from_secs(3600));
    assert_eq!(q.next_backoff_expiry(), None, "no timer for unschedulableQ");
    assert_eq!(q.flush_backoff_completed(), 0);
    assert_eq!(q.len_unschedulable(), 3);
    // Label updates interest neither Fit nor NodePorts (only the plugin-less pod).
    assert_eq!(q.on_event(ClusterEvent::NODE_LABEL), 1);
    assert_eq!(q.location("nothing"), Some(QueueLocation::Active));
    assert_eq!(q.location("fit"), Some(QueueLocation::Unschedulable));
    // Allocatable growth helps Fit only.
    assert_eq!(q.on_event(ClusterEvent::NODE_ALLOCATABLE), 1);
    assert_eq!(q.location("fit"), Some(QueueLocation::Active));
    assert_eq!(q.location("ports"), Some(QueueLocation::Unschedulable));
    // An assigned-pod delete frees ports.
    assert_eq!(q.on_event(ClusterEvent::POD_DELETE), 1);
    assert_eq!(q.location("ports"), Some(QueueLocation::Active));
    assert_eq!(q.stats().moved_by_events, 3);
    assert_eq!(q.stats().backoff_completed, 0);
}

#[test]
fn event_during_backoff_window_goes_to_backoff_and_in_flight_events_are_not_lost() {
    let clock = FakeClock::new();
    let mut q = SchedulingQueue::new(Arc::clone(&clock), BackoffPolicy::default());
    q.add_or_update("p", 0);
    q.pop().unwrap();
    q.done_unschedulable("p", PluginSet::of(&[Plugin::NodeResourcesFit]));
    clock.advance(Duration::from_millis(200));
    q.on_event(ClusterEvent::NODE_ADD);
    assert_eq!(q.location("p"), Some(QueueLocation::Backoff));
    assert_eq!(q.next_backoff_expiry(), Some(Duration::from_secs(1)));
    clock.advance(Duration::from_millis(800));
    assert_eq!(q.flush_backoff_completed(), 1);
    // In flight: a relevant event arrives before the failure is reported.
    q.pop().unwrap();
    q.on_event(ClusterEvent::NODE_ADD);
    q.done_unschedulable("p", PluginSet::of(&[Plugin::NodeResourcesFit]));
    assert_eq!(q.location("p"), Some(QueueLocation::Backoff));
    // Explicit flush moves everything.
    q.flush_backoff_completed();
    clock.advance(Duration::from_secs(10));
    q.flush_backoff_completed();
    q.pop().unwrap();
    q.done_unschedulable("p", PluginSet::of(&[Plugin::NodeName]));
    assert_eq!(q.location("p"), Some(QueueLocation::Unschedulable));
    // Flushed while still inside its 4s (3rd attempt) window: backoffQ.
    assert_eq!(q.flush_unschedulable(), 1);
    assert_eq!(q.location("p"), Some(QueueLocation::Backoff));
    clock.advance(Duration::from_secs(4));
    assert_eq!(q.flush_backoff_completed(), 1);
    assert_eq!(q.location("p"), Some(QueueLocation::Active));
}

// ============================================================================
// SchedulerCore: requeue on events, bind rollback, confirmation, gating
// ============================================================================

#[test]
fn core_requeues_immediately_on_node_add_and_blocking_pod_delete() {
    let (mut c, clock) = core();
    add_node(&mut c, node("tiny", "500m", "1Gi"));
    add_pod(&mut c, pod("ns", "big", "2", "1Gi"));
    unschedulable_message(&mut c);
    clock.advance(Duration::from_secs(5));
    // Node label update: irrelevant to Fit, stays parked.
    add_node(&mut c, label_node(node("tiny", "500m", "1Gi"), "x", "y"));
    assert_eq!(
        c.queue().location("ns/big"),
        Some(QueueLocation::Unschedulable)
    );
    assert!(c.schedule_one().is_none());
    // Node add: straight to activeQ (backoff already expired) and scheduled.
    add_node(&mut c, node("large", "8", "16Gi"));
    assert_eq!(c.queue().location("ns/big"), Some(QueueLocation::Active));
    assert_eq!(cycle(&mut c).as_deref(), Some("large"));

    // Blocking pod (hostPort) delete.
    let blocker = on_node(
        with_host_port(pod("ns", "blocker", "1m", "1Mi"), 443),
        "tiny",
    );
    add_pod(&mut c, blocker.clone());
    c.on_node_event(&deleted(NodeObject(node("large", "8", "16Gi"))));
    add_pod(
        &mut c,
        with_host_port(pod("ns", "wants-443", "1m", "1Mi"), 443),
    );
    assert!(unschedulable_message(&mut c).contains("free ports"));
    clock.advance(Duration::from_secs(5));
    c.on_pod_event(&deleted(PodObject(blocker)));
    assert_eq!(
        c.queue().location("ns/wants-443"),
        Some(QueueLocation::Active)
    );
    assert_eq!(cycle(&mut c).as_deref(), Some("tiny"));
    assert_eq!(c.queue().stats().backoff_completed, 0);
    c.snapshot().verify_indexes().unwrap();
}

#[test]
fn core_bind_failure_forgets_pod_and_requeues_with_backoff() {
    let (mut c, clock) = core();
    add_node(&mut c, node("n1", "1", "2Gi"));
    add_pod(&mut c, pod("ns", "a", "800m", "1Gi"));
    let CycleOutcome::Bind(req) = c.schedule_one().unwrap() else {
        panic!("expected bind")
    };
    assert!(c.snapshot().is_assumed("ns/a"));
    let n1 = c.snapshot().node_id("n1").unwrap();
    assert_eq!(c.snapshot().node_requested(n1).unwrap().0.milli_cpu, 800);
    assert_eq!(c.queue().location("ns/a"), Some(QueueLocation::Binding));
    assert!(c.on_bind_result(&req.key, &req.uid, req.attempt, BindOutcome::Failed));
    assert!(!c.snapshot().is_assumed("ns/a"));
    assert_eq!(c.snapshot().node_requested(n1).unwrap().0.milli_cpu, 0);
    assert_eq!(c.queue().location("ns/a"), Some(QueueLocation::Backoff));
    assert!(c.schedule_one().is_none(), "still backing off");
    clock.advance(Duration::from_secs(1));
    let CycleOutcome::Bind(req) = c.schedule_one().unwrap() else {
        panic!("retry binds")
    };
    assert_eq!(c.queue().attempts("ns/a"), Some(2));
    assert!(c.on_bind_result(&req.key, &req.uid, req.attempt, BindOutcome::Bound));
    // Informer confirmation clears the assumed state.
    add_pod(&mut c, on_node(pod("ns", "a", "800m", "1Gi"), "n1"));
    assert!(!c.snapshot().is_assumed("ns/a"));
    assert_eq!(c.snapshot().node_requested(n1).unwrap().0.milli_cpu, 800);
    assert!(c.queue().is_empty());
    assert_eq!(c.pending_len(), 0);
    c.snapshot().verify_indexes().unwrap();
}

#[test]
fn core_priority_order_and_responsibility_filters() {
    let (mut c, _) = core();
    add_node(&mut c, node("n1", "1", "4Gi"));
    add_pod(&mut c, with_priority(pod("ns", "low", "600m", "64Mi"), 1));
    add_pod(
        &mut c,
        with_priority(pod("ns", "high", "600m", "64Mi"), 1000),
    );
    add_pod(&mut c, with_priority(pod("ns", "mid", "600m", "64Mi"), 10));
    let mut other = pod("ns", "other", "1m", "1Mi");
    other.spec.scheduler_name = "custom".to_owned();
    add_pod(&mut c, other);
    let mut gated = pod("ns", "gated", "1m", "1Mi");
    gated.spec.scheduling_gates = vec![PodSchedulingGate {
        name: "wait".to_owned(),
    }];
    add_pod(&mut c, gated.clone());
    let mut done = pod("ns", "done", "1m", "1Mi");
    done.status.phase = "Succeeded".to_owned();
    add_pod(&mut c, done);
    assert_eq!(c.queue().len(), 3);
    assert_eq!(cycle(&mut c).as_deref(), Some("n1"));
    assert!(c.snapshot().is_assumed("ns/high"));
    assert!(unschedulable_message(&mut c).contains("Insufficient cpu"));
    assert!(unschedulable_message(&mut c).contains("Insufficient cpu"));
    // Removing the gate enqueues the pod.
    gated.spec.scheduling_gates.clear();
    add_pod(&mut c, bump(gated));
    assert_eq!(c.queue().location("ns/gated"), Some(QueueLocation::Active));
}

#[test]
fn namespace_labels_feed_affinity_namespace_selectors() {
    let (mut c, _) = core();
    add_node(&mut c, label_node(node("a1", "4", "8Gi"), "zone", "a"));
    add_node(&mut c, label_node(node("b1", "4", "8Gi"), "zone", "b"));
    add_pod(
        &mut c,
        on_node(labeled(pod("team-b", "db", "1m", "1Mi"), "app", "db"), "b1"),
    );
    let mut web = pod("ns", "web", "1m", "1Mi");
    web.spec.affinity = Some(Box::new(Affinity {
        pod_affinity: Some(Box::new(rk_api_core::core_v1::PodAffinity {
            required_during_scheduling_ignored_during_execution: vec![PodAffinityTerm {
                label_selector: selector("app", "db"),
                namespace_selector: selector("team", "b"),
                topology_key: "zone".to_owned(),
                ..PodAffinityTerm::default()
            }],
            preferred_during_scheduling_ignored_during_execution: Vec::new(),
        })),
        ..Affinity::default()
    }));
    add_pod(&mut c, web);
    unschedulable_message(&mut c);
    // Labelling the namespace is a Namespace event InterPodAffinity listens to.
    let mut ns = Namespace::default();
    ns.metadata.name = "team-b".to_owned();
    ns.metadata.labels = Some(smap(&[("team", "b")]));
    c.on_namespace_event(&added(NamespaceObject(ns)));
    assert_eq!(c.queue().location("ns/web"), Some(QueueLocation::Backoff));
    c.queue_mut().flush_unschedulable();
}

// ============================================================================
// Informer-event oracle proptest
// ============================================================================

#[derive(Clone, Debug)]
enum Op {
    NodeUpsert { n: u8, zone: u8, cpu: u8 },
    NodeDelete { n: u8 },
    PodPending { p: u8, cpu: u8, prio: u8 },
    PodAssigned { p: u8, n: u8, cpu: u8 },
    PodDelete { p: u8 },
    Cycle { ok: bool },
    Flush,
}

fn op_strategy() -> impl Strategy<Value = Op> {
    prop_oneof![
        (0u8..5, 0u8..2, 1u8..4).prop_map(|(n, zone, cpu)| Op::NodeUpsert { n, zone, cpu }),
        (0u8..5).prop_map(|n| Op::NodeDelete { n }),
        (0u8..12, 0u8..4, 0u8..3).prop_map(|(p, cpu, prio)| Op::PodPending { p, cpu, prio }),
        (0u8..12, 0u8..5, 0u8..4).prop_map(|(p, n, cpu)| Op::PodAssigned { p, n, cpu }),
        (0u8..12).prop_map(|p| Op::PodDelete { p }),
        any::<bool>().prop_map(|ok| Op::Cycle { ok }),
        Just(Op::Flush),
    ]
}

#[derive(Clone, Debug)]
struct ModelPod {
    pod: Pod,
    /// Bound node (informer) or assumed node.
    node: Option<String>,
    assumed: bool,
}

#[derive(Default)]
struct Model {
    nodes: BTreeMap<String, Node>,
    pods: BTreeMap<String, ModelPod>,
}

impl Model {
    fn rebuild(&self) -> ClusterSnapshot {
        let mut s = ClusterSnapshot::new();
        for n in self.nodes.values() {
            s.upsert_node(&rk_scheduler::node_to_input(n)).unwrap();
        }
        for mp in self.pods.values() {
            if let Some(n) = &mp.node {
                s.upsert_pod(&pod_to_input(&on_node(mp.pod.clone(), n)))
                    .unwrap();
            }
        }
        s
    }
}

fn cpu_str(cpu: u8) -> String {
    format!("{}m", u32::from(cpu) * 300)
}

fn apply(c: &mut Core, clock: &FakeClock, m: &mut Model, op: &Op) {
    match *op {
        Op::NodeUpsert { n, zone, cpu } => {
            let nd = label_node(
                node(&format!("n{n}"), &cpu.to_string(), "8Gi"),
                "zone",
                &format!("z{zone}"),
            );
            m.nodes.insert(nd.metadata.name.clone(), nd.clone());
            add_node(c, nd);
        }
        Op::NodeDelete { n } => {
            if let Some(nd) = m.nodes.remove(&format!("n{n}")) {
                c.on_node_event(&deleted(NodeObject(nd)));
            }
        }
        Op::PodPending { p, cpu, prio } => {
            let key = format!("ns/p{p}");
            if m.pods
                .get(&key)
                .is_some_and(|mp| mp.node.is_some() && !mp.assumed)
            {
                return; // nodeName can't be unset
            }
            let pd = with_priority(
                pod("ns", &format!("p{p}"), &cpu_str(cpu), "64Mi"),
                i32::from(prio),
            );
            // An assumed pod keeps its assumed spec in the cache until the
            // informer confirms the binding (upstream cache semantics).
            if !m.pods.get(&key).is_some_and(|mp| mp.assumed) {
                m.pods.insert(
                    key,
                    ModelPod {
                        pod: pd.clone(),
                        node: None,
                        assumed: false,
                    },
                );
            }
            add_pod(c, pd);
        }
        Op::PodAssigned { p, n, cpu } => {
            let key = format!("ns/p{p}");
            let node_name = format!("n{n}");
            let pd = pod("ns", &format!("p{p}"), &cpu_str(cpu), "64Mi");
            m.pods.insert(
                key,
                ModelPod {
                    pod: pd.clone(),
                    node: Some(node_name.clone()),
                    assumed: false,
                },
            );
            add_pod(c, on_node(pd, &node_name));
        }
        Op::PodDelete { p } => {
            if let Some(mp) = m.pods.remove(&format!("ns/p{p}")) {
                let obj = match (&mp.node, mp.assumed) {
                    (Some(n), false) => on_node(mp.pod, n),
                    _ => mp.pod,
                };
                c.on_pod_event(&deleted(PodObject(obj)));
            }
        }
        Op::Cycle { ok } => {
            if let Some(CycleOutcome::Bind(req)) = c.schedule_one() {
                let outcome = if ok {
                    BindOutcome::Bound
                } else {
                    BindOutcome::Failed
                };
                assert!(c.on_bind_result(&req.key, &req.uid, req.attempt, outcome));
                if ok {
                    let mp = m.pods.get_mut(req.key.as_ref()).unwrap();
                    mp.node = Some(req.node);
                    mp.assumed = true;
                }
            }
        }
        Op::Flush => {
            clock.advance(Duration::from_secs(11));
            c.queue_mut().flush_unschedulable();
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, ..ProptestConfig::default() })]

    /// 48 cases x 24..40 informer events / cycles (>= 1,150 ops): the
    /// incrementally maintained snapshot equals one rebuilt from the model
    /// after every op, assumed pods match, and every pending pod that isn't
    /// assumed is tracked by exactly one queue.
    #[test]
    fn informer_driven_snapshot_matches_rebuilt_oracle(ops in prop::collection::vec(op_strategy(), 24..40)) {
        let (mut c, clock) = core();
        let mut m = Model::default();
        for op in &ops {
            apply(&mut c, &clock, &mut m, op);
            c.snapshot().verify_indexes().map_err(|e| TestCaseError::fail(e.to_string()))?;
            let mut inc = c.snapshot().digest();
            let mut full = m.rebuild().digest();
            let expected_assumed: Vec<String> =
                m.pods.iter().filter(|(_, mp)| mp.assumed).map(|(k, _)| k.clone()).collect();
            prop_assert_eq!(&inc.assumed, &expected_assumed);
            inc.assumed.clear();
            full.assumed.clear();
            prop_assert_eq!(inc, full);
            let waiting = m.pods.values().filter(|mp| mp.node.is_none()).count();
            prop_assert_eq!(c.queue().len(), waiting);
        }
    }
}

// ============================================================================
// End-to-end async runs over per-resource MockClients
// ============================================================================

/// Routes each resource to its own [`MockClient`] (mock watch streams are a
/// FIFO shared by all resources, so informers need separate mocks).
#[derive(Clone, Default)]
struct Router {
    pods: MockClient,
    nodes: MockClient,
    namespaces: MockClient,
    services: MockClient,
    rcs: MockClient,
    rss: MockClient,
    sss: MockClient,
    pdbs: MockClient,
    pcs: MockClient,
    rest: MockClient,
    /// Blocks Event creation until permits are added.
    event_gate: Option<Arc<Semaphore>>,
    /// Blocks `pods/binding` until permits are added.
    bind_gate: Option<Arc<Semaphore>>,
    /// Blocks pod `GET`s (bind reconciliation) until permits are added.
    get_gate: Option<Arc<Semaphore>>,
    /// Blocks pod `LIST`s (the informer's initial LIST) until permits are
    /// added.
    list_gate: Option<Arc<Semaphore>>,
    /// Blocks `GET`s and updates of `stall_resource` until permits are added.
    stall_gate: Option<Arc<Semaphore>>,
    /// Resource stalled by `stall_gate`.
    stall_resource: &'static str,
    /// Blocks pod status `PATCH`es until permits are added (notifying `patch_entered`).
    patch_gate: Option<Arc<Semaphore>>,
    patch_entered: Option<Arc<tokio::sync::Notify>>,
    /// Number of upcoming pod status `PATCH`es answered `409 Conflict`
    /// without reaching the mock.
    pod_status_conflicts: Arc<std::sync::atomic::AtomicUsize>,
    /// Event creations currently in flight / their high-water mark.
    event_inflight: Arc<std::sync::atomic::AtomicUsize>,
    event_peak: Arc<std::sync::atomic::AtomicUsize>,
    /// F-326 D38: node Lease LISTs / watches answered `503` while set.
    lease_list_down: Arc<std::sync::atomic::AtomicBool>,
    lease_watch_down: Arc<std::sync::atomic::AtomicBool>,
    /// F-326 D38: the Lease seeded into `rest` before each node Lease LIST
    /// is answered (in order; `None`: unchanged).
    lease_list_versions: Arc<std::sync::Mutex<std::collections::VecDeque<Option<LeaseObject>>>>,
}

/// A `503 Service Unavailable` API error.
fn unavailable() -> ClientError {
    ClientError::from_status(rk_api_meta::Status::failure(
        503,
        "ServiceUnavailable",
        "injected",
    ))
}

impl Router {
    fn route(&self, gvr: &GroupVersionResource) -> &MockClient {
        match gvr.resource.as_str() {
            "pods" => &self.pods,
            "nodes" => &self.nodes,
            "namespaces" => &self.namespaces,
            "services" => &self.services,
            "replicationcontrollers" => &self.rcs,
            "replicasets" => &self.rss,
            "statefulsets" => &self.sss,
            "poddisruptionbudgets" => &self.pdbs,
            "priorityclasses" => &self.pcs,
            _ => &self.rest,
        }
    }

    fn informer_mocks(&self) -> [&MockClient; 7] {
        [
            &self.pods,
            &self.nodes,
            &self.namespaces,
            &self.services,
            &self.rcs,
            &self.rss,
            &self.sss,
        ]
    }
}

/// Consumes one unit of a fault budget (`false` once it is exhausted).
fn take_fault(budget: &std::sync::atomic::AtomicUsize) -> bool {
    use std::sync::atomic::Ordering;
    let mut left = budget.load(Ordering::SeqCst);
    while left > 0 {
        match budget.compare_exchange(left, left - 1, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return true,
            Err(now) => left = now,
        }
    }
    false
}

async fn pass(gate: Option<Arc<Semaphore>>) {
    if let Some(g) = gate {
        drop(g.acquire().await);
    }
}

impl RkClient for Router {
    type Watch = MockWatchStream;
    type TypedWatch<T: ResourceObject> = MappedWatchStream<MockWatchStream, T>;

    fn get(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &GetOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        let gate = if target.gvr.resource == "pods" {
            self.get_gate.clone()
        } else if target.gvr.resource == self.stall_resource {
            self.stall_gate.clone()
        } else {
            None
        };
        let mock = self.route(&target.gvr).clone();
        let (ctx, target, opts) = (ctx.clone(), target.clone(), opts.clone());
        async move {
            pass(gate).await;
            mock.get(&ctx, &target, &opts).await
        }
    }

    fn list(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &ListOptions,
    ) -> impl Future<Output = Result<ListResult<RawObject>, ClientError>> + Send {
        let gate = if collection.gvr.resource == "pods" {
            self.list_gate.clone()
        } else {
            None
        };
        let mock = self.route(&collection.gvr).clone();
        let lease = (collection.gvr.resource == "leases").then(|| {
            let down = self
                .lease_list_down
                .load(std::sync::atomic::Ordering::SeqCst);
            let next = self.lease_list_versions.lock().unwrap().pop_front();
            (down, next.flatten())
        });
        let (ctx, collection, opts) = (ctx.clone(), collection.clone(), opts.clone());
        async move {
            pass(gate).await;
            match lease {
                Some((true, _)) => return Err(unavailable()),
                Some((false, Some(l))) => {
                    let m = &l.0.metadata;
                    mock.seed_object(
                        &ObjectRef::namespaced(LeaseObject::gvr(), &m.namespace, &m.name),
                        raw(&l),
                    )?;
                }
                _ => {}
            }
            mock.list(&ctx, &collection, &opts).await
        }
    }

    fn create(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        use std::sync::atomic::Ordering;
        let is_event = collection.gvr.resource == "events";
        let gate = if is_event {
            self.event_gate.clone()
        } else {
            None
        };
        let (inflight, peak) = (
            Arc::clone(&self.event_inflight),
            Arc::clone(&self.event_peak),
        );
        let mock = self.route(&collection.gvr).clone();
        let (ctx, collection, opts) = (ctx.clone(), collection.clone(), opts.clone());
        async move {
            if is_event {
                let now = inflight.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
            }
            pass(gate).await;
            let res = mock.create(&ctx, &collection, body, &opts).await;
            if is_event {
                inflight.fetch_sub(1, Ordering::SeqCst);
            }
            res
        }
    }

    fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        let gate = (target.gvr.resource == self.stall_resource)
            .then(|| self.stall_gate.clone())
            .flatten();
        let mock = self.route(&target.gvr).clone();
        let (ctx, target, opts) = (ctx.clone(), target.clone(), opts.clone());
        async move {
            pass(gate).await;
            mock.update(&ctx, &target, body, &opts).await
        }
    }

    fn patch(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.route(&target.gvr).patch(ctx, target, patch, opts)
    }

    fn delete(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> impl Future<Output = Result<DeleteResult<RawObject>, ClientError>> + Send {
        self.route(&target.gvr).delete(ctx, target, opts)
    }

    fn delete_collection(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &DeleteCollectionOptions,
    ) -> impl Future<Output = Result<DeleteCollectionResult, ClientError>> + Send {
        self.route(&collection.gvr)
            .delete_collection(ctx, collection, opts)
    }

    fn watch(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::Watch, ClientError>> + Send {
        let down = collection.gvr.resource == "leases"
            && self
                .lease_watch_down
                .load(std::sync::atomic::Ordering::SeqCst);
        let mock = self.route(&collection.gvr).clone();
        let (ctx, collection, opts) = (ctx.clone(), collection.clone(), opts.clone());
        async move {
            if down {
                return Err(unavailable());
            }
            mock.watch(&ctx, &collection, &opts).await
        }
    }

    fn watch_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send {
        watch_typed_mapped(self, ctx, namespace, opts)
    }

    fn get_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        opts: &GetOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.route(&target.gvr)
            .get_subresource(ctx, target, subresource, opts)
    }

    fn update_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.route(&target.gvr)
            .update_subresource(ctx, target, subresource, body, opts)
    }

    fn patch_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        let gate = (target.gvr.resource == "pods" && *subresource == Subresource::Status)
            .then(|| self.patch_gate.clone())
            .flatten();
        let entered = (target.gvr.resource == "pods" && *subresource == Subresource::Status)
            .then(|| self.patch_entered.clone())
            .flatten();
        let conflict = target.gvr.resource == "pods"
            && *subresource == Subresource::Status
            && take_fault(&self.pod_status_conflicts);
        let mock = self.route(&target.gvr).clone();
        let (ctx, target, subresource, opts) = (
            ctx.clone(),
            target.clone(),
            subresource.clone(),
            opts.clone(),
        );
        async move {
            if let Some(n) = entered {
                n.notify_one();
            }
            pass(gate).await;
            if conflict {
                return Err(ClientError::from_status(rk_api_meta::Status::failure(
                    409,
                    "Conflict",
                    "concurrent status update",
                )));
            }
            mock.patch_subresource(&ctx, &target, &subresource, patch, &opts)
                .await
        }
    }

    fn create_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        let gate = if subresource.as_str() == "binding" {
            self.bind_gate.clone()
        } else {
            None
        };
        let mock = self.route(&target.gvr).clone();
        let (ctx, target, subresource, opts) = (
            ctx.clone(),
            target.clone(),
            subresource.clone(),
            opts.clone(),
        );
        async move {
            pass(gate).await;
            mock.create_subresource(&ctx, &target, &subresource, body, &opts)
                .await
        }
    }
}

fn raw<T: ResourceObject>(obj: &T) -> RawObject {
    RawObject::from_body(obj.encode(ContentFormat::Protobuf).unwrap())
        .with_resource_version(obj.metadata().resource_version.clone())
}

struct Cluster {
    router: Router,
    pod_watch: MockWatchHandle,
    node_watch: MockWatchHandle,
    _other_watches: Vec<MockWatchHandle>,
}

impl Cluster {
    fn new(nodes: &[Node], pods: &[Pod]) -> Self {
        let router = Router::default();
        for n in nodes {
            let obj = NodeObject(n.clone());
            router
                .nodes
                .seed_object(
                    &ObjectRef::cluster(NodeObject::gvr(), &n.metadata.name),
                    raw(&obj),
                )
                .unwrap();
        }
        for p in pods {
            let obj = PodObject(p.clone());
            router
                .pods
                .seed_object(
                    &ObjectRef::namespaced(
                        PodObject::gvr(),
                        &p.metadata.namespace,
                        &p.metadata.name,
                    ),
                    raw(&obj),
                )
                .unwrap();
        }
        let mut handles: Vec<MockWatchHandle> = router
            .informer_mocks()
            .into_iter()
            .map(|mock| {
                let (h, s) = MockWatchStream::pair();
                mock.enqueue_watch(s);
                h
            })
            .collect();
        let pod_watch = handles.remove(0);
        let node_watch = handles.remove(0);
        Self {
            router,
            pod_watch,
            node_watch,
            _other_watches: handles,
        }
    }

    fn start(
        &self,
    ) -> (
        tokio::task::JoinHandle<RunStats>,
        ShutdownController,
        mpsc::Receiver<SchedulerEvent>,
    ) {
        self.start_with(SchedulerOptions::default(), None)
    }

    fn start_with(
        &self,
        options: SchedulerOptions,
        ctx: Option<RequestContext>,
    ) -> (
        tokio::task::JoinHandle<RunStats>,
        ShutdownController,
        mpsc::Receiver<SchedulerEvent>,
    ) {
        let (tx, rx) = mpsc::channel(64);
        let ctl = ShutdownController::new();
        let mut sched = Scheduler::new(self.router.clone(), options)
            .unwrap()
            .with_observer(tx);
        if let Some(ctx) = ctx {
            sched = sched.with_context(ctx);
        }
        let signal = ctl.signal();
        let jh = tokio::spawn(async move { sched.run(signal).await.unwrap() });
        (jh, ctl, rx)
    }

    fn calls(mock: &MockClient, verb: MockVerb, suffix: &str) -> usize {
        mock.recorded_calls()
            .iter()
            .filter(|c| c.verb == verb && c.path.ends_with(suffix))
            .count()
    }

    async fn events(&self) -> Vec<(String, String, String)> {
        let ctx = RequestContext::new(Identity::anonymous());
        let list = self
            .router
            .rest
            .list_typed::<EventObject>(
                &ctx,
                NamespaceScope::namespaced("default"),
                &ListOptions::default(),
            )
            .await
            .unwrap();
        list.items
            .into_iter()
            .map(|e| (e.0.type_, e.0.reason, e.0.message))
            .collect()
    }
}

async fn next(rx: &mut mpsc::Receiver<SchedulerEvent>) -> SchedulerEvent {
    tokio::time::timeout(Duration::from_secs(300), rx.recv())
        .await
        .expect("scheduler event within timeout")
        .expect("observer open")
}

/// Lets every ready task (report / Event writes) run to completion under
/// paused time.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(1)).await;
}

async fn stop(jh: tokio::task::JoinHandle<RunStats>, ctl: &ShutdownController) -> RunStats {
    ctl.shutdown();
    jh.await.unwrap()
}

#[tokio::test(start_paused = true)]
async fn e2e_binds_via_pods_binding_and_emits_scheduled_event() {
    let cluster = Cluster::new(
        &[node("n1", "4", "8Gi")],
        &[pod("default", "web", "1", "1Gi")],
    );
    let (jh, ctl, mut rx) = cluster.start();
    assert_eq!(
        next(&mut rx).await,
        SchedulerEvent::Bound {
            pod: "default/web".into(),
            node: "n1".into()
        }
    );
    let path = "/api/v1/namespaces/default/pods/web/binding";
    assert_eq!(
        Cluster::calls(&cluster.router.pods, MockVerb::CreateSubresource, path),
        1
    );
    let ctx = RequestContext::new(Identity::anonymous());
    let stored = cluster
        .router
        .pods
        .get_subresource(
            &ctx,
            &ObjectRef::namespaced(PodObject::gvr(), "default", "web"),
            &Subresource::Binding,
            &GetOptions::default(),
        )
        .await
        .unwrap();
    let binding = BindingObject::decode(&stored.body).unwrap();
    assert_eq!(binding.0.target.kind, "Node");
    assert_eq!(binding.0.target.name, "n1");
    assert_eq!(binding.0.metadata.uid, "uid-default-web");
    settle().await;
    let events = cluster.events().await;
    assert_eq!(
        events,
        vec![(
            "Normal".to_owned(),
            "Scheduled".to_owned(),
            "Successfully assigned default/web to n1".to_owned()
        )]
    );
    let stats = stop(jh, &ctl).await;
    assert_eq!((stats.bound, stats.bind_failures, stats.cycles), (1, 0, 1));
}

#[tokio::test(start_paused = true)]
async fn e2e_bind_failure_rolls_back_and_retries_after_backoff() {
    let cluster = Cluster::new(
        &[node("n1", "1", "2Gi")],
        &[pod("default", "web", "800m", "1Gi")],
    );
    let path = "/api/v1/namespaces/default/pods/web/binding";
    cluster.router.pods.inject_error(
        path,
        ClientError::from_status(rk_api_meta::Status::failure(
            409,
            "Conflict",
            "binding conflict",
        )),
    );
    let (jh, ctl, mut rx) = cluster.start();
    match next(&mut rx).await {
        SchedulerEvent::BindFailed { pod, message } => {
            assert_eq!(pod, "default/web");
            assert!(message.contains("binding conflict"), "{message}");
        }
        other => panic!("expected BindFailed, got {other:?}"),
    }
    // Retried after the 1s backoff (forget_pod freed the 800m on n1).
    assert_eq!(
        next(&mut rx).await,
        SchedulerEvent::Bound {
            pod: "default/web".into(),
            node: "n1".into()
        }
    );
    assert_eq!(
        Cluster::calls(&cluster.router.pods, MockVerb::CreateSubresource, path),
        2
    );
    settle().await;
    let mut reasons: Vec<String> = cluster.events().await.into_iter().map(|e| e.1).collect();
    reasons.sort();
    assert_eq!(reasons, vec!["FailedScheduling", "Scheduled"]);
    let stats = stop(jh, &ctl).await;
    assert_eq!((stats.bound, stats.bind_failures), (1, 1));
    assert_eq!(stats.backoff_timer_fires, 1);
}

/// F-326 D16/D17/D36 through the running scheduler: with the held Node's
/// gate closed from the start, a Pod selecting it is never bound there (the
/// first cycle included; the Node is reported with its local reason) while
/// an ordinary Pod binds to the worker; opening the gate releases the Node
/// and the waiting Pod binds to it.
#[tokio::test(start_paused = true)]
async fn e2e_held_node_gets_no_binding_until_its_gate_opens() {
    let mut want_cp = pod("default", "want-cp", "1", "1Gi");
    want_cp.spec.node_selector = Some(smap(&[("kubernetes.io/hostname", "cp")]));
    let cluster = Cluster::new(
        &[node("cp", "64", "256Gi"), node("w1", "4", "8Gi")],
        &[want_cp, pod("default", "anywhere", "1", "1Gi")],
    );
    let gate = NodeGate::closed("cp");
    let (jh, ctl, mut rx) = cluster.start_with(
        SchedulerOptions {
            held_node: Some(Arc::clone(&gate)),
            ..SchedulerOptions::default()
        },
        None,
    );
    let mut first = Vec::new();
    for _ in 0..2 {
        first.push(match next(&mut rx).await {
            SchedulerEvent::Bound { pod, node } => format!("bound {pod} {node}"),
            SchedulerEvent::Unschedulable { pod, message } => {
                assert!(
                    message
                        .contains("1 node(s) were held until their in-process kubelet registers"),
                    "{message}"
                );
                format!("unschedulable {pod}")
            }
            other => panic!("unexpected {other:?}"),
        });
    }
    first.sort();
    assert_eq!(
        first,
        ["bound default/anywhere w1", "unschedulable default/want-cp"]
    );
    gate.open();
    assert_eq!(
        next(&mut rx).await,
        SchedulerEvent::Bound {
            pod: "default/want-cp".into(),
            node: "cp".into()
        }
    );
    let stats = stop(jh, &ctl).await;
    assert_eq!(stats.bound, 2);
}

#[tokio::test(start_paused = true)]
async fn e2e_unschedulable_patches_condition_then_schedules_on_node_add_without_timers() {
    let cluster = Cluster::new(
        &[node("tiny", "500m", "1Gi")],
        &[pod("default", "big", "2", "1Gi")],
    );
    let (jh, ctl, mut rx) = cluster.start();
    let msg = "0/1 nodes are available: 1 Insufficient cpu.";
    assert_eq!(
        next(&mut rx).await,
        SchedulerEvent::Unschedulable {
            pod: "default/big".into(),
            message: msg.into()
        }
    );
    let patches: Vec<_> = cluster
        .router
        .pods
        .recorded_calls()
        .into_iter()
        .filter(|c| c.verb == MockVerb::PatchSubresource)
        .collect();
    assert_eq!(patches.len(), 1);
    assert_eq!(
        patches[0].path,
        "/api/v1/namespaces/default/pods/big/status"
    );
    assert_eq!(patches[0].patch_type, Some(PatchType::StrategicMergePatch));
    let body = status_body(&cluster, "big").await;
    assert!(
        body.starts_with("{\"metadata\":{\"uid\":\"uid-default-big\",\"resourceVersion\":\""),
        "uid + resourceVersion preconditions: {body}"
    );
    assert!(body.contains("\"reason\":\"Unschedulable\""), "{body}");
    assert_eq!(
        cluster.events().await,
        vec![(
            "Warning".to_owned(),
            "FailedScheduling".to_owned(),
            msg.to_owned()
        )]
    );
    // The pod waits in unschedulableQ with no timer armed while time passes.
    tokio::time::advance(Duration::from_secs(30)).await;
    let big = node("big-node", "8", "16Gi");
    assert!(
        cluster
            .node_watch
            .push_event(ClientWatchEvent::Added(raw(&NodeObject(big))))
    );
    assert_eq!(
        next(&mut rx).await,
        SchedulerEvent::Bound {
            pod: "default/big".into(),
            node: "big-node".into()
        }
    );
    let stats = stop(jh, &ctl).await;
    assert_eq!(stats.backoff_timer_fires, 0, "zero timer polls");
    assert_eq!((stats.cycles, stats.unschedulable, stats.bound), (2, 1, 1));
}

#[tokio::test(start_paused = true)]
async fn e2e_blocking_pod_delete_requeues_immediately() {
    let blocker = on_node(
        with_host_port(pod("default", "blocker", "1m", "1Mi"), 80),
        "n1",
    );
    let waiting = with_host_port(pod("default", "waiting", "1m", "1Mi"), 80);
    let cluster = Cluster::new(&[node("n1", "4", "8Gi")], &[blocker.clone(), waiting]);
    let (jh, ctl, mut rx) = cluster.start();
    assert!(matches!(
        next(&mut rx).await,
        SchedulerEvent::Unschedulable { .. }
    ));
    tokio::time::advance(Duration::from_secs(30)).await;
    let mut gone = blocker;
    gone.metadata.resource_version = "50".to_owned();
    assert!(
        cluster
            .pod_watch
            .push_event(ClientWatchEvent::Deleted(raw(&PodObject(gone))))
    );
    assert_eq!(
        next(&mut rx).await,
        SchedulerEvent::Bound {
            pod: "default/waiting".into(),
            node: "n1".into()
        }
    );
    let stats = stop(jh, &ctl).await;
    assert_eq!(stats.backoff_timer_fires, 0);
}

#[tokio::test(start_paused = true)]
async fn e2e_priority_order_binds_highest_priority_first() {
    let pods = [
        with_priority(pod("default", "low", "600m", "64Mi"), 1),
        with_priority(pod("default", "high", "600m", "64Mi"), 1000),
        with_priority(pod("default", "mid", "600m", "64Mi"), 50),
    ];
    let cluster = Cluster::new(&[node("n1", "1", "4Gi")], &pods);
    let (jh, ctl, mut rx) = cluster.start();
    let mut seen = Vec::new();
    for _ in 0..3 {
        seen.push(next(&mut rx).await);
    }
    assert!(seen.contains(&SchedulerEvent::Bound {
        pod: "default/high".into(),
        node: "n1".into()
    }));
    let unschedulable = seen
        .iter()
        .filter(|e| matches!(e, SchedulerEvent::Unschedulable { .. }))
        .count();
    assert_eq!(unschedulable, 2);
    let stats = stop(jh, &ctl).await;
    assert_eq!(stats.bound, 1);
}

/// Stored `pods/<name>/status` patch body (the mock keeps the last patch).
async fn status_body(cluster: &Cluster, name: &str) -> String {
    let ctx = RequestContext::new(Identity::anonymous());
    let raw = cluster
        .router
        .pods
        .get_subresource(
            &ctx,
            &ObjectRef::namespaced(PodObject::gvr(), "default", name),
            &Subresource::Status,
            &GetOptions::default(),
        )
        .await
        .unwrap();
    String::from_utf8(raw.body.as_slice().to_vec()).unwrap()
}

fn binding_calls(cluster: &Cluster) -> usize {
    Cluster::calls(
        &cluster.router.pods,
        MockVerb::CreateSubresource,
        "/binding",
    )
}

// ============================================================================
// Review regressions (P1 merge blockers / P2 findings)
// ============================================================================

/// P1-1: the first cycle runs only after the full listed state is applied
/// (lister seeding), even with a capacity-1 subscription and the pending pod
/// listed before the bound pod that holds the last CPU and the hostPort.
#[tokio::test(start_paused = true)]
async fn e2e_first_cycle_waits_for_full_seed_even_with_capacity_one() {
    let pending = with_host_port(pod("default", "a-pending", "1", "64Mi"), 80);
    let bound = on_node(
        with_host_port(pod("default", "z-bound", "1", "64Mi"), 80),
        "n1",
    );
    let cluster = Cluster::new(&[node("n1", "1", "4Gi")], &[pending, bound]);
    let options = SchedulerOptions {
        subscription_capacity: 1,
        ..SchedulerOptions::default()
    };
    let (jh, ctl, mut rx) = cluster.start_with(options, None);
    match next(&mut rx).await {
        SchedulerEvent::Unschedulable { pod, message } => {
            assert_eq!(pod, "default/a-pending");
            // NodePorts runs before NodeResourcesFit and short-circuits.
            assert_eq!(
                message,
                "0/1 nodes are available: 1 node(s) didn't have free ports for the requested pod ports."
            );
        }
        other => panic!("expected Unschedulable, got {other:?}"),
    }
    assert_eq!(binding_calls(&cluster), 0, "the pending pod never binds");
    let stats = stop(jh, &ctl).await;
    assert_eq!((stats.bound, stats.unschedulable), (0, 1));
}

/// P1-1 (core): seeding + per-key `resourceVersion` / UID admission.
#[test]
fn core_seed_snapshot_then_idempotent_deltas_by_rv_and_uid() {
    let (mut c, clock) = core();
    let n1 = node("n1", "1", "4Gi");
    let ghost = pod("default", "ghost", "1", "1Mi");
    let pending = with_host_port(pod("default", "a-pending", "1", "64Mi"), 80);
    let bound = on_node(
        with_host_port(pod("default", "z-bound", "1", "64Mi"), 80),
        "n1",
    );
    let list_rv = next_rv();
    c.seed_nodes(&[Arc::new(NodeObject(n1.clone()))], &list_rv);
    c.seed_pods(
        &[
            Arc::new(PodObject(pending)),
            Arc::new(PodObject(bound.clone())),
        ],
        &list_rv,
    );
    assert!(unschedulable_message(&mut c).contains("free ports"));
    // Stale replays are dropped.
    assert!(
        !c.on_pod_event(&added(PodObject(ghost))),
        "older than the list and absent from it: deleted since"
    );
    assert!(!c.on_pod_event(&added(PodObject(bound.clone()))), "same RV");
    assert!(!c.on_node_event(&added(NodeObject(n1))), "same RV");
    let mut previous = bound.clone();
    previous.metadata.uid = "uid-previous".to_owned();
    assert!(
        !c.on_pod_event(&deleted(PodObject(previous))),
        "delete of another incarnation"
    );
    assert!(c.snapshot().pod_info("default/z-bound").is_some());
    // A real delete applies and frees the node.
    clock.advance(Duration::from_secs(20));
    assert!(c.on_pod_event(&deleted(PodObject(bump(bound)))));
    assert_eq!(cycle(&mut c).as_deref(), Some("n1"));
    c.snapshot().verify_indexes().unwrap();
}

/// P1-2: bind completions carry `(uid, attempt)`; late results for a
/// deleted-and-recreated pod (or a superseded attempt) change nothing.
#[test]
fn core_late_bind_results_never_touch_a_recreated_pod() {
    let (mut c, _) = core();
    add_node(&mut c, node("n1", "1", "2Gi"));
    let a = pod("ns", "web", "800m", "1Gi");
    add_pod(&mut c, a.clone());
    let CycleOutcome::Bind(req_a) = c.schedule_one().unwrap() else {
        panic!("A binds")
    };
    // A is deleted and recreated as B (same key, new UID) mid-bind.
    assert!(c.on_pod_event(&deleted(PodObject(bump(a)))));
    let mut b = pod("ns", "web", "800m", "1Gi");
    b.metadata.uid = "uid-ns-web-2".to_owned();
    add_pod(&mut c, b);
    let CycleOutcome::Bind(req_b) = c.schedule_one().unwrap() else {
        panic!("B binds")
    };
    assert_ne!(req_a.attempt, req_b.attempt);
    assert!(!c.on_bind_result(&req_a.key, &req_a.uid, req_a.attempt, BindOutcome::Failed));
    assert!(!c.on_bind_result(&req_a.key, &req_a.uid, req_a.attempt, BindOutcome::Bound));
    assert!(!c.on_bind_result(&req_b.key, &req_b.uid, req_a.attempt, BindOutcome::Failed));
    assert!(c.snapshot().is_assumed("ns/web"));
    assert_eq!(
        &*c.snapshot().pod_info("ns/web").unwrap().uid,
        "uid-ns-web-2"
    );
    let n1 = c.snapshot().node_id("n1").unwrap();
    assert_eq!(c.snapshot().node_requested(n1).unwrap().0.milli_cpu, 800);
    assert_eq!(
        c.bind_ticket("ns/web"),
        Some(("uid-ns-web-2", req_b.attempt))
    );
    assert_eq!(c.queue().location("ns/web"), Some(QueueLocation::Binding));
    // B's own failure applies.
    assert!(c.on_bind_result(&req_b.key, &req_b.uid, req_b.attempt, BindOutcome::Failed));
    assert!(!c.snapshot().is_assumed("ns/web"));
    assert_eq!(c.queue().location("ns/web"), Some(QueueLocation::Backoff));
    c.snapshot().verify_indexes().unwrap();
}

/// P1-3: terminating unassigned pods release their assumption at once;
/// ambiguous binds hold the assumption until the TTL (or confirmation).
#[test]
fn core_terminating_pods_release_assumptions_and_unknown_binds_expire() {
    let (mut c, clock) = core();
    add_node(&mut c, node("n1", "1", "2Gi"));
    let n1 = c.snapshot().node_id("n1").unwrap();
    let a = pod("ns", "a", "800m", "1Gi");
    add_pod(&mut c, a.clone());
    let CycleOutcome::Bind(req) = c.schedule_one().unwrap() else {
        panic!("binds")
    };
    let mut dying = bump(a);
    dying.metadata.deletion_timestamp = Some(Time::from_unix_seconds(1_700_000_000));
    add_pod(&mut c, dying);
    assert!(!c.snapshot().is_assumed("ns/a"));
    assert_eq!(c.snapshot().node_requested(n1).unwrap().0.milli_cpu, 0);
    assert_eq!((c.pending_len(), c.queue().len()), (0, 0));
    assert_eq!(c.bind_ticket("ns/a"), None);
    assert!(!c.on_bind_result(&req.key, &req.uid, req.attempt, BindOutcome::Bound));
    // A never-assumed terminating pod leaves the queue too.
    let b = pod("ns", "b", "1m", "1Mi");
    add_pod(&mut c, b.clone());
    assert_eq!(c.queue().location("ns/b"), Some(QueueLocation::Active));
    let mut dying_b = bump(b);
    dying_b.metadata.deletion_timestamp = Some(Time::from_unix_seconds(1_700_000_000));
    add_pod(&mut c, dying_b);
    assert_eq!(c.queue().location("ns/b"), None);

    // Unknown bind outcome: assumption held for `assume_ttl` (30s).
    add_pod(&mut c, pod("ns", "u", "800m", "1Gi"));
    let CycleOutcome::Bind(req) = c.schedule_one().unwrap() else {
        panic!("binds")
    };
    assert!(c.on_bind_result(&req.key, &req.uid, req.attempt, BindOutcome::Unknown));
    assert!(c.snapshot().is_assumed("ns/u"));
    assert_eq!(c.next_assume_deadline(), Some(Duration::from_secs(30)));
    clock.advance(Duration::from_secs(29));
    assert_eq!(c.expire_assumed(), 0);
    clock.advance(Duration::from_secs(2));
    assert_eq!(c.expire_assumed(), 1);
    assert!(!c.snapshot().is_assumed("ns/u"));
    assert_eq!(c.queue().location("ns/u"), Some(QueueLocation::Backoff));
    // Informer confirmation before the TTL cancels the expiry.
    clock.advance(Duration::from_secs(5));
    let CycleOutcome::Bind(req) = c.schedule_one().unwrap() else {
        panic!("retry binds")
    };
    assert!(c.on_bind_result(&req.key, &req.uid, req.attempt, BindOutcome::Unknown));
    add_pod(&mut c, on_node(pod("ns", "u", "800m", "1Gi"), "n1"));
    assert_eq!(c.next_assume_deadline(), None);
    clock.advance(Duration::from_secs(60));
    assert_eq!(c.expire_assumed(), 0);
    assert_eq!(c.snapshot().node_requested(n1).unwrap().0.milli_cpu, 800);
    c.snapshot().verify_indexes().unwrap();
}

/// P1-3: BindDone is handled before (and independently of) the Event.
#[tokio::test(start_paused = true)]
async fn e2e_bind_done_is_not_delayed_by_event_writes() {
    let mut cluster = Cluster::new(
        &[node("n1", "4", "8Gi")],
        &[pod("default", "web", "1", "1Gi")],
    );
    let gate = Arc::new(Semaphore::new(0));
    cluster.router.event_gate = Some(Arc::clone(&gate));
    let (jh, ctl, mut rx) = cluster.start();
    assert_eq!(
        next(&mut rx).await,
        SchedulerEvent::Bound {
            pod: "default/web".into(),
            node: "n1".into()
        }
    );
    assert!(cluster.events().await.is_empty(), "Event still blocked");
    gate.add_permits(16);
    settle().await;
    let reasons: Vec<String> = cluster.events().await.into_iter().map(|e| e.1).collect();
    assert_eq!(reasons, vec!["Scheduled"]);
    stop(jh, &ctl).await;
}

/// P1-3: an ambiguous bind error with an unobservable pod keeps the
/// assumption until the TTL, then the pod is retried.
#[tokio::test(start_paused = true)]
async fn e2e_ambiguous_bind_keeps_assumption_until_ttl_then_retries() {
    let cluster = Cluster::new(
        &[node("n1", "1", "2Gi")],
        &[pod("default", "web", "800m", "1Gi")],
    );
    let pods = &cluster.router.pods;
    pods.inject_error(
        "/api/v1/namespaces/default/pods/web/binding",
        ClientError::timeout("deadline exceeded"),
    );
    pods.inject_error(
        "/api/v1/namespaces/default/pods/web",
        ClientError::transport("apiserver unreachable"),
    );
    let (jh, ctl, mut rx) = cluster.start();
    match next(&mut rx).await {
        SchedulerEvent::BindUnknown { pod, message } => {
            assert_eq!(pod, "default/web");
            assert!(message.contains("deadline exceeded"), "{message}");
        }
        other => panic!("expected BindUnknown, got {other:?}"),
    }
    tokio::time::advance(Duration::from_secs(20)).await;
    settle().await;
    assert_eq!(binding_calls(&cluster), 1, "assumption held: no retry yet");
    assert_eq!(
        next(&mut rx).await,
        SchedulerEvent::Bound {
            pod: "default/web".into(),
            node: "n1".into()
        }
    );
    assert_eq!(binding_calls(&cluster), 2);
    let stats = stop(jh, &ctl).await;
    assert_eq!(
        (
            stats.bind_unknown,
            stats.assume_expirations,
            stats.bound,
            stats.bind_failures
        ),
        (1, 1, 1, 0)
    );
}

#[test]
fn bind_verdict_and_report_currency_rules() {
    let bound = on_node(pod("ns", "a", "1", "1Gi"), "n1");
    assert_eq!(
        bind_verdict(Some(&bound), "uid-ns-a", "n1"),
        BindVerdict::Bound
    );
    assert_eq!(
        bind_verdict(Some(&bound), "uid-ns-a", "n2"),
        BindVerdict::BoundElsewhere
    );
    assert_eq!(
        bind_verdict(Some(&bound), "uid-other", "n1"),
        BindVerdict::NotBound
    );
    assert_eq!(bind_verdict(None, "uid-ns-a", "n1"), BindVerdict::NotBound);
    let pending = pod("ns", "a", "1", "1Gi");
    assert_eq!(
        bind_verdict(Some(&pending), "uid-ns-a", "n1"),
        BindVerdict::Unknown
    );
    assert!(report_is_current(Some(&pending), &pending));
    assert!(!report_is_current(Some(&bump(pending.clone())), &pending));
    assert!(!report_is_current(Some(&bound), &pending));
    let mut recreated = pending.clone();
    recreated.metadata.uid = "uid-new".to_owned();
    assert!(!report_is_current(Some(&recreated), &pending));
    assert!(!report_is_current(None, &pending));
}

/// P1-4: informers List / Watch with the scheduler's request context
/// (default `system:kube-scheduler`, or the `with_context` override).
#[tokio::test(start_paused = true)]
async fn e2e_informers_list_and_watch_with_scheduler_identity() {
    for custom in [false, true] {
        let cluster = Cluster::new(
            &[node("n1", "4", "8Gi")],
            &[pod("default", "web", "1", "1Gi")],
        );
        let expect = if custom {
            Identity::new("system:custom-scheduler")
        } else {
            Identity::kube_scheduler()
        };
        let ctx = custom.then(|| RequestContext::new(expect.clone()));
        let (jh, ctl, mut rx) = cluster.start_with(SchedulerOptions::default(), ctx);
        assert!(matches!(next(&mut rx).await, SchedulerEvent::Bound { .. }));
        settle().await;
        for mock in cluster.router.informer_mocks() {
            let calls = mock.recorded_calls();
            assert!(calls.iter().any(|c| c.verb == MockVerb::List));
            assert!(calls.iter().any(|c| c.verb == MockVerb::Watch));
            for c in calls
                .iter()
                .filter(|c| matches!(c.verb, MockVerb::List | MockVerb::Watch))
            {
                assert_eq!(c.identity, expect, "{:?} {}", c.verb, c.path);
            }
        }
        let bind = cluster
            .router
            .pods
            .recorded_calls()
            .into_iter()
            .find(|c| c.verb == MockVerb::CreateSubresource)
            .unwrap();
        assert_eq!(bind.identity, expect);
        stop(jh, &ctl).await;
    }
}

/// P1-5: in-place resize — charge max(spec, allocated, actual) per
/// resource, container- and pod-level.
#[test]
fn core_in_place_resize_charges_max_of_spec_allocated_and_actual() {
    let (mut c, _) = core();
    add_node(&mut c, node("n1", "2", "8Gi"));
    // Spec shrunk to 500m, kubelet still has 1500m allocated.
    let mut running = on_node(pod("ns", "resized", "500m", "64Mi"), "n1");
    running.status.container_statuses = vec![ContainerStatus {
        name: "app".to_owned(),
        allocated_resources: Some(qmap(&[("cpu", "1500m")])),
        ..ContainerStatus::default()
    }];
    add_pod(&mut c, running);
    let n1 = c.snapshot().node_id("n1").unwrap();
    assert_eq!(c.snapshot().node_requested(n1).unwrap().0.milli_cpu, 1500);
    add_pod(&mut c, pod("ns", "new", "1", "64Mi"));
    assert!(unschedulable_message(&mut c).contains("Insufficient cpu"));

    let mut p = pod("ns", "p", "1", "1Gi");
    p.status.container_statuses = vec![ContainerStatus {
        name: "app".to_owned(),
        resources: Some(Box::new(ResourceRequirements {
            requests: Some(qmap(&[("memory", "2Gi")])),
            ..ResourceRequirements::default()
        })),
        ..ContainerStatus::default()
    }];
    p.status.allocated_resources = Some(qmap(&[("cpu", "3")]));
    let input = pod_to_input(&p);
    assert_eq!(
        input.containers[0].status_requests,
        vec![("memory".to_owned(), (2i128 << 30) * 1000)]
    );
    assert_eq!(input.status_pod_requests, vec![("cpu".to_owned(), 3000)]);
}

/// P1-6: exact i128 quantities (`9Pi != 10Pi`), negatives rejected at the
/// kernel boundary.
#[test]
fn core_exact_quantities_and_negative_amounts() {
    assert_eq!(quantity_milli(&q("9Pi")), 9 * (1i128 << 50) * 1000);
    assert!(quantity_milli(&q("9Pi")) < quantity_milli(&q("10Pi")));
    assert_eq!(quantity_milli(&q("1n")), 1, "MilliValue rounds up");
    assert_eq!(quantity_milli(&q("-1n")), -1, "away from zero, sign kept");
    let (mut c, _) = core();
    add_node(&mut c, node("huge", "64", "9Pi"));
    add_pod(&mut c, pod("ns", "too-big", "1", "10Pi"));
    assert!(unschedulable_message(&mut c).contains("Insufficient memory"));
    add_pod(&mut c, pod("ns", "fits", "1", "8Pi"));
    assert_eq!(cycle(&mut c).as_deref(), Some("huge"));
    add_pod(&mut c, pod("ns", "neg", "-1", "1Mi"));
    match c.schedule_one().unwrap() {
        CycleOutcome::Error(e) => assert!(e.message.contains("negative"), "{}", e.message),
        other => panic!("expected Error, got {other:?}"),
    }
    assert_eq!(c.queue().location("ns/neg"), Some(QueueLocation::Backoff));
    add_node(&mut c, node("bad", "-4", "8Gi"));
    assert!(c.snapshot().node_id("bad").is_none());
    assert_eq!(c.invalid_objects(), 2);
}

/// P1-7: nominated pods (by UID) reserve their node for pods of lower or
/// equal priority (two-pass Filter); clearing the nomination frees it.
#[test]
fn core_nominated_pods_reserve_their_node() {
    let (mut c, clock) = core();
    add_node(&mut c, node("n1", "1", "4Gi"));
    let mut nominee = with_priority(pod("ns", "nominee", "1", "64Mi"), 10);
    nominee.spec.node_selector = Some(smap(&[("never", "true")]));
    nominee.status.nominated_node_name = "n1".to_owned();
    add_pod(&mut c, nominee.clone());
    assert_eq!(c.snapshot().nominated_node("uid-ns-nominee"), Some("n1"));
    assert!(unschedulable_message(&mut c).contains("node affinity"));
    add_pod(&mut c, pod("ns", "low", "1", "64Mi"));
    assert!(unschedulable_message(&mut c).contains("Insufficient cpu"));
    let mut cleared = bump(nominee.clone());
    cleared.status.nominated_node_name.clear();
    add_pod(&mut c, cleared);
    assert_eq!(c.snapshot().num_nominated(), 0);
    clock.advance(Duration::from_secs(20));
    c.queue_mut().flush_unschedulable();
    assert!(unschedulable_message(&mut c).contains("node affinity"));
    assert_eq!(cycle(&mut c).as_deref(), Some("n1"));

    // A higher-priority pod is not blocked by a lower-priority nominee.
    let (mut c, _) = core();
    add_node(&mut c, node("n1", "1", "4Gi"));
    add_pod(&mut c, nominee);
    assert!(unschedulable_message(&mut c).contains("node affinity"));
    add_pod(&mut c, with_priority(pod("ns", "vip", "1", "64Mi"), 100));
    assert_eq!(cycle(&mut c).as_deref(), Some("n1"));
}

/// Anti-affinity term as the apiserver stores it after creation: the
/// `labelSelector` already carries the merged `matchLabelKeys`
/// requirements (`admitted_rev In (rev)`), and `matchLabelKeys` is kept.
fn admitted_anti_affinity(mut p: Pod, app: &str, admitted_rev: &str) -> Pod {
    p.spec.affinity = Some(Box::new(Affinity {
        pod_anti_affinity: Some(Box::new(PodAntiAffinity {
            required_during_scheduling_ignored_during_execution: vec![PodAffinityTerm {
                label_selector: Some(Box::new(LabelSelector {
                    match_labels: Some(smap(&[("app", app)])),
                    match_expressions: vec![LabelSelectorRequirement {
                        key: "rev".to_owned(),
                        operator: "In".to_owned(),
                        values: vec![admitted_rev.to_owned()],
                    }],
                })),
                topology_key: "kubernetes.io/hostname".to_owned(),
                match_label_keys: vec!["rev".to_owned()],
                ..PodAffinityTerm::default()
            }],
            preferred_during_scheduling_ignored_during_execution: Vec::new(),
        })),
        ..Affinity::default()
    }));
    p
}

/// R3 P1.8: the admitted `labelSelector` is consumed verbatim — the
/// scheduler never re-merges `matchLabelKeys` from mutable current labels,
/// neither for a seeded (restarted) bound pod nor on a pending pod's first
/// enqueue. Seeded pod: admitted `rev In (v1)`, `matchLabelKeys: [rev]`,
/// current label `rev=v2` -> still excludes `rev=v1` peers (no contradictory
/// `rev In (v2)` appended, which would match nothing).
#[test]
fn core_admitted_label_selector_consumed_verbatim_on_restart_and_relabel() {
    let (mut c, _) = core();
    for n in ["n1", "n2"] {
        add_node(&mut c, node(n, "4", "8Gi"));
    }
    // Restart: the bound pod is seeded with its *current* label rev=v2.
    let db = admitted_anti_affinity(
        labeled(
            labeled(
                on_node(pod("ns", "db-0", "100m", "64Mi"), "n1"),
                "app",
                "db",
            ),
            "rev",
            "v2",
        ),
        "db",
        "v1",
    );
    c.seed_pods(&[Arc::new(PodObject(db))], "1");
    let pinned = |name: &str, rev: &str| {
        let mut p = labeled(
            labeled(pod("ns", name, "100m", "64Mi"), "app", "db"),
            "rev",
            rev,
        );
        p.spec.node_selector = Some(smap(&[("kubernetes.io/hostname", "n1")]));
        p
    };
    add_pod(&mut c, pinned("p1", "v1"));
    assert!(
        unschedulable_message(&mut c).contains("anti-affinity"),
        "admitted rev In (v1) still excludes rev=v1 peers"
    );
    add_pod(&mut c, pinned("p2", "v2"));
    assert_eq!(
        cycle(&mut c).as_deref(),
        Some("n1"),
        "rev=v2 is not selected by the admitted selector"
    );

    // First enqueue of a pending pod: its own admitted selector (rev In v1)
    // is used verbatim even though its current label is rev=v2.
    let (mut c, _) = core();
    add_node(&mut c, node("n1", "4", "8Gi"));
    add_pod(
        &mut c,
        labeled(
            labeled(on_node(pod("ns", "old", "1m", "1Mi"), "n1"), "app", "db"),
            "rev",
            "v1",
        ),
    );
    let mut q = admitted_anti_affinity(
        labeled(
            labeled(pod("ns", "q", "1m", "1Mi"), "app", "db"),
            "rev",
            "v2",
        ),
        "db",
        "v1",
    );
    q.spec.node_selector = Some(smap(&[("kubernetes.io/hostname", "n1")]));
    add_pod(&mut c, q);
    assert!(unschedulable_message(&mut c).contains("anti-affinity"));
}

/// P1-9: a report whose pod changed while it was in flight is dropped
/// without a status patch.
#[tokio::test(start_paused = true)]
async fn e2e_obsolete_unschedulable_report_is_dropped_without_patch() {
    let big = pod("default", "big", "2", "1Gi");
    let mut cluster = Cluster::new(&[node("tiny", "500m", "1Gi")], std::slice::from_ref(&big));
    let gate = Arc::new(Semaphore::new(0));
    cluster.router.event_gate = Some(Arc::clone(&gate));
    let (jh, ctl, mut rx) = cluster.start();
    settle().await;
    let mut held = bump(big);
    held.spec.scheduling_gates = vec![PodSchedulingGate {
        name: "hold".to_owned(),
    }];
    assert!(
        cluster
            .pod_watch
            .push_event(ClientWatchEvent::Modified(raw(&PodObject(held))))
    );
    settle().await;
    gate.add_permits(16);
    assert_eq!(
        next(&mut rx).await,
        SchedulerEvent::ReportObsolete {
            pod: "default/big".into()
        }
    );
    assert_eq!(
        Cluster::calls(&cluster.router.pods, MockVerb::PatchSubresource, "/status"),
        0
    );
    let stats = stop(jh, &ctl).await;
    assert_eq!(
        (
            stats.unschedulable,
            stats.obsolete_reports,
            stats.status_patches
        ),
        (1, 1, 0)
    );
}

/// P2-1: `MostAllocated` strategy via options; system-default spread from
/// a matching Service and from the controlling ReplicaSet.
#[test]
fn core_scoring_strategy_and_system_default_spread() {
    let options = SchedulerOptions {
        kernel: SchedulerConfig {
            scoring_strategy: ResourceScoringStrategy::MostAllocated,
            ..SchedulerConfig::default()
        },
        ..SchedulerOptions::default()
    };
    let mut c = SchedulerCore::new(&options, FakeClock::new());
    add_node(&mut c, node("busy", "4", "8Gi"));
    add_node(&mut c, node("idle", "4", "8Gi"));
    add_pod(&mut c, on_node(pod("ns", "x", "2", "4Gi"), "busy"));
    add_pod(&mut c, pod("ns", "p", "1", "1Gi"));
    assert_eq!(cycle(&mut c).as_deref(), Some("busy"));

    let (mut c, _) = core();
    for n in ["n1", "n2"] {
        add_node(&mut c, node(n, "64", "256Gi"));
    }
    for i in 0..2 {
        let p = labeled(
            pod("default", &format!("web-{i}"), "1m", "1Mi"),
            "app",
            "web",
        );
        add_pod(&mut c, on_node(p, "n1"));
    }
    let mut svc = Service::default();
    svc.metadata.namespace = "default".to_owned();
    svc.metadata.name = "web".to_owned();
    svc.spec.selector = Some(smap(&[("app", "web")]));
    assert!(c.on_spread_source_event(&SpreadSourceEvent::Service(added(ServiceObject(svc)))));
    add_pod(
        &mut c,
        labeled(pod("default", "web-new", "1m", "1Mi"), "app", "web"),
    );
    assert_eq!(cycle(&mut c).as_deref(), Some("n2"));

    let mut rs = ReplicaSet::default();
    rs.metadata.namespace = "default".to_owned();
    rs.metadata.name = "api-rs".to_owned();
    rs.spec.selector = selector("app", "api");
    assert!(c.on_spread_source_event(&SpreadSourceEvent::ReplicaSet(added(ReplicaSetObject(rs)))));
    let owned = |name: &str| {
        let mut p = labeled(pod("default", name, "1m", "1Mi"), "app", "api");
        p.metadata.owner_references = vec![OwnerReference {
            api_version: "apps/v1".to_owned(),
            kind: "ReplicaSet".to_owned(),
            name: "api-rs".to_owned(),
            uid: "uid-rs".to_owned(),
            controller: Some(true),
            block_owner_deletion: None,
        }];
        p
    };
    for i in 0..2 {
        add_pod(&mut c, on_node(owned(&format!("api-{i}")), "n2"));
    }
    add_pod(&mut c, owned("api-new"));
    assert_eq!(cycle(&mut c).as_deref(), Some("n1"));
}

/// F-326 D16/D17/D36: a held Node ([`NodeGate`]) is never a binding
/// candidate while its gate is closed, from the first cycle on and however
/// Ready and untainted it looks, but stays in the snapshot (as held); other
/// Nodes schedule normally. Opening the gate releases it as last seen and
/// the Pod waiting for it binds there.
#[test]
fn core_held_node_is_excluded_until_its_gate_opens() {
    let gate = NodeGate::closed("cp");
    let options = SchedulerOptions {
        held_node: Some(Arc::clone(&gate)),
        ..SchedulerOptions::default()
    };
    let clock = FakeClock::new();
    let mut c: Core = SchedulerCore::new(&options, Arc::clone(&clock));
    let mut cp = node("cp", "64", "256Gi");
    add_node(&mut c, cp.clone());
    add_node(&mut c, node("w1", "4", "8Gi"));
    assert_eq!(c.snapshot().num_nodes(), 2, "D36: cp is admitted as held");

    let mut want_cp = pod("ns", "want-cp", "1", "1Gi");
    want_cp.spec.node_selector = Some(smap(&[("kubernetes.io/hostname", "cp")]));
    add_pod(&mut c, want_cp);
    assert_eq!(cycle(&mut c), None, "never bound to the held Node");
    add_pod(&mut c, pod("ns", "anywhere", "1", "1Gi"));
    assert_eq!(cycle(&mut c).as_deref(), Some("w1"));

    // A later update while closed is kept, still held.
    cp.metadata.labels = Some(smap(&[("kubernetes.io/hostname", "cp"), ("zone", "a")]));
    cp.metadata.resource_version = next_rv();
    assert!(c.on_node_event(&InformerEvent::Modified {
        old: Arc::new(NodeObject(cp.clone())),
        new: Arc::new(NodeObject(cp)),
    }));
    assert_eq!(c.snapshot().num_nodes(), 2);

    gate.open();
    assert!(c.on_gate_opened());
    assert_eq!(c.snapshot().num_nodes(), 2, "released as last seen");
    clock.advance(Duration::from_secs(60));
    c.queue_mut().flush_backoff_completed();
    assert_eq!(cycle(&mut c).as_deref(), Some("cp"));
    assert!(!c.on_gate_opened(), "nothing left to admit");
}

/// A core whose Node `cp` is held by a closed [`NodeGate`], with `cp` in
/// the snapshot (as held) at its first accepted version.
fn held_core(cp: &Node) -> (Core, Arc<FakeClock>, Arc<NodeGate>) {
    let gate = NodeGate::closed("cp");
    let options = SchedulerOptions {
        held_node: Some(Arc::clone(&gate)),
        ..SchedulerOptions::default()
    };
    let clock = FakeClock::new();
    let mut c: Core = SchedulerCore::new(&options, Arc::clone(&clock));
    add_node(&mut c, cp.clone());
    assert_eq!(c.snapshot().num_nodes(), 1);
    (c, clock, gate)
}

fn modified(old: &Node, new: &Node) -> InformerEvent<NodeObject> {
    InformerEvent::Modified {
        old: Arc::new(NodeObject(old.clone())),
        new: Arc::new(NodeObject(new.clone())),
    }
}

fn cp_only_pod(name: &str) -> Pod {
    let mut p = pod("ns", name, "1", "1Gi");
    p.spec.node_selector = Some(smap(&[("kubernetes.io/hostname", "cp")]));
    p
}

/// F-326 D20: a cordon accepted after the [`NodeGate`] opened but BEFORE
/// the core's opening step is what the opening admits (never the older
/// held version), and a cordon after the opening step applies as usual:
/// a cp-only Pod has no candidate either way.
#[test]
fn d20_opening_the_gate_never_undoes_a_newer_cordon() {
    for cordon_first in [true, false] {
        let cp = node("cp", "64", "256Gi");
        let (mut c, _clock, gate) = held_core(&cp);
        let mut cordoned = cp.clone();
        cordoned.spec.unschedulable = true;
        cordoned.metadata.resource_version = next_rv();
        gate.open();
        if cordon_first {
            assert!(c.on_node_event(&modified(&cp, &cordoned)));
            assert!(c.on_gate_opened(), "admits the latest accepted cp");
        } else {
            assert!(c.on_gate_opened());
            assert!(c.on_node_event(&modified(&cp, &cordoned)));
        }
        assert!(!c.on_gate_opened(), "opens once");
        assert_eq!(c.snapshot().num_nodes(), 1);
        add_pod(&mut c, cp_only_pod("want-cp"));
        assert_eq!(cycle(&mut c), None, "cordon_first={cordon_first}");
    }
}

/// F-326 D20: a gated Node deleted while held leaves nothing to admit. A
/// replacement (new uid, cordoned; a relist delivers no deletion) accepted
/// while the core is gated is what the opening admits, whether it arrived
/// before the gate opened or after it opened and before the opening step:
/// the held incarnation is never admitted over it.
#[test]
fn d20_a_node_deleted_or_replaced_while_gated_opens_as_its_latest_incarnation() {
    let cp = node("cp", "64", "256Gi");
    let (mut c, _clock, gate) = held_core(&cp);
    let mut gone = cp.clone();
    gone.metadata.resource_version = next_rv();
    gate.open();
    assert!(c.on_node_event(&deleted(NodeObject(gone))));
    assert!(!c.on_gate_opened(), "deleted while held: nothing to admit");
    assert_eq!(c.snapshot().num_nodes(), 0);

    for before_open in [true, false] {
        let (mut c, _clock, gate) = held_core(&cp);
        let mut replaced = node("cp", "64", "256Gi");
        replaced.metadata.uid = "uid-cp-2".to_owned();
        replaced.spec.unschedulable = true;
        if before_open {
            add_node(&mut c, replaced.clone());
            assert_eq!(
                c.snapshot().num_nodes(),
                1,
                "a replacement of the held Node stays held while the gate is closed"
            );
            gate.open();
        } else {
            gate.open();
            add_node(&mut c, replaced.clone());
        }
        let _opened = c.on_gate_opened();
        assert_eq!(c.snapshot().num_nodes(), 1);
        add_pod(&mut c, cp_only_pod("want-cp"));
        assert_eq!(
            cycle(&mut c),
            None,
            "before_open={before_open}: the cordoned replacement, not the held cp"
        );
    }
}

/// A Node whose `Ready` condition is `status`.
fn ready_node(name: &str, status: &str) -> Node {
    let mut n = node(name, "64", "256Gi");
    n.status.conditions = vec![rk_api_core::NodeCondition {
        type_: "Ready".to_owned(),
        status: status.to_owned(),
        ..rk_api_core::NodeCondition::default()
    }];
    n
}

fn pinned_pod(name: &str, node: &str) -> Pod {
    let mut p = pod("ns", name, "1", "1Gi");
    p.spec.node_selector = Some(smap(&[("kubernetes.io/hostname", node)]));
    p
}

/// A node Lease in `kube-node-lease` (owned by Node UID `owner`, or
/// ownerless) renewed at unix `renew`.
fn node_lease(name: &str, owner: Option<&str>, renew: Option<i64>) -> LeaseObject {
    let mut l = rk_api_coordination::Lease::default();
    l.metadata.name = name.to_owned();
    l.metadata.namespace = "kube-node-lease".to_owned();
    l.metadata.uid = format!("lease-{name}");
    l.metadata.resource_version = next_rv();
    if let Some(uid) = owner {
        l.metadata.owner_references = vec![OwnerReference {
            api_version: "v1".to_owned(),
            kind: "Node".to_owned(),
            name: name.to_owned(),
            uid: uid.to_owned(),
            ..OwnerReference::default()
        }];
    }
    l.spec.renew_time = renew.map(|s| rk_api_meta::MicroTime::from_unix(s, 0));
    LeaseObject(l)
}

/// The same Lease, renewed at unix `renew` (a newer `resourceVersion`).
fn renew_lease(c: &mut Core, old: &LeaseObject, renew: i64) -> (bool, LeaseObject) {
    let mut new = old.clone();
    new.0.metadata.resource_version = next_rv();
    new.0.spec.renew_time = Some(rk_api_meta::MicroTime::from_unix(renew, 0));
    let admitted = c.on_lease_event(&InformerEvent::Modified {
        old: Arc::new(old.clone()),
        new: Arc::new(new.clone()),
    });
    (admitted, new)
}

/// Begins `c`'s renewal gate from a Node LIST and a Lease LIST taken at
/// `lease_list_rv` (r12: that Lease snapshot's `resourceVersion`).
fn begin_gate(c: &mut Core, nodes: &[Node], leases: &[&LeaseObject], lease_list_rv: &str) {
    let nodes: Vec<Arc<NodeObject>> = nodes
        .iter()
        .map(|n| Arc::new(NodeObject(n.clone())))
        .collect();
    let leases: Vec<Arc<LeaseObject>> = leases.iter().map(|l| Arc::new((*l).clone())).collect();
    c.begin_renewal_gate(&nodes, &leases, lease_list_rv);
}

/// F-326 r11 (D29-D31): the scheduler-local renewal gate. Every Node of
/// this scheduler's initial LIST is held until THIS scheduler observes a
/// renewal of its node Lease. A Lease renewed just before the LIST (now, or
/// in the future), a status heartbeat, an unchanged `renewTime`, the clock
/// passing a future baseline, a cleared taint and a Lease of another Node
/// UID release nothing. Without a baseline the first valid sample needs a
/// subsequent advance. A deleted UID leaves the gate, and a re-created Node (a
/// new UID) is never held; neither is a Node first seen after the LIST, nor
/// the gated local Node, which its [`NodeGate`] holds.
#[test]
fn r11_renewal_gate_holds_listed_nodes_until_this_scheduler_sees_a_renewal() {
    let now = 1_900_000_000;
    let options = SchedulerOptions {
        held_node: Some(NodeGate::closed("cp")),
        ..SchedulerOptions::default()
    };
    let clock = FakeClock::new();
    let mut c: Core = SchedulerCore::new(&options, Arc::clone(&clock));
    let mut tainted = taint_node(
        ready_node("w-taint", "Unknown"),
        "node.kubernetes.io/unreachable",
        "NoSchedule",
    );
    tainted.metadata.resource_version = next_rv();
    let listed = [
        ready_node("w-now", "True"),
        ready_node("w-future", "True"),
        ready_node("w-none", "True"),
        ready_node("w-other", "True"),
        ready_node("w-gone", "True"),
        tainted.clone(),
        ready_node("cp", "True"),
    ];
    let now_lease = node_lease("w-now", None, Some(now));
    let future_lease = node_lease("w-future", Some("uid-w-future"), Some(now + 3600));
    let other_lease = node_lease("w-other", Some("uid-w-other-0"), Some(now));
    let taint_lease = node_lease("w-taint", None, Some(now - 600));
    let leases = [&now_lease, &future_lease, &other_lease, &taint_lease];
    begin_gate(&mut c, &listed, &leases, &next_rv());
    for n in &listed {
        add_node(&mut c, n.clone());
    }
    add_node(&mut c, ready_node("w-new", "True"));
    assert_eq!(
        c.snapshot().num_nodes(),
        8,
        "r12/r13 (D35/D36): held Nodes stay in the snapshot, cp too (its own gate)"
    );
    for n in &listed[..6] {
        assert!(
            c.is_renewal_held(&n.metadata.name),
            "every listed worker is held"
        );
    }
    assert!(
        !c.is_renewal_held("cp"),
        "the gated local Node is its gate's"
    );
    let pending = pinned_pod("to-now", "w-now");
    add_pod(&mut c, pending.clone());
    assert_eq!(
        cycle(&mut c),
        None,
        "D30: a Lease renewed just before the LIST releases nothing"
    );
    c.on_pod_event(&deleted(PodObject(bump(pending))));

    let mut beat = listed[0].clone();
    beat.metadata.resource_version = next_rv();
    beat.status.conditions[0].last_heartbeat_time = Time::from_unix_seconds(now + 5);
    assert!(c.on_node_event(&modified(&listed[0], &beat)));
    assert!(
        c.is_renewal_held("w-now"),
        "a status heartbeat releases nothing"
    );
    let mut same = now_lease.clone();
    same.0.metadata.resource_version = next_rv();
    same.0.spec.holder_identity = Some("w-now".to_owned());
    assert!(
        !c.on_lease_event(&InformerEvent::Modified {
            old: Arc::new(now_lease.clone()),
            new: Arc::new(same.clone()),
        }),
        "an unchanged renewTime releases nothing"
    );
    let (admitted, _) = renew_lease(&mut c, &same, now + 10);
    assert!(admitted, "a renewal releases w-now");
    add_pod(&mut c, pinned_pod("to-now-2", "w-now"));
    assert_eq!(cycle(&mut c).as_deref(), Some("w-now"));

    clock.advance(Duration::from_secs(7200));
    assert!(
        c.is_renewal_held("w-future"),
        "D30: a future baseline is never compared with the clock"
    );
    r11_candidates_release_on_the_next_advance(&mut c, &future_lease, now);

    let (admitted, _) = renew_lease(&mut c, &other_lease, now + 30);
    assert!(
        !admitted && c.is_renewal_held("w-other"),
        "a Lease of another Node UID releases nothing"
    );

    let mut cleared = tainted.clone();
    cleared.spec.taints.clear();
    cleared.metadata.resource_version = next_rv();
    assert!(c.on_node_event(&modified(&tainted, &cleared)));
    assert!(
        c.is_renewal_held("w-taint"),
        "D31: a taint cleared before or after the LIST releases nothing"
    );
    let (admitted, _) = renew_lease(&mut c, &taint_lease, now + 40);
    assert!(admitted, "D31: its renewal releases w-taint, as last seen");
    add_pod(&mut c, pinned_pod("to-taint", "w-taint"));
    assert_eq!(cycle(&mut c).as_deref(), Some("w-taint"));

    let mut gone = listed[4].clone();
    gone.metadata.resource_version = next_rv();
    assert!(c.on_node_event(&deleted(NodeObject(gone))));
    assert!(
        !c.is_renewal_held("w-gone"),
        "a deleted UID leaves the gate"
    );
    let mut again = ready_node("w-gone", "True");
    again.metadata.uid = "uid-w-gone-2".to_owned();
    add_node(&mut c, again);
    add_pod(&mut c, pinned_pod("to-gone", "w-gone"));
    assert_eq!(
        cycle(&mut c).as_deref(),
        Some("w-gone"),
        "D31: a re-created Node (new UID) is never held"
    );

    let mut replaced = ready_node("w-other", "True");
    replaced.metadata.uid = "uid-w-other-2".to_owned();
    add_node(&mut c, replaced);
    assert!(
        !c.is_renewal_held("w-other"),
        "a new UID under a held name ends the old hold"
    );
}

/// D37 steps of the r11 test: a backward `renewTime` (w-future) and a
/// Lease created where none was (w-none) are only candidates; the next
/// advancing renewal releases each.
fn r11_candidates_release_on_the_next_advance(c: &mut Core, future_lease: &LeaseObject, now: i64) {
    let (admitted, back) = renew_lease(c, future_lease, now + 20);
    assert!(
        !admitted && c.is_renewal_held("w-future"),
        "D37: a backward renewTime is only a candidate"
    );
    let (admitted, _) = renew_lease(c, &back, now + 25);
    assert!(admitted, "D37: the next advancing renewal releases");

    let none_lease = node_lease("w-none", Some("uid-w-none"), Some(now));
    assert!(
        !c.on_lease_event(&added(none_lease.clone())),
        "D37: a Lease created where none was is only a candidate"
    );
    let (admitted, _) = renew_lease(c, &none_lease, now + 5);
    assert!(admitted, "D37: its next advancing renewal releases");
}

/// A pinned Pod's outcome: the Node it binds to, `None` when it is
/// unschedulable (or nothing was queued).
fn bound_now(c: &mut Core) -> Option<String> {
    match c.schedule_one()? {
        CycleOutcome::Bind(req) => {
            assert!(c.on_bind_result(&req.key, &req.uid, req.attempt, BindOutcome::Bound));
            Some(req.node)
        }
        CycleOutcome::Preempt(_)
        | CycleOutcome::Unschedulable(_)
        | CycleOutcome::Error(_)
        | CycleOutcome::Skipped(_) => None,
    }
}

/// `old` with fresh revision `rv` and `renewTime` `renew`.
fn lease_at(old: &LeaseObject, renew: Option<i64>) -> LeaseObject {
    let mut l = old.clone();
    l.0.metadata.resource_version = next_rv();
    l.0.spec.renew_time = renew.map(|s| rk_api_meta::MicroTime::from_unix(s, 0));
    l
}

fn lease_modified(old: &LeaseObject, new: &LeaseObject) -> InformerEvent<LeaseObject> {
    InformerEvent::Modified {
        old: Arc::new(old.clone()),
        new: Arc::new(new.clone()),
    }
}

/// A core whose renewal gate holds Ready worker `name` (its listed Lease:
/// `lease`), with a Pod pinned to it already rejected by the hold.
fn gated_worker(name: &str, lease: Option<&LeaseObject>) -> (Core, Arc<FakeClock>) {
    let clock = FakeClock::new();
    let mut c: Core = SchedulerCore::new(&SchedulerOptions::default(), Arc::clone(&clock));
    let n = ready_node(name, "True");
    let leases: Vec<&LeaseObject> = lease.into_iter().collect();
    begin_gate(&mut c, std::slice::from_ref(&n), &leases, &next_rv());
    add_node(&mut c, n);
    add_pod(&mut c, pinned_pod(&format!("to-{name}"), name));
    assert_eq!(bound_now(&mut c), None, "{name} is held at the start");
    (c, clock)
}

/// `name` is still held and its pinned Pod still unbound after a retry.
fn assert_still_held(c: &mut Core, clock: &Arc<FakeClock>, name: &str, what: &str) {
    assert!(c.is_renewal_held(name), "{what} released {name}");
    clock.advance(Duration::from_secs(20));
    c.queue_mut().flush_unschedulable();
    assert_eq!(bound_now(c), None, "{what}: the Pod bound to {name}");
}

/// `name` was released, and that alone requeued its pinned Pod (D35).
fn assert_released(c: &mut Core, clock: &Arc<FakeClock>, name: &str) {
    assert!(!c.is_renewal_held(name));
    clock.advance(Duration::from_secs(20));
    assert_eq!(
        bound_now(c).as_deref(),
        Some(name),
        "D35: its release requeues the Pod the hold rejected"
    );
}

/// F-326 r12/r13 (D34, D37): a cleared `renewTime`, its return to the
/// baseline, a re-created Lease (new UID) with the baseline time, an empty
/// Lease where none was and an owner repair release nothing, and the held
/// Node's pinned Pod stays unbound. The first value where none was listed,
/// and a backward value, are only candidates: the next advancing sample
/// releases (no clock comparison). A release requeues the Pod the hold
/// rejected without any Node or Pod change.
#[test]
fn r12_d34_only_a_changed_present_renew_time_is_a_renewal() {
    let now = 1_900_000_000;
    let gated = gated_worker;
    let still_held = |c: &mut Core, clock: &Arc<FakeClock>, name: &str, what: &str| {
        assert_still_held(c, clock, name, &format!("D34: {what}"));
    };
    let released = assert_released;

    // renewTime -> None, then back to the baseline: no renewal.
    let base = node_lease("w-now", Some("uid-w-now"), Some(now));
    let (mut c, clock) = gated("w-now", Some(&base));
    let cleared = lease_at(&base, None);
    assert!(!c.on_lease_event(&lease_modified(&base, &cleared)));
    still_held(&mut c, &clock, "w-now", "renewTime -> None");
    let back = lease_at(&cleared, Some(now));
    assert!(!c.on_lease_event(&lease_modified(&cleared, &back)));
    still_held(&mut c, &clock, "w-now", "renewTime back to the baseline");
    let renewed = lease_at(&back, Some(now + 10));
    assert!(c.on_lease_event(&lease_modified(&back, &renewed)));
    released(&mut c, &clock, "w-now");

    // A re-created Lease (another UID) with exactly the baseline time.
    let (mut c, clock) = gated("w-now", Some(&base));
    assert!(!c.on_lease_event(&InformerEvent::Deleted(Arc::new(lease_at(
        &base,
        Some(now)
    )))));
    let mut again = lease_at(&base, Some(now));
    again.0.metadata.uid = "lease-w-now-2".to_owned();
    assert!(!c.on_lease_event(&InformerEvent::Added(Arc::new(again.clone()))));
    still_held(
        &mut c,
        &clock,
        "w-now",
        "a re-created Lease with the baseline time",
    );
    let renewed = lease_at(&again, Some(now + 10));
    assert!(c.on_lease_event(&lease_modified(&again, &renewed)));
    released(&mut c, &clock, "w-now");

    // An empty Lease where none was listed.
    let (mut c, clock) = gated("w-none", None);
    let empty = node_lease("w-none", Some("uid-w-none"), None);
    assert!(!c.on_lease_event(&InformerEvent::Added(Arc::new(empty.clone()))));
    still_held(&mut c, &clock, "w-none", "an empty Lease");
    let first = lease_at(&empty, Some(now));
    assert!(
        !c.on_lease_event(&lease_modified(&empty, &first)),
        "D37: the first time where none was listed is only a candidate"
    );
    let renewed = lease_at(&first, Some(now + 10));
    assert!(c.on_lease_event(&lease_modified(&first, &renewed)));
    released(&mut c, &clock, "w-none");

    // An owner repair (another Node UID -> this one) at the same time.
    let foreign = node_lease("w-rep", Some("uid-w-rep-0"), Some(now));
    let (mut c, clock) = gated("w-rep", Some(&foreign));
    let mut repaired = lease_at(&foreign, Some(now));
    repaired.0.metadata.owner_references[0].uid = "uid-w-rep".to_owned();
    assert!(!c.on_lease_event(&lease_modified(&foreign, &repaired)));
    still_held(&mut c, &clock, "w-rep", "an owner repair");
    let renewed = lease_at(&repaired, Some(now + 10));
    assert!(c.on_lease_event(&lease_modified(&repaired, &renewed)));
    released(&mut c, &clock, "w-rep");

    // A backward value (a corrected future clock) is only a candidate; the
    // next advancing sample releases.
    let future = node_lease("w-back", None, Some(now + 3600));
    let (mut c, clock) = gated("w-back", Some(&future));
    let back = lease_at(&future, Some(now));
    assert!(
        !c.on_lease_event(&lease_modified(&future, &back)),
        "D37: a backward renewTime alone is no renewal"
    );
    still_held(&mut c, &clock, "w-back", "a backward renewTime");
    let next = lease_at(&back, Some(now + 10));
    assert!(
        c.on_lease_event(&lease_modified(&back, &next)),
        "D37: the next advancing sample after a backward step releases"
    );
    released(&mut c, &clock, "w-back");
}

/// F-326 r13 (D37), audit2's proof: stale heartbeats written at newer
/// revisions release nothing. An epoch `renewTime`, an older saved Lease,
/// a restored old timestamp where no Lease was listed, and the original
/// owner's original time restored after a foreign owner's newer one keep
/// the worker held with its pinned Pod pending; real progress afterwards
/// (two samples where no baseline exists) releases it.
#[test]
fn r13_d37_stale_heartbeats_at_newer_revisions_release_nothing() {
    let now = 1_900_000_000;
    let at = |l: &LeaseObject, t: i64| lease_at(l, Some(t));

    // Listed at T: the epoch, then an older saved value.
    let base = node_lease("w-now", Some("uid-w-now"), Some(now));
    let (mut c, clock) = gated_worker("w-now", Some(&base));
    let epoch = at(&base, 0);
    assert!(
        !c.on_lease_event(&lease_modified(&base, &epoch)),
        "D37: an epoch renewTime released w-now"
    );
    assert_still_held(&mut c, &clock, "w-now", "D37: an epoch renewTime");
    let older = at(&epoch, now - 50);
    assert!(
        !c.on_lease_event(&lease_modified(&epoch, &older)),
        "D37: an older saved Lease released w-now"
    );
    assert_still_held(&mut c, &clock, "w-now", "D37: an older saved Lease");
    let real = at(&older, now + 10);
    assert!(c.on_lease_event(&lease_modified(&older, &real)));
    assert_released(&mut c, &clock, "w-now");

    // No Lease listed: a restored old timestamp is only a candidate.
    let (mut c, clock) = gated_worker("w-none", None);
    let restored = node_lease("w-none", Some("uid-w-none"), Some(now - 3600));
    assert!(
        !c.on_lease_event(&InformerEvent::Added(Arc::new(restored.clone()))),
        "D37: a restored old timestamp released w-none"
    );
    assert_still_held(&mut c, &clock, "w-none", "D37: a restored old timestamp");
    let first = at(&restored, now);
    assert!(c.on_lease_event(&lease_modified(&restored, &first)));
    assert_released(&mut c, &clock, "w-none");

    // T (own), T+10 (foreign owner), then the original owner at T again.
    let own = node_lease("w-own", Some("uid-w-own"), Some(now));
    let (mut c, clock) = gated_worker("w-own", Some(&own));
    let mut foreign = at(&own, now + 10);
    foreign.0.metadata.owner_references[0].uid = "uid-w-own-0".to_owned();
    assert!(!c.on_lease_event(&lease_modified(&own, &foreign)));
    let mut restored = at(&foreign, now);
    restored.0.metadata.owner_references[0].uid = "uid-w-own".to_owned();
    assert!(
        !c.on_lease_event(&lease_modified(&foreign, &restored)),
        "D37: the original owner and time restored after a foreign value released w-own"
    );
    assert_still_held(
        &mut c,
        &clock,
        "w-own",
        "D37: the original owner and time restored",
    );
    let real = at(&restored, now + 20);
    assert!(c.on_lease_event(&lease_modified(&restored, &real)));
    assert_released(&mut c, &clock, "w-own");
}

/// F-326 r12 (D33): the Lease LIST's `resourceVersion` seals the gate's
/// per-name revision filter. A buffered event the LIST covers (an initial
/// `Added` replayed after its Lease was deleted, a superseded value of a
/// listed Lease) releases nothing, also for a name absent from the LIST;
/// the first event after the floor does.
#[test]
fn r12_d33_events_the_lease_list_covers_release_nothing() {
    let now = 1_900_000_000;
    let clock = FakeClock::new();
    let mut c: Core = SchedulerCore::new(&SchedulerOptions::default(), Arc::clone(&clock));
    let gone = node_lease("w", Some("uid-w"), Some(now));
    let stale_listed = node_lease("w2", Some("uid-w2"), Some(now - 30));
    let listed = node_lease("w2", Some("uid-w2"), Some(now));
    let nodes = [ready_node("w", "True"), ready_node("w2", "True")];
    let list_rv = next_rv();
    begin_gate(&mut c, &nodes, &[&listed], &list_rv);
    for n in &nodes {
        add_node(&mut c, n.clone());
    }
    assert!(
        !c.on_lease_event(&InformerEvent::Added(Arc::new(gone.clone()))),
        "D33: a buffered initial Added of a Lease deleted before the LIST released w"
    );
    assert!(!c.on_lease_event(&InformerEvent::Deleted(Arc::new(gone.clone()))));
    assert!(
        !c.on_lease_event(&InformerEvent::Added(Arc::new(stale_listed.clone()))),
        "D33: a superseded value of a listed Lease released w2"
    );
    assert!(c.is_renewal_held("w") && c.is_renewal_held("w2"));
    add_pod(&mut c, pinned_pod("to-w", "w"));
    assert_eq!(bound_now(&mut c), None, "D33: the Pod bound to w");
    let renewed = lease_at(&gone, Some(now + 10));
    assert!(
        !c.on_lease_event(&InformerEvent::Added(Arc::new(renewed.clone()))),
        "D33: the dropped buffered Added was no candidate: w released on the first renewal after it"
    );
    let next = lease_at(&renewed, Some(now + 20));
    assert!(c.on_lease_event(&lease_modified(&renewed, &next)));
    clock.advance(Duration::from_secs(20));
    assert_eq!(bound_now(&mut c).as_deref(), Some("w"));
}

/// Required anti-affinity to `app=db` Pods by zone.
fn zone_anti_db(mut p: Pod) -> Pod {
    p.spec.affinity = Some(Box::new(Affinity {
        pod_anti_affinity: Some(Box::new(PodAntiAffinity {
            required_during_scheduling_ignored_during_execution: vec![PodAffinityTerm {
                label_selector: selector("app", "db"),
                topology_key: "topology.kubernetes.io/zone".to_owned(),
                ..PodAffinityTerm::default()
            }],
            preferred_during_scheduling_ignored_during_execution: Vec::new(),
        })),
        ..Affinity::default()
    }));
    p
}

/// F-326 r12 (D35): a held Node stays in the snapshot. Its labels and bound
/// Pods count for inter-Pod anti-affinity: a and b share zone `z`, an
/// `app=db` Pod runs on held b, only a is renewed; a Pod with required zone
/// anti-affinity to `app=db` has no candidate (a by anti-affinity, b by
/// the hold). Control: b renewed too, both are rejected by anti-affinity.
#[test]
fn r12_d35_a_held_nodes_pods_count_for_zone_anti_affinity() {
    let now = 1_900_000_000;
    for renew_b in [false, true] {
        let clock = FakeClock::new();
        let mut c: Core = SchedulerCore::new(&SchedulerOptions::default(), Arc::clone(&clock));
        let zoned = |n: &str| label_node(ready_node(n, "True"), "topology.kubernetes.io/zone", "z");
        let nodes = [zoned("a"), zoned("b")];
        let la = node_lease("a", Some("uid-a"), Some(now));
        let lb = node_lease("b", Some("uid-b"), Some(now));
        begin_gate(&mut c, &nodes, &[&la, &lb], &next_rv());
        for n in &nodes {
            add_node(&mut c, n.clone());
        }
        add_pod(
            &mut c,
            on_node(labeled(pod("ns", "db", "100m", "64Mi"), "app", "db"), "b"),
        );
        assert!(
            renew_lease(&mut c, &la, now + 10).0,
            "a's renewal releases a"
        );
        if renew_b {
            assert!(renew_lease(&mut c, &lb, now + 10).0);
        }
        add_pod(&mut c, zone_anti_db(pod("ns", "web", "100m", "64Mi")));
        let message = match c.schedule_one().expect("web is queued") {
            CycleOutcome::Unschedulable(r) => r.message,
            other => panic!(
                "D35 (b renewed: {renew_b}): the zone anti-affinity Pod must not bind: {other:?}"
            ),
        };
        let expected = if renew_b {
            "0/2 nodes are available: 2 node(s) didn't match pod anti-affinity rules."
        } else {
            "0/2 nodes are available: 1 node(s) didn't match pod anti-affinity rules, 1 node(s) had no Lease renewal since this scheduler started."
        };
        assert_eq!(message, expected);
    }
}

/// F-326 r13 (D36): the gated local Node ([`NodeGate`]) is held the way
/// the renewal gate holds a worker: it stays in the snapshot, its labels and
/// bound Pods count for inter-Pod anti-affinity, it is reported with its
/// own reason, and opening the gate alone requeues what it rejected. a and
/// local b share zone `z`, an `app=db` Pod runs on b, only a is renewed; a
/// Pod with required zone anti-affinity to `app=db` has no candidate before
/// the gate opens (a by anti-affinity, b by the local hold) or after it
/// (both by anti-affinity).
#[test]
fn r13_d36_the_gated_local_nodes_pods_count_for_zone_anti_affinity() {
    let now = 1_900_000_000;
    let gate = NodeGate::closed("b");
    let options = SchedulerOptions {
        held_node: Some(Arc::clone(&gate)),
        ..SchedulerOptions::default()
    };
    let clock = FakeClock::new();
    let mut c: Core = SchedulerCore::new(&options, Arc::clone(&clock));
    let zoned = |n: &str| label_node(ready_node(n, "True"), "topology.kubernetes.io/zone", "z");
    let nodes = [zoned("a"), zoned("b")];
    let la = node_lease("a", Some("uid-a"), Some(now));
    begin_gate(&mut c, &nodes, &[&la], &next_rv());
    for n in &nodes {
        add_node(&mut c, n.clone());
    }
    assert!(!c.is_renewal_held("b"), "b is held by its own gate only");
    add_pod(
        &mut c,
        on_node(labeled(pod("ns", "db", "100m", "64Mi"), "app", "db"), "b"),
    );
    assert!(
        renew_lease(&mut c, &la, now + 10).0,
        "a's renewal releases a"
    );
    add_pod(&mut c, zone_anti_db(pod("ns", "web", "100m", "64Mi")));
    let unschedulable = |c: &mut Core, what: &str| match c.schedule_one() {
        Some(CycleOutcome::Unschedulable(r)) => r.message,
        other => panic!("D36 ({what}): the zone anti-affinity Pod must not bind: {other:?}"),
    };
    assert_eq!(
        unschedulable(&mut c, "gate closed"),
        "0/2 nodes are available: 1 node(s) didn't match pod anti-affinity rules, 1 node(s) were held until their in-process kubelet registers."
    );
    gate.open();
    assert!(c.on_gate_opened());
    clock.advance(Duration::from_secs(20));
    assert_eq!(
        unschedulable(&mut c, "gate opened"),
        "0/2 nodes are available: 2 node(s) didn't match pod anti-affinity rules.",
        "D36: the opening alone requeues web"
    );
}

/// Drains observer events for `secs` of (paused) time, panicking with
/// `what` on any binding; `true` when the renewal hold was reported.
async fn no_binding_for(rx: &mut mpsc::Receiver<SchedulerEvent>, secs: u64, what: &str) -> bool {
    let quiet = tokio::time::Instant::now() + Duration::from_secs(secs);
    let mut held_reported = false;
    while let Ok(Some(e)) = tokio::time::timeout_at(quiet, rx.recv()).await {
        assert!(!matches!(e, SchedulerEvent::Bound { .. }), "{what}: {e:?}");
        held_reported |= matches!(&e, SchedulerEvent::Unschedulable { message, .. }
            if message.contains("had no Lease renewal"));
    }
    held_reported
}

/// F-326 r12 (D33), audit2's proof: the Pod LIST is blocked while the Lease
/// informer lists w's Lease (resourceVersion 10) and its watch consumes
/// `Deleted` (11). Once the Pods list, the buffered initial `Added(10)`
/// releases nothing: the Pod pinned to w stays unbound with no further
/// write. The gate's Lease snapshot holds none, so the first genuine
/// renewal (12) is only a candidate (D37), and the next one (13) binds it.
#[tokio::test(start_paused = true)]
async fn r12_d33_buffered_initial_lease_added_after_its_delete_holds_the_worker() {
    let now = 1_900_000_000;
    let mut cluster = Cluster::new(&[ready_node("w", "True")], &[pinned_pod("to-w", "w")]);
    let pods_listed = Arc::new(Semaphore::new(0));
    cluster.router.list_gate = Some(Arc::clone(&pods_listed));
    let mut lease = node_lease("w", Some("uid-w"), Some(now));
    lease.0.metadata.resource_version = "10".to_owned();
    cluster
        .router
        .rest
        .seed_object(
            &ObjectRef::namespaced(LeaseObject::gvr(), "kube-node-lease", "w"),
            raw(&lease),
        )
        .unwrap();
    let (lease_watch, stream) = MockWatchStream::pair();
    cluster.router.rest.enqueue_watch(stream);
    let options = SchedulerOptions {
        renewal_gate: Some(rk_scheduler::RenewalGateOptions::default()),
        ..SchedulerOptions::default()
    };
    let (jh, ctl, mut rx) = cluster.start_with(options, None);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut deleted = lease.clone();
    deleted.0.metadata.resource_version = "11".to_owned();
    lease_watch.push_event(ClientWatchEvent::Deleted(raw(&deleted)));
    tokio::time::sleep(Duration::from_millis(100)).await;
    pods_listed.add_permits(1);
    // Only a binding fails: w held reports the Pod unschedulable.
    let held_reported = no_binding_for(
        &mut rx,
        30,
        "D33: the buffered initial Lease Added released w after its Lease was deleted",
    )
    .await;
    assert!(held_reported, "D33: the Pod was rejected by the hold");
    let mut renewed = lease.clone();
    renewed.0.metadata.resource_version = "12".to_owned();
    renewed.0.spec.renew_time = Some(rk_api_meta::MicroTime::from_unix(now + 10, 0));
    lease_watch.push_event(ClientWatchEvent::Added(raw(&renewed)));
    let _ = no_binding_for(
        &mut rx,
        30,
        "D33/D37: the first renewal after the dropped Added is only a candidate, but w was bound",
    )
    .await;
    let mut next_renewal = renewed.clone();
    next_renewal.0.metadata.resource_version = "13".to_owned();
    next_renewal.0.spec.renew_time = Some(rk_api_meta::MicroTime::from_unix(now + 20, 0));
    lease_watch.push_event(ClientWatchEvent::Modified(raw(&next_renewal)));
    let bound = loop {
        match next(&mut rx).await {
            SchedulerEvent::Unschedulable { .. } => {}
            other => break other,
        }
    };
    assert_eq!(
        bound,
        SchedulerEvent::Bound {
            pod: "ns/to-w".into(),
            node: "w".into()
        }
    );
    stop(jh, &ctl).await;
}

/// The next observer event that is not an `Unschedulable` report, within
/// `secs` of (paused) time; `None` on timeout.
async fn next_outcome(
    rx: &mut mpsc::Receiver<SchedulerEvent>,
    secs: u64,
) -> Option<SchedulerEvent> {
    let until = tokio::time::Instant::now() + Duration::from_secs(secs);
    loop {
        match tokio::time::timeout_at(until, rx.recv()).await {
            Ok(Some(SchedulerEvent::Unschedulable { .. })) => {}
            Ok(e) => return e,
            Err(_) => return None,
        }
    }
}

/// F-326 D38: w with its node Lease at T (revision 1000) in the initial
/// LIST, every Lease watch failing with `503`, and the next two Lease LISTs
/// returning T+10 and T+20 at newer revisions; a Pod pinned to w.
fn d38_watch_down_cluster(now: i64) -> Cluster {
    use std::sync::atomic::Ordering;
    let cluster = Cluster::new(&[ready_node("w", "True")], &[pinned_pod("to-w", "w")]);
    let mut lease = node_lease("w", Some("uid-w"), Some(now));
    lease.0.metadata.resource_version = "1000".to_owned();
    cluster
        .router
        .rest
        .seed_object(
            &ObjectRef::namespaced(LeaseObject::gvr(), "kube-node-lease", "w"),
            raw(&lease),
        )
        .unwrap();
    cluster
        .router
        .lease_watch_down
        .store(true, Ordering::SeqCst);
    let mut versions = cluster.router.lease_list_versions.lock().unwrap();
    versions.push_back(None);
    for (rv, at) in [("1001", now + 10), ("1002", now + 20)] {
        let mut l = lease.clone();
        l.0.metadata.resource_version = rv.to_owned();
        l.0.spec.renew_time = Some(rk_api_meta::MicroTime::from_unix(at, 0));
        versions.push_back(Some(l));
    }
    drop(versions);
    cluster
}

fn bound_to_w() -> Option<SchedulerEvent> {
    Some(SchedulerEvent::Bound {
        pod: "ns/to-w".into(),
        node: "w".into(),
    })
}

/// F-326 r13 (D38), audit2's proof: the initial node Lease LIST (w at T)
/// succeeds, then every Lease watch fails with `503`. The informer falls
/// back to its own relist after three failures; the relisted Lease (T+10,
/// a newer revision) is a renewal, and the Pod pinned to w binds.
#[tokio::test(start_paused = true)]
async fn r13_d38_failing_lease_watches_fall_back_to_relists() {
    let cluster = d38_watch_down_cluster(1_900_000_000);
    let options = SchedulerOptions {
        renewal_gate: Some(rk_scheduler::RenewalGateOptions::default()),
        ..SchedulerOptions::default()
    };
    let (jh, ctl, mut rx) = cluster.start_with(options, None);
    assert_eq!(
        next_outcome(&mut rx, 120).await,
        bound_to_w(),
        "D38: no relist re-observed w's Lease while its watch failed"
    );
    stop(jh, &ctl).await;
}

/// F-326 r13 (D38): the renewal gate reports its node Lease feed's health
/// through [`rk_scheduler::RenewalGateOptions::on_lease_feed_health`]: one
/// `Failing` once the watch failed for a minute (relists alone are no
/// recovery), and one `Recovered` at the first progress of a watch.
#[tokio::test(start_paused = true)]
async fn r13_d38_lease_feed_health_is_reported_once_each_way() {
    let cluster = d38_watch_down_cluster(1_900_000_000);
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    let options = SchedulerOptions {
        renewal_gate: Some(rk_scheduler::RenewalGateOptions {
            on_lease_feed_health: Some(rk_informer::FeedHealthHook::new(move |h| {
                sink.lock().unwrap().push(h);
            })),
            ..rk_scheduler::RenewalGateOptions::default()
        }),
        ..SchedulerOptions::default()
    };
    let (jh, ctl, mut rx) = cluster.start_with(options, None);
    assert_eq!(next_outcome(&mut rx, 120).await, bound_to_w());
    tokio::time::sleep(Duration::from_secs(180)).await;
    let failing = |s: &[rk_informer::FeedHealth]| {
        matches!(s, [rk_informer::FeedHealth::Failing { failing_for, .. }]
            if *failing_for >= Duration::from_secs(60))
    };
    assert!(failing(&seen.lock().unwrap()), "{:?}", seen.lock().unwrap());
    let (watch, stream) = MockWatchStream::pair();
    cluster.router.rest.enqueue_watch(stream);
    cluster
        .router
        .lease_watch_down
        .store(false, std::sync::atomic::Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(60)).await;
    watch.push_event(ClientWatchEvent::bookmark("2000"));
    tokio::time::sleep(Duration::from_secs(1)).await;
    let seen = seen.lock().unwrap().clone();
    assert!(
        matches!(
            seen.as_slice(),
            [
                rk_informer::FeedHealth::Failing { .. },
                rk_informer::FeedHealth::Recovered { .. }
            ]
        ),
        "{seen:?}"
    );
    stop(jh, &ctl).await;
}

/// F-326 r13 (D38), audit2's proof: every node Lease LIST fails. The first
/// cycle does not wait for the Lease sync: once the local Node's
/// [`NodeGate`] opens, a Pod selecting it binds, while the listed worker
/// stays held (unverified) and its Pod unbound.
#[tokio::test(start_paused = true)]
async fn r13_d38_a_failing_lease_list_never_blocks_the_local_node() {
    let cluster = Cluster::new(
        &[ready_node("cp", "True"), ready_node("w", "True")],
        &[pinned_pod("to-w", "w"), pinned_pod("to-cp", "cp")],
    );
    cluster
        .router
        .lease_list_down
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let gate = NodeGate::closed("cp");
    let options = SchedulerOptions {
        held_node: Some(Arc::clone(&gate)),
        renewal_gate: Some(rk_scheduler::RenewalGateOptions::default()),
        ..SchedulerOptions::default()
    };
    let (jh, ctl, mut rx) = cluster.start_with(options, None);
    gate.open();
    assert_eq!(
        next_outcome(&mut rx, 120).await,
        Some(SchedulerEvent::Bound {
            pod: "ns/to-cp".into(),
            node: "cp".into()
        }),
        "D38: the failing Lease LIST blocked the local Node's Pod"
    );
    assert_eq!(
        next_outcome(&mut rx, 60).await,
        None,
        "D38: w stays held while no Lease LIST landed"
    );
    stop(jh, &ctl).await;
}

/// `allowed_node`: a single-node server never admits any other Node as a
/// binding candidate — not even for a Pod that tolerates every taint AND
/// selects the abandoned Node's hostname — while `None` is unchanged.
#[test]
fn core_allowed_node_excludes_every_other_node_regardless_of_tolerations() {
    let options = SchedulerOptions {
        allowed_node: Some("beta".to_owned()),
        ..SchedulerOptions::default()
    };
    let mut c = SchedulerCore::new(&options, FakeClock::new());
    let mut alpha = taint_node(
        node("alpha", "64", "256Gi"),
        "node.kubernetes.io/not-ready",
        "NoSchedule",
    );
    alpha.spec.unschedulable = true;
    add_node(&mut c, alpha.clone());
    add_node(&mut c, node("beta", "4", "8Gi"));
    assert_eq!(c.snapshot().num_nodes(), 1, "only beta is admitted");

    let mut pinned = pod("ns", "pinned", "1", "1Gi");
    pinned.spec.node_selector = Some(smap(&[("kubernetes.io/hostname", "alpha")]));
    pinned.spec.tolerations = vec![
        Toleration {
            key: "node.kubernetes.io/not-ready".to_owned(),
            operator: "Exists".to_owned(),
            effect: "NoSchedule".to_owned(),
            ..Toleration::default()
        },
        Toleration {
            operator: "Exists".to_owned(),
            ..Toleration::default()
        },
    ];
    add_pod(&mut c, pinned);
    assert_eq!(cycle(&mut c), None, "must never bind to abandoned alpha");

    // A later Modified event for `alpha` is still never admitted.
    alpha.metadata.resource_version = next_rv();
    assert!(c.on_node_event(&InformerEvent::Modified {
        old: Arc::new(NodeObject(alpha.clone())),
        new: Arc::new(NodeObject(alpha)),
    }));
    assert_eq!(c.snapshot().num_nodes(), 1, "only beta is admitted");

    add_pod(&mut c, pod("ns", "normal", "1", "1Gi"));
    assert_eq!(cycle(&mut c).as_deref(), Some("beta"));

    // Default (`None`): the same tolerant, hostname-pinned Pod binds to alpha.
    let (mut c, _) = core();
    let mut alpha = taint_node(
        node("alpha", "64", "256Gi"),
        "node.kubernetes.io/not-ready",
        "NoSchedule",
    );
    alpha.spec.unschedulable = true;
    add_node(&mut c, alpha);
    add_node(&mut c, node("beta", "4", "8Gi"));
    let mut pinned = pod("ns", "pinned", "1", "1Gi");
    pinned.spec.node_selector = Some(smap(&[("kubernetes.io/hostname", "alpha")]));
    pinned.spec.tolerations = vec![Toleration {
        operator: "Exists".to_owned(),
        ..Toleration::default()
    }];
    add_pod(&mut c, pinned);
    assert_eq!(cycle(&mut c).as_deref(), Some("alpha"));
}

/// P2-2: Namespace and Node deletions wake affinity waiters; status-only
/// updates (e.g. the scheduler's own condition patch) do not requeue.
#[test]
fn core_deletes_wake_waiters_and_status_updates_do_not_requeue() {
    let (mut c, clock) = core();
    add_node(&mut c, node("n1", "4", "8Gi"));
    add_node(&mut c, node("n2", "4", "8Gi"));
    let mut ns = Namespace::default();
    ns.metadata.name = "other".to_owned();
    ns.metadata.uid = "uid-ns-other".to_owned();
    ns.metadata.resource_version = next_rv();
    c.on_namespace_event(&added(NamespaceObject(ns.clone())));
    let mut w = pod("ns", "w", "1m", "1Mi");
    w.spec.affinity = Some(Box::new(Affinity {
        pod_affinity: Some(Box::new(PodAffinity {
            required_during_scheduling_ignored_during_execution: vec![PodAffinityTerm {
                label_selector: selector("app", "cache"),
                topology_key: "kubernetes.io/hostname".to_owned(),
                ..PodAffinityTerm::default()
            }],
            preferred_during_scheduling_ignored_during_execution: Vec::new(),
        })),
        ..Affinity::default()
    }));
    add_pod(&mut c, w.clone());
    assert!(unschedulable_message(&mut c).contains("affinity"));
    assert_eq!(
        c.queue().location("ns/w"),
        Some(QueueLocation::Unschedulable)
    );
    let mut status_only = bump(w);
    status_only.status.conditions.push(PodCondition {
        type_: "PodScheduled".to_owned(),
        status: "False".to_owned(),
        reason: "Unschedulable".to_owned(),
        ..PodCondition::default()
    });
    add_pod(&mut c, status_only);
    assert_eq!(
        c.queue().location("ns/w"),
        Some(QueueLocation::Unschedulable)
    );
    clock.advance(Duration::from_secs(20));
    assert!(c.on_namespace_event(&deleted(NamespaceObject(ns))));
    assert_eq!(c.queue().location("ns/w"), Some(QueueLocation::Active));
    assert!(unschedulable_message(&mut c).contains("affinity"));
    clock.advance(Duration::from_secs(20));
    c.on_node_event(&deleted(NodeObject(node("n2", "4", "8Gi"))));
    assert_eq!(c.queue().location("ns/w"), Some(QueueLocation::Active));
}

/// P2-3: in-flight binds are bounded (cycles pause at the limit) and
/// shutdown cancels + joins a blocked bind task.
#[tokio::test(start_paused = true)]
async fn e2e_in_flight_binds_are_bounded_and_shutdown_joins_tasks() {
    let pods: Vec<Pod> = (0..3)
        .map(|i| pod("default", &format!("p{i}"), "10m", "8Mi"))
        .collect();
    let options = SchedulerOptions {
        max_in_flight_binds: 1,
        ..SchedulerOptions::default()
    };
    let mut cluster = Cluster::new(&[node("n1", "4", "8Gi")], &pods);
    let gate = Arc::new(Semaphore::new(0));
    cluster.router.bind_gate = Some(Arc::clone(&gate));
    let (jh, ctl, _rx) = cluster.start_with(options.clone(), None);
    tokio::time::advance(Duration::from_secs(10)).await;
    settle().await;
    let stats = stop(jh, &ctl).await;
    assert_eq!(stats.cycles, 1, "one bind slot: cycles paused");
    assert_eq!(stats.bound, 0);

    let cluster = Cluster::new(&[node("n1", "4", "8Gi")], &pods);
    let (jh, ctl, mut rx) = cluster.start_with(options, None);
    for _ in 0..3 {
        assert!(matches!(next(&mut rx).await, SchedulerEvent::Bound { .. }));
    }
    let stats = stop(jh, &ctl).await;
    assert_eq!((stats.cycles, stats.bound), (3, 3));
}

/// P2-4: a bind failure patches `PodScheduled=False/SchedulerError`;
/// transient patch errors are retried; Event failures are counted.
#[tokio::test(start_paused = true)]
async fn e2e_bind_failure_reports_scheduler_error_and_counts_write_failures() {
    let cluster = Cluster::new(
        &[node("n1", "1", "2Gi")],
        &[pod("default", "web", "800m", "1Gi")],
    );
    let pods = &cluster.router.pods;
    pods.inject_error(
        "/api/v1/namespaces/default/pods/web/binding",
        ClientError::from_status(rk_api_meta::Status::failure(
            400,
            "BadRequest",
            "binding body rejected",
        )),
    );
    pods.inject_error(
        "/api/v1/namespaces/default/pods/web/status",
        ClientError::transport("connection reset"),
    );
    cluster.router.rest.inject_error(
        "/api/v1/namespaces/default/events",
        ClientError::transport("events down"),
    );
    let (jh, ctl, mut rx) = cluster.start();
    assert!(matches!(
        next(&mut rx).await,
        SchedulerEvent::BindFailed { .. }
    ));
    assert_eq!(
        next(&mut rx).await,
        SchedulerEvent::Bound {
            pod: "default/web".into(),
            node: "n1".into()
        }
    );
    settle().await;
    let body = status_body(&cluster, "web").await;
    assert!(body.contains("\"reason\":\"SchedulerError\""), "{body}");
    assert!(body.contains("binding rejected: "), "{body}");
    assert!(body.contains("\"uid\":\"uid-default-web\""), "{body}");
    assert_eq!(
        Cluster::calls(&cluster.router.pods, MockVerb::PatchSubresource, "/status"),
        2,
        "transient patch error retried"
    );
    let stats = stop(jh, &ctl).await;
    assert_eq!(
        (
            stats.bind_failures,
            stats.status_patches,
            stats.status_patch_failures,
            stats.event_failures
        ),
        (1, 1, 0, 1)
    );
}

/// P2-4: a permanently failing status patch is counted and reported.
#[tokio::test(start_paused = true)]
async fn e2e_failed_status_patch_is_counted_and_reported() {
    let cluster = Cluster::new(
        &[node("tiny", "500m", "1Gi")],
        &[pod("default", "big", "2", "1Gi")],
    );
    cluster.router.pods.inject_error(
        "/api/v1/namespaces/default/pods/big/status",
        ClientError::codec("unsupported patch"),
    );
    let (jh, ctl, mut rx) = cluster.start();
    match next(&mut rx).await {
        SchedulerEvent::ReportFailed { pod, message } => {
            assert_eq!(pod, "default/big");
            assert!(message.contains("unsupported patch"), "{message}");
        }
        other => panic!("expected ReportFailed, got {other:?}"),
    }
    let stats = stop(jh, &ctl).await;
    assert_eq!((stats.status_patch_failures, stats.status_patches), (1, 0));
}

fn with_node_affinity(
    mut p: Pod,
    required: Option<NodeSelectorTerm>,
    preferred: Vec<PreferredSchedulingTerm>,
) -> Pod {
    p.spec.affinity = Some(Box::new(Affinity {
        node_affinity: Some(Box::new(NodeAffinity {
            required_during_scheduling_ignored_during_execution: required.map(|t| {
                Box::new(NodeSelector {
                    node_selector_terms: Some(vec![t]),
                })
            }),
            preferred_during_scheduling_ignored_during_execution: preferred,
        })),
        ..Affinity::default()
    }));
    p
}

fn req(key: &str, op: &str, values: &[&str]) -> NodeSelectorRequirement {
    NodeSelectorRequirement {
        key: key.to_owned(),
        operator: op.to_owned(),
        values: values.iter().map(|v| (*v).to_owned()).collect(),
    }
}

/// P2-5: NodeAffinity PreFilter conflict and PreScore error propagation.
#[test]
fn core_node_affinity_conflict_and_prescore_error() {
    let (mut c, _) = core();
    add_node(&mut c, label_node(node("n1", "4", "8Gi"), "gen", "3"));
    add_node(&mut c, label_node(node("n2", "4", "8Gi"), "gen", "5"));
    let conflict = with_node_affinity(
        pod("ns", "conflict", "1m", "1Mi"),
        Some(NodeSelectorTerm {
            match_expressions: Vec::new(),
            match_fields: vec![
                req("metadata.name", "In", &["n1"]),
                req("metadata.name", "In", &["n2"]),
            ],
        }),
        Vec::new(),
    );
    add_pod(&mut c, conflict);
    assert_eq!(
        unschedulable_message(&mut c),
        "0/2 nodes are available: pod affinity terms conflict."
    );
    let bad = with_node_affinity(
        pod("ns", "bad-pref", "1m", "1Mi"),
        None,
        vec![PreferredSchedulingTerm {
            weight: 10,
            preference: NodeSelectorTerm {
                match_expressions: vec![req("gen", "Gt", &["abc"])],
                match_fields: Vec::new(),
            },
        }],
    );
    add_pod(&mut c, bad);
    match c.schedule_one().unwrap() {
        CycleOutcome::Error(e) => assert!(e.message.contains("PreScore"), "{}", e.message),
        other => panic!("expected Error, got {other:?}"),
    }
    assert_eq!(
        c.queue().location("ns/bad-pref"),
        Some(QueueLocation::Backoff)
    );
}

/// P2-6: the compiled pod is cached per `(uid, resourceVersion, selector
/// generation)`.
#[test]
fn core_reuses_compiled_pod_until_rv_or_selector_sources_change() {
    let (mut c, clock) = core();
    add_node(&mut c, node("tiny", "100m", "1Gi"));
    let p = pod("default", "big", "1", "64Mi");
    add_pod(&mut c, p.clone());
    unschedulable_message(&mut c);
    let first = Arc::clone(c.cached_pod_info("default/big").unwrap());
    let retry = |c: &mut Core, clock: &FakeClock| {
        clock.advance(Duration::from_secs(20));
        c.queue_mut().flush_unschedulable();
        unschedulable_message(c);
        Arc::clone(c.cached_pod_info("default/big").unwrap())
    };
    assert!(Arc::ptr_eq(&first, &retry(&mut c, &clock)), "reused");
    clock.advance(Duration::from_secs(20));
    add_pod(&mut c, labeled(bump(p), "tier", "web"));
    unschedulable_message(&mut c);
    let second = Arc::clone(c.cached_pod_info("default/big").unwrap());
    assert!(
        !Arc::ptr_eq(&first, &second),
        "new resourceVersion recompiles"
    );
    let mut svc = Service::default();
    svc.metadata.namespace = "default".to_owned();
    svc.metadata.name = "web".to_owned();
    svc.spec.selector = Some(smap(&[("tier", "web")]));
    c.on_spread_source_event(&SpreadSourceEvent::Service(added(ServiceObject(svc))));
    let third = retry(&mut c, &clock);
    assert!(
        !Arc::ptr_eq(&second, &third),
        "selector generation recompiles"
    );
    assert!(third.spread_system_defaulted);
}

// ============================================================================
// R3 review regressions
// ============================================================================

fn replica_set(name: &str, app: &str, uid: &str, rv: &str) -> ReplicaSet {
    let mut rs = ReplicaSet::default();
    rs.metadata.namespace = "default".to_owned();
    rs.metadata.name = name.to_owned();
    rs.metadata.uid = uid.to_owned();
    rs.metadata.resource_version = rv.to_owned();
    rs.spec.selector = selector("app", app);
    rs
}

fn service(name: &str, app: &str, uid: &str, rv: &str) -> Service {
    let mut svc = Service::default();
    svc.metadata.namespace = "default".to_owned();
    svc.metadata.name = name.to_owned();
    svc.metadata.uid = uid.to_owned();
    svc.metadata.resource_version = rv.to_owned();
    svc.spec.selector = Some(smap(&[("app", app)]));
    svc
}

fn rs_event(e: InformerEvent<ReplicaSetObject>) -> SpreadSourceEvent {
    SpreadSourceEvent::ReplicaSet(e)
}

/// R3 P1.1: default-spread sources are admitted by `(uid, resourceVersion)`
/// with the seed list RV as floor: a buffered stale `Added` never overwrites
/// a newer seeded selector, a stale `Added` of an unknown key below the
/// floor is dropped, and a late delete of another UID is ignored.
#[test]
fn r3_stale_spread_source_events_never_overwrite_seeded_selectors() {
    let (mut c, _) = core();
    for n in ["n1", "n2"] {
        add_node(&mut c, node(n, "64", "256Gi"));
    }
    c.seed_spread_sources(
        SpreadSourceKind::ReplicaSet,
        [rs_event(added(ReplicaSetObject(replica_set(
            "api-rs", "api", "uid-rs", "5000",
        ))))],
        "5000",
    );
    c.seed_spread_sources(
        SpreadSourceKind::Service,
        [SpreadSourceEvent::Service(added(ServiceObject(service(
            "web", "web", "uid-svc", "5000",
        ))))],
        "5000",
    );
    // Buffered stale Added (older RV) with another selector: dropped.
    let stale = replica_set("api-rs", "other", "uid-rs", "4000");
    assert!(!c.on_spread_source_event(&rs_event(added(ReplicaSetObject(stale)))));
    let stale_svc = service("web", "other", "uid-svc", "4000");
    assert!(
        !c.on_spread_source_event(&SpreadSourceEvent::Service(added(ServiceObject(stale_svc))))
    );
    // Unknown key, older than the seed list: deleted since -> dropped.
    let gone = replica_set("gone-rs", "api", "uid-gone", "4500");
    assert!(!c.on_spread_source_event(&rs_event(added(ReplicaSetObject(gone)))));
    // Late delete of a previous incarnation: ignored.
    let old = replica_set("api-rs", "api", "uid-rs-old", "4000");
    assert!(!c.on_spread_source_event(&rs_event(deleted(ReplicaSetObject(old)))));

    // The seeded selector (app=api) still drives the default spread.
    let owned = |name: &str| {
        let mut p = labeled(pod("default", name, "1m", "1Mi"), "app", "api");
        p.metadata.owner_references = vec![OwnerReference {
            api_version: "apps/v1".to_owned(),
            kind: "ReplicaSet".to_owned(),
            name: "api-rs".to_owned(),
            uid: "uid-rs".to_owned(),
            controller: Some(true),
            block_owner_deletion: None,
        }];
        p
    };
    for i in 0..2 {
        add_pod(&mut c, on_node(owned(&format!("api-{i}")), "n2"));
    }
    add_pod(&mut c, owned("api-new"));
    assert_eq!(cycle(&mut c).as_deref(), Some("n1"));
    // A genuinely newer update still applies.
    let newer = replica_set("api-rs", "other", "uid-rs", "6000");
    assert!(c.on_spread_source_event(&rs_event(added(ReplicaSetObject(newer)))));
}

/// R3 P1.2: UID B upserted at the same `ns/name` while UID A is `Binding`
/// (no separate Delete) releases A's queue entry, ticket and reservation and
/// enters `activeQ` immediately.
#[test]
fn r3_uid_replacement_while_binding_requeues_new_incarnation_immediately() {
    let (mut c, _) = core();
    add_node(&mut c, node("n1", "1", "2Gi"));
    let n1 = c.snapshot().node_id("n1").unwrap();
    add_pod(&mut c, pod("ns", "web", "800m", "1Gi"));
    let CycleOutcome::Bind(req_a) = c.schedule_one().unwrap() else {
        panic!("A binds")
    };
    assert_eq!(c.queue().location("ns/web"), Some(QueueLocation::Binding));
    let mut b = pod("ns", "web", "800m", "1Gi");
    b.metadata.uid = "uid-ns-web-b".to_owned();
    add_pod(&mut c, b);
    assert_eq!(c.queue().location("ns/web"), Some(QueueLocation::Active));
    assert_eq!(c.bind_ticket("ns/web"), None);
    assert!(!c.snapshot().is_assumed("ns/web"));
    assert_eq!(c.snapshot().node_requested(n1).unwrap().0.milli_cpu, 0);
    let CycleOutcome::Bind(req_b) = c.schedule_one().unwrap() else {
        panic!("B binds immediately (not stranded behind A's Binding state)")
    };
    assert_eq!(&*req_b.uid, "uid-ns-web-b");
    assert_eq!(req_b.node, "n1");
    // A's late completion is stale and never touches B.
    assert!(!c.on_bind_result(&req_a.key, &req_a.uid, req_a.attempt, BindOutcome::Failed));
    assert!(c.snapshot().is_assumed("ns/web"));
    assert_eq!(c.snapshot().node_requested(n1).unwrap().0.milli_cpu, 800);
    c.snapshot().verify_indexes().unwrap();
}

/// R3 P1.3: decode errors, every 5xx (incl. an unrecognized `502`), 429,
/// transport / timeout / cancellation are ambiguous; argument errors and
/// definite 4xx rejections are not.
#[test]
fn r3_bind_error_ambiguity_classification() {
    let status = |code: i32, reason: &str| {
        ClientError::from_status(Status {
            status: "Failure".to_owned(),
            code,
            reason: reason.to_owned(),
            message: format!("{code} {reason}"),
            ..Status::default()
        })
    };
    for e in [
        ClientError::codec("decode Status: unexpected EOF"),
        ClientError::transport("connection reset"),
        ClientError::timeout("deadline exceeded"),
        ClientError::cancelled("cancelled"),
        status(502, "BadGateway"),
        status(502, ""),
        status(500, "InternalError"),
        status(503, "ServiceUnavailable"),
        status(504, "Timeout"),
        status(599, "Whatever"),
        status(429, "TooManyRequests"),
    ] {
        assert!(bind_error_is_ambiguous(&e), "{e:?}");
    }
    for e in [
        ClientError::invalid_argument("bad name"),
        status(409, "Conflict"),
        status(404, "NotFound"),
        status(403, "Forbidden"),
        status(422, "Invalid"),
    ] {
        assert!(!bind_error_is_ambiguous(&e), "{e:?}");
    }
}

/// Binding persisted server-side but the reply failed with `err`: the
/// reconciliation `GET` observes the assignment and the bind counts as
/// successful (capacity never released).
async fn persisted_bind_with_error(err: ClientError) {
    let p = pod("default", "web", "800m", "1Gi");
    let mut cluster = Cluster::new(&[node("n1", "1", "2Gi")], std::slice::from_ref(&p));
    let gate = Arc::new(Semaphore::new(0));
    cluster.router.bind_gate = Some(Arc::clone(&gate));
    cluster
        .router
        .pods
        .inject_error("/api/v1/namespaces/default/pods/web/binding", err);
    let (jh, ctl, mut rx) = cluster.start();
    settle().await;
    // The apiserver persisted the binding (the GET will observe it).
    let bound = on_node(p, "n1");
    cluster
        .router
        .pods
        .seed_object(
            &ObjectRef::namespaced(PodObject::gvr(), "default", "web"),
            raw(&PodObject(bound)),
        )
        .unwrap();
    gate.add_permits(16);
    assert_eq!(
        next(&mut rx).await,
        SchedulerEvent::Bound {
            pod: "default/web".into(),
            node: "n1".into()
        }
    );
    assert_eq!(
        Cluster::calls(&cluster.router.pods, MockVerb::Get, "/pods/web"),
        1,
        "reconciled with a GET"
    );
    let stats = stop(jh, &ctl).await;
    assert_eq!(
        (stats.bound, stats.bind_failures, stats.bind_unknown),
        (1, 0, 0)
    );
    assert_eq!(binding_calls(&cluster), 1, "never released / retried");
}

/// R3 P1.3: a response-decode error after a persisted bind is reconciled.
#[tokio::test(start_paused = true)]
async fn e2e_r3_decode_error_bind_is_reconciled_not_released() {
    persisted_bind_with_error(ClientError::codec("decode Status: invalid protobuf")).await;
}

/// R3 P1.3: a `502` (unrecognized reason) after a persisted bind is
/// reconciled.
#[tokio::test(start_paused = true)]
async fn e2e_r3_502_bind_is_reconciled_not_released() {
    persisted_bind_with_error(ClientError::from_status(Status {
        status: "Failure".to_owned(),
        code: 502,
        reason: "BadGateway".to_owned(),
        message: "upstream connect error".to_owned(),
        ..Status::default()
    }))
    .await;
}

/// R3 P1.3: a stalled reconciliation `GET` is bounded by `assume_ttl`, and
/// the assumption deadline counts from the start of the reconciliation, so
/// the 30s TTL fires (the pod is retried) even though the GET never returns.
#[tokio::test(start_paused = true)]
async fn e2e_r3_stalled_reconciliation_get_cannot_pin_the_assumption() {
    let mut cluster = Cluster::new(
        &[node("n1", "1", "2Gi")],
        &[pod("default", "web", "800m", "1Gi")],
    );
    cluster.router.get_gate = Some(Arc::new(Semaphore::new(0)));
    cluster.router.pods.inject_error(
        "/api/v1/namespaces/default/pods/web/binding",
        ClientError::timeout("deadline exceeded"),
    );
    let t0 = tokio::time::Instant::now();
    let (jh, ctl, mut rx) = cluster.start();
    match next(&mut rx).await {
        SchedulerEvent::BindUnknown { pod, .. } => assert_eq!(pod, "default/web"),
        other => panic!("expected BindUnknown, got {other:?}"),
    }
    let unknown_at = t0.elapsed();
    assert!(
        unknown_at >= Duration::from_secs(30) && unknown_at < Duration::from_secs(31),
        "GET bounded by assume_ttl: {unknown_at:?}"
    );
    assert_eq!(
        next(&mut rx).await,
        SchedulerEvent::Bound {
            pod: "default/web".into(),
            node: "n1".into()
        }
    );
    // TTL counted from the start of the reconciliation: expiry at ~30s,
    // then the 1s backoff, then the retry binds.
    assert!(
        t0.elapsed() < Duration::from_secs(33),
        "assumption released at the 30s deadline: {:?}",
        t0.elapsed()
    );
    assert_eq!(binding_calls(&cluster), 2);
    let stats = stop(jh, &ctl).await;
    assert_eq!(
        (stats.bind_unknown, stats.assume_expirations, stats.bound),
        (1, 1, 1)
    );
}

/// R3 P1.5: pod-level CPU + 3 GiB container memory + 1 GiB old pod-status
/// memory is charged 3 GiB (per-resource max, no overwrite).
#[test]
fn r3_pod_level_cpu_does_not_undercharge_container_memory() {
    let (mut c, _) = core();
    add_node(&mut c, node("n1", "8", "16Gi"));
    let mut p = on_node(pod("ns", "p", "500m", "3Gi"), "n1");
    p.spec.resources = Some(Box::new(ResourceRequirements {
        requests: Some(qmap(&[("cpu", "2")])),
        ..ResourceRequirements::default()
    }));
    p.status.allocated_resources = Some(qmap(&[("cpu", "1"), ("memory", "1Gi")]));
    add_pod(&mut c, p);
    let n1 = c.snapshot().node_id("n1").unwrap();
    let (req, _) = c.snapshot().node_requested(n1).unwrap();
    assert_eq!(req.memory, 3i128 << 30);
    assert_eq!(req.milli_cpu, 2000);
}

/// R3 P1.6: a `10Pi` CPU request never passes Filter on a `9Pi` CPU node.
#[test]
fn r3_ten_pi_cpu_request_never_fits_nine_pi_cpu_node() {
    let (mut c, _) = core();
    add_node(&mut c, node("huge", "9Pi", "8Gi"));
    add_pod(&mut c, pod("ns", "ten", "10Pi", "1Mi"));
    assert!(unschedulable_message(&mut c).contains("Insufficient cpu"));
    add_pod(&mut c, pod("ns", "nine", "9Pi", "1Mi"));
    assert_eq!(cycle(&mut c).as_deref(), Some("huge"));
}

fn nominee(name: &str, node_name: &str, prio: i32, schedulable: bool) -> Pod {
    let mut p = with_priority(pod("ns", name, "1", "64Mi"), prio);
    if !schedulable {
        p.spec.node_selector = Some(smap(&[("never", "true")]));
    }
    p.status.nominated_node_name = node_name.to_owned();
    p
}

/// R3 P1.7: clearing, moving or deleting a nomination wakes the pods it
/// blocked (no manual `flush_unschedulable`).
#[test]
fn r3_nomination_removal_wakes_blocked_pods_without_flush() {
    for change in ["clear", "move", "delete"] {
        let (mut c, clock) = core();
        add_node(&mut c, node("n1", "1", "4Gi"));
        add_node(&mut c, label_node(node("n2", "4", "4Gi"), "tier", "other"));
        let nom = nominee("nominee", "n1", 10, false);
        add_pod(&mut c, nom.clone());
        assert!(unschedulable_message(&mut c).contains("node affinity"));
        let mut low = pod("ns", "low", "1", "64Mi");
        low.spec.node_selector = Some(smap(&[("kubernetes.io/hostname", "n1")]));
        add_pod(&mut c, low);
        assert!(unschedulable_message(&mut c).contains("Insufficient cpu"));
        assert_eq!(
            c.queue().location("ns/low"),
            Some(QueueLocation::Unschedulable)
        );
        clock.advance(Duration::from_secs(20));
        match change {
            "clear" => {
                let mut cleared = bump(nom);
                cleared.status.nominated_node_name.clear();
                add_pod(&mut c, cleared);
            }
            "move" => {
                let mut moved = bump(nom);
                moved.status.nominated_node_name = "n2".to_owned();
                add_pod(&mut c, moved);
            }
            _ => assert!(c.on_pod_event(&deleted(PodObject(bump(nom))))),
        }
        assert_eq!(
            c.queue().location("ns/low"),
            Some(QueueLocation::Active),
            "{change}: woken without flush_unschedulable"
        );
        assert_eq!(cycle(&mut c).as_deref(), Some("n1"), "{change}");
    }
}

/// R3 P2.2: a failed bind of a nominated pod restores its nomination, so a
/// lower-priority pod cannot steal the nominated capacity during backoff.
#[test]
fn r3_failed_bind_restores_nomination() {
    let (mut c, _) = core();
    add_node(&mut c, node("n1", "1", "4Gi"));
    add_pod(&mut c, nominee("vip", "n1", 10, true));
    assert_eq!(c.snapshot().nominated_node("uid-ns-vip"), Some("n1"));
    let CycleOutcome::Bind(req) = c.schedule_one().unwrap() else {
        panic!("nominee binds")
    };
    assert_eq!(req.node, "n1");
    assert_eq!(
        c.snapshot().num_nominated(),
        0,
        "assume drops the nomination"
    );
    assert!(c.on_bind_result(&req.key, &req.uid, req.attempt, BindOutcome::Failed));
    assert_eq!(c.snapshot().nominated_node("uid-ns-vip"), Some("n1"));
    assert_eq!(c.queue().location("ns/vip"), Some(QueueLocation::Backoff));
    add_pod(&mut c, pod("ns", "thief", "1", "64Mi"));
    assert!(
        unschedulable_message(&mut c).contains("Insufficient cpu"),
        "nominated capacity stays reserved during backoff"
    );
    // Same after an ambiguous bind expires at its TTL.
    let (mut c, clock) = core();
    add_node(&mut c, node("n1", "1", "4Gi"));
    add_pod(&mut c, nominee("vip", "n1", 10, true));
    let CycleOutcome::Bind(req) = c.schedule_one().unwrap() else {
        panic!("nominee binds")
    };
    assert!(c.on_bind_result(&req.key, &req.uid, req.attempt, BindOutcome::Unknown));
    clock.advance(Duration::from_secs(31));
    assert_eq!(c.expire_assumed(), 1);
    assert_eq!(c.snapshot().nominated_node("uid-ns-vip"), Some("n1"));
}

/// R3 P2.4: the Pod watch delivering `spec.nodeName == ticket node` before
/// `BindDone` is the successful bind (reported once); the later completion
/// is deduplicated, never counted stale.
#[test]
fn r3_watch_confirmed_bind_is_reported_once_and_completion_deduplicated() {
    let (mut c, _) = core();
    add_node(&mut c, node("n1", "1", "2Gi"));
    let p = pod("ns", "web", "800m", "1Gi");
    add_pod(&mut c, p.clone());
    let CycleOutcome::Bind(req) = c.schedule_one().unwrap() else {
        panic!("binds")
    };
    add_pod(&mut c, on_node(p.clone(), "n1"));
    let confirmed = c.take_watch_confirmed();
    assert_eq!(confirmed.len(), 1);
    assert_eq!(
        (&*confirmed[0].key, confirmed[0].node.as_str()),
        ("ns/web", "n1")
    );
    // A further watch update of the bound pod does not re-confirm.
    add_pod(&mut c, on_node(p.clone(), "n1"));
    assert!(c.take_watch_confirmed().is_empty());
    assert_eq!(
        c.on_bind_completion(&req.key, &req.uid, req.attempt, BindOutcome::Bound, None),
        BindCompletion::AlreadyConfirmed
    );
    assert_eq!(c.bind_ticket("ns/web"), None);
    assert_eq!(
        c.on_bind_completion(&req.key, &req.uid, req.attempt, BindOutcome::Bound, None),
        BindCompletion::Stale
    );
    // Assignment to another node is not a confirmation of this ticket.
    let (mut c, _) = core();
    add_node(&mut c, node("n1", "1", "2Gi"));
    add_node(&mut c, node("n2", "1", "2Gi"));
    let q = pod("ns", "q", "800m", "1Gi");
    add_pod(&mut c, q.clone());
    let CycleOutcome::Bind(req) = c.schedule_one().unwrap() else {
        panic!("binds")
    };
    let other = if req.node == "n1" { "n2" } else { "n1" };
    add_pod(&mut c, on_node(q, other));
    assert!(c.take_watch_confirmed().is_empty());
    assert_eq!(
        c.on_bind_completion(&req.key, &req.uid, req.attempt, BindOutcome::Bound, None),
        BindCompletion::Stale
    );
}

/// R3 P2.4 (end to end): one `Bound` notification, one `Scheduled` Event,
/// `bound == 1`, `stale_bind_results == 0`.
#[tokio::test(start_paused = true)]
async fn e2e_r3_watch_assignment_before_bind_done_counts_as_bound_once() {
    let p = pod("default", "web", "800m", "1Gi");
    let mut cluster = Cluster::new(&[node("n1", "1", "2Gi")], std::slice::from_ref(&p));
    let gate = Arc::new(Semaphore::new(0));
    cluster.router.bind_gate = Some(Arc::clone(&gate));
    let (jh, ctl, mut rx) = cluster.start();
    settle().await;
    assert!(
        cluster
            .pod_watch
            .push_event(ClientWatchEvent::Modified(raw(&PodObject(on_node(
                p, "n1"
            )))))
    );
    assert_eq!(
        next(&mut rx).await,
        SchedulerEvent::Bound {
            pod: "default/web".into(),
            node: "n1".into()
        }
    );
    gate.add_permits(16);
    settle().await;
    settle().await;
    let stats = stop(jh, &ctl).await;
    let mut extra_bound = 0;
    while let Ok(e) = rx.try_recv() {
        if matches!(e, SchedulerEvent::Bound { .. }) {
            extra_bound += 1;
        }
    }
    assert_eq!(extra_bound, 0, "Bound notified exactly once");
    assert_eq!((stats.bound, stats.stale_bind_results), (1, 0));
    let scheduled = cluster
        .events()
        .await
        .into_iter()
        .filter(|e| e.1 == "Scheduled")
        .count();
    assert_eq!(scheduled, 1);
}

/// R3 P2.3: `max_in_flight_reports` is a strict ceiling even when several
/// bind completions arrive together: excess reports wait for a free slot.
#[tokio::test(start_paused = true)]
async fn e2e_r3_report_tasks_never_exceed_max_in_flight_reports() {
    let pods: Vec<Pod> = (0..3)
        .map(|i| pod("default", &format!("p{i}"), "10m", "8Mi"))
        .collect();
    let mut cluster = Cluster::new(&[node("n1", "4", "8Gi")], &pods);
    let binds = Arc::new(Semaphore::new(0));
    let events = Arc::new(Semaphore::new(0));
    cluster.router.bind_gate = Some(Arc::clone(&binds));
    cluster.router.event_gate = Some(Arc::clone(&events));
    let options = SchedulerOptions {
        max_in_flight_binds: 3,
        max_in_flight_reports: 1,
        ..SchedulerOptions::default()
    };
    let (jh, ctl, mut rx) = cluster.start_with(options, None);
    settle().await;
    // Three binds in flight; release them together.
    binds.add_permits(3);
    for _ in 0..3 {
        assert!(matches!(next(&mut rx).await, SchedulerEvent::Bound { .. }));
    }
    settle().await;
    let peak = || {
        cluster
            .router
            .event_peak
            .load(std::sync::atomic::Ordering::SeqCst)
    };
    assert_eq!(peak(), 1, "one report task while Events are blocked");
    events.add_permits(16);
    for _ in 0..4 {
        settle().await;
    }
    let stats = stop(jh, &ctl).await;
    assert_eq!(peak(), 1);
    assert_eq!(stats.peak_in_flight_reports, 1);
    assert_eq!((stats.cycles, stats.bound), (3, 3));
    let scheduled = cluster
        .events()
        .await
        .into_iter()
        .filter(|e| e.1 == "Scheduled")
        .count();
    assert_eq!(scheduled, 3, "queued reports all ran");
}

// ============================================================================
// R4 review regressions
// ============================================================================

/// R4 P1.7: assuming a nominated pod (nominated on `n1`, assumed on `n2`)
/// releases its nomination and emits `NOMINATED_POD_REMOVED`, so an
/// equal / lower-priority pod parked on `n1` by that nomination wakes
/// immediately (no manual `flush_unschedulable`).
#[test]
fn r4_assuming_a_nominee_wakes_pods_its_nomination_blocked() {
    let (mut c, clock) = core();
    add_node(&mut c, node("n1", "1", "4Gi"));
    add_node(&mut c, label_node(node("n2", "4", "4Gi"), "tier", "other"));
    // Nominated on n1 but (for now) feasible nowhere: parked.
    let vip = with_host_port(nominee("vip", "n1", 10, false), 8080);
    add_pod(&mut c, vip.clone());
    assert!(unschedulable_message(&mut c).contains("node affinity"));
    // Equal-priority pod pinned to n1, blocked by the nominee's host port
    // and CPU reservation there.
    let mut low = with_host_port(with_priority(pod("ns", "low", "1", "64Mi"), 10), 8080);
    low.spec.node_selector = Some(smap(&[("kubernetes.io/hostname", "n1")]));
    add_pod(&mut c, low);
    let msg = unschedulable_message(&mut c);
    assert!(
        msg.contains("Insufficient cpu") || msg.contains("free ports"),
        "{msg}"
    );
    assert_eq!(
        c.queue().location("ns/low"),
        Some(QueueLocation::Unschedulable)
    );
    clock.advance(Duration::from_secs(20));
    // The nominee becomes feasible on n2 only (still nominated on n1).
    let mut moved = bump(vip);
    moved.spec.node_selector = Some(smap(&[("tier", "other")]));
    add_pod(&mut c, moved);
    assert_eq!(c.snapshot().nominated_node("uid-ns-vip"), Some("n1"));
    assert_eq!(
        c.queue().location("ns/low"),
        Some(QueueLocation::Unschedulable),
        "nothing released yet"
    );
    let CycleOutcome::Bind(req) = c.schedule_one().unwrap() else {
        panic!("nominee binds")
    };
    assert_eq!(req.node, "n2");
    assert_eq!(c.snapshot().num_nominated(), 0, "assume released it");
    assert_eq!(
        c.queue().location("ns/low"),
        Some(QueueLocation::Active),
        "woken by NOMINATED_POD_REMOVED"
    );
    assert_eq!(cycle(&mut c).as_deref(), Some("n1"));
}

/// R4 P1.1: a delete keeps the key's deletion watermark, so with seed RV 100
/// -> `Added(110)` -> `Deleted(120)` -> replayed `Added(110)` the replay is
/// rejected instead of resurrecting the deleted selector.
#[test]
fn r4_deleted_spread_source_is_never_resurrected_by_stale_replay() {
    let (mut c, _) = core();
    c.seed_spread_sources(SpreadSourceKind::ReplicaSet, std::iter::empty(), "100");
    let rs = |rv: &str| replica_set("api-rs", "api", "uid-rs", rv);
    assert!(c.on_spread_source_event(&rs_event(added(ReplicaSetObject(rs("110"))))));
    assert!(c.on_spread_source_event(&rs_event(deleted(ReplicaSetObject(rs("120"))))));
    assert!(
        !c.on_spread_source_event(&rs_event(added(ReplicaSetObject(rs("110"))))),
        "stale replay resurrected the deleted selector"
    );
    // A pod owned by the deleted ReplicaSet gets no default spread selector.
    let mut p = labeled(pod("default", "api-0", "1m", "1Mi"), "app", "api");
    p.metadata.owner_references = vec![OwnerReference {
        api_version: "apps/v1".to_owned(),
        kind: "ReplicaSet".to_owned(),
        name: "api-rs".to_owned(),
        uid: "uid-rs".to_owned(),
        controller: Some(true),
        block_owner_deletion: None,
    }];
    let mut sources = rk_scheduler::DefaultSpreadSources::default();
    sources.seal(SpreadSourceKind::ReplicaSet, "100");
    assert!(sources.apply(&rs_event(added(ReplicaSetObject(rs("110"))))));
    assert!(sources.selector_for(&p).is_some());
    assert!(sources.apply(&rs_event(deleted(ReplicaSetObject(rs("120"))))));
    assert!(!sources.apply(&rs_event(added(ReplicaSetObject(rs("110"))))));
    assert!(sources.selector_for(&p).is_none(), "not resurrected");
    // Same for Pods: a replayed pre-delete Added never re-enters the queue.
    let (mut c, _) = core();
    add_node(&mut c, node("n1", "1", "1Gi"));
    let mut p = pod("ns", "p", "1m", "1Mi");
    p.metadata.resource_version = "110".to_owned();
    c.seed_pods(&[], "100");
    assert!(c.on_pod_event(&added(PodObject(p.clone()))));
    let mut gone = p.clone();
    gone.metadata.resource_version = "120".to_owned();
    assert!(c.on_pod_event(&deleted(PodObject(gone))));
    assert!(!c.on_pod_event(&added(PodObject(p))));
    assert_eq!(c.pending_len(), 0);
    // A genuinely newer re-create applies.
    let mut again = pod("ns", "p", "1m", "1Mi");
    again.metadata.uid = "uid-ns-p-2".to_owned();
    again.metadata.resource_version = "130".to_owned();
    assert!(c.on_pod_event(&added(PodObject(again))));
    assert_eq!(c.pending_len(), 1);
}

/// R4 P1.3: the assumption deadline is the absolute `get_started_at +
/// assume_ttl` carried through `BindDone`; delivering the completion late
/// (25s after the GET began) cannot extend it past 30s.
#[test]
fn r4_delayed_bind_done_cannot_extend_assumption_past_get_start_plus_ttl() {
    let (mut c, clock) = core();
    add_node(&mut c, node("n1", "1", "2Gi"));
    add_pod(&mut c, pod("ns", "web", "800m", "1Gi"));
    let CycleOutcome::Bind(req) = c.schedule_one().unwrap() else {
        panic!("binds")
    };
    // Reconciliation GET starts at t=0: deadline fixed at 30s.
    let deadline = clock.now() + Duration::from_secs(30);
    clock.advance(Duration::from_secs(25));
    assert_eq!(
        c.on_bind_completion(
            &req.key,
            &req.uid,
            req.attempt,
            BindOutcome::Unknown,
            Some(deadline)
        ),
        BindCompletion::Applied
    );
    assert_eq!(c.next_assume_deadline(), Some(Duration::from_secs(30)));
    clock.advance(Duration::from_secs(5));
    assert_eq!(c.expire_assumed(), 1, "expired at get_started_at + ttl");
    assert_eq!(c.queue().location("ns/web"), Some(QueueLocation::Backoff));
    // A deadline beyond `now + assume_ttl` is clamped.
    let (mut c, clock) = core();
    add_node(&mut c, node("n1", "1", "2Gi"));
    add_pod(&mut c, pod("ns", "web", "800m", "1Gi"));
    let CycleOutcome::Bind(req) = c.schedule_one().unwrap() else {
        panic!("binds")
    };
    clock.advance(Duration::from_secs(1));
    c.on_bind_completion(
        &req.key,
        &req.uid,
        req.attempt,
        BindOutcome::Unknown,
        Some(Duration::from_secs(3600)),
    );
    assert_eq!(c.next_assume_deadline(), Some(Duration::from_secs(31)));
    // The run loop's clock maps the GET-start instant back exactly.
    let tc = rk_scheduler::TokioClock::new();
    let at = Duration::from_millis(1234);
    assert_eq!(tc.reading_at(tc.instant_at(at)), at);
}

/// R4 P1.6b: an update of an already-bound pod that fails compilation keeps
/// the previously accounted incarnation (CPU, memory, pod slot, host port)
/// until a valid update or delete arrives, and records the error.
#[test]
fn r4_invalid_update_of_bound_pod_keeps_its_accounting() {
    for bad in ["-1", "2000000000000000E"] {
        let (mut c, _) = core();
        add_node(&mut c, node("n1", "4", "8Gi"));
        let holder = on_node(with_host_port(pod("ns", "holder", "1", "1Gi"), 8080), "n1");
        add_pod(&mut c, holder.clone());
        let n1 = c.snapshot().node_id("n1").unwrap();
        let before = c.snapshot().node_requested(n1).unwrap().0.clone();
        let mut invalid = bump(holder.clone());
        invalid.spec.containers = Some(vec![container("app", bad, "1Gi")]);
        if bad.ends_with('E') {
            assert!(quantity_milli(&q(bad)) > rk_scheduler_core::MAX_AMOUNT);
        }
        add_pod(&mut c, invalid);
        assert_eq!(c.invalid_objects(), 1, "{bad}");
        let (key, err) = c.last_invalid_pod().unwrap();
        assert_eq!(key, "ns/holder");
        assert!(!err.is_empty());
        assert!(c.snapshot().pod_info("ns/holder").is_some(), "{bad}: kept");
        assert_eq!(c.snapshot().node_requested(n1).unwrap().0, &before);
        // A second pod requesting hostPort 8080 still fails Filter.
        add_pod(
            &mut c,
            with_host_port(pod("ns", "rival", "10m", "1Mi"), 8080),
        );
        let msg = unschedulable_message(&mut c);
        assert!(msg.contains("free ports"), "{bad}: {msg}");
        // A valid update or the delete then releases it.
        add_pod(&mut c, bump(holder.clone()));
        assert!(c.snapshot().pod_info("ns/holder").is_some());
        assert!(c.on_pod_event(&deleted(PodObject(bump(holder)))));
        assert!(c.snapshot().pod_info("ns/holder").is_none());
    }
}

/// R4 P2.3: `max_in_flight_reports == 0` is rejected at configuration time
/// (so `peak_in_flight_reports <= max_in_flight_reports` always holds).
#[test]
fn r4_zero_max_in_flight_reports_is_rejected() {
    let options = SchedulerOptions {
        max_in_flight_reports: 0,
        ..SchedulerOptions::default()
    };
    let err = options.validate().unwrap_err();
    assert_eq!(err.field, "max_in_flight_reports");
    assert!(err.to_string().contains("max_in_flight_reports"));
    let client = Router::default();
    assert_eq!(
        Scheduler::new(client.clone(), options).err(),
        Some(err),
        "Scheduler::new validates"
    );
    let ok = SchedulerOptions {
        max_in_flight_reports: 1,
        ..SchedulerOptions::default()
    };
    assert!(ok.validate().is_ok());
    assert!(Scheduler::new(client, ok).is_ok());
    assert!(SchedulerOptions::default().validate().is_ok());
}

/// R4 P2.4: a watch-confirmed bind stays confirmed when the Pod is deleted
/// before `BindDone`: the completion is `AlreadyConfirmed`, never stale.
#[test]
fn r4_watch_confirmed_bind_survives_delete_before_bind_done() {
    let (mut c, _) = core();
    add_node(&mut c, node("n1", "1", "2Gi"));
    let p = pod("ns", "web", "800m", "1Gi");
    add_pod(&mut c, p.clone());
    let CycleOutcome::Bind(req) = c.schedule_one().unwrap() else {
        panic!("binds")
    };
    add_pod(&mut c, on_node(p.clone(), "n1"));
    assert_eq!(c.take_watch_confirmed().len(), 1);
    assert!(c.on_pod_event(&deleted(PodObject(on_node(p, "n1")))));
    assert_eq!(c.bind_ticket("ns/web"), None);
    assert_eq!(
        c.on_bind_completion(&req.key, &req.uid, req.attempt, BindOutcome::Bound, None),
        BindCompletion::AlreadyConfirmed
    );
    // Consumed exactly once.
    assert_eq!(
        c.on_bind_completion(&req.key, &req.uid, req.attempt, BindOutcome::Bound, None),
        BindCompletion::Stale
    );
}

/// R4 P2.4: a Pod first observed already terminal (`Succeeded`) on its
/// ticket's node is confirmed (reported once) before terminal cleanup, and
/// the later `BindDone` is `AlreadyConfirmed`.
#[test]
fn r4_terminal_first_observation_confirms_bind_before_cleanup() {
    for phase in ["Succeeded", "Failed"] {
        let (mut c, _) = core();
        add_node(&mut c, node("n1", "1", "2Gi"));
        let p = pod("ns", "job", "800m", "1Gi");
        add_pod(&mut c, p.clone());
        let CycleOutcome::Bind(req) = c.schedule_one().unwrap() else {
            panic!("binds")
        };
        let mut done = on_node(p.clone(), "n1");
        done.status.phase = phase.to_owned();
        add_pod(&mut c, done);
        let confirmed = c.take_watch_confirmed();
        assert_eq!(confirmed.len(), 1, "{phase}");
        assert_eq!(
            (&*confirmed[0].key, confirmed[0].node.as_str()),
            ("ns/job", "n1")
        );
        assert!(c.snapshot().pod_info("ns/job").is_none(), "cleaned up");
        assert_eq!(c.pending_len(), 0);
        assert_eq!(
            c.on_bind_completion(&req.key, &req.uid, req.attempt, BindOutcome::Bound, None),
            BindCompletion::AlreadyConfirmed,
            "{phase}"
        );
        // Terminal on another node: not a confirmation.
        let (mut c, _) = core();
        add_node(&mut c, node("n1", "1", "2Gi"));
        add_pod(&mut c, p.clone());
        let CycleOutcome::Bind(req) = c.schedule_one().unwrap() else {
            panic!("binds")
        };
        let mut elsewhere = on_node(p, "other");
        elsewhere.status.phase = phase.to_owned();
        add_pod(&mut c, elsewhere);
        assert!(c.take_watch_confirmed().is_empty());
        assert_eq!(
            c.on_bind_completion(&req.key, &req.uid, req.attempt, BindOutcome::Bound, None),
            BindCompletion::Stale
        );
    }
}

/// R4 P2.4 (end to end): watch-confirm, then Pod delete, then `BindDone`:
/// `bound == 1`, `stale_bind_results == 0`, one `Scheduled` Event; and a
/// terminal first observation is counted as bound once.
#[tokio::test(start_paused = true)]
async fn e2e_r4_confirmed_bind_then_delete_then_bind_done_is_not_stale() {
    for terminal in [false, true] {
        let p = pod("default", "web", "800m", "1Gi");
        let mut cluster = Cluster::new(&[node("n1", "1", "2Gi")], std::slice::from_ref(&p));
        let gate = Arc::new(Semaphore::new(0));
        cluster.router.bind_gate = Some(Arc::clone(&gate));
        let (jh, ctl, mut rx) = cluster.start();
        settle().await;
        let mut bound = on_node(p.clone(), "n1");
        if terminal {
            bound.status.phase = "Succeeded".to_owned();
        }
        assert!(
            cluster
                .pod_watch
                .push_event(ClientWatchEvent::Modified(raw(&PodObject(bound.clone()))))
        );
        assert_eq!(
            next(&mut rx).await,
            SchedulerEvent::Bound {
                pod: "default/web".into(),
                node: "n1".into()
            }
        );
        assert!(
            cluster
                .pod_watch
                .push_event(ClientWatchEvent::Deleted(raw(&PodObject(bump(bound)))))
        );
        settle().await;
        gate.add_permits(16);
        settle().await;
        settle().await;
        let stats = stop(jh, &ctl).await;
        assert_eq!(
            (stats.bound, stats.stale_bind_results),
            (1, 0),
            "terminal={terminal}"
        );
        let scheduled = cluster
            .events()
            .await
            .into_iter()
            .filter(|e| e.1 == "Scheduled")
            .count();
        assert_eq!(scheduled, 1, "terminal={terminal}");
    }
}

// ============================================================================
// R5 regressions
// ============================================================================

/// R5 P1.1: after seeding an **empty** pod / spread-source list at RV 100, a
/// replayed `Deleted(80)` must not leave a tombstone below the floor that
/// lets a replayed `Added(90)` resurrect the object.
#[test]
fn r5_stale_delete_then_add_below_empty_seed_floor_is_rejected() {
    let (mut c, _) = core();
    add_node(&mut c, node("n1", "1", "2Gi"));
    c.seed_pods(&[], "100");
    let at = |rv: &str| {
        let mut p = pod("ns", "ghost", "100m", "1Mi");
        p.metadata.resource_version = rv.to_owned();
        PodObject(p)
    };
    assert!(!c.on_pod_event(&deleted(at("80"))), "stale delete applied");
    assert!(!c.on_pod_event(&added(at("90"))), "Added(90) resurrected");
    assert_eq!(c.pending_len(), 0);
    assert!(c.schedule_one().is_none(), "nothing queued");
    assert!(c.on_pod_event(&added(at("101"))), "newer create applies");
    assert_eq!(c.pending_len(), 1);

    c.seed_spread_sources(SpreadSourceKind::ReplicaSet, [], "100");
    let rs = |rv: &str| ReplicaSetObject(replica_set("ghost-rs", "api", "uid-ghost", rv));
    assert!(!c.on_spread_source_event(&rs_event(deleted(rs("80")))));
    assert!(!c.on_spread_source_event(&rs_event(added(rs("90")))));
    assert!(c.on_spread_source_event(&rs_event(added(rs("101")))));
}

/// R5 P2.4: a Pod `Deleted` event carrying the ticket's UID and node
/// (terminal `Succeeded` / `Failed`, or still running) before `BindDone`
/// confirms the bind before cleanup; a delete on another node does not.
#[test]
fn r5_assigned_delete_before_bind_done_confirms_bind() {
    for phase in ["Succeeded", "Failed", "Running"] {
        let (mut c, _) = core();
        add_node(&mut c, node("n1", "1", "2Gi"));
        let p = pod("ns", "job", "800m", "1Gi");
        add_pod(&mut c, p.clone());
        let CycleOutcome::Bind(req) = c.schedule_one().unwrap() else {
            panic!("binds")
        };
        let mut gone = bump(on_node(p.clone(), "n1"));
        gone.status.phase = phase.to_owned();
        assert!(c.on_pod_event(&deleted(PodObject(gone))));
        let confirmed = c.take_watch_confirmed();
        assert_eq!(confirmed.len(), 1, "{phase}");
        assert_eq!(
            (&*confirmed[0].key, confirmed[0].node.as_str()),
            ("ns/job", "n1")
        );
        assert!(c.snapshot().pod_info("ns/job").is_none(), "cleaned up");
        assert_eq!(c.bind_ticket("ns/job"), None, "ticket dropped");
        assert_eq!(
            c.on_bind_completion(&req.key, &req.uid, req.attempt, BindOutcome::Bound, None),
            BindCompletion::AlreadyConfirmed,
            "{phase}"
        );

        // Deleted on another node (or unassigned): not a confirmation.
        let (mut c, _) = core();
        add_node(&mut c, node("n1", "1", "2Gi"));
        add_pod(&mut c, p.clone());
        let CycleOutcome::Bind(req) = c.schedule_one().unwrap() else {
            panic!("binds")
        };
        let mut elsewhere = bump(on_node(p, "other"));
        elsewhere.status.phase = phase.to_owned();
        assert!(c.on_pod_event(&deleted(PodObject(elsewhere))));
        assert!(c.take_watch_confirmed().is_empty());
        assert_eq!(
            c.on_bind_completion(&req.key, &req.uid, req.attempt, BindOutcome::Bound, None),
            BindCompletion::Stale
        );
    }
}

/// R5 P2.4 (end to end): the first watch event after the bind is a
/// `Deleted` carrying the ticket's UID + node + terminal phase, before
/// `BindDone`: `bound == 1`, `stale_bind_results == 0`, one `Scheduled`.
#[tokio::test(start_paused = true)]
async fn e2e_r5_terminal_delete_before_bind_done_counts_bound_once() {
    for phase in ["Succeeded", "Failed"] {
        let p = pod("default", "web", "800m", "1Gi");
        let mut cluster = Cluster::new(&[node("n1", "1", "2Gi")], std::slice::from_ref(&p));
        let gate = Arc::new(Semaphore::new(0));
        cluster.router.bind_gate = Some(Arc::clone(&gate));
        let (jh, ctl, mut rx) = cluster.start();
        settle().await;
        let mut gone = bump(on_node(p.clone(), "n1"));
        gone.status.phase = phase.to_owned();
        assert!(
            cluster
                .pod_watch
                .push_event(ClientWatchEvent::Deleted(raw(&PodObject(gone))))
        );
        assert_eq!(
            next(&mut rx).await,
            SchedulerEvent::Bound {
                pod: "default/web".into(),
                node: "n1".into()
            }
        );
        gate.add_permits(16);
        settle().await;
        settle().await;
        let stats = stop(jh, &ctl).await;
        assert_eq!((stats.bound, stats.stale_bind_results), (1, 0), "{phase}");
        let scheduled = cluster
            .events()
            .await
            .into_iter()
            .filter(|e| e.1 == "Scheduled")
            .count();
        assert_eq!(scheduled, 1, "{phase}");
    }
}

/// R5 P1.3: an unrepresentable `assume_ttl` (`Duration::MAX`, anything
/// above [`MAX_ASSUME_TTL`]) is rejected by `validate()` / `Scheduler::new`
/// instead of panicking the bind task at `now + assume_ttl`.
#[test]
fn r5_unrepresentable_assume_ttl_is_rejected() {
    let client = Router::default();
    for ttl in [Duration::MAX, MAX_ASSUME_TTL + Duration::from_nanos(1)] {
        let options = SchedulerOptions {
            assume_ttl: ttl,
            ..SchedulerOptions::default()
        };
        let err = options.validate().unwrap_err();
        assert_eq!(err.field, "assume_ttl");
        assert!(err.to_string().contains("assume_ttl"));
        assert_eq!(
            Scheduler::new(client.clone(), options).err(),
            Some(err),
            "Scheduler::new validates"
        );
    }
    let ok = SchedulerOptions {
        assume_ttl: MAX_ASSUME_TTL,
        ..SchedulerOptions::default()
    };
    assert!(ok.validate().is_ok());
    assert!(Scheduler::new(client, ok).is_ok());
}

// ============================================================================
// VolumeBinding / NodeVolumeLimits (Track 09)
// ============================================================================

mod volume_binding {
    use super::*;
    use rk_api_core::core_v1::{
        CSIPersistentVolumeSource, ObjectReference, PersistentVolume, PersistentVolumeClaim,
        PersistentVolumeClaimVolumeSource, Volume, VolumeNodeAffinity,
    };
    use rk_api_storage::{
        CSINode, CSINodeDriver, CSINodeSpec, StorageClass, VolumeAttachment,
        VolumeAttachmentSource, VolumeAttachmentSpec, VolumeNodeResources,
    };
    use rk_scheduler::{
        BindRequest, CsiNodeObject, PREBIND_CANCELLED, PREBIND_TIMEOUT, PvObject, PvcObject,
        StorageClassObject, VolumeAttachmentObject, VolumeBindingOptions, VolumeEvent, VolumeKind,
        bind_pod_volumes, prebind_and_bind,
    };
    use rk_volume_binding::{
        ANN_BIND_COMPLETED, ANN_SELECTED_NODE, AssumeOwner, BindPlan, BoundClaim, PlannedBinding,
        PlannedProvision, annotation, volume_attachment_name,
    };

    const ZONE: &str = "topology.kubernetes.io/zone";
    const DRIVER: &str = "csi.example.com";

    fn vcore() -> Core {
        let opts = SchedulerOptions {
            volume_binding: Some(VolumeBindingOptions::default()),
            ..SchedulerOptions::default()
        };
        SchedulerCore::new(&opts, FakeClock::new())
    }

    fn class(name: &str, mode: &str, provisioner: &str) -> StorageClass {
        StorageClass {
            provisioner: provisioner.to_owned(),
            volume_binding_mode: Some(mode.to_owned()),
            metadata: rk_api_meta::ObjectMeta {
                name: name.to_owned(),
                resource_version: next_rv(),
                ..rk_api_meta::ObjectMeta::default()
            },
            ..StorageClass::default()
        }
    }

    fn pv(name: &str, size: &str, class: &str, zone: &str) -> PersistentVolume {
        let mut pv = PersistentVolume::default();
        pv.metadata.name = name.to_owned();
        pv.metadata.uid = format!("uid-pv-{name}");
        pv.metadata.resource_version = next_rv();
        pv.spec.capacity = Some(qmap(&[("storage", size)]));
        pv.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
        class.clone_into(&mut pv.spec.storage_class_name);
        pv.spec.persistent_volume_source.csi = Some(Box::new(CSIPersistentVolumeSource {
            driver: DRIVER.to_owned(),
            volume_handle: format!("h-{name}"),
            ..CSIPersistentVolumeSource::default()
        }));
        pv.spec.node_affinity = Some(Box::new(VolumeNodeAffinity {
            required: Some(Box::new(NodeSelector {
                node_selector_terms: Some(vec![NodeSelectorTerm {
                    match_expressions: vec![NodeSelectorRequirement {
                        key: ZONE.to_owned(),
                        operator: "In".to_owned(),
                        values: vec![zone.to_owned()],
                    }],
                    match_fields: Vec::new(),
                }]),
            })),
        }));
        pv.status.phase = "Available".to_owned();
        pv
    }

    fn pvc(name: &str, size: &str, class: &str) -> PersistentVolumeClaim {
        let mut c = PersistentVolumeClaim::default();
        c.metadata.namespace = "ns".to_owned();
        c.metadata.name = name.to_owned();
        c.metadata.uid = format!("uid-pvc-{name}");
        c.metadata.resource_version = next_rv();
        c.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
        c.spec.resources.requests = Some(qmap(&[("storage", size)]));
        c.spec.storage_class_name = Some(class.to_owned());
        c.status.phase = "Pending".to_owned();
        c
    }

    /// `claim` pre-bound (`volumeName` + `bind-completed`) to `vol`.
    fn bound(
        mut claim: PersistentVolumeClaim,
        vol: &mut PersistentVolume,
    ) -> PersistentVolumeClaim {
        claim.spec.volume_name.clone_from(&vol.metadata.name);
        claim.metadata.annotations = Some(smap(&[(ANN_BIND_COMPLETED, "yes")]));
        claim.status.phase = "Bound".to_owned();
        vol.spec.claim_ref = Some(Box::new(ObjectReference {
            namespace: "ns".to_owned(),
            name: claim.metadata.name.clone(),
            uid: claim.metadata.uid.clone(),
            ..ObjectReference::default()
        }));
        vol.status.phase = "Bound".to_owned();
        claim
    }

    fn with_claims(mut p: Pod, claims: &[&str]) -> Pod {
        p.spec.volumes = claims
            .iter()
            .map(|c| {
                let mut v = Volume {
                    name: format!("v-{c}"),
                    ..Volume::default()
                };
                v.volume_source.persistent_volume_claim =
                    Some(Box::new(PersistentVolumeClaimVolumeSource {
                        claim_name: (*c).to_owned(),
                        read_only: false,
                    }));
                v
            })
            .collect();
        p
    }

    fn add_pv(c: &mut Core, v: PersistentVolume) {
        c.on_volume_event(&VolumeEvent::Pv(added(PvObject(v))));
    }

    fn add_pvc(c: &mut Core, v: PersistentVolumeClaim) {
        c.on_volume_event(&VolumeEvent::Pvc(added(PvcObject(v))));
    }

    fn add_class(c: &mut Core, v: StorageClass) {
        c.on_volume_event(&VolumeEvent::StorageClass(added(StorageClassObject(v))));
    }

    fn zoned(c: &mut Core) {
        add_node(c, label_node(node("a1", "4", "8Gi"), ZONE, "a"));
        add_node(c, label_node(node("b1", "4", "8Gi"), ZONE, "b"));
        add_class(
            c,
            class(
                "wffc",
                "WaitForFirstConsumer",
                "kubernetes.io/no-provisioner",
            ),
        );
    }

    /// A secondary (`rustkube`) core with a read-only shadow of
    /// `default-scheduler`: the real `VolumeBinding` plugin (`decline` =
    /// false) or `decline_volume_claims` without it.
    fn shadow_vcore(decline: bool) -> Core {
        let opts = SchedulerOptions {
            scheduler_name: "rustkube".to_owned(),
            volume_binding: (!decline).then(VolumeBindingOptions::default),
            decline_volume_claims: decline,
            shadow: Some(rk_scheduler::ShadowOptions::default()),
            ..SchedulerOptions::default()
        };
        SchedulerCore::new(&opts, FakeClock::new())
    }

    /// A `local` PV pinned (`kubernetes.io/hostname In [node]`) to `node`,
    /// pre-bound to a fresh claim `claim`.
    fn local_pv_claim(
        vol: &str,
        node: &str,
        claim: &str,
    ) -> (PersistentVolume, PersistentVolumeClaim) {
        let mut v = pv(vol, "10Gi", "local", "unused");
        v.spec.persistent_volume_source.csi = None;
        v.spec.persistent_volume_source.local =
            Some(Box::new(rk_api_core::core_v1::LocalVolumeSource {
                path: format!("/mnt/disks/{vol}"),
                fs_type: None,
            }));
        v.spec.node_affinity = Some(Box::new(VolumeNodeAffinity {
            required: Some(Box::new(NodeSelector {
                node_selector_terms: Some(vec![NodeSelectorTerm {
                    match_expressions: vec![NodeSelectorRequirement {
                        key: "kubernetes.io/hostname".to_owned(),
                        operator: "In".to_owned(),
                        values: vec![node.to_owned()],
                    }],
                    match_fields: Vec::new(),
                }]),
            })),
        }));
        let c = bound(pvc(claim, "5Gi", "local"), &mut v);
        (v, c)
    }

    /// Astra R1 (dogfood-scheduler-on-k3s): a pod whose claim is bound to a
    /// local PV pinned to node A. Node B is far larger and empty (it wins
    /// every score), yet neither the secondary profile nor the shadow ever
    /// picks it, and the shadow oracle's bound-PV re-check agrees.
    #[test]
    fn local_pv_pinned_to_node_a_is_never_placed_on_node_b() {
        let mut c = shadow_vcore(false);
        add_node(&mut c, node("node-a", "2", "4Gi"));
        add_node(&mut c, node("node-b", "64", "256Gi"));
        add_class(
            &mut c,
            class(
                "local",
                "WaitForFirstConsumer",
                "kubernetes.io/no-provisioner",
            ),
        );
        for (vol, claim) in [("pv-own", "own-c"), ("pv-dflt", "dflt-c")] {
            let (v, cl) = local_pv_claim(vol, "node-a", claim);
            add_pv(&mut c, v);
            add_pvc(&mut c, cl);
        }
        // Shadow (default-scheduler pod): picks node-a, oracle-confirmed.
        add_pod(
            &mut c,
            with_claims(pod("ns", "d", "100m", "64Mi"), &["dflt-c"]),
        );
        let d = c.take_shadow_decisions();
        assert_eq!(d.len(), 1, "{d:?}");
        assert_eq!(d[0].node.as_deref(), Some("node-a"), "{d:?}");
        assert_eq!(d[0].verdict, rk_scheduler::ShadowVerdict::Feasible);
        // Secondary (`rustkube` pod): bound to node-a only.
        let mut own = with_claims(pod("ns", "r", "100m", "64Mi"), &["own-c"]);
        own.spec.scheduler_name = "rustkube".to_owned();
        add_pod(&mut c, own);
        let req = match c.schedule_one() {
            Some(CycleOutcome::Bind(r)) => r,
            other => panic!("expected bind, got {other:?}"),
        };
        assert_eq!(req.node, "node-a");
        // With node-a full, both report unschedulable rather than node-b.
        let (v, cl) = local_pv_claim("pv-late", "node-a", "late-c");
        add_pv(&mut c, v);
        add_pvc(&mut c, cl);
        add_pod(
            &mut c,
            with_claims(pod("ns", "d-late", "1950m", "64Mi"), &["late-c"]),
        );
        let d = c.take_shadow_decisions();
        assert_eq!(d.len(), 1, "{d:?}");
        assert_eq!(d[0].node, None, "{d:?}");
        assert_eq!(d[0].verdict.label(), "unschedulable", "{d:?}");
        let s = c.shadow_stats();
        assert_eq!((s.feasible, s.infeasible, s.unschedulable), (1, 0, 1));
    }

    /// `decline_volume_claims` (no `VolumeBinding`): claim pods are never
    /// placed by kernel-only plugins — own pods are `Unschedulable`, shadowed
    /// pods `Declined`; claim-less pods are unaffected.
    #[test]
    fn decline_mode_never_places_claim_pods() {
        let mut c = shadow_vcore(true);
        add_node(&mut c, node("node-a", "2", "4Gi"));
        add_node(&mut c, node("node-b", "64", "256Gi"));
        add_pod(
            &mut c,
            with_claims(pod("ns", "d", "100m", "64Mi"), &["dflt-c"]),
        );
        add_pod(&mut c, pod("ns", "d-plain", "100m", "64Mi"));
        let d: BTreeMap<_, _> = c
            .take_shadow_decisions()
            .into_iter()
            .map(|d| (d.pod.clone(), d))
            .collect();
        assert_eq!(d["ns/d"].node, None);
        assert_eq!(d["ns/d"].verdict.label(), "declined");
        assert!(d["ns/d"].verdict.message().contains("VolumeBinding"));
        assert_eq!(
            d["ns/d-plain"].verdict,
            rk_scheduler::ShadowVerdict::Feasible
        );
        let mut own = with_claims(pod("ns", "r", "100m", "64Mi"), &["own-c"]);
        own.spec.scheduler_name = "rustkube".to_owned();
        add_pod(&mut c, own);
        let msg = unschedulable_message(&mut c);
        assert!(msg.contains("VolumeBinding plugin is disabled"), "{msg}");
        let s = c.shadow_stats();
        assert_eq!((s.declined, s.feasible, s.infeasible), (1, 1, 0));
    }

    #[test]
    fn wffc_filter_reserve_assumes_and_two_pods_never_share_a_volume() {
        let mut c = vcore();
        zoned(&mut c);
        add_pv(&mut c, pv("pv-b", "10Gi", "wffc", "b"));
        add_pvc(&mut c, pvc("c1", "5Gi", "wffc"));
        add_pvc(&mut c, pvc("c2", "5Gi", "wffc"));
        add_pod(
            &mut c,
            with_claims(pod("ns", "p1", "100m", "64Mi"), &["c1"]),
        );
        let req = match c.schedule_one() {
            Some(CycleOutcome::Bind(r)) => r,
            other => panic!("expected bind, got {other:?}"),
        };
        assert_eq!(req.node, "b1", "only the volume's zone is feasible");
        let plan = req.volumes.clone().expect("a VolumeBinding plan");
        assert_eq!(plan.static_bindings.len(), 1);
        assert_eq!(plan.static_bindings[0].pv.metadata.name, "pv-b");
        assert!(plan.static_bindings[0].owned);
        let binder = c.volume_state().unwrap().binder();
        assert!(binder.pv_is_assumed("pv-b"));

        // The second claim must not reuse the assumed volume.
        add_pod(
            &mut c,
            with_claims(pod("ns", "p2", "100m", "64Mi"), &["c2"]),
        );
        let msg = unschedulable_message(&mut c);
        assert!(
            msg.contains("didn't find available persistent volumes to bind")
                || msg.contains("volume node affinity conflict"),
            "{msg}"
        );

        // A failed bind (PreBind / binding error) unreserves the volume.
        let done = c.on_bind_completion(&req.key, &req.uid, req.attempt, BindOutcome::Failed, None);
        assert_eq!(done, BindCompletion::Applied);
        assert!(!c.volume_state().unwrap().binder().pv_is_assumed("pv-b"));
    }

    #[test]
    fn wffc_dynamic_provisioning_assumes_selected_node() {
        let mut c = vcore();
        add_node(&mut c, label_node(node("a1", "4", "8Gi"), ZONE, "a"));
        add_class(&mut c, class("fast", "WaitForFirstConsumer", DRIVER));
        add_pvc(&mut c, pvc("d", "1Gi", "fast"));
        add_pod(&mut c, with_claims(pod("ns", "p", "100m", "64Mi"), &["d"]));
        let req = match c.schedule_one() {
            Some(CycleOutcome::Bind(r)) => r,
            other => panic!("expected bind, got {other:?}"),
        };
        let plan = req.volumes.clone().expect("plan");
        assert_eq!(plan.provisions.len(), 1);
        assert_eq!(
            annotation(&plan.provisions[0].pvc.metadata, ANN_SELECTED_NODE),
            Some("a1")
        );
        assert!(c.volume_state().unwrap().binder().pvc_is_assumed("ns", "d"));
    }

    #[test]
    fn prefilter_rejects_missing_and_unbound_immediate_claims() {
        let mut c = vcore();
        zoned(&mut c);
        add_pod(
            &mut c,
            with_claims(pod("ns", "lost", "100m", "64Mi"), &["nope"]),
        );
        let msg = unschedulable_message(&mut c);
        assert!(
            msg.contains("persistentvolumeclaim \"nope\" not found"),
            "{msg}"
        );
        assert!(msg.starts_with("0/2 nodes are available"), "{msg}");

        add_class(
            &mut c,
            class("imm", "Immediate", "kubernetes.io/no-provisioner"),
        );
        add_pvc(&mut c, pvc("i", "1Gi", "imm"));
        add_pod(
            &mut c,
            with_claims(pod("ns", "imm", "100m", "64Mi"), &["i"]),
        );
        let msg = unschedulable_message(&mut c);
        assert!(
            msg.contains("pod has unbound immediate PersistentVolumeClaims"),
            "{msg}"
        );
    }

    #[test]
    fn bound_claims_follow_pv_affinity_and_csinode_limits() {
        let mut c = vcore();
        zoned(&mut c);
        let mut v1 = pv("v1", "1Gi", "wffc", "a");
        let mut v2 = pv("v2", "1Gi", "wffc", "a");
        let c1 = bound(pvc("b1", "1Gi", "wffc"), &mut v1);
        let c2 = bound(pvc("b2", "1Gi", "wffc"), &mut v2);
        add_pv(&mut c, v1);
        add_pv(&mut c, v2);
        add_pvc(&mut c, c1);
        add_pvc(&mut c, c2);
        // Node a1 accepts a single attachment of the driver.
        c.on_volume_event(&VolumeEvent::CsiNode(added(CsiNodeObject(CSINode {
            metadata: rk_api_meta::ObjectMeta {
                name: "a1".to_owned(),
                resource_version: next_rv(),
                ..rk_api_meta::ObjectMeta::default()
            },
            spec: CSINodeSpec {
                drivers: Some(vec![CSINodeDriver {
                    name: DRIVER.to_owned(),
                    node_id: "a1".to_owned(),
                    allocatable: Some(Box::new(VolumeNodeResources { count: Some(1) })),
                    ..CSINodeDriver::default()
                }]),
            },
            ..CSINode::default()
        }))));
        add_pod(
            &mut c,
            with_claims(pod("ns", "one", "100m", "64Mi"), &["b1"]),
        );
        assert_eq!(cycle(&mut c).as_deref(), Some("a1"));
        add_pod(
            &mut c,
            with_claims(pod("ns", "two", "100m", "64Mi"), &["b2"]),
        );
        let msg = unschedulable_message(&mut c);
        assert!(msg.contains("node(s) exceed max volume count"), "{msg}");
        assert!(msg.contains("volume node affinity conflict"), "{msg}");
    }

    fn expect_bind(c: &mut Core) -> rk_scheduler::BindRequest {
        match c.schedule_one() {
            Some(CycleOutcome::Bind(r)) => r,
            other => panic!("expected bind, got {other:?}"),
        }
    }

    /// R1 P1-9 + P2-2: two pods sharing one WFFC claim. The second pod's
    /// plan does not own the PV the first reserved, so its Unreserve keeps
    /// the first reservation; the first pod's Unreserve (before any API
    /// write) wakes pods parked on the released volume.
    #[test]
    fn unreserve_releases_only_its_own_reservation_and_wakes_parked_pods() {
        let mut c = vcore();
        zoned(&mut c);
        add_pv(&mut c, pv("pv-b", "10Gi", "wffc", "b"));
        add_pvc(&mut c, pvc("shared", "5Gi", "wffc"));
        add_pvc(&mut c, pvc("other", "5Gi", "wffc"));
        add_pod(
            &mut c,
            with_claims(pod("ns", "p1", "100m", "64Mi"), &["shared"]),
        );
        let r1 = expect_bind(&mut c);
        let owner1 = AssumeOwner::new(&*r1.uid, r1.attempt);
        assert_eq!(r1.volumes.as_ref().unwrap().owner, owner1);
        add_pod(
            &mut c,
            with_claims(pod("ns", "p2", "100m", "64Mi"), &["shared"]),
        );
        let r2 = expect_bind(&mut c);
        let plan2 = r2.volumes.clone().unwrap();
        assert!(!plan2.static_bindings[0].owned, "shared claim: not owned");
        // A third pod with another claim parks on the reserved volume.
        add_pod(
            &mut c,
            with_claims(pod("ns", "p3", "100m", "64Mi"), &["other"]),
        );
        let _ = unschedulable_message(&mut c);
        assert_eq!(
            c.queue().location("ns/p3"),
            Some(QueueLocation::Unschedulable)
        );
        // Pod 2's failed PreBind never releases pod 1's reservation.
        c.on_bind_completion(&r2.key, &r2.uid, r2.attempt, BindOutcome::Failed, None);
        let b = c.volume_state().unwrap().binder();
        assert_eq!(b.pv_owner("pv-b"), Some(&owner1));
        assert_eq!(
            c.queue().location("ns/p3"),
            Some(QueueLocation::Unschedulable),
            "nothing was released"
        );
        // Pod 1's failure releases it and wakes pod 3 immediately.
        c.on_bind_completion(&r1.key, &r1.uid, r1.attempt, BindOutcome::Failed, None);
        assert!(!c.volume_state().unwrap().binder().pv_is_assumed("pv-b"));
        assert!(matches!(
            c.queue().location("ns/p3"),
            Some(QueueLocation::Active | QueueLocation::Backoff)
        ));
    }

    /// R1 P1-8: retiring a pod's bind ticket (here: the pod is deleted)
    /// closes its PreBind cancellation channel, so the in-flight PreBind
    /// stops at once.
    #[test]
    fn retired_ticket_cancels_in_flight_prebind() {
        let mut c = vcore();
        zoned(&mut c);
        add_pv(&mut c, pv("pv-b", "10Gi", "wffc", "b"));
        add_pvc(&mut c, pvc("c1", "5Gi", "wffc"));
        let p = with_claims(pod("ns", "p1", "100m", "64Mi"), &["c1"]);
        add_pod(&mut c, p.clone());
        let req = expect_bind(&mut c);
        let rx = req.retired.clone().expect("a PreBind cancellation channel");
        assert!(rx.has_changed().is_ok(), "live while the ticket lives");
        c.on_pod_event(&deleted(PodObject(bump(p))));
        assert!(rx.has_changed().is_err(), "closed once the ticket retired");
        assert!(!c.volume_state().unwrap().binder().pv_is_assumed("pv-b"));
    }

    /// R1 P1-11: a pod mounting one WFFC claim twice binds one PV once.
    #[test]
    fn pod_mounting_one_claim_twice_plans_one_binding() {
        let mut c = vcore();
        zoned(&mut c);
        add_pv(&mut c, pv("pv-b1", "10Gi", "wffc", "b"));
        add_pv(&mut c, pv("pv-b2", "10Gi", "wffc", "b"));
        add_pvc(&mut c, pvc("data", "5Gi", "wffc"));
        let mut p = with_claims(pod("ns", "twice", "100m", "64Mi"), &["data", "data"]);
        p.spec.volumes[1].name = "again".to_owned();
        add_pod(&mut c, p);
        let req = expect_bind(&mut c);
        let plan = req.volumes.unwrap();
        assert_eq!(plan.static_bindings.len(), 1);
        let b = c.volume_state().unwrap().binder();
        assert_eq!(
            usize::from(b.pv_is_assumed("pv-b1")) + usize::from(b.pv_is_assumed("pv-b2")),
            1
        );
    }

    /// R1 P1-6: a `Lost` claim is rejected even with `volumeName` and
    /// `bind-completed` still set.
    #[test]
    fn lost_claim_is_rejected_in_prefilter() {
        let mut c = vcore();
        zoned(&mut c);
        let mut v = pv("v", "1Gi", "wffc", "a");
        let mut lost = bound(pvc("gone", "1Gi", "wffc"), &mut v);
        lost.status.phase = "Lost".to_owned();
        add_pv(&mut c, v);
        add_pvc(&mut c, lost);
        add_pod(
            &mut c,
            with_claims(pod("ns", "p", "100m", "64Mi"), &["gone"]),
        );
        let msg = unschedulable_message(&mut c);
        assert!(
            msg.contains("bound to non-existent persistentvolume"),
            "{msg}"
        );
    }

    fn attachment(name: &str, pv_name: &str, node: &str) -> VolumeAttachment {
        VolumeAttachment {
            metadata: rk_api_meta::ObjectMeta {
                name: name.to_owned(),
                uid: format!("uid-{name}"),
                resource_version: next_rv(),
                ..rk_api_meta::ObjectMeta::default()
            },
            spec: VolumeAttachmentSpec {
                attacher: DRIVER.to_owned(),
                source: VolumeAttachmentSource {
                    persistent_volume_name: Some(pv_name.to_owned()),
                    inline_volume_spec: None,
                },
                node_name: node.to_owned(),
            },
            ..VolumeAttachment::default()
        }
    }

    /// R1 P1-10: a leftover `VolumeAttachment` (no pod) occupies the node's
    /// only CSI slot; a static no-provisioner claim is charged to its PV's
    /// CSI driver; deleting the attachment wakes the blocked pod.
    #[test]
    fn volume_attachments_occupy_slots_and_their_delete_wakes_pods() {
        let mut c = vcore();
        zoned(&mut c);
        c.on_volume_event(&VolumeEvent::CsiNode(added(CsiNodeObject(CSINode {
            metadata: rk_api_meta::ObjectMeta {
                name: "b1".to_owned(),
                resource_version: next_rv(),
                ..rk_api_meta::ObjectMeta::default()
            },
            spec: CSINodeSpec {
                drivers: Some(vec![CSINodeDriver {
                    name: DRIVER.to_owned(),
                    node_id: "b1".to_owned(),
                    allocatable: Some(Box::new(VolumeNodeResources { count: Some(1) })),
                    ..CSINodeDriver::default()
                }]),
            },
            ..CSINode::default()
        }))));
        let mut old = pv("old", "1Gi", "gone", "b");
        old.status.phase = "Released".to_owned();
        add_pv(&mut c, old);
        let va = attachment("csi-old", "old", "b1");
        c.on_volume_event(&VolumeEvent::Attachment(added(VolumeAttachmentObject(
            va.clone(),
        ))));
        add_pv(&mut c, pv("pv-b", "10Gi", "wffc", "b"));
        add_pvc(&mut c, pvc("c1", "5Gi", "wffc"));
        add_pod(
            &mut c,
            with_claims(pod("ns", "p1", "100m", "64Mi"), &["c1"]),
        );
        let msg = unschedulable_message(&mut c);
        assert!(msg.contains("node(s) exceed max volume count"), "{msg}");
        assert_eq!(
            c.queue().location("ns/p1"),
            Some(QueueLocation::Unschedulable)
        );
        c.on_volume_event(&VolumeEvent::Attachment(deleted(VolumeAttachmentObject(
            va,
        ))));
        assert!(matches!(
            c.queue().location("ns/p1"),
            Some(QueueLocation::Active | QueueLocation::Backoff)
        ));
    }

    /// R1 P2-1: storage informers are floored at each kind's seed list RV:
    /// a stale replay never regresses the seeded snapshot.
    #[test]
    fn seeded_storage_snapshot_never_regresses_on_replay() {
        let mut c = vcore();
        zoned(&mut c);
        let mut seeded = pv("pv-b", "10Gi", "wffc", "b");
        seeded.metadata.resource_version = "100".to_owned();
        seeded.status.phase = "Bound".to_owned();
        c.seed_volumes(
            VolumeKind::Pv,
            [VolumeEvent::Pv(added(PvObject(seeded)))],
            "100",
        );
        let mut stale = pv("pv-b", "10Gi", "wffc", "b");
        stale.metadata.resource_version = "90".to_owned();
        assert!(!c.on_volume_event(&VolumeEvent::Pv(added(PvObject(stale.clone())))));
        let mut gone = stale.clone();
        gone.metadata.name = "never-listed".to_owned();
        assert!(!c.on_volume_event(&VolumeEvent::Pv(added(PvObject(gone)))));
        assert_eq!(
            c.volume_state()
                .unwrap()
                .binder()
                .pv("pv-b")
                .unwrap()
                .status
                .phase,
            "Bound"
        );
        let mut newer = stale;
        newer.metadata.resource_version = "101".to_owned();
        assert!(c.on_volume_event(&VolumeEvent::Pv(added(PvObject(newer)))));
    }

    fn prebind_plan(owned: bool) -> (BindPlan, PersistentVolume, PersistentVolumeClaim) {
        let mut v = pv("pv-a", "1Gi", "wffc", "a");
        let claim = bound(pvc("c", "1Gi", "wffc"), &mut v);
        let plan = BindPlan {
            node: "n1".to_owned(),
            owner: AssumeOwner::new("uid-p", 1),
            static_bindings: vec![PlannedBinding {
                pv: v.clone(),
                pvc: Arc::new(claim.clone()),
                owned,
            }],
            provisions: Vec::new(),
            bound_claims: Vec::new(),
        };
        (plan, v, claim)
    }

    fn seed_storage(router: &Router, v: &PersistentVolume, claim: &PersistentVolumeClaim) {
        router
            .rest
            .seed_object(
                &ObjectRef::cluster(PvObject::gvr(), &v.metadata.name),
                raw(&PvObject(v.clone())),
            )
            .unwrap();
        router
            .rest
            .seed_object(
                &ObjectRef::namespaced(PvcObject::gvr(), "ns", &claim.metadata.name),
                raw(&PvcObject(claim.clone())),
            )
            .unwrap();
    }

    fn seed_node(router: &Router, zone: &str) {
        let n = label_node(node("n1", "4", "8Gi"), ZONE, zone);
        router
            .nodes
            .seed_object(
                &ObjectRef::cluster(NodeObject::gvr(), "n1"),
                raw(&NodeObject(n)),
            )
            .unwrap();
    }

    fn prebind_opts() -> VolumeBindingOptions {
        VolumeBindingOptions {
            bind_timeout: Duration::from_secs(5),
            poll_interval: Duration::from_millis(100),
            score_weight: 0,
        }
    }

    /// R1 P1-8: the whole PreBind (writes AND completion `GET`s) is bounded
    /// by `bind_timeout`: a stalled PV update or Node `GET` cannot hang it.
    #[tokio::test(start_paused = true)]
    async fn prebind_timeout_bounds_stalled_writes_and_reads() {
        let ctx = RequestContext::new(Identity::anonymous());
        for (resource, owned) in [("persistentvolumes", true), ("nodes", false)] {
            let router = Router {
                stall_gate: Some(Arc::new(Semaphore::new(0))),
                stall_resource: resource,
                ..Router::default()
            };
            let (plan, v, claim) = prebind_plan(owned);
            seed_storage(&router, &v, &claim);
            seed_node(&router, "a");
            let started = tokio::time::Instant::now();
            let err = bind_pod_volumes(&router, &ctx, &plan, prebind_opts())
                .await
                .unwrap_err();
            assert_eq!(err, PREBIND_TIMEOUT, "{resource}");
            let waited = started.elapsed();
            assert!(
                waited >= Duration::from_secs(5) && waited < Duration::from_secs(6),
                "{resource}: {waited:?}"
            );
        }
    }

    /// R1 P1-7: PreBind checks node affinity against the node's CURRENT
    /// labels (re-read on every pass) and fails cleanly when the node is
    /// gone.
    #[tokio::test(start_paused = true)]
    async fn prebind_rechecks_current_node_labels_and_existence() {
        let ctx = RequestContext::new(Identity::anonymous());
        let (plan, v, claim) = prebind_plan(false);

        let ok = Router::default();
        seed_storage(&ok, &v, &claim);
        seed_node(&ok, "a");
        bind_pod_volumes(&ok, &ctx, &plan, prebind_opts())
            .await
            .unwrap();

        let relabeled = Router::default();
        seed_storage(&relabeled, &v, &claim);
        seed_node(&relabeled, "b");
        let err = bind_pod_volumes(&relabeled, &ctx, &plan, prebind_opts())
            .await
            .unwrap_err();
        assert!(err.contains("node affinity"), "{err}");

        let vanished = Router::default();
        seed_storage(&vanished, &v, &claim);
        let err = bind_pod_volumes(&vanished, &ctx, &plan, prebind_opts())
            .await
            .unwrap_err();
        assert!(err.contains("node \"n1\" not found"), "{err}");
    }

    #[test]
    fn disabled_volume_binding_keeps_the_plain_kernel_path() {
        let (mut c, _clock) = core();
        add_node(&mut c, node("n", "4", "8Gi"));
        add_pod(
            &mut c,
            with_claims(pod("ns", "p", "100m", "64Mi"), &["any"]),
        );
        assert!(c.volume_state().is_none());
        assert_eq!(cycle(&mut c).as_deref(), Some("n"));
    }

    // -----------------------------------------------------------------------
    // Astra 6.2 R2 regressions
    // -----------------------------------------------------------------------

    fn seed_pv(router: &Router, v: &PersistentVolume) {
        router
            .rest
            .seed_object(
                &ObjectRef::cluster(PvObject::gvr(), &v.metadata.name),
                raw(&PvObject(v.clone())),
            )
            .unwrap();
    }

    fn seed_pvc(router: &Router, c: &PersistentVolumeClaim) {
        router
            .rest
            .seed_object(
                &ObjectRef::namespaced(PvcObject::gvr(), "ns", &c.metadata.name),
                raw(&PvcObject(c.clone())),
            )
            .unwrap();
    }

    /// WFFC dynamic claim `d` with `selected-node: n1` (provisioning).
    fn provisioning_claim() -> PersistentVolumeClaim {
        let mut d = pvc("d", "1Gi", "fast");
        d.metadata.annotations = Some(smap(&[(ANN_SELECTED_NODE, "n1")]));
        d
    }

    /// `d` provisioned: bound (both halves) to `pv-d` (no node affinity)
    /// carrying `pv_uid`.
    fn provisioned(
        d: &PersistentVolumeClaim,
        pv_uid: &str,
    ) -> (PersistentVolumeClaim, PersistentVolume) {
        let mut v = pv("pv-d", "1Gi", "fast", "a");
        v.spec.node_affinity = None;
        pv_uid.clone_into(&mut v.metadata.uid);
        v.metadata.resource_version = next_rv();
        let mut c = bound(d.clone(), &mut v);
        c.metadata.annotations = Some(smap(&[
            (ANN_SELECTED_NODE, "n1"),
            (ANN_BIND_COMPLETED, "yes"),
        ]));
        c.metadata.resource_version = next_rv();
        (c, v)
    }

    /// Pod plan: one claim `b` already `Bound` to zone-`a` PV `pv-a` +
    /// one WFFC dynamic claim `d` provisioning for node `n1`.
    fn mixed_plan() -> (
        BindPlan,
        PersistentVolume,
        PersistentVolumeClaim,
        PersistentVolumeClaim,
    ) {
        let mut va = pv("pv-a", "1Gi", "wffc", "a");
        let b = bound(pvc("b", "1Gi", "wffc"), &mut va);
        let d = provisioning_claim();
        let plan = BindPlan {
            node: "n1".to_owned(),
            owner: AssumeOwner::new("uid-p", 1),
            static_bindings: Vec::new(),
            provisions: vec![PlannedProvision {
                pvc: d.clone(),
                owned: false,
            }],
            bound_claims: vec![BoundClaim {
                namespace: "ns".to_owned(),
                name: "b".to_owned(),
                pvc_uid: b.metadata.uid.clone(),
                pv_name: "pv-a".to_owned(),
                pv_uid: va.metadata.uid.clone(),
            }],
        };
        (plan, va, b, d)
    }

    /// Runs PreBind in a task; after its first (pending) poll, `mutate`
    /// changes the API state (and provisioning completes), then the result
    /// is returned.
    async fn prebind_across_polls(
        plan: BindPlan,
        router: Router,
        mutate: impl FnOnce(&Router),
    ) -> Result<(), String> {
        let ctx = RequestContext::new(Identity::anonymous());
        let r = router.clone();
        let task =
            tokio::spawn(async move { bind_pod_volumes(&r, &ctx, &plan, prebind_opts()).await });
        // Poll 1 runs (all mock calls are ready) and parks on the 100 ms
        // poll interval before this 50 ms sleep fires.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!task.is_finished(), "poll 1 must still be pending");
        mutate(&router);
        task.await.unwrap()
    }

    /// R2 P1-6 / P1-7: a claim already `Bound` at Reserve is re-verified on
    /// every PreBind pass: relabeling the node out of its PV's zone, or the
    /// claim going `Lost`, while the pod's other (dynamic) claim provisions
    /// fails the PreBind instead of binding the pod.
    #[tokio::test(start_paused = true)]
    async fn prebind_reverifies_already_bound_claims() {
        for case in ["control", "relabel", "lost"] {
            let (plan, va, b, d) = mixed_plan();
            let router = Router::default();
            seed_pv(&router, &va);
            seed_pvc(&router, &b);
            seed_pvc(&router, &d);
            seed_node(&router, "a");
            let res = prebind_across_polls(plan, router, |r| {
                let (dc, dv) = provisioned(&d, "uid-pv-d");
                seed_pv(r, &dv);
                seed_pvc(r, &dc);
                match case {
                    "relabel" => seed_node(r, "b"),
                    "lost" => {
                        let mut lost = b.clone();
                        "Lost".clone_into(&mut lost.status.phase);
                        lost.metadata.resource_version = next_rv();
                        seed_pvc(r, &lost);
                    }
                    _ => {}
                }
            })
            .await;
            match case {
                "control" => assert_eq!(res, Ok(()), "{case}"),
                "relabel" => {
                    let err = res.unwrap_err();
                    assert!(err.contains("node affinity"), "{case}: {err}");
                }
                _ => {
                    let err = res.unwrap_err();
                    assert!(err.contains("is Lost"), "{case}: {err}");
                }
            }
        }
    }

    /// R2 P1-6: Reserve records the pod's already-`Bound` claims (with the
    /// claim / PV UIDs) in the plan next to its dynamic provisioning.
    #[test]
    fn reserve_records_already_bound_claims_in_the_plan() {
        let mut c = vcore();
        zoned(&mut c);
        add_class(&mut c, class("fast", "WaitForFirstConsumer", DRIVER));
        let mut v = pv("pv-b", "1Gi", "wffc", "b");
        let b = bound(pvc("b", "1Gi", "wffc"), &mut v);
        add_pv(&mut c, v);
        add_pvc(&mut c, b);
        add_pvc(&mut c, pvc("d", "1Gi", "fast"));
        add_pod(
            &mut c,
            with_claims(pod("ns", "p", "100m", "64Mi"), &["b", "d"]),
        );
        let req = expect_bind(&mut c);
        assert_eq!(req.node, "b1");
        let plan = req.volumes.expect("plan");
        assert_eq!(plan.provisions.len(), 1);
        assert_eq!(
            plan.bound_claims,
            vec![BoundClaim {
                namespace: "ns".to_owned(),
                name: "b".to_owned(),
                pvc_uid: "uid-pvc-b".to_owned(),
                pv_name: "pv-b".to_owned(),
                pv_uid: "uid-pv-pv-b".to_owned(),
            }]
        );
    }

    /// R2 P1-6: a provisioned claim's PV `(name, uid)` is latched on first
    /// sight; a PV recreated under the same name (another UID) before the
    /// next poll fails the PreBind even though it now looks complete.
    #[tokio::test(start_paused = true)]
    async fn prebind_rejects_a_recreated_provisioned_volume() {
        for (case, second_uid) in [("same", "uid-A"), ("recreated", "uid-B")] {
            let d = provisioning_claim();
            let plan = BindPlan {
                node: "n1".to_owned(),
                owner: AssumeOwner::new("uid-p", 1),
                static_bindings: Vec::new(),
                provisions: vec![PlannedProvision {
                    pvc: d.clone(),
                    owned: false,
                }],
                bound_claims: Vec::new(),
            };
            let router = Router::default();
            seed_node(&router, "a");
            // Poll 1: the claim names `pv-d` (UID A) but is not Bound yet.
            let (mut pending, v1) = provisioned(&d, "uid-A");
            "Pending".clone_into(&mut pending.status.phase);
            pending.metadata.annotations = Some(smap(&[(ANN_SELECTED_NODE, "n1")]));
            seed_pv(&router, &v1);
            seed_pvc(&router, &pending);
            let res = prebind_across_polls(plan, router, |r| {
                let (dc, dv) = provisioned(&d, second_uid);
                seed_pv(r, &dv);
                seed_pvc(r, &dc);
            })
            .await;
            if case == "same" {
                assert_eq!(res, Ok(()), "{case}");
            } else {
                let err = res.unwrap_err();
                assert!(err.contains("changed"), "{case}: {err}");
                assert!(err.contains("uid-A") && err.contains("uid-B"), "{err}");
            }
        }
    }

    /// R2 P1-8: a bind task whose ticket is already retired issues NO PV /
    /// PVC write, no completion read and no `pods/binding` -- however the
    /// task is first polled (repeated: an unbiased select would let the
    /// work branch win about half the time).
    #[tokio::test(start_paused = true)]
    async fn retired_ticket_never_issues_prebind_writes_or_binding() {
        for attempt in 0..20u64 {
            let router = Router::default();
            let (plan, v, claim) = prebind_plan(true);
            seed_storage(&router, &v, &claim);
            seed_node(&router, "a");
            let (retire, retired) = tokio::sync::watch::channel(());
            let req = BindRequest {
                key: Arc::from("ns/p"),
                uid: Arc::from("uid-p"),
                attempt,
                pod: Arc::new(PodObject(with_claims(
                    pod("ns", "p", "100m", "64Mi"),
                    &["c"],
                ))),
                node: "n1".to_owned(),
                score: 0,
                evaluated_nodes: 1,
                feasible_nodes: 1,
                volumes: Some(Arc::new(plan)),
                dra: None,
                retired: Some(retired),
            };
            drop(retire);
            let r = router.clone();
            // Spawned like the real bind task: first polled only after the
            // ticket already retired.
            let res = tokio::spawn(async move {
                let ctx = RequestContext::new(Identity::anonymous());
                Box::pin(prebind_and_bind(&r, &ctx, &req, Some(prebind_opts()))).await
            })
            .await
            .unwrap();
            assert_eq!(res.err().as_deref(), Some(PREBIND_CANCELLED), "#{attempt}");
            for (what, mock) in [
                ("pv/pvc", &router.rest),
                ("pods/binding", &router.pods),
                ("nodes", &router.nodes),
            ] {
                assert!(
                    mock.recorded_calls().is_empty(),
                    "#{attempt}: {what} calls {:?}",
                    mock.recorded_calls()
                );
            }
        }
    }

    fn one_slot(c: &mut Core, node_name: &str) {
        c.on_volume_event(&VolumeEvent::CsiNode(added(CsiNodeObject(CSINode {
            metadata: rk_api_meta::ObjectMeta {
                name: node_name.to_owned(),
                resource_version: next_rv(),
                ..rk_api_meta::ObjectMeta::default()
            },
            spec: CSINodeSpec {
                drivers: Some(vec![CSINodeDriver {
                    name: DRIVER.to_owned(),
                    node_id: node_name.to_owned(),
                    allocatable: Some(Box::new(VolumeNodeResources { count: Some(1) })),
                    ..CSINodeDriver::default()
                }]),
            },
            ..CSINode::default()
        }))));
    }

    /// R2 P1-10: an attachment is always charged to its `spec.attacher`;
    /// its PV's handle only dedups it when the attachment name hashes to
    /// it. A PV recreated with another driver (case A) or another handle on
    /// the same driver (case B) never frees -- or collapses -- the old
    /// attachment's slot: driver A stays FULL (1/1) on the node.
    #[test]
    fn recreated_pv_never_frees_its_old_attachments_csi_slot() {
        for case in ["other-driver", "other-handle"] {
            let mut c = vcore();
            zoned(&mut c);
            one_slot(&mut c, "b1");
            let mut old = pv("old", "1Gi", "wffc", "b");
            let va_name = match case {
                "other-driver" => {
                    // Same handle, recreated under driver B.
                    let csi = old
                        .spec
                        .persistent_volume_source
                        .csi
                        .as_deref_mut()
                        .unwrap();
                    "other.example.com".clone_into(&mut csi.driver);
                    volume_attachment_name("h-old", DRIVER, "b1")
                }
                // Same driver, the attachment belongs to the original handle.
                _ => volume_attachment_name("h-original", DRIVER, "b1"),
            };
            c.on_volume_event(&VolumeEvent::Attachment(added(VolumeAttachmentObject(
                attachment(&va_name, "old", "b1"),
            ))));
            // The new pod's claim: a fresh driver-A volume (case A) or the
            // recreated PV itself (case B, whose handle must not dedup).
            let claim = if case == "other-driver" {
                add_pv(&mut c, old);
                let mut fresh = pv("fresh", "1Gi", "wffc", "b");
                let cl = bound(pvc("c1", "1Gi", "wffc"), &mut fresh);
                add_pv(&mut c, fresh);
                cl
            } else {
                let cl = bound(pvc("c1", "1Gi", "wffc"), &mut old);
                add_pv(&mut c, old);
                cl
            };
            add_pvc(&mut c, claim);
            add_pod(&mut c, with_claims(pod("ns", "p", "100m", "64Mi"), &["c1"]));
            let msg = unschedulable_message(&mut c);
            assert!(
                msg.contains("node(s) exceed max volume count"),
                "{case}: {msg}"
            );
        }
    }

    /// R3 P1-6 / P1-7: a pod whose ONLY claim is already `Bound` (nothing
    /// to bind or provision) still gets a Reserve plan carrying the bound
    /// claim, so PreBind always re-verifies it before `pods/binding`: the
    /// node relabeled out of the PV's zone, or the claim gone `Lost`,
    /// between Reserve and Bind fails the PreBind and `pods/binding` is
    /// NEVER issued; when everything stays valid the pod binds.
    #[tokio::test(start_paused = true)]
    async fn all_bound_pod_is_reverified_in_prebind_before_binding() {
        for case in ["control", "relabel", "lost"] {
            let mut c = vcore();
            add_node(&mut c, label_node(node("n1", "4", "8Gi"), ZONE, "a"));
            add_class(
                &mut c,
                class(
                    "wffc",
                    "WaitForFirstConsumer",
                    "kubernetes.io/no-provisioner",
                ),
            );
            let mut v = pv("pv-a", "1Gi", "wffc", "a");
            let claim = bound(pvc("c", "1Gi", "wffc"), &mut v);
            add_pv(&mut c, v.clone());
            add_pvc(&mut c, claim.clone());
            add_pod(&mut c, with_claims(pod("ns", "p", "100m", "64Mi"), &["c"]));
            let req = expect_bind(&mut c);
            assert_eq!(req.node, "n1", "{case}");
            let plan = req
                .volumes
                .clone()
                .unwrap_or_else(|| panic!("{case}: an all-bound pod must still get a plan"));
            assert!(plan.static_bindings.is_empty() && plan.provisions.is_empty());
            assert_eq!(
                plan.bound_claims,
                vec![BoundClaim {
                    namespace: "ns".to_owned(),
                    name: "c".to_owned(),
                    pvc_uid: "uid-pvc-c".to_owned(),
                    pv_name: "pv-a".to_owned(),
                    pv_uid: "uid-pv-pv-a".to_owned(),
                }],
                "{case}"
            );
            // Between Reserve and PreBind the live state changes.
            let router = Router::default();
            seed_pv(&router, &v);
            match case {
                "relabel" => {
                    seed_pvc(&router, &claim);
                    seed_node(&router, "b");
                }
                "lost" => {
                    let mut lost = claim.clone();
                    "Lost".clone_into(&mut lost.status.phase);
                    lost.metadata.resource_version = next_rv();
                    seed_pvc(&router, &lost);
                    seed_node(&router, "a");
                }
                _ => {
                    seed_pvc(&router, &claim);
                    seed_node(&router, "a");
                }
            }
            let ctx = RequestContext::new(Identity::anonymous());
            let res = Box::pin(prebind_and_bind(&router, &ctx, &req, Some(prebind_opts()))).await;
            let binds = router.pods.recorded_calls();
            match case {
                "control" => {
                    assert!(res.is_ok(), "{case}: {res:?}");
                    assert!(!binds.is_empty(), "{case}: pods/binding issued");
                }
                "relabel" => {
                    let err = res.unwrap_err();
                    assert!(err.contains("node affinity"), "{case}: {err}");
                    assert!(binds.is_empty(), "{case}: no pods/binding {binds:?}");
                }
                _ => {
                    let err = res.unwrap_err();
                    assert!(err.contains("is Lost"), "{case}: {err}");
                    assert!(binds.is_empty(), "{case}: no pods/binding {binds:?}");
                }
            }
        }
    }

    /// R3 P1-10: an attachment whose volume cannot be resolved (its PV is
    /// gone) keeps its own `UnresolvedAttachment` slot key, which never
    /// collides with a REAL CSI volume whose opaque handle is literally
    /// `"va:<attachment name>"`: with a driver limit of 1, the unresolved
    /// attachment (1) plus that volume (1) is 2 > 1, so Filter rejects.
    #[test]
    fn unresolved_attachment_never_collides_with_a_literal_handle() {
        let mut c = vcore();
        zoned(&mut c);
        one_slot(&mut c, "b1");
        let n = "csi-unresolved-n";
        c.on_volume_event(&VolumeEvent::Attachment(added(VolumeAttachmentObject(
            attachment(n, "gone", "b1"),
        ))));
        let mut v = pv("literal", "1Gi", "wffc", "b");
        format!("va:{n}").clone_into(
            &mut v
                .spec
                .persistent_volume_source
                .csi
                .as_deref_mut()
                .unwrap()
                .volume_handle,
        );
        let claim = bound(pvc("c1", "1Gi", "wffc"), &mut v);
        add_pv(&mut c, v);
        add_pvc(&mut c, claim);
        add_pod(&mut c, with_claims(pod("ns", "p", "100m", "64Mi"), &["c1"]));
        let msg = unschedulable_message(&mut c);
        assert!(msg.contains("node(s) exceed max volume count"), "{msg}");
    }
}

// ============================================================================
// dogfood-scheduler-on-k3s: secondary profile + read-only shadow mode
// ============================================================================

mod dogfood_shadow {
    use super::*;
    use rk_scheduler::{
        ShadowOptions, ShadowStats, ShadowVerdict, node_admits, pod_requests, tolerates,
    };

    const OWN: &str = "rustkube";

    fn shadow_options(shadow_only: bool) -> SchedulerOptions {
        SchedulerOptions {
            scheduler_name: OWN.to_owned(),
            shadow: Some(ShadowOptions {
                shadow_only,
                ..ShadowOptions::default()
            }),
            ..SchedulerOptions::default()
        }
    }

    fn shadow_core(shadow_only: bool) -> Core {
        SchedulerCore::new(&shadow_options(shadow_only), FakeClock::new())
    }

    fn ours(mut p: Pod) -> Pod {
        p.spec.scheduler_name = OWN.to_owned();
        p
    }

    fn tolerate(mut p: Pod, key: &str, value: &str, effect: &str) -> Pod {
        p.spec.tolerations.push(Toleration {
            key: key.to_owned(),
            operator: if value.is_empty() { "Exists" } else { "Equal" }.to_owned(),
            value: value.to_owned(),
            effect: effect.to_owned(),
            toleration_seconds: None,
        });
        p
    }

    fn select(mut p: Pod, k: &str, v: &str) -> Pod {
        p.spec
            .node_selector
            .get_or_insert_with(BTreeMap::new)
            .insert(k.to_owned(), v.to_owned());
        p
    }

    fn cordon(mut n: Node) -> Node {
        n.spec.unschedulable = true;
        n
    }

    fn taint_kv(mut n: Node, key: &str, value: &str, effect: &str) -> Node {
        n.spec.taints.push(Taint {
            key: key.to_owned(),
            value: value.to_owned(),
            effect: effect.to_owned(),
            time_added: None,
        });
        n
    }

    /// Four nodes, each excluding the others for some pod shape.
    fn fixture(c: &mut Core) {
        add_node(c, label_node(node("plain", "4", "8Gi"), "zone", "a"));
        add_node(
            c,
            label_node(
                taint_kv(node("gpu", "4", "8Gi"), "dedicated", "gpu", "NoSchedule"),
                "zone",
                "c",
            ),
        );
        add_node(
            c,
            cordon(label_node(node("cordoned", "4", "8Gi"), "zone", "b")),
        );
        add_node(c, label_node(node("zone-b", "4", "8Gi"), "zone", "b"));
        add_node(c, label_node(node("big", "256", "8Gi"), "zone", "d"));
    }

    fn decisions(c: &mut Core) -> BTreeMap<String, (Option<String>, ShadowVerdict)> {
        c.take_shadow_decisions()
            .into_iter()
            .map(|d| (d.pod, (d.node, d.verdict)))
            .collect()
    }

    #[test]
    fn oracle_tolerations_match_upstream_semantics() {
        let t = |key: &str, op: &str, value: &str, effect: &str| Toleration {
            key: key.to_owned(),
            operator: op.to_owned(),
            value: value.to_owned(),
            effect: effect.to_owned(),
            toleration_seconds: None,
        };
        let taint = Taint {
            key: "k".to_owned(),
            value: "v".to_owned(),
            effect: "NoSchedule".to_owned(),
            time_added: None,
        };
        assert!(tolerates(&t("k", "Equal", "v", "NoSchedule"), &taint));
        assert!(tolerates(&t("k", "", "v", ""), &taint));
        assert!(tolerates(&t("k", "Exists", "", ""), &taint));
        assert!(tolerates(&t("", "Exists", "", ""), &taint));
        assert!(!tolerates(&t("k", "Equal", "w", "NoSchedule"), &taint));
        assert!(!tolerates(&t("k", "Equal", "v", "NoExecute"), &taint));
        assert!(!tolerates(&t("other", "Exists", "", ""), &taint));
        // An empty key with `Equal` matches nothing.
        assert!(!tolerates(&t("", "Equal", "v", ""), &taint));
    }

    #[test]
    fn oracle_rejects_every_node_local_filter_reason() {
        let p = pod("ns", "p", "500m", "256Mi");
        let n = node("n", "1", "1Gi");
        assert_eq!(node_admits(&p, &n, &[]), Ok(()));
        // NodeUnschedulable (+ its toleration).
        let err = node_admits(&p, &cordon(n.clone()), &[]).unwrap_err();
        assert!(err.starts_with("NodeUnschedulable"), "{err}");
        let tol = tolerate(
            p.clone(),
            "node.kubernetes.io/unschedulable",
            "",
            "NoSchedule",
        );
        assert_eq!(node_admits(&tol, &cordon(n.clone()), &[]), Ok(()));
        // TaintToleration: NoSchedule and NoExecute filter, PreferNoSchedule
        // does not.
        for effect in ["NoSchedule", "NoExecute"] {
            let tainted = taint_kv(n.clone(), "k", "v", effect);
            let err = node_admits(&p, &tainted, &[]).unwrap_err();
            assert!(err.starts_with("TaintToleration"), "{err}");
            assert_eq!(
                node_admits(&tolerate(p.clone(), "k", "v", effect), &tainted, &[]),
                Ok(())
            );
        }
        let soft = taint_kv(n.clone(), "k", "v", "PreferNoSchedule");
        assert_eq!(node_admits(&p, &soft, &[]), Ok(()));
        // NodeAffinity: nodeSelector, required terms (In / NotIn / Gt / Lt /
        // DoesNotExist / matchFields metadata.name).
        let zoned = label_node(label_node(n.clone(), "zone", "a"), "gen", "7");
        assert_eq!(
            node_admits(&select(p.clone(), "zone", "a"), &zoned, &[]),
            Ok(())
        );
        let err = node_admits(&select(p.clone(), "zone", "b"), &zoned, &[]).unwrap_err();
        assert!(err.starts_with("NodeAffinity"), "{err}");
        for (op, values, ok) in [
            ("In", &["a", "b"][..], true),
            ("NotIn", &["a"][..], false),
            ("Exists", &[][..], true),
            ("DoesNotExist", &[][..], false),
        ] {
            let q = required_node_expr(p.clone(), "zone", op, values);
            assert_eq!(node_admits(&q, &zoned, &[]).is_ok(), ok, "{op}");
        }
        for (op, bound, ok) in [("Gt", "6", true), ("Gt", "7", false), ("Lt", "8", true)] {
            let q = required_node_expr(p.clone(), "gen", op, &[bound]);
            assert_eq!(node_admits(&q, &zoned, &[]).is_ok(), ok, "{op} {bound}");
        }
        let mut by_name = required_node_expr(p.clone(), "zone", "Exists", &[]);
        if let Some(terms) = by_name
            .spec
            .affinity
            .as_deref_mut()
            .and_then(|a| a.node_affinity.as_deref_mut())
            .and_then(|na| {
                na.required_during_scheduling_ignored_during_execution
                    .as_deref_mut()
            })
            .and_then(|ns| ns.node_selector_terms.as_mut())
        {
            terms[0].match_fields.push(NodeSelectorRequirement {
                key: "metadata.name".to_owned(),
                operator: "In".to_owned(),
                values: vec!["other".to_owned()],
            });
        }
        assert!(node_admits(&by_name, &zoned, &[]).is_err());
        // NodeResourcesFit: CPU, memory, pod count.
        let used = on_node(pod("ns", "u", "600m", "64Mi"), "n");
        let err = node_admits(&p, &n, &[&used]).unwrap_err();
        assert!(err.contains("Insufficient cpu"), "{err}");
        let fat = pod("ns", "fat", "100m", "2Gi");
        let err = node_admits(&fat, &n, &[]).unwrap_err();
        assert!(err.contains("Insufficient memory"), "{err}");
        let mut one_slot = n.clone();
        one_slot
            .status
            .allocatable
            .as_mut()
            .unwrap()
            .insert("pods".to_owned(), q("1"));
        let tiny = pod("ns", "t", "1m", "1Mi");
        let err = node_admits(&p, &one_slot, &[&tiny]).unwrap_err();
        assert!(err.contains("Too many pods"), "{err}");
        // Extended resources missing from allocatable filter the node.
        let mut gpu = p.clone();
        gpu.spec.containers.as_mut().unwrap()[0]
            .resources
            .requests
            .as_mut()
            .unwrap()
            .insert("example.com/gpu".to_owned(), q("1"));
        let err = node_admits(&gpu, &n, &[]).unwrap_err();
        assert!(err.contains("example.com/gpu"), "{err}");
        // NodePorts.
        let a = with_host_port(pod("ns", "a", "1m", "1Mi"), 8080);
        let b = on_node(with_host_port(pod("ns", "b", "1m", "1Mi"), 8080), "n");
        let err = node_admits(&a, &n, &[&b]).unwrap_err();
        assert!(err.starts_with("NodePorts"), "{err}");
    }

    #[test]
    fn oracle_pod_requests_count_sidecars_init_and_overhead() {
        let mut p = pod("ns", "p", "500m", "100Mi");
        let mut init = container("init", "2", "10Mi");
        init.restart_policy = None;
        let mut sidecar = container("side", "100m", "50Mi");
        sidecar.restart_policy = Some("Always".to_owned());
        p.spec.init_containers = vec![sidecar, init];
        p.spec.overhead = Some(qmap(&[("cpu", "10m")]));
        let r = pod_requests(&p);
        // cpu: max(500m + 100m, 100m + 2) + 10m overhead; memory: max(150Mi, 60Mi).
        assert_eq!(r.get("cpu"), Some(&2_110));
        assert_eq!(r.get("memory"), Some(&(150 * 1024 * 1024 * 1000)));
    }

    /// Astra R1: upstream `NodePorts` (`GetHostPorts`) counts containers and
    /// RESTARTABLE init containers only — a resident pod's regular init
    /// container has exited and holds no host port.
    #[test]
    fn oracle_ignores_host_ports_of_regular_init_containers() {
        let n = node("n", "4", "8Gi");
        let mut init = container("init", "1m", "1Mi");
        init.ports.push(ContainerPort {
            container_port: 8080,
            host_port: 8080,
            protocol: "TCP".to_owned(),
            ..ContainerPort::default()
        });
        let mut resident = on_node(pod("ns", "resident", "1m", "1Mi"), "n");
        resident.spec.init_containers = vec![init.clone()];
        let want = with_host_port(pod("ns", "new", "1m", "1Mi"), 8080);
        assert!(rk_scheduler::host_ports(&resident).is_empty());
        assert_eq!(node_admits(&want, &n, &[&resident]), Ok(()));
        // A sidecar (`restartPolicy: Always`) keeps running: it conflicts.
        init.restart_policy = Some("Always".to_owned());
        resident.spec.init_containers = vec![init];
        assert_eq!(rk_scheduler::host_ports(&resident).len(), 1);
        let err = node_admits(&want, &n, &[&resident]).unwrap_err();
        assert!(err.starts_with("NodePorts"), "{err}");
    }

    /// Every pick carries the picked node's decision-time state (the
    /// occupancy the oracle evaluated), so the gate never re-checks it
    /// against a later snapshot.
    #[test]
    fn shadow_pick_carries_decision_time_node_state() {
        let mut c = shadow_core(true);
        add_node(&mut c, label_node(node("only", "4", "8Gi"), "zone", "a"));
        add_pod(
            &mut c,
            on_node(
                with_host_port(pod("ns", "resident", "1500m", "64Mi"), 9090),
                "only",
            ),
        );
        add_pod(&mut c, pod("ns", "d", "100m", "64Mi"));
        let d = c.take_shadow_decisions();
        assert_eq!(d.len(), 1, "{d:?}");
        assert_eq!(d[0].verdict, ShadowVerdict::Feasible);
        let st = d[0].node_state.as_deref().expect("node state on a pick");
        assert_eq!(st.pods, 1);
        assert_eq!(st.requested.get("cpu"), Some(&1_500));
        assert_eq!(st.allocatable.get("cpu"), Some(&4_000));
        assert_eq!(st.allocatable.get("pods"), Some(&110_000));
        assert_eq!(
            st.host_ports,
            [("TCP".to_owned(), "0.0.0.0".to_owned(), 9090)]
        );
        assert_eq!(st.labels.get("zone").map(String::as_str), Some("a"));
        assert!(!st.unschedulable && st.taints.is_empty());
        // No pick, no state.
        add_pod(&mut c, select(pod("ns", "none", "1m", "1Mi"), "zone", "z"));
        let d = c.take_shadow_decisions();
        assert!(d[0].node_state.is_none(), "{d:?}");
    }

    #[test]
    fn validate_rejects_shadowing_the_own_profile() {
        let mut o = shadow_options(false);
        assert!(o.validate().is_ok());
        o.shadow.as_mut().unwrap().scheduler_names = vec![OWN.to_owned()];
        assert_eq!(o.validate().unwrap_err().field, "shadow.scheduler_names");
        o.shadow.as_mut().unwrap().shadow_only = true;
        assert!(o.validate().is_ok(), "shadow-only may watch any profile");
        o.shadow.as_mut().unwrap().scheduler_names.clear();
        assert!(o.validate().is_err());
    }

    /// `schedulerName` filtering: only `rustkube` pods enter the queue and
    /// bind; `default-scheduler` pods (explicit or empty) are shadow-only.
    #[test]
    fn core_schedules_own_profile_and_shadows_default_pods_read_only() {
        let mut c = shadow_core(false);
        fixture(&mut c);
        let mut explicit = pod("ns", "d-explicit", "100m", "64Mi");
        explicit.spec.scheduler_name = "default-scheduler".to_owned();
        add_pod(&mut c, explicit);
        add_pod(
            &mut c,
            select(pod("ns", "d-zone-b", "100m", "64Mi"), "zone", "b"),
        );
        add_pod(
            &mut c,
            required_node_expr(
                tolerate(
                    pod("ns", "d-gpu", "100m", "64Mi"),
                    "dedicated",
                    "gpu",
                    "NoSchedule",
                ),
                "zone",
                "In",
                &["c"],
            ),
        );
        add_pod(&mut c, pod("ns", "d-big", "200", "64Mi"));
        add_pod(
            &mut c,
            select(pod("ns", "d-nowhere", "1m", "1Mi"), "zone", "z"),
        );
        let mut other = pod("ns", "other-profile", "1m", "1Mi");
        other.spec.scheduler_name = "someone-else".to_owned();
        add_pod(&mut c, other);
        // No shadowed (or foreign) pod is ever queued.
        assert_eq!(c.pending_len(), 0);
        assert!(c.schedule_one().is_none());
        let d = decisions(&mut c);
        assert_eq!(d.len(), 5, "{d:?}");
        assert!(!d.contains_key("ns/other-profile"));
        assert_eq!(
            d["ns/d-zone-b"],
            (Some("zone-b".into()), ShadowVerdict::Feasible)
        );
        assert_eq!(d["ns/d-gpu"], (Some("gpu".into()), ShadowVerdict::Feasible));
        assert_eq!(d["ns/d-big"], (Some("big".into()), ShadowVerdict::Feasible));
        let (node, v) = &d["ns/d-explicit"];
        assert_eq!(v, &ShadowVerdict::Feasible);
        assert!(
            matches!(node.as_deref(), Some("plain" | "zone-b" | "big")),
            "{node:?}"
        );
        assert!(
            matches!(&d["ns/d-nowhere"], (None, ShadowVerdict::Unschedulable(m)) if m.starts_with("0/5 nodes are available"))
        );
        // Our own pod is scheduled normally.
        add_pod(
            &mut c,
            ours(select(pod("ns", "r1", "100m", "64Mi"), "zone", "b")),
        );
        assert_eq!(c.pending_len(), 1);
        assert_eq!(cycle(&mut c).as_deref(), Some("zone-b"));
        assert!(
            c.take_shadow_decisions().is_empty(),
            "own pods are never shadowed"
        );
        let s = c.shadow_stats();
        assert_eq!(
            s,
            ShadowStats {
                evaluated: 5,
                feasible: 4,
                unschedulable: 1,
                ..ShadowStats::default()
            }
        );
        assert_eq!(s.feasible_ppm(), 1_000_000);
        assert!(s.all_feasible());
    }

    /// Each incarnation is evaluated once; the shadowed scheduler's binding
    /// is compared with the shadow pick, and bound pods are then accounted
    /// by the oracle on their node.
    #[test]
    fn core_compares_shadow_pick_with_actual_binding_and_accounts_it() {
        let mut c = shadow_core(false);
        add_node(&mut c, node("only", "1", "1Gi"));
        let p = pod("ns", "d", "600m", "64Mi");
        add_pod(&mut c, p.clone());
        // A status-only update of the same incarnation is not re-evaluated.
        add_pod(&mut c, bump(p.clone()));
        assert_eq!(c.take_shadow_decisions().len(), 1);
        add_pod(&mut c, on_node(p, "only"));
        let cmp = c.take_shadow_comparisons();
        assert_eq!(cmp.len(), 1);
        assert_eq!(cmp[0].shadow_node.as_deref(), Some("only"));
        assert_eq!(cmp[0].actual_node, "only");
        // The node is now full for a second 600m pod: kernel and oracle agree.
        add_pod(&mut c, pod("ns", "d2", "600m", "64Mi"));
        let d = decisions(&mut c);
        assert!(
            matches!(&d["ns/d2"], (None, ShadowVerdict::Unschedulable(m)) if m.contains("Insufficient cpu")),
            "{d:?}"
        );
        // Recreated with a new UID: evaluated again.
        let mut again = pod("ns", "d2", "100m", "64Mi");
        again.metadata.uid = "uid-ns-d2-v2".to_owned();
        add_pod(&mut c, again);
        let d = decisions(&mut c);
        assert_eq!(d["ns/d2"], (Some("only".into()), ShadowVerdict::Feasible));
        let s = c.shadow_stats();
        assert_eq!((s.evaluated, s.agreed, s.disagreed, s.missed), (3, 1, 0, 0));
    }

    #[test]
    fn shadow_only_never_schedules_any_profile() {
        let mut c = shadow_core(true);
        add_node(&mut c, node("n", "4", "8Gi"));
        add_pod(&mut c, ours(pod("ns", "r", "100m", "64Mi")));
        add_pod(&mut c, pod("ns", "d", "100m", "64Mi"));
        assert_eq!(c.pending_len(), 0);
        assert!(c.schedule_one().is_none());
        let d = decisions(&mut c);
        assert_eq!(d.keys().collect::<Vec<_>>(), ["ns/d"]);
    }

    /// Calls that write (anything but get / list / watch).
    fn writes(cluster: &Cluster) -> Vec<(MockVerb, String)> {
        let r = &cluster.router;
        let mut all = r.informer_mocks().to_vec();
        all.push(&r.rest);
        all.iter()
            .flat_map(|m| m.recorded_calls())
            .filter(|c| {
                !matches!(
                    c.verb,
                    MockVerb::Get | MockVerb::List | MockVerb::Watch | MockVerb::GetSubresource
                )
            })
            .map(|c| (c.verb, c.path))
            .collect()
    }

    /// End to end over the async run loop: the `rustkube` pod is bound and
    /// gets its `Scheduled` Event; every default-scheduler pod (feasible,
    /// tainted-only, affinity-filtered, unschedulable) is shadow-evaluated
    /// with ZERO writes; wakeups and live stats are published.
    #[tokio::test(start_paused = true)]
    async fn e2e_secondary_binds_own_pods_and_never_writes_for_shadowed_pods() {
        let nodes = [
            label_node(node("plain", "4", "8Gi"), "zone", "a"),
            label_node(
                taint_kv(node("gpu", "4", "8Gi"), "dedicated", "gpu", "NoSchedule"),
                "zone",
                "c",
            ),
            cordon(label_node(node("cordoned", "4", "8Gi"), "zone", "b")),
        ];
        let pods = [
            ours(pod("default", "mine", "100m", "64Mi")),
            pod("default", "d-any", "100m", "64Mi"),
            required_node_expr(
                tolerate(
                    pod("default", "d-gpu", "100m", "64Mi"),
                    "dedicated",
                    "gpu",
                    "",
                ),
                "zone",
                "In",
                &["c"],
            ),
            select(pod("default", "d-cordoned-only", "1m", "1Mi"), "zone", "b"),
        ];
        let cluster = Cluster::new(&nodes, &pods);
        let (tx, mut rx) = mpsc::channel(64);
        let (live_tx, mut live_rx) = tokio::sync::watch::channel(RunStats::default());
        let ctl = ShutdownController::new();
        let sched = Scheduler::new(cluster.router.clone(), shadow_options(false))
            .unwrap()
            .with_observer(tx)
            .with_live_stats(live_tx);
        let signal = ctl.signal();
        let jh = tokio::spawn(async move { sched.run(signal).await.unwrap() });
        let mut shadow = BTreeMap::new();
        let mut bound = Vec::new();
        while shadow.len() < 3 || bound.is_empty() {
            match next(&mut rx).await {
                SchedulerEvent::ShadowEvaluated(d) => {
                    shadow.insert(d.pod.clone(), d);
                }
                SchedulerEvent::Bound { pod, node } => bound.push((pod, node)),
                other => panic!("unexpected {other:?}"),
            }
        }
        settle().await;
        assert_eq!(bound, [("default/mine".to_owned(), "plain".to_owned())]);
        assert_eq!(shadow["default/d-any"].node.as_deref(), Some("plain"));
        assert_eq!(shadow["default/d-gpu"].node.as_deref(), Some("gpu"));
        assert_eq!(shadow["default/d-gpu"].verdict, ShadowVerdict::Feasible);
        assert_eq!(shadow["default/d-cordoned-only"].node, None);
        assert_eq!(
            shadow["default/d-cordoned-only"].verdict.label(),
            "unschedulable"
        );
        // Writes: exactly the own pod's binding and its Scheduled Event.
        let w = writes(&cluster);
        assert_eq!(
            w,
            [
                (
                    MockVerb::CreateSubresource,
                    "/api/v1/namespaces/default/pods/mine/binding".to_owned()
                ),
                (
                    MockVerb::Create,
                    "/api/v1/namespaces/default/events".to_owned()
                ),
            ],
            "{w:?}"
        );
        assert!(w.iter().all(|(_, p)| !p.contains("/d-")));
        let events = cluster.events().await;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].2, "Successfully assigned default/mine to plain");
        assert!(live_rx.has_changed().unwrap());
        let live = *live_rx.borrow_and_update();
        assert_eq!(live.shadow.evaluated, 3);
        let stats = stop(jh, &ctl).await;
        assert_eq!(stats.bound, 1);
        assert_eq!(
            (
                stats.shadow.evaluated,
                stats.shadow.feasible,
                stats.shadow.infeasible
            ),
            (3, 2, 0)
        );
        assert_eq!(stats.shadow.unschedulable, 1);
        assert!(stats.wakeups > stats.cycles, "{stats:?}");
        assert!(stats.wakeups >= live.wakeups);
    }

    /// `shadow_only`: strictly read-only — not a single write, even for a
    /// `rustkube` pod and an unschedulable default pod.
    #[tokio::test(start_paused = true)]
    async fn e2e_shadow_only_issues_zero_writes() {
        let cluster = Cluster::new(
            &[node("n1", "1", "1Gi")],
            &[
                ours(pod("default", "mine", "100m", "64Mi")),
                pod("default", "d-fits", "100m", "64Mi"),
                pod("default", "d-huge", "64", "64Mi"),
            ],
        );
        let (jh, ctl, mut rx) = cluster.start_with(shadow_options(true), None);
        let mut seen = BTreeMap::new();
        while seen.len() < 2 {
            match next(&mut rx).await {
                SchedulerEvent::ShadowEvaluated(d) => {
                    seen.insert(d.pod.clone(), d.verdict);
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        // Let the loop idle: nothing else may happen.
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert_eq!(seen["default/d-fits"], ShadowVerdict::Feasible);
        assert_eq!(seen["default/d-huge"].label(), "unschedulable");
        assert!(writes(&cluster).is_empty(), "{:?}", writes(&cluster));
        assert!(rx.try_recv().is_err(), "no further events");
        let stats = stop(jh, &ctl).await;
        assert_eq!(
            (stats.cycles, stats.bound, stats.backoff_timer_fires),
            (0, 0, 0)
        );
        assert_eq!(stats.shadow.evaluated, 2);
    }

    /// A newly added default pod is evaluated live, and the comparison with
    /// the (simulated) default scheduler's binding is published.
    #[tokio::test(start_paused = true)]
    async fn e2e_live_shadow_comparison_with_default_binding() {
        let cluster = Cluster::new(&[node("n1", "2", "2Gi")], &[]);
        let (jh, ctl, mut rx) = cluster.start_with(shadow_options(true), None);
        settle().await;
        let p = pod("default", "web", "100m", "64Mi");
        assert!(
            cluster
                .pod_watch
                .push_event(ClientWatchEvent::Added(raw(&PodObject(p.clone()))))
        );
        match next(&mut rx).await {
            SchedulerEvent::ShadowEvaluated(d) => {
                assert_eq!(
                    (d.pod.as_str(), d.node.as_deref()),
                    ("default/web", Some("n1"))
                );
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(
            cluster
                .pod_watch
                .push_event(ClientWatchEvent::Modified(raw(&PodObject(on_node(
                    p, "n1"
                )))))
        );
        match next(&mut rx).await {
            SchedulerEvent::ShadowCompared(c) => {
                assert_eq!(c.shadow_node.as_deref(), Some("n1"));
                assert_eq!(c.actual_node, "n1");
            }
            other => panic!("unexpected {other:?}"),
        }
        let stats = stop(jh, &ctl).await;
        assert_eq!((stats.shadow.agreed, stats.shadow.disagreed), (1, 0));
        assert!(writes(&cluster).is_empty());
    }
}

// ============================================================================
// PDB-Aware DefaultPreemption & DRA Structured Parameters integration tests
// ============================================================================

mod preemption_dra_integration {
    use super::*;
    use rk_api_core::core_v1::{PodResourceClaim, PodResourceClaimStatus};
    use rk_api_meta::ObjectMeta;
    use rk_api_policy::{PodDisruptionBudget, PodDisruptionBudgetSpec, PodDisruptionBudgetStatus};
    use rk_api_resource::{
        AllocationResult, CELDeviceSelector, Device, DeviceAllocationResult, DeviceAttribute,
        DeviceCapacity, DeviceClaim, DeviceClass, DeviceClassSpec, DeviceRequest,
        DeviceRequestAllocationResult, DeviceSelector, DeviceTaint, DeviceTaintRule,
        DeviceTaintRuleSpec, DeviceTaintSelector, DeviceToleration, ExactDeviceRequest,
        ResourceClaim, ResourceClaimConsumerReference, ResourceClaimSpec, ResourceClaimStatus,
        ResourcePool, ResourceSlice, ResourceSliceSpec,
    };
    use rk_api_scheduling::PriorityClass;
    use rk_scheduler::{
        DeviceClassObject, DeviceTaintRuleObject, DraEvent, DraOptions, PdbObject,
        PreemptionOptions, PriorityClassObject, REASON_PREEMPTED, ResourceClaimObject,
        ResourceSliceObject, bind_pod_dra, prebind_and_bind_with_dra, rollback_dra_claims,
    };

    fn added<T>(o: T) -> InformerEvent<T> {
        InformerEvent::Added(Arc::new(o))
    }

    fn mk_pdb(ns: &str, name: &str, labels: &[(&str, &str)], allowed: i32) -> PodDisruptionBudget {
        PodDisruptionBudget {
            metadata: ObjectMeta {
                namespace: ns.to_owned(),
                name: name.to_owned(),
                uid: format!("uid-pdb-{ns}-{name}"),
                resource_version: next_rv(),
                ..ObjectMeta::default()
            },
            spec: PodDisruptionBudgetSpec {
                selector: Some(Box::new(LabelSelector {
                    match_labels: Some(smap(labels)),
                    ..LabelSelector::default()
                })),
                ..PodDisruptionBudgetSpec::default()
            },
            status: PodDisruptionBudgetStatus {
                disruptions_allowed: allowed,
                ..PodDisruptionBudgetStatus::default()
            },
            ..PodDisruptionBudget::default()
        }
    }

    fn mk_priority_class(name: &str, value: i32, policy: Option<&str>) -> PriorityClass {
        PriorityClass {
            metadata: ObjectMeta {
                name: name.to_owned(),
                uid: format!("uid-pc-{name}"),
                resource_version: next_rv(),
                ..ObjectMeta::default()
            },
            value,
            preemption_policy: policy.map(str::to_owned),
            ..PriorityClass::default()
        }
    }

    fn mk_device_class(name: &str, cel_exprs: &[&str]) -> DeviceClass {
        DeviceClass {
            metadata: ObjectMeta {
                name: name.to_owned(),
                uid: format!("uid-dc-{name}"),
                resource_version: next_rv(),
                ..ObjectMeta::default()
            },
            spec: DeviceClassSpec {
                selectors: cel_exprs
                    .iter()
                    .map(|e| DeviceSelector {
                        cel: Some(Box::new(CELDeviceSelector {
                            expression: (*e).to_owned(),
                        })),
                    })
                    .collect(),
                ..DeviceClassSpec::default()
            },
            ..DeviceClass::default()
        }
    }

    fn mk_gpu_device(name: &str, model: &str, mem: &str, nvlink: bool) -> Device {
        let mut attrs = BTreeMap::new();
        attrs.insert(
            "model".to_owned(),
            DeviceAttribute {
                string: Some(model.to_owned()),
                ..DeviceAttribute::default()
            },
        );
        attrs.insert(
            "nvlink".to_owned(),
            DeviceAttribute {
                bool: Some(nvlink),
                ..DeviceAttribute::default()
            },
        );
        let mut caps = BTreeMap::new();
        caps.insert(
            "memory".to_owned(),
            DeviceCapacity {
                value: q(mem),
                request_policy: None,
            },
        );
        Device {
            name: name.to_owned(),
            attributes: Some(attrs),
            capacity: Some(caps),
            ..Device::default()
        }
    }

    fn mk_slice(
        name: &str,
        driver: &str,
        pool: &str,
        generation: i64,
        node_name: Option<&str>,
        all_nodes: Option<bool>,
        devices: Vec<Device>,
    ) -> ResourceSlice {
        ResourceSlice {
            metadata: ObjectMeta {
                name: name.to_owned(),
                uid: format!("uid-rs-{name}"),
                resource_version: next_rv(),
                ..ObjectMeta::default()
            },
            spec: ResourceSliceSpec {
                driver: driver.to_owned(),
                pool: ResourcePool {
                    name: pool.to_owned(),
                    generation,
                    resource_slice_count: 1,
                },
                node_name: node_name.map(str::to_owned),
                all_nodes,
                devices,
                ..ResourceSliceSpec::default()
            },
            ..ResourceSlice::default()
        }
    }

    fn mk_claim(
        ns: &str,
        name: &str,
        class: &str,
        cel_exprs: &[&str],
        count: i64,
        mode: &str,
    ) -> ResourceClaim {
        ResourceClaim {
            metadata: ObjectMeta {
                namespace: ns.to_owned(),
                name: name.to_owned(),
                uid: format!("uid-rc-{ns}-{name}"),
                resource_version: next_rv(),
                ..ObjectMeta::default()
            },
            spec: ResourceClaimSpec {
                devices: DeviceClaim {
                    requests: Some(vec![DeviceRequest {
                        name: "gpu".to_owned(),
                        exactly: Some(Box::new(ExactDeviceRequest {
                            device_class_name: class.to_owned(),
                            selectors: cel_exprs
                                .iter()
                                .map(|e| DeviceSelector {
                                    cel: Some(Box::new(CELDeviceSelector {
                                        expression: (*e).to_owned(),
                                    })),
                                })
                                .collect(),
                            allocation_mode: mode.to_owned(),
                            count,
                            ..ExactDeviceRequest::default()
                        })),
                        first_available: Vec::new(),
                    }]),
                    constraints: Vec::new(),
                    config: Vec::new(),
                },
            },
            status: ResourceClaimStatus::default(),
            ..ResourceClaim::default()
        }
    }

    fn with_dra_claim(mut p: Pod, name: &str, claim_name: &str) -> Pod {
        p.spec.resource_claims.push(PodResourceClaim {
            name: name.to_owned(),
            resource_claim_name: Some(claim_name.to_owned()),
            resource_claim_template_name: None,
        });
        p
    }

    fn with_dra_template(mut p: Pod, name: &str, tpl_name: &str, generated_claim: &str) -> Pod {
        p.spec.resource_claims.push(PodResourceClaim {
            name: name.to_owned(),
            resource_claim_name: None,
            resource_claim_template_name: Some(tpl_name.to_owned()),
        });
        p.status
            .resource_claim_statuses
            .push(PodResourceClaimStatus {
                name: name.to_owned(),
                resource_claim_name: Some(generated_claim.to_owned()),
            });
        p
    }

    fn opts_preempt_dra() -> SchedulerOptions {
        SchedulerOptions {
            default_spread: false,
            preemption: Some(PreemptionOptions::default()),
            dra: Some(DraOptions::default()),
            ..SchedulerOptions::default()
        }
    }

    #[test]
    fn preemption_priority_class_and_pdb_and_nomination_protection_in_core() {
        let clock = FakeClock::new();
        let mut core = SchedulerCore::new(&opts_preempt_dra(), Arc::clone(&clock));
        core.on_node_event(&added(NodeObject(node("n1", "2", "4Gi"))));
        core.on_node_event(&added(NodeObject(node("n2", "2", "4Gi"))));
        core.on_priority_class_event(&added(PriorityClassObject(mk_priority_class(
            "high",
            1000,
            Some("PreemptLowerPriority"),
        ))));
        core.on_priority_class_event(&added(PriorityClassObject(mk_priority_class(
            "high-never",
            1000,
            Some("Never"),
        ))));
        core.on_pdb_event(&added(PdbObject(mk_pdb(
            "ns",
            "db-pdb",
            &[("app", "db")],
            0,
        ))));

        let mut p_db = on_node(pod("ns", "db", "1500m", "1Gi"), "n1");
        p_db.metadata.labels = Some(smap(&[("app", "db")]));
        p_db.spec.priority = Some(10);
        core.on_pod_event(&added(PodObject(p_db)));

        let mut p_web = on_node(pod("ns", "web", "1500m", "1Gi"), "n2");
        p_web.spec.priority = Some(50);
        core.on_pod_event(&added(PodObject(p_web)));

        // Pod using PriorityClass `high-never` must NOT preempt.
        let mut never_pod = pod("ns", "never-hi", "1500m", "1Gi");
        never_pod.spec.priority_class_name = "high-never".to_owned();
        never_pod.status.nominated_node_name = "n2".to_owned();
        core.on_pod_event(&added(PodObject(never_pod)));
        let CycleOutcome::Unschedulable(rep) = core.schedule_one().unwrap() else {
            panic!("preemptionPolicy=Never must not preempt");
        };
        assert!(
            rep.clear_nominated_node,
            "stale nominatedNodeName must be cleared"
        );

        // Pod using PriorityClass `high` preempts `web` on n2 (0 PDB violations) instead of `db` on n1.
        let mut hi_pod = pod("ns", "hi", "1500m", "1Gi");
        hi_pod.spec.priority_class_name = "high".to_owned();
        core.on_pod_event(&added(PodObject(hi_pod)));
        let CycleOutcome::Preempt(preempt) = core.schedule_one().unwrap() else {
            panic!("expected preemption");
        };
        assert_eq!(preempt.nominated_node, "n2");
        assert_eq!(preempt.num_pdb_violations, 0);
        assert_eq!(preempt.victims.len(), 1);
        assert_eq!(preempt.victims[0].name, "web");
        // In-memory nomination is recorded immediately so a lower-priority pod
        // cannot steal the remaining 500m CPU on n2!
        assert_eq!(core.snapshot().nominated_node("uid-ns-hi"), Some("n2"));

        let mut thief = pod("ns", "thief", "500m", "512Mi");
        thief.spec.priority = Some(5);
        core.on_pod_event(&added(PodObject(thief)));
        let thief_out = core.schedule_one().unwrap();
        match thief_out {
            // Thief can only land on n1 (which has 500m free and no high-priority nominee),
            // NEVER on n2 (reserved for nominated pod `hi`)!
            CycleOutcome::Bind(b) => assert_eq!(b.node, "n1"),
            other => panic!("expected thief on n1, got {other:?}"),
        }
    }

    /// R5 P0-4 through `SchedulerCore`. Invariant: a nominated pod preempts
    /// again only when its nominated node's Filter status is
    /// `UnschedulableAndUnresolvable`; a feasibility simulation plays no
    /// part.
    ///
    /// `hi` is nominated on `a`, where a higher-priority resident leaves no
    /// room even once the pod terminating by preemption is gone (the request
    /// fits a's allocatable: plain `Unschedulable`). `b` has an evictable
    /// victim. Upstream keeps waiting on `a`; `b`'s pod must not be evicted.
    #[test]
    fn preemption_r5_p0_4_nominated_node_status_class_keeps_the_nomination_in_core() {
        let clock = FakeClock::new();
        let mut core = SchedulerCore::new(&opts_preempt_dra(), Arc::clone(&clock));
        core.on_node_event(&added(NodeObject(node("a", "2", "8Gi"))));
        core.on_node_event(&added(NodeObject(node("b", "4", "8Gi"))));

        let mut resident = on_node(pod("ns", "resident", "1500m", "1Gi"), "a");
        resident.spec.priority = Some(1000);
        core.on_pod_event(&added(PodObject(resident)));
        let mut dying = on_node(pod("ns", "dying", "500m", "1Gi"), "a");
        dying.spec.priority = Some(1);
        dying.metadata.deletion_timestamp = Some(Time::from_unix_seconds(1_700_000_000));
        dying.status.conditions.push(PodCondition {
            type_: "DisruptionTarget".to_owned(),
            status: "True".to_owned(),
            reason: rk_scheduler::REASON_PREEMPTION_BY_SCHEDULER.to_owned(),
            ..PodCondition::default()
        });
        core.on_pod_event(&added(PodObject(dying)));
        let mut victim = on_node(pod("ns", "victim", "4", "1Gi"), "b");
        victim.spec.priority = Some(1);
        core.on_pod_event(&added(PodObject(victim)));

        let mut hi = pod("ns", "hi", "1", "1Gi");
        hi.spec.priority = Some(100);
        hi.status.nominated_node_name = "a".to_owned();
        core.on_pod_event(&added(PodObject(hi.clone())));
        let out = core.schedule_one().unwrap();
        let CycleOutcome::Unschedulable(rep) = out else {
            panic!("the pod must keep waiting on its nominated node: {out:?}");
        };
        assert_eq!(rep.key.as_ref(), "ns/hi");
        assert!(!rep.clear_nominated_node, "the nomination is kept");
        assert!(!core.preemption_running("ns/hi"));
        assert_eq!(core.snapshot().nominated_node("uid-ns-hi"), Some("a"));

        // The nominated node becomes unresolvable for the pod (untolerated
        // taint): eligible again, it preempts on `b`.
        core.on_node_event(&added(NodeObject(taint_node(
            node("a", "2", "8Gi"),
            "dedicated",
            "NoSchedule",
        ))));
        // A scheduling-relevant update of the pod puts it back in the queue.
        core.on_pod_event(&added(PodObject(labeled(bump(hi), "retry", "1"))));
        clock.advance(Duration::from_secs(60));
        let out = core.schedule_one().unwrap();
        let CycleOutcome::Preempt(req) = out else {
            panic!("an unresolvable nominated node makes the pod eligible again: {out:?}");
        };
        assert_eq!(req.nominated_node, "b");
        assert_eq!(req.victims.len(), 1);
        assert_eq!(req.victims[0].name, "victim");
    }

    fn mk_taint_rule(
        name: &str,
        pool: &str,
        device: Option<&str>,
        effect: &str,
    ) -> DeviceTaintRule {
        DeviceTaintRule {
            metadata: ObjectMeta {
                name: name.to_owned(),
                uid: format!("uid-dtr-{name}"),
                resource_version: next_rv(),
                ..ObjectMeta::default()
            },
            spec: DeviceTaintRuleSpec {
                device_selector: Some(Box::new(DeviceTaintSelector {
                    driver: Some("gpu.example.com".to_owned()),
                    pool: Some(pool.to_owned()),
                    device: device.map(str::to_owned),
                })),
                taint: DeviceTaint {
                    key: "example.com/broken".to_owned(),
                    value: "yes".to_owned(),
                    effect: effect.to_owned(),
                    time_added: None,
                },
            },
            ..DeviceTaintRule::default()
        }
    }

    fn tolerate(mut c: ResourceClaim, effect: &str) -> ResourceClaim {
        c.metadata.resource_version = next_rv();
        for r in c.spec.devices.requests.iter_mut().flatten() {
            if let Some(e) = r.exactly.as_deref_mut() {
                e.tolerations.push(DeviceToleration {
                    key: "example.com/broken".to_owned(),
                    operator: "Exists".to_owned(),
                    effect: effect.to_owned(),
                    ..DeviceToleration::default()
                });
            }
        }
        c
    }

    /// KEP-5055 `DeviceTaintRule`s through the scheduler's DRA state (the
    /// upstream ResourceSlice tracker semantics): a rule's taint is applied
    /// to the devices it selects, so an untolerated `NoSchedule` or
    /// `NoExecute` taint keeps the device unallocatable, a matching
    /// toleration allows it, and a rule update (effect `None`) or deletion
    /// re-patches the slices it selected.
    #[test]
    fn dra_device_taint_rules_block_untolerated_and_allow_tolerated_allocation() {
        let clock = FakeClock::new();
        let mut core = SchedulerCore::new(&opts_preempt_dra(), Arc::clone(&clock));
        core.on_node_event(&added(NodeObject(node("n1", "4", "8Gi"))));
        core.on_node_event(&added(NodeObject(node("n2", "4", "8Gi"))));
        core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(
            mk_device_class("gpu", &["device.driver == \"gpu.example.com\""]),
        ))));
        // Rules may arrive before the slices they select.
        let rule_n2 = mk_taint_rule("n2-broken", "n2", Some("gpu-a100"), "NoSchedule");
        core.on_dra_event(&DraEvent::DeviceTaintRule(added(DeviceTaintRuleObject(
            rule_n2.clone(),
        ))));
        // A rule without a selector selects nothing.
        let mut no_selector = mk_taint_rule("no-selector", "n1", None, "NoSchedule");
        no_selector.spec.device_selector = None;
        core.on_dra_event(&DraEvent::DeviceTaintRule(added(DeviceTaintRuleObject(
            no_selector,
        ))));
        core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
            mk_slice(
                "slice-n1",
                "gpu.example.com",
                "n1",
                1,
                Some("n1"),
                None,
                vec![mk_gpu_device("gpu-0", "V100", "8Gi", false)],
            ),
        ))));
        let slice_n2 = mk_slice(
            "slice-n2",
            "gpu.example.com",
            "n2",
            1,
            Some("n2"),
            None,
            vec![
                mk_gpu_device("gpu-a100", "A100", "40Gi", true),
                mk_gpu_device("gpu-other", "H100", "80Gi", true),
            ],
        );
        core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
            slice_n2.clone(),
        ))));

        // The pure patch: only the selected device gains the taint.
        let patched = rk_scheduler::apply_device_taint_rules(&slice_n2, [&rule_n2]);
        assert_eq!(patched.spec.devices[0].taints.len(), 1);
        assert_eq!(patched.spec.devices[0].taints[0].effect, "NoSchedule");
        assert!(patched.spec.devices[1].taints.is_empty());
        assert!(rk_scheduler::device_taint_rule_matches(
            &rule_n2,
            "gpu.example.com",
            "n2",
            "gpu-a100"
        ));
        assert!(!rk_scheduler::device_taint_rule_matches(
            &rule_n2,
            "gpu.example.com",
            "n2",
            "gpu-other"
        ));

        // (1) NoSchedule, untolerated: the only A100 is unallocatable.
        let a100 = mk_claim(
            "ns",
            "c-a100",
            "gpu",
            &["device.attributes[\"gpu.example.com\"].model == \"A100\""],
            1,
            "ExactCount",
        );
        core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
            a100.clone(),
        ))));
        core.on_pod_event(&added(PodObject(with_dra_claim(
            pod("ns", "p-a100", "100m", "64Mi"),
            "gpu",
            "c-a100",
        ))));
        let CycleOutcome::Unschedulable(rep) = core.schedule_one().unwrap() else {
            panic!("an untolerated NoSchedule DeviceTaintRule must block allocation");
        };
        assert!(rep.plugins.contains(Plugin::DynamicResources));

        // (2) The claim tolerates the taint: allocated on n2.
        core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
            tolerate(a100, "NoSchedule"),
        ))));
        clock.advance(Duration::from_secs(60));
        core.queue_mut().flush_backoff_completed();
        let CycleOutcome::Bind(req) = core.schedule_one().unwrap() else {
            panic!("a tolerated DeviceTaintRule taint must not block allocation");
        };
        assert_eq!(req.node, "n2");
        let alloc = req.dra.as_ref().unwrap().updates[0]
            .set_allocation
            .as_ref()
            .unwrap();
        assert_eq!(alloc.results[0].device, "gpu-a100");

        // (3) NoExecute on the whole n1 pool, untolerated: blocked too.
        let rule_n1 = mk_taint_rule("n1-evict", "n1", None, "NoExecute");
        core.on_dra_event(&DraEvent::DeviceTaintRule(added(DeviceTaintRuleObject(
            rule_n1.clone(),
        ))));
        let v100 = mk_claim(
            "ns",
            "c-v100",
            "gpu",
            &["device.attributes[\"gpu.example.com\"].model == \"V100\""],
            1,
            "ExactCount",
        );
        core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
            v100.clone(),
        ))));
        core.on_pod_event(&added(PodObject(with_dra_claim(
            pod("ns", "p-v100", "100m", "64Mi"),
            "gpu",
            "c-v100",
        ))));
        let CycleOutcome::Unschedulable(_) = core.schedule_one().unwrap() else {
            panic!("an untolerated NoExecute DeviceTaintRule must block allocation");
        };
        // A NoSchedule-only toleration does not tolerate NoExecute.
        core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
            tolerate(v100, "NoSchedule"),
        ))));
        clock.advance(Duration::from_secs(120));
        core.queue_mut().flush_backoff_completed();
        let CycleOutcome::Unschedulable(_) = core.schedule_one().unwrap() else {
            panic!("a NoSchedule toleration must not tolerate a NoExecute taint");
        };

        // (4) The rule's effect becomes `None`: the slice is re-patched and
        // the device is allocatable again.
        let mut rule_none = rule_n1;
        rule_none.metadata.resource_version = next_rv();
        rule_none.spec.taint.effect = "None".to_owned();
        core.on_dra_event(&DraEvent::DeviceTaintRule(added(DeviceTaintRuleObject(
            rule_none,
        ))));
        clock.advance(Duration::from_secs(240));
        core.queue_mut().flush_backoff_completed();
        let CycleOutcome::Bind(req) = core.schedule_one().unwrap() else {
            panic!("an effect-None DeviceTaintRule must not block allocation");
        };
        assert_eq!(req.node, "n1");
    }

    #[test]
    fn dra_cel_selectors_and_template_claim_and_exclusive_double_book_guard() {
        let clock = FakeClock::new();
        let mut core = SchedulerCore::new(&opts_preempt_dra(), Arc::clone(&clock));
        core.on_node_event(&added(NodeObject(node("n1", "4", "8Gi"))));
        core.on_node_event(&added(NodeObject(node("n2", "4", "8Gi"))));

        // DeviceClass with CEL selector checking driver.
        core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(
            mk_device_class("nvidia-gpu", &["device.driver == \"gpu.example.com\""]),
        ))));

        // n1 has a small 8Gi V100 (no nvlink); n2 has a 40Gi A100 (with nvlink).
        core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
            mk_slice(
                "slice-n1",
                "gpu.example.com",
                "n1",
                1,
                Some("n1"),
                None,
                vec![mk_gpu_device("gpu-0", "V100", "8Gi", false)],
            ),
        ))));
        core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
            mk_slice(
                "slice-n2",
                "gpu.example.com",
                "n2",
                1,
                Some("n2"),
                None,
                vec![mk_gpu_device("gpu-a100", "A100", "40Gi", true)],
            ),
        ))));

        // ResourceClaim with real Kubernetes DRA CEL selectors using attributes + quantity()!
        let claim = mk_claim(
            "ns",
            "p1-gpu-abc",
            "nvidia-gpu",
            &[
                "device.attributes[\"gpu.example.com\"].model == \"A100\"",
                "device.attributes[\"gpu.example.com\"].nvlink == true",
                "device.capacity[\"gpu.example.com\"].memory.compareTo(quantity(\"16Gi\")) >= 0",
            ],
            1,
            "ExactCount",
        );
        core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
            claim.clone(),
        ))));

        // Pod references it via ResourceClaimTemplate + status.resourceClaimStatuses.
        let p1 = with_dra_template(
            pod("ns", "p1", "500m", "512Mi"),
            "gpu",
            "gpu-tpl",
            "p1-gpu-abc",
        );
        core.on_pod_event(&added(PodObject(p1)));

        // A6: a template claim NOT controller-owned by the pod is never used.
        let CycleOutcome::Unschedulable(rep) = core.schedule_one().unwrap() else {
            panic!("an un-owned template claim must not be used");
        };
        assert!(rep.plugins.contains(Plugin::DynamicResources));
        let mut owned = claim;
        owned.metadata.resource_version = next_rv();
        owned.metadata.owner_references = vec![rk_api_meta::OwnerReference {
            api_version: "v1".to_owned(),
            kind: "Pod".to_owned(),
            name: "p1".to_owned(),
            uid: "uid-ns-p1".to_owned(),
            controller: Some(true),
            block_owner_deletion: Some(true),
        }];
        core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(owned))));
        clock.advance(Duration::from_secs(2));
        core.queue_mut().flush_backoff_completed();

        let CycleOutcome::Bind(req1) = core.schedule_one().unwrap() else {
            panic!("p1 must bind to n2 via DRA CEL match");
        };
        assert_eq!(req1.node, "n2");
        let dra_plan = req1.dra.as_ref().expect("DRA PreBind plan attached");
        assert_eq!(dra_plan.updates.len(), 1);
        let alloc = dra_plan.updates[0]
            .set_allocation
            .as_ref()
            .expect("new allocation computed");
        assert_eq!(alloc.results.len(), 1);
        assert_eq!(alloc.results[0].driver, "gpu.example.com");
        assert_eq!(alloc.results[0].pool, "n2");
        assert_eq!(alloc.results[0].device, "gpu-a100");
        assert!(
            alloc.node_selector.is_some(),
            "node-specific slice pins allocation.nodeSelector"
        );

        // Concurrent second pod with another claim requesting A100 on n2 MUST NOT double-book!
        let claim2 = mk_claim(
            "ns",
            "c2",
            "nvidia-gpu",
            &["device.attributes[\"gpu.example.com\"].model == \"A100\""],
            1,
            "ExactCount",
        );
        core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(claim2))));
        let p2 = with_dra_claim(pod("ns", "p2", "500m", "512Mi"), "gpu", "c2");
        core.on_pod_event(&added(PodObject(p2)));
        let CycleOutcome::Unschedulable(rep2) = core.schedule_one().unwrap() else {
            panic!("p2 must NOT double-book gpu-a100 while p1 is assumed");
        };
        assert!(rep2.plugins.contains(Plugin::DynamicResources));

        // Advance clock past p2's 1s backoff while p2 is still parked in unschedulableQ,
        // then simulate bind failure for p1 -> Unreserve fires RESOURCE_CLAIM_CHANGE,
        // waking p2 directly into activeQ while p1 enters backoffQ!
        clock.advance(Duration::from_secs(2));
        core.on_bind_result(&req1.key, &req1.uid, req1.attempt, BindOutcome::Failed);
        let CycleOutcome::Bind(req2) = core.schedule_one().unwrap() else {
            panic!("p2 must schedule onto n2 once p1's DRA reservation rolled back");
        };
        assert_eq!(req2.key.as_ref(), "ns/p2");
        assert_eq!(req2.node, "n2");
    }

    #[test]
    fn dra_already_allocated_claim_filters_by_node_selector_and_updates_reserved_for() {
        let clock = FakeClock::new();
        let mut core = SchedulerCore::new(&opts_preempt_dra(), Arc::clone(&clock));
        core.on_node_event(&added(NodeObject(node("n1", "4", "8Gi"))));
        core.on_node_event(&added(NodeObject(node("n2", "4", "8Gi"))));

        // Already-allocated claim pinned to n2 via allocation.nodeSelector.
        let mut claim = mk_claim("ns", "shared", "nvidia-gpu", &[], 1, "ExactCount");
        claim.status.allocation = Some(Box::new(AllocationResult {
            devices: DeviceAllocationResult {
                results: vec![DeviceRequestAllocationResult {
                    request: "gpu".to_owned(),
                    driver: "gpu.example.com".to_owned(),
                    pool: "n2".to_owned(),
                    device: "gpu-0".to_owned(),
                    ..DeviceRequestAllocationResult::default()
                }],
                config: Vec::new(),
            },
            node_selector: Some(Box::new(NodeSelector {
                node_selector_terms: Some(vec![NodeSelectorTerm {
                    match_expressions: Vec::new(),
                    match_fields: vec![NodeSelectorRequirement {
                        key: "metadata.name".to_owned(),
                        operator: "In".to_owned(),
                        values: vec!["n2".to_owned()],
                    }],
                }]),
            })),
            allocation_timestamp: None,
        }));
        core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(claim))));

        let p = with_dra_claim(pod("ns", "p", "500m", "512Mi"), "gpu", "shared");
        core.on_pod_event(&added(PodObject(p)));
        let CycleOutcome::Bind(req) = core.schedule_one().unwrap() else {
            panic!("pod must bind to n2 matching pre-allocated claim nodeSelector");
        };
        assert_eq!(req.node, "n2");
        let plan = req
            .dra
            .as_ref()
            .expect("PreBind must add pod to reservedFor");
        assert_eq!(plan.updates.len(), 1);
        assert!(
            plan.updates[0].set_allocation.is_none(),
            "already-allocated claim only updates reservedFor"
        );
    }

    /// R5 P0-2. Invariant: device occupancy is fixed for the whole
    /// scheduling attempt — the victim simulation never treats a device as
    /// free because the pod consuming its claim would be evicted. Deleting
    /// `low` leaves `low-c` allocated to `g0` (upstream gathers allocated
    /// devices once in PreFilter and has no `RemovePod`), so evicting it
    /// would disrupt a pod without making `hi` schedulable.
    #[test]
    fn dra_r5_p0_2_evicting_a_claim_consumer_frees_no_device_in_scheduler_core() {
        let clock = FakeClock::new();
        let mut core = SchedulerCore::new(&opts_preempt_dra(), Arc::clone(&clock));
        core.on_node_event(&added(NodeObject(node("n1", "4", "8Gi"))));
        core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(
            mk_device_class("gpu", &["device.driver == \"gpu.example.com\""]),
        ))));
        core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
            mk_slice(
                "s1",
                "gpu.example.com",
                "n1",
                1,
                Some("n1"),
                None,
                vec![mk_gpu_device("g0", "H100", "80Gi", true)],
            ),
        ))));

        let mut low = on_node(pod("ns", "low", "500m", "512Mi"), "n1");
        low.spec.priority = Some(10);
        let low_uid = low.metadata.uid.clone();
        core.on_pod_event(&added(PodObject(low)));

        let mut low_claim = mk_claim("ns", "low-c", "gpu", &[], 1, "ExactCount");
        low_claim.status.allocation = Some(Box::new(AllocationResult {
            devices: DeviceAllocationResult {
                results: vec![DeviceRequestAllocationResult {
                    request: "gpu".to_owned(),
                    driver: "gpu.example.com".to_owned(),
                    pool: "n1".to_owned(),
                    device: "g0".to_owned(),
                    ..DeviceRequestAllocationResult::default()
                }],
                config: Vec::new(),
            },
            node_selector: None,
            allocation_timestamp: None,
        }));
        low_claim
            .status
            .reserved_for
            .push(ResourceClaimConsumerReference {
                api_group: String::new(),
                resource: "pods".to_owned(),
                name: "low".to_owned(),
                uid: low_uid,
            });
        core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
            low_claim,
        ))));

        let hi_claim = mk_claim(
            "ns",
            "hi-c",
            "gpu",
            &["device.attributes[\"gpu.example.com\"].model == \"H100\""],
            1,
            "ExactCount",
        );
        core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
            hi_claim,
        ))));
        let mut hi = with_dra_claim(pod("ns", "hi", "500m", "512Mi"), "gpu", "hi-c");
        hi.spec.priority = Some(100);
        core.on_pod_event(&added(PodObject(hi)));

        let out = core.schedule_one().unwrap();
        let CycleOutcome::Unschedulable(rep) = out else {
            panic!("evicting `low` cannot free g0 (its claim stays allocated): {out:?}");
        };
        assert_eq!(rep.key.as_ref(), "ns/hi");
        assert!(!core.preemption_running("ns/hi"));
        assert_eq!(core.active_nomination("ns/hi"), None);
    }

    /// P1-11 through `SchedulerCore`: the preemptor shares an
    /// already-allocated claim whose only consumer is the would-be victim.
    /// Evicting the victim must not make that claim's device look free for
    /// the preemptor's *other*, unallocated claim — the preemptor keeps
    /// using the shared claim — so there is no preemption candidate.
    #[test]
    fn dra_r3_preemption_keeps_preemptors_own_allocated_claim_charged() {
        let clock = FakeClock::new();
        let mut core = SchedulerCore::new(&opts_preempt_dra(), Arc::clone(&clock));
        core.on_node_event(&added(NodeObject(node("n1", "4", "8Gi"))));
        core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(
            mk_device_class("gpu", &[]),
        ))));
        core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
            mk_slice(
                "s1",
                "gpu.example.com",
                "n1",
                1,
                Some("n1"),
                None,
                vec![Device {
                    name: "g0".to_owned(),
                    ..Device::default()
                }],
            ),
        ))));

        let mut low = on_node(pod("ns", "low", "500m", "512Mi"), "n1");
        low.spec.priority = Some(10);
        let low_uid = low.metadata.uid.clone();
        core.on_pod_event(&added(PodObject(low)));

        let mut shared = mk_claim("ns", "shared-c", "gpu", &[], 1, "ExactCount");
        shared.status.allocation = Some(Box::new(AllocationResult {
            devices: DeviceAllocationResult {
                results: vec![DeviceRequestAllocationResult {
                    request: "gpu".to_owned(),
                    driver: "gpu.example.com".to_owned(),
                    pool: "n1".to_owned(),
                    device: "g0".to_owned(),
                    ..DeviceRequestAllocationResult::default()
                }],
                config: Vec::new(),
            },
            node_selector: None,
            allocation_timestamp: None,
        }));
        shared
            .status
            .reserved_for
            .push(ResourceClaimConsumerReference {
                api_group: String::new(),
                resource: "pods".to_owned(),
                name: "low".to_owned(),
                uid: low_uid,
            });
        core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(shared))));
        core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
            mk_claim("ns", "own-d", "gpu", &[], 1, "ExactCount"),
        ))));

        let mut hi = with_dra_claim(
            with_dra_claim(pod("ns", "hi", "500m", "512Mi"), "shared", "shared-c"),
            "own",
            "own-d",
        );
        hi.spec.priority = Some(100);
        core.on_pod_event(&added(PodObject(hi)));

        let out = core.schedule_one().unwrap();
        assert!(
            matches!(out, CycleOutcome::Unschedulable(_)),
            "evicting `low` cannot free g0 (the preemptor's shared claim keeps it): {out:?}"
        );
    }

    /// R5 P0-2 end to end (`Scheduler::run` against the real in-process
    /// `rk-apiserver`): a standalone claim allocated to the node's only
    /// device is consumed by a low-priority pod. A high-priority pod needs
    /// that device through its own claim.
    /// The scheduler must issue **zero victim writes** — no
    /// `DisruptionTarget` condition, no `DELETE`, no nomination — because
    /// deleting the consumer would not release the claim's allocation.
    #[tokio::test]
    async fn dra_r5_p0_2_claim_consumer_is_never_a_victim_zero_victim_writes() {
        let client = api_client();
        let ctx = admin_ctx();
        create_ns(&client, &ctx, "ns").await;
        client
            .create_typed(
                &ctx,
                &NodeObject(api_node("n1", "4", "8Gi")),
                &CreateOptions::default(),
            )
            .await
            .unwrap();
        let mut dc = mk_device_class("gpu", &[]);
        dc.metadata.uid.clear();
        dc.metadata.resource_version.clear();
        client
            .create_typed(&ctx, &DeviceClassObject(dc), &CreateOptions::default())
            .await
            .unwrap();
        let mut slice = mk_slice(
            "slice-n1",
            "gpu.example.com",
            "n1",
            1,
            Some("n1"),
            None,
            vec![Device {
                name: "gpu-0".to_owned(),
                ..Device::default()
            }],
        );
        slice.metadata.uid.clear();
        slice.metadata.resource_version.clear();
        client
            .create_typed(&ctx, &ResourceSliceObject(slice), &CreateOptions::default())
            .await
            .unwrap();

        let mut low = on_node(
            with_dra_claim(pod("ns", "low", "500m", "512Mi"), "gpu", "c-low"),
            "n1",
        );
        low.metadata.uid.clear();
        low.metadata.resource_version.clear();
        low.spec.priority = Some(10);
        let low = client
            .create_typed(&ctx, &PodObject(low), &CreateOptions::default())
            .await
            .unwrap()
            .0;
        let mut created = Vec::new();
        for name in ["c-low", "c-hi"] {
            let mut c = mk_claim("ns", name, "gpu", &[], 1, "ExactCount");
            c.metadata.uid.clear();
            c.metadata.resource_version.clear();
            created.push(
                client
                    .create_typed(&ctx, &ResourceClaimObject(c), &CreateOptions::default())
                    .await
                    .unwrap()
                    .0,
            );
        }
        let mut c_low = created.remove(0);
        c_low.status.allocation = Some(Box::new(AllocationResult {
            devices: DeviceAllocationResult {
                results: vec![DeviceRequestAllocationResult {
                    request: "gpu".to_owned(),
                    driver: "gpu.example.com".to_owned(),
                    pool: "n1".to_owned(),
                    device: "gpu-0".to_owned(),
                    ..DeviceRequestAllocationResult::default()
                }],
                config: Vec::new(),
            },
            node_selector: None,
            allocation_timestamp: None,
        }));
        c_low
            .status
            .reserved_for
            .push(ResourceClaimConsumerReference {
                api_group: String::new(),
                resource: "pods".to_owned(),
                name: "low".to_owned(),
                uid: low.metadata.uid.clone(),
            });
        client
            .update_status(&ctx, &ResourceClaimObject(c_low), &UpdateOptions::default())
            .await
            .unwrap();

        let mut hi = with_dra_claim(pod("ns", "hi", "500m", "512Mi"), "gpu", "c-hi");
        hi.metadata.uid.clear();
        hi.metadata.resource_version.clear();
        hi.spec.priority = Some(100);
        client
            .create_typed(&ctx, &PodObject(hi), &CreateOptions::default())
            .await
            .unwrap();

        let (obs_tx, mut obs_rx) = mpsc::channel(32);
        let sched = Scheduler::new(client.clone(), opts_preempt_dra())
            .unwrap()
            .with_context(ctx.clone())
            .with_observer(obs_tx);
        let ctrl = ShutdownController::new();
        let sig = ctrl.signal();
        let task = tokio::spawn(async move { sched.run(sig).await.unwrap() });

        let ev = tokio::time::timeout(Duration::from_secs(30), obs_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(ev, SchedulerEvent::Unschedulable { ref pod, .. } if pod == "ns/hi"),
            "the claim consumer must not be preempted: {ev:?}"
        );
        ctrl.shutdown();
        let stats = task.await.unwrap();
        assert_eq!((stats.preemptions, stats.victims_evicted), (0, 0));

        let get_pod = |name: &'static str| {
            let (client, ctx) = (client.clone(), ctx.clone());
            async move {
                client
                    .get_typed::<PodObject>(
                        &ctx,
                        NamespaceScope::namespaced("ns"),
                        name,
                        &GetOptions::default(),
                    )
                    .await
                    .unwrap()
                    .0
            }
        };
        let low_now = get_pod("low").await;
        assert!(low_now.metadata.deletion_timestamp.is_none());
        assert!(
            !low_now
                .status
                .conditions
                .iter()
                .any(|c| c.type_ == "DisruptionTarget"),
            "no victim status write: {:?}",
            low_now.status.conditions
        );
        assert_eq!(
            low_now.metadata.resource_version, low.metadata.resource_version,
            "the would-be victim was never written to"
        );
        assert_eq!(get_pod("hi").await.status.nominated_node_name, "");
    }

    #[tokio::test]
    async fn dra_prebind_persists_claim_status_and_rolls_back_on_bind_failure() {
        let clock = FakeClock::new();
        let mut core = SchedulerCore::new(&opts_preempt_dra(), Arc::clone(&clock));
        core.on_node_event(&added(NodeObject(node("n1", "4", "8Gi"))));
        core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(
            mk_device_class("gpu", &["device.driver == \"gpu.example.com\""]),
        ))));
        core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
            mk_slice(
                "s1",
                "gpu.example.com",
                "n1",
                1,
                Some("n1"),
                None,
                vec![mk_gpu_device("g0", "A100", "40Gi", true)],
            ),
        ))));
        let claim = mk_claim("ns", "c1", "gpu", &[], 1, "ExactCount");
        core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
            claim.clone(),
        ))));
        let p = with_dra_claim(pod("ns", "p1", "500m", "512Mi"), "gpu", "c1");
        core.on_pod_event(&added(PodObject(p)));
        let CycleOutcome::Bind(req) = core.schedule_one().unwrap() else {
            panic!("expected bind");
        };

        // Seed live ResourceClaim in MockClient.
        let ctx = RequestContext::new(Identity::kube_scheduler());
        let claim_ref = ObjectRef::namespaced(ResourceClaimObject::gvr(), "ns", "c1");
        let client = MockClient::new();
        client
            .seed_object(&claim_ref, raw(&ResourceClaimObject(claim.clone())))
            .unwrap();

        // 1. PreBind succeeds: delete-protection finalizer first (metadata
        //    update), then allocation + reservedFor (status update).
        let plan = req.dra.as_ref().unwrap();
        bind_pod_dra(&client, &ctx, plan, DraOptions::default())
            .await
            .expect("PreBind status update should succeed");
        {
            let log = plan.log_snapshot();
            assert_eq!(log.entries.len(), 1);
            assert!(log.entries[0].our_allocation.is_some());
            assert!(log.entries[0].added_finalizer);
            assert!(log.entries[0].consumer_added);
            assert!(log.in_flight.is_none());
        }
        let verbs: Vec<MockVerb> = client
            .recorded_calls()
            .into_iter()
            .map(|c| c.verb)
            .collect();
        assert_eq!(verbs, vec![MockVerb::Update, MockVerb::UpdateSubresource]);
        let main_raw = client
            .get(&ctx, &claim_ref, &GetOptions::default())
            .await
            .unwrap();
        let with_finalizer = ResourceClaimObject::decode(&main_raw.body).unwrap();
        assert_eq!(
            with_finalizer.0.metadata.finalizers,
            vec!["resource.kubernetes.io/delete-protection".to_owned()]
        );

        let status_raw = client
            .get_subresource(
                &ctx,
                &claim_ref,
                &Subresource::Status,
                &GetOptions::default(),
            )
            .await
            .unwrap();
        let updated_rc = ResourceClaimObject::decode(&status_raw.body).unwrap();
        let alloc = updated_rc
            .0
            .status
            .allocation
            .as_ref()
            .expect("status.allocation must be populated");
        assert_eq!(alloc.devices.results[0].device, "g0");
        assert_eq!(updated_rc.0.status.reserved_for.len(), 1);
        assert_eq!(updated_rc.0.status.reserved_for[0].uid, req.uid.as_ref());

        // 2. Rollback after bind failure: clears reservedFor & allocation, then
        //    removes the finalizer this attempt added.
        // Mirror the persisted status onto the main object so rollback's GET sees it.
        client.seed_object(&claim_ref, raw(&updated_rc)).unwrap();
        rollback_dra_claims(&client, &ctx, plan, DraOptions::default()).await;
        let rolled_raw = client
            .get_subresource(
                &ctx,
                &claim_ref,
                &Subresource::Status,
                &GetOptions::default(),
            )
            .await
            .unwrap();
        let rolled_back = ResourceClaimObject::decode(&rolled_raw.body).unwrap();
        assert!(
            rolled_back.0.status.reserved_for.is_empty(),
            "rollback must remove consumer from reservedFor"
        );
        assert!(
            rolled_back.0.status.allocation.is_none(),
            "rollback must clear allocation when no consumers remain"
        );
        let main_raw = client
            .get(&ctx, &claim_ref, &GetOptions::default())
            .await
            .unwrap();
        let main = ResourceClaimObject::decode(&main_raw.body).unwrap();
        assert!(
            main.0.metadata.finalizers.is_empty(),
            "rollback must remove the finalizer it added"
        );

        // 3. `prebind_and_bind_with_dra` orders finalizer + status update
        //    BEFORE pods/binding.
        let client2 = MockClient::new();
        client2
            .seed_object(&claim_ref, raw(&ResourceClaimObject(claim)))
            .unwrap();
        // Re-plan with a fresh write log (the first one is consumed); `core2`
        // stays alive so the bind ticket is not retired.
        let mut core2 = SchedulerCore::new(&opts_preempt_dra(), Arc::clone(&clock));
        let CycleOutcome::Bind(req2) = ({
            core2.on_node_event(&added(NodeObject(node("n1", "4", "8Gi"))));
            core2.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(
                mk_device_class("gpu", &["device.driver == \"gpu.example.com\""]),
            ))));
            core2.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
                mk_slice(
                    "s1",
                    "gpu.example.com",
                    "n1",
                    1,
                    Some("n1"),
                    None,
                    vec![mk_gpu_device("g0", "A100", "40Gi", true)],
                ),
            ))));
            core2.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
                mk_claim("ns", "c1", "gpu", &[], 1, "ExactCount"),
            ))));
            core2.on_pod_event(&added(PodObject(with_dra_claim(
                pod("ns", "p1", "500m", "512Mi"),
                "gpu",
                "c1",
            ))));
            core2.schedule_one().unwrap()
        }) else {
            panic!("expected bind");
        };
        let bind_res = Box::pin(prebind_and_bind_with_dra(
            &client2,
            &ctx,
            &req2,
            None,
            Some(DraOptions::default()),
        ))
        .await
        .expect("prebind_and_bind_with_dra must succeed");
        assert!(bind_res.is_ok());
        let verbs: Vec<MockVerb> = client2
            .recorded_calls()
            .into_iter()
            .map(|c| c.verb)
            .collect();
        assert_eq!(
            verbs,
            vec![
                MockVerb::Update,
                MockVerb::UpdateSubresource,
                MockVerb::CreateSubresource
            ],
            "ResourceClaim finalizer + status update MUST happen BEFORE pods/binding"
        );

        // 4. A DRA plan without DRA options is rejected before any write (A5).
        let client3 = MockClient::new();
        let err = Box::pin(rk_scheduler::prebind_and_bind(&client3, &ctx, &req2, None))
            .await
            .expect_err("a DRA plan without DraOptions must be rejected");
        assert_eq!(err, rk_scheduler::DRA_PREBIND_DISABLED);
        assert!(client3.recorded_calls().is_empty());
    }

    #[tokio::test]
    async fn async_preemption_deletes_victim_emits_preempted_event_and_patches_nominated_node() {
        let n1 = node("n1", "2", "4Gi");
        let mut low = on_node(pod("ns", "victim", "1500m", "1Gi"), "n1");
        low.spec.priority = Some(10);
        let mut hi = pod("ns", "preemptor", "1500m", "1Gi");
        hi.spec.priority = Some(100);

        let cluster = Cluster::new(&[n1], &[low.clone(), hi.clone()]);
        let (_pdb_h, pdb_s) = MockWatchStream::pair();
        let (_pc_h, pc_s) = MockWatchStream::pair();
        cluster.router.pdbs.enqueue_watch(pdb_s);
        cluster.router.pcs.enqueue_watch(pc_s);

        let opts = SchedulerOptions {
            default_spread: false,
            preemption: Some(PreemptionOptions::default()),
            ..SchedulerOptions::default()
        };
        let (task, ctrl, mut obs_rx) = cluster.start_with(opts, None);

        // 1. Wait for Preempted observer event.
        let ev = tokio::time::timeout(Duration::from_secs(5), obs_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            ev,
            SchedulerEvent::Preempted {
                pod: "ns/preemptor".to_owned(),
                nominated_node: "n1".to_owned(),
                victims: vec!["ns/victim".to_owned()],
            }
        );

        // Verify victim DELETE and preemptor nominatedNodeName status patch were issued.
        let pod_calls = cluster.router.pods.recorded_calls();
        assert!(
            pod_calls
                .iter()
                .any(|c| c.verb == MockVerb::Delete && c.path.ends_with("/pods/victim")),
            "victim must be deleted: {pod_calls:?}"
        );
        assert!(
            pod_calls.iter().any(|c| {
                c.verb == MockVerb::PatchSubresource
                    && c.subresource == Some(Subresource::Status)
                    && c.path.ends_with("/pods/preemptor/status")
            }),
            "preemptor status patch with nominatedNodeName must be sent: {pod_calls:?}"
        );

        // Verify `Preempted` Event was recorded on the victim.
        let ctx = RequestContext::new(Identity::kube_scheduler());
        let ev_list = cluster
            .router
            .rest
            .list_typed::<EventObject>(
                &ctx,
                NamespaceScope::namespaced("ns"),
                &ListOptions::default(),
            )
            .await
            .unwrap();
        assert!(
            ev_list
                .items
                .iter()
                .any(|e| e.0.reason == REASON_PREEMPTED && e.0.involved_object.name == "victim"),
            "expected Preempted Event on victim: {:?}",
            ev_list.items
        );

        // 2. Deliver victim Deleted watch event -> preemptor wakes and binds to n1!
        let mut del_victim = low;
        del_victim.metadata.resource_version = next_rv();
        assert!(
            cluster
                .pod_watch
                .push_event(ClientWatchEvent::Deleted(raw(&PodObject(del_victim))))
        );

        let ev2 = tokio::time::timeout(Duration::from_secs(5), obs_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            ev2,
            SchedulerEvent::Bound {
                pod: "ns/preemptor".to_owned(),
                node: "n1".to_owned(),
            }
        );

        ctrl.shutdown();
        let stats = task.await.unwrap();
        assert_eq!(stats.preemptions, 1);
        assert_eq!(stats.victims_evicted, 1);
        assert_eq!(stats.bound, 1);
    }

    #[test]
    fn dra_r2_template_ownership_before_dedup_slot_matching_and_status_requeue() {
        let clock = FakeClock::new();
        let mut core = SchedulerCore::new(&opts_preempt_dra(), Arc::clone(&clock));
        core.on_node_event(&added(NodeObject(node("n1", "4", "8Gi"))));
        core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(
            mk_device_class("gpu", &[]),
        ))));
        core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
            mk_slice(
                "s1",
                "gpu.example.com",
                "n1",
                1,
                Some("n1"),
                None,
                vec![
                    mk_gpu_device("g0", "A100", "40Gi", true),
                    mk_gpu_device("g1", "A100", "40Gi", true),
                ],
            ),
        ))));

        // 1. Ownership validated BEFORE deduplication:
        //    Pod references `shared` directly (non-template) AND via a template slot
        //    whose status also points to `shared` (NOT controller-owned by pod).
        //    PreFilter MUST fail because the template reference is not owned by the pod!
        let shared = mk_claim("ns", "shared", "gpu", &[], 1, "ExactCount");
        core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(shared))));
        let mut p_dup = pod("ns", "p-dup", "500m", "512Mi");
        p_dup.spec.resource_claims = vec![
            PodResourceClaim {
                name: "direct".to_owned(),
                resource_claim_name: Some("shared".to_owned()),
                resource_claim_template_name: None,
            },
            PodResourceClaim {
                name: "from-tpl".to_owned(),
                resource_claim_name: None,
                resource_claim_template_name: Some("tpl".to_owned()),
            },
        ];
        p_dup.status.resource_claim_statuses = vec![PodResourceClaimStatus {
            name: "from-tpl".to_owned(),
            resource_claim_name: Some("shared".to_owned()),
        }];
        core.on_pod_event(&added(PodObject(p_dup.clone())));
        let CycleOutcome::Unschedulable(rep) = core.schedule_one().unwrap() else {
            panic!(
                "template claim without controller ownerRef must fail even when duplicated with direct ref"
            );
        };
        assert!(rep.plugins.contains(Plugin::DynamicResources));
        let mut p_dup_del = p_dup;
        p_dup_del.metadata.resource_version = next_rv();
        core.on_pod_event(&InformerEvent::Deleted(Arc::new(PodObject(p_dup_del))));

        // 2. Exact claim-slot match (`gpu` vs `gpu-fast`) AND Pod update requeues on
        //    `status.resourceClaimStatuses` changes:
        let mut p_slot = pod("ns", "p-slot", "500m", "512Mi");
        p_slot.spec.resource_claims = vec![PodResourceClaim {
            name: "gpu".to_owned(),
            resource_claim_name: None,
            resource_claim_template_name: Some("tpl".to_owned()),
        }];
        let p_slot_uid = p_slot.metadata.uid.clone();
        // A claim for `gpu-fast` (`p-slot-gpu-fast-abc`) AND an owned claim whose name
        // doesn't match the `<pod>-gpu-<suffix>` fallback (`custom-claim`) both exist.
        let mut fast_claim = mk_claim("ns", "p-slot-gpu-fast-abc", "gpu", &[], 1, "ExactCount");
        fast_claim.metadata.owner_references = vec![rk_api_meta::OwnerReference {
            api_version: "v1".to_owned(),
            kind: "Pod".to_owned(),
            name: "p-slot".to_owned(),
            uid: p_slot_uid.clone(),
            controller: Some(true),
            block_owner_deletion: Some(true),
        }];
        let mut custom_claim = mk_claim("ns", "custom-claim", "gpu", &[], 1, "ExactCount");
        custom_claim.metadata.owner_references = vec![rk_api_meta::OwnerReference {
            api_version: "v1".to_owned(),
            kind: "Pod".to_owned(),
            name: "p-slot".to_owned(),
            uid: p_slot_uid,
            controller: Some(true),
            block_owner_deletion: Some(true),
        }];
        core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
            fast_claim,
        ))));
        core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
            custom_claim,
        ))));
        core.on_pod_event(&added(PodObject(p_slot.clone())));
        let CycleOutcome::Unschedulable(rep_slot) = core.schedule_one().unwrap() else {
            panic!("slot `gpu` must NOT resolve `p-slot-gpu-fast-abc`");
        };
        assert!(rep_slot.plugins.contains(Plugin::DynamicResources));
        assert_eq!(
            core.queue().location("ns/p-slot"),
            Some(QueueLocation::Unschedulable)
        );

        // Advance past backoff while still parked in Unschedulable, then update ONLY
        // `pod.status.resourceClaimStatuses` (no DRA event!) -> Pod update handler MUST
        // requeue `p-slot` straight into Active and bind!
        clock.advance(Duration::from_secs(2));
        assert_eq!(
            core.queue().location("ns/p-slot"),
            Some(QueueLocation::Unschedulable)
        );
        let mut p_slot_upd = p_slot.clone();
        p_slot_upd.metadata.resource_version = next_rv();
        p_slot_upd.status.resource_claim_statuses = vec![PodResourceClaimStatus {
            name: "gpu".to_owned(),
            resource_claim_name: Some("custom-claim".to_owned()),
        }];
        core.on_pod_event(&InformerEvent::Modified {
            old: Arc::new(PodObject(p_slot)),
            new: Arc::new(PodObject(p_slot_upd)),
        });
        assert_eq!(
            core.queue().location("ns/p-slot"),
            Some(QueueLocation::Active),
            "status.resourceClaimStatuses change must requeue pod to Active"
        );
        let CycleOutcome::Bind(req) = core.schedule_one().unwrap() else {
            panic!("pod must requeue and bind once status.resourceClaimStatuses populates");
        };
        assert_eq!(req.key.as_ref(), "ns/p-slot");
        assert_eq!(req.node, "n1");
    }

    #[test]
    fn dra_r2_cel_errors_semver_configs_and_first_available_scoring() {
        use rk_api_meta::RawExtension;
        use rk_api_resource::{
            DeviceClaimConfiguration, DeviceClassConfiguration, DeviceConfiguration,
            DeviceSubRequest, DeviceToleration, OpaqueDeviceConfiguration,
        };

        let clock = FakeClock::new();
        let mut core = SchedulerCore::new(&opts_preempt_dra(), Arc::clone(&clock));
        core.on_node_event(&added(NodeObject(node("n1", "4", "8Gi"))));
        core.on_node_event(&added(NodeObject(node("n2", "4", "8Gi"))));

        // DeviceClass `fast-gpu` and `slow-gpu` with distinct opaque driver configs.
        let mk_class_cfg = |name: &str, mode: &str| {
            let mut dc = mk_device_class(name, &["device.driver == \"gpu.example.com\""]);
            dc.spec.config.push(DeviceClassConfiguration {
                device_configuration: DeviceConfiguration {
                    opaque: Some(Box::new(OpaqueDeviceConfiguration {
                        driver: "gpu.example.com".to_owned(),
                        parameters: RawExtension::new(
                            format!(r#"{{"classMode":"{mode}"}}"#).into_bytes(),
                        ),
                    })),
                },
            });
            dc
        };
        core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(
            mk_class_cfg("fast-gpu", "fast"),
        ))));
        core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(
            mk_class_cfg("slow-gpu", "slow"),
        ))));

        // n1 has firmware 1.2.0 (only satisfies slow alternative);
        // n2 has firmware 2.1.0 (satisfies preferred fast alternative -> scores higher!).
        let mk_ver_dev = |name: &str, ver: &str, vers: &[&str]| {
            let mut d = mk_gpu_device(name, "A100", "40Gi", true);
            let attrs = d.attributes.get_or_insert_with(Default::default);
            attrs.insert(
                "firmware".to_owned(),
                DeviceAttribute {
                    version: Some(ver.to_owned()),
                    ..DeviceAttribute::default()
                },
            );
            attrs.insert(
                "supported".to_owned(),
                DeviceAttribute {
                    versions: vers.iter().map(|s| (*s).to_owned()).collect(),
                    ..DeviceAttribute::default()
                },
            );
            d
        };
        core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
            mk_slice(
                "s-n1",
                "gpu.example.com",
                "n1",
                1,
                Some("n1"),
                None,
                vec![mk_ver_dev("g-slow", "1.2.0", &["1.0.0", "1.2.0"])],
            ),
        ))));
        core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
            mk_slice(
                "s-n2",
                "gpu.example.com",
                "n2",
                1,
                Some("n2"),
                None,
                vec![mk_ver_dev("g-fast", "2.1.0", &["2.0.0", "2.1.0"])],
            ),
        ))));

        // 1. firstAvailable scoring + typed semver attributes + applicable FromClass & FromClaim configs:
        let mut claim = mk_claim("ns", "c-fa", "fast-gpu", &[], 1, "ExactCount");
        claim.spec.devices.requests = Some(vec![DeviceRequest {
            name: "gpu".to_owned(),
            exactly: None,
            first_available: vec![
                DeviceSubRequest {
                    name: "v2".to_owned(),
                    device_class_name: "fast-gpu".to_owned(),
                    selectors: vec![DeviceSelector {
                        cel: Some(Box::new(CELDeviceSelector {
                            expression: "device.attributes[\"gpu.example.com\"].firmware.isGreaterThan(semver(\"2.0.0\")) && device.attributes[\"gpu.example.com\"].supported.exists(v, v == semver(\"2.1.0\"))".to_owned(),
                        })),
                    }],
                    allocation_mode: "ExactCount".to_owned(),
                    count: 1,
                    tolerations: vec![DeviceToleration {
                        key: "gpu".to_owned(),
                        operator: "Exists".to_owned(),
                        value: String::new(),
                        effect: "NoSchedule".to_owned(),
                        toleration_seconds: None,
                    }],
                    ..DeviceSubRequest::default()
                },
                DeviceSubRequest {
                    name: "v1".to_owned(),
                    device_class_name: "slow-gpu".to_owned(),
                    selectors: vec![DeviceSelector {
                        cel: Some(Box::new(CELDeviceSelector {
                            expression: "device.attributes[\"gpu.example.com\"].firmware.isGreaterThan(semver(\"1.0.0\"))".to_owned(),
                        })),
                    }],
                    allocation_mode: "ExactCount".to_owned(),
                    count: 1,
                    ..DeviceSubRequest::default()
                },
            ],
        }]);
        claim.spec.devices.config = vec![
            DeviceClaimConfiguration {
                requests: vec!["gpu/v2".to_owned()],
                device_configuration: DeviceConfiguration {
                    opaque: Some(Box::new(OpaqueDeviceConfiguration {
                        driver: "gpu.example.com".to_owned(),
                        parameters: RawExtension::new(br#"{"claimCfg":"v2"}"#.to_vec()),
                    })),
                },
            },
            DeviceClaimConfiguration {
                requests: vec!["gpu/v1".to_owned()],
                device_configuration: DeviceConfiguration {
                    opaque: Some(Box::new(OpaqueDeviceConfiguration {
                        driver: "gpu.example.com".to_owned(),
                        parameters: RawExtension::new(br#"{"claimCfg":"v1-unused"}"#.to_vec()),
                    })),
                },
            },
        ];
        core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(claim))));
        let p = with_dra_claim(pod("ns", "p-fa", "500m", "512Mi"), "gpu", "c-fa");
        core.on_pod_event(&added(PodObject(p)));
        let CycleOutcome::Bind(req) = core.schedule_one().unwrap() else {
            panic!("expected bind via semver + firstAvailable scoring");
        };
        assert_eq!(
            req.node, "n2",
            "firstAvailable scoring must prefer n2 (earlier alternative gpu/v2) over n1 (gpu/v1)"
        );
        let plan = req.dra.as_ref().unwrap();
        let alloc = plan.updates[0].set_allocation.as_ref().unwrap();
        assert_eq!(alloc.results[0].request, "gpu/v2");
        assert_eq!(alloc.results[0].tolerations.len(), 1);
        // Only FromClass(fast-gpu) and applicable FromClaim(gpu/v2) are included — gpu/v1 is filtered out!
        assert_eq!(plan.updates[0].config.len(), 2);
        assert_eq!(plan.updates[0].config[0].source, "FromClass");
        assert_eq!(
            plan.updates[0].config[0].requests,
            vec!["gpu/v2".to_owned()]
        );
        assert_eq!(plan.updates[0].config[1].source, "FromClaim");
        assert_eq!(
            plan.updates[0].config[1].requests,
            vec!["gpu/v2".to_owned()]
        );

        // 2. CEL compile/runtime errors MUST return CycleOutcome::Error (never silent false)!
        let bad_claim = mk_claim(
            "ns",
            "c-bad-cel",
            "fast-gpu",
            &[
                "device.attributes[\"gpu.example.com\"].firmware.isGreaterThan(semver(\"not-a-semver\"))",
            ],
            1,
            "ExactCount",
        );
        core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
            bad_claim,
        ))));
        let p_bad = with_dra_claim(pod("ns", "p-bad", "500m", "512Mi"), "gpu", "c-bad-cel");
        core.on_pod_event(&added(PodObject(p_bad)));
        let CycleOutcome::Error(err_rep) = core.schedule_one().unwrap() else {
            panic!("CEL runtime error must return CycleOutcome::Error, never Unschedulable");
        };
        assert!(
            err_rep.message.contains("DynamicResources"),
            "{}",
            err_rep.message
        );
    }

    #[tokio::test]
    async fn preemption_r2_cancel_failed_delete_pending_nomination_clear_nominees_and_volume_filter()
     {
        use rk_api_core::core_v1::{
            CSIPersistentVolumeSource, PersistentVolume, PersistentVolumeClaim,
            PersistentVolumeClaimSpec, PersistentVolumeClaimStatus,
            PersistentVolumeClaimVolumeSource, PersistentVolumeSource, PersistentVolumeSpec,
            PersistentVolumeStatus, Volume, VolumeSource,
        };
        use rk_api_storage::{
            CSINode, CSINodeDriver, CSINodeSpec, VolumeAttachment, VolumeAttachmentSource,
            VolumeAttachmentSpec, VolumeNodeResources,
        };
        use rk_scheduler::{
            CsiNodeObject, PreemptionResult, PvObject, PvcObject, VolumeAttachmentObject,
            VolumeBindingOptions, VolumeEvent,
        };

        // 1. Pending in-memory nomination preserved across unrelated Pod watch updates
        //    until acknowledged RV, AND cleared when a higher-priority preemption takes over!
        let clock = FakeClock::new();
        let mut core = SchedulerCore::new(&opts_preempt_dra(), Arc::clone(&clock));
        core.on_node_event(&added(NodeObject(node("n1", "2", "4Gi"))));
        let mut low = on_node(pod("ns", "low", "1500m", "1Gi"), "n1");
        low.spec.priority = Some(10);
        core.on_pod_event(&added(PodObject(low)));

        let mut mid = pod("ns", "mid", "1500m", "1Gi");
        mid.spec.priority = Some(50);
        let mid_uid = mid.metadata.uid.clone();
        core.on_pod_event(&added(PodObject(mid.clone())));
        let CycleOutcome::Preempt(p_mid) = core.schedule_one().unwrap() else {
            panic!("mid must preempt low");
        };
        assert_eq!(p_mid.nominated_node, "n1");
        assert_eq!(core.active_nomination("ns/mid"), Some("n1"));
        assert!(core.preemption_running("ns/mid"));

        // Unrelated Pod watch update (empty nominatedNodeName, RV < ack) MUST NOT clobber
        // the pending in-memory nomination!
        let mut mid_stale = mid.clone();
        mid_stale.metadata.resource_version = next_rv();
        mid_stale
            .metadata
            .annotations
            .get_or_insert_with(Default::default)
            .insert("note".to_owned(), "unrelated".to_owned());
        core.on_pod_event(&InformerEvent::Modified {
            old: Arc::new(PodObject(mid.clone())),
            new: Arc::new(PodObject(mid_stale.clone())),
        });
        assert_eq!(core.active_nomination("ns/mid"), Some("n1"));
        assert_eq!(core.snapshot().nominated_node(&mid_uid), Some("n1"));

        // Acknowledge nomination at RV 999999 -> stays pending until watch reaches >= 999999.
        core.on_preemption_done(
            "ns/mid",
            &mid_uid,
            p_mid.attempt_id,
            "n1",
            &PreemptionResult::Nominated {
                ack_rv: Some(999_999),
            },
        );
        assert_eq!(core.active_nomination("ns/mid"), Some("n1"));

        // Now watch delivers RV 999999 with nominatedNodeName="n1" -> clears active_nominations
        // while keeping snapshot nomination!
        let mut mid_acked = mid_stale;
        mid_acked.metadata.resource_version = "999999".to_owned();
        mid_acked.status.nominated_node_name = "n1".to_owned();
        core.on_pod_event(&InformerEvent::Modified {
            old: Arc::new(PodObject(mid)),
            new: Arc::new(PodObject(mid_acked)),
        });
        assert_eq!(core.active_nomination("ns/mid"), None);
        assert_eq!(core.snapshot().nominated_node(&mid_uid), Some("n1"));

        // Higher-priority preemptor `hi` on `n1` MUST clear `mid`'s nomination, re-activate
        // `mid` in the queue, and return `mid` in `clear_nominees`!
        let mut hi = pod("ns", "hi", "1500m", "1Gi");
        hi.spec.priority = Some(200);
        core.on_pod_event(&added(PodObject(hi)));
        let CycleOutcome::Preempt(p_hi) = core.schedule_one().unwrap() else {
            panic!("hi must preempt on n1");
        };
        assert_eq!(p_hi.nominated_node, "n1");
        assert_eq!(p_hi.clear_nominees.len(), 1);
        assert_eq!(p_hi.clear_nominees[0].key.as_ref(), "ns/mid");
        assert_eq!(core.snapshot().nominated_node(&mid_uid), None);

        // 2. VolumeFilter::filter_without_pods frees victim pod-referenced CSI slots while
        //    keeping live VolumeAttachment charges!
        let opts_vol = SchedulerOptions {
            default_spread: false,
            preemption: Some(PreemptionOptions::default()),
            volume_binding: Some(VolumeBindingOptions::default()),
            ..SchedulerOptions::default()
        };
        let mut vcore = SchedulerCore::new(&opts_vol, Arc::clone(&clock));
        vcore.on_node_event(&added(NodeObject(node("n1", "4", "8Gi"))));
        vcore.on_volume_event(&VolumeEvent::CsiNode(added(CsiNodeObject(CSINode {
            metadata: ObjectMeta {
                name: "n1".to_owned(),
                uid: "uid-csin-n1".to_owned(),
                resource_version: next_rv(),
                ..ObjectMeta::default()
            },
            spec: CSINodeSpec {
                drivers: Some(vec![CSINodeDriver {
                    name: "csi.example.com".to_owned(),
                    node_id: "n1".to_owned(),
                    allocatable: Some(Box::new(VolumeNodeResources { count: Some(1) })),
                    ..CSINodeDriver::default()
                }]),
            },
            ..CSINode::default()
        }))));
        let mk_bound_pvc_pv =
            |vcore: &mut SchedulerCore<Arc<FakeClock>>, name: &str, handle: &str| {
                let pv = PersistentVolume {
                    metadata: ObjectMeta {
                        name: format!("pv-{name}"),
                        uid: format!("uid-pv-{name}"),
                        resource_version: next_rv(),
                        ..ObjectMeta::default()
                    },
                    spec: PersistentVolumeSpec {
                        claim_ref: Some(Box::new(rk_api_core::core_v1::ObjectReference {
                            namespace: "ns".to_owned(),
                            name: format!("pvc-{name}"),
                            uid: format!("uid-pvc-{name}"),
                            ..rk_api_core::core_v1::ObjectReference::default()
                        })),
                        persistent_volume_source: PersistentVolumeSource {
                            csi: Some(Box::new(CSIPersistentVolumeSource {
                                driver: "csi.example.com".to_owned(),
                                volume_handle: handle.to_owned(),
                                ..CSIPersistentVolumeSource::default()
                            })),
                            ..PersistentVolumeSource::default()
                        },
                        ..PersistentVolumeSpec::default()
                    },
                    status: PersistentVolumeStatus {
                        phase: "Bound".to_owned(),
                        ..PersistentVolumeStatus::default()
                    },
                    ..PersistentVolume::default()
                };
                let pvc = PersistentVolumeClaim {
                    metadata: ObjectMeta {
                        namespace: "ns".to_owned(),
                        name: format!("pvc-{name}"),
                        uid: format!("uid-pvc-{name}"),
                        resource_version: next_rv(),
                        annotations: Some(smap(&[("pv.kubernetes.io/bind-completed", "yes")])),
                        ..ObjectMeta::default()
                    },
                    spec: PersistentVolumeClaimSpec {
                        volume_name: format!("pv-{name}"),
                        ..PersistentVolumeClaimSpec::default()
                    },
                    status: PersistentVolumeClaimStatus {
                        phase: "Bound".to_owned(),
                        ..PersistentVolumeClaimStatus::default()
                    },
                    ..PersistentVolumeClaim::default()
                };
                vcore.on_volume_event(&VolumeEvent::Pv(added(PvObject(pv))));
                vcore.on_volume_event(&VolumeEvent::Pvc(added(PvcObject(pvc))));
            };
        mk_bound_pvc_pv(&mut vcore, "low", "vol-low");
        mk_bound_pvc_pv(&mut vcore, "hi", "vol-hi");
        let with_pvc = |mut p: Pod, pvc: &str| {
            p.spec.volumes.push(Volume {
                name: "data".to_owned(),
                volume_source: VolumeSource {
                    persistent_volume_claim: Some(Box::new(PersistentVolumeClaimVolumeSource {
                        claim_name: pvc.to_owned(),
                        read_only: false,
                    })),
                    ..VolumeSource::default()
                },
            });
            p
        };
        let mut v_low = with_pvc(
            on_node(pod("ns", "v-low", "500m", "512Mi"), "n1"),
            "pvc-low",
        );
        v_low.spec.priority = Some(10);
        vcore.on_pod_event(&added(PodObject(v_low)));

        let mut v_hi = with_pvc(pod("ns", "v-hi", "500m", "512Mi"), "pvc-hi");
        v_hi.spec.priority = Some(100);
        vcore.on_pod_event(&added(PodObject(v_hi.clone())));
        // Without a live VolumeAttachment, removing `v-low` frees the 1 CSI slot -> preempts `v-low`!
        let CycleOutcome::Preempt(vp) = vcore.schedule_one().unwrap() else {
            panic!("removing v-low must free its pod-referenced CSI slot");
        };
        assert_eq!(vp.victims[0].name, "v-low");

        // Now add a live VolumeAttachment for `pv-low` on `n1`: live VolumeAttachment MUST
        // keep charging the CSI slot even with `v-low` removed -> Unschedulable (no candidate)!
        vcore.on_volume_event(&VolumeEvent::Attachment(added(VolumeAttachmentObject(
            VolumeAttachment {
                metadata: ObjectMeta {
                    name: "va-low".to_owned(),
                    uid: "uid-va-low".to_owned(),
                    resource_version: next_rv(),
                    ..ObjectMeta::default()
                },
                spec: VolumeAttachmentSpec {
                    attacher: "csi.example.com".to_owned(),
                    node_name: "n1".to_owned(),
                    source: VolumeAttachmentSource {
                        persistent_volume_name: Some("pv-low".to_owned()),
                        ..VolumeAttachmentSource::default()
                    },
                },
                ..VolumeAttachment::default()
            },
        ))));
        let mut v_hi2 = with_pvc(pod("ns", "v-hi2", "500m", "512Mi"), "pvc-hi");
        v_hi2.spec.priority = Some(100);
        vcore.on_pod_event(&added(PodObject(v_hi2)));
        assert!(
            matches!(
                vcore.schedule_one().unwrap(),
                CycleOutcome::Unschedulable(_)
            ),
            "live VolumeAttachment must keep charging CSI limit during preemption simulation"
        );

        // 3. Async preemption: failed victim DELETE is NOT counted in victims_evicted,
        //    emits PreemptionFailed, skips nomination, and requeues cleanly!
        let n1 = node("n1", "2", "4Gi");
        let mut victim = on_node(pod("ns", "victim-fail", "1500m", "1Gi"), "n1");
        victim.spec.priority = Some(10);
        let mut preemptor = pod("ns", "preemptor-fail", "1500m", "1Gi");
        preemptor.spec.priority = Some(100);
        let cluster = Cluster::new(&[n1], &[victim, preemptor]);
        let (_pdb_h, pdb_s) = MockWatchStream::pair();
        let (_pc_h, pc_s) = MockWatchStream::pair();
        cluster.router.pdbs.enqueue_watch(pdb_s);
        cluster.router.pcs.enqueue_watch(pc_s);
        // Inject error on DELETE of victim-fail!
        cluster.router.pods.inject_error(
            "/api/v1/namespaces/ns/pods/victim-fail",
            ClientError::transport("apiserver delete boom"),
        );
        let opts = SchedulerOptions {
            default_spread: false,
            preemption: Some(PreemptionOptions::default()),
            ..SchedulerOptions::default()
        };
        let (task, ctrl, mut obs_rx) = cluster.start_with(opts, None);
        let ev = tokio::time::timeout(Duration::from_secs(5), obs_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(ev, SchedulerEvent::PreemptionFailed { ref pod, .. } if pod == "ns/preemptor-fail"),
            "expected PreemptionFailed, got {ev:?}"
        );
        ctrl.shutdown();
        let stats = task.await.unwrap();
        assert_eq!(
            stats.victims_evicted, 0,
            "failed delete must not be counted"
        );
        assert_eq!(stats.preemption_failures, 1);
        assert!(
            !cluster.router.pods.recorded_calls().iter().any(|c| {
                c.verb == MockVerb::PatchSubresource
                    && c.path.ends_with("/pods/preemptor-fail/status")
            }),
            "must not publish nomination when victim deletion failed"
        );

        // 4. Async preemption cancellation mid-flight: preemptor is deleted while
        //    victim 1 is being evicted -> victim 2 is NEVER deleted and no nomination
        //    is published!
        let n1 = node("n1", "3", "6Gi");
        let mut v1 = on_node(pod("ns", "v1", "1000m", "1Gi"), "n1");
        v1.spec.priority = Some(20);
        let mut v2 = on_node(pod("ns", "v2", "1000m", "1Gi"), "n1");
        v2.spec.priority = Some(10);
        let mut pre_c = pod("ns", "preemptor-cancel", "2000m", "2Gi");
        pre_c.spec.priority = Some(100);
        let mut cluster_c = Cluster::new(&[n1], &[v1, v2, pre_c.clone()]);
        let (_pdb_h2, pdb_s2) = MockWatchStream::pair();
        let (_pc_h2, pc_s2) = MockWatchStream::pair();
        cluster_c.router.pdbs.enqueue_watch(pdb_s2);
        cluster_c.router.pcs.enqueue_watch(pc_s2);
        // Gate victim 1's DisruptionTarget patch so we can delete the preemptor
        // BEFORE victim 1's DELETE (and before victim 2)!
        let entered = Arc::new(tokio::sync::Notify::new());
        let gate = Arc::new(Semaphore::new(0));
        cluster_c.router.patch_entered = Some(Arc::clone(&entered));
        cluster_c.router.patch_gate = Some(Arc::clone(&gate));
        let opts_c = SchedulerOptions {
            default_spread: false,
            preemption: Some(PreemptionOptions::default()),
            ..SchedulerOptions::default()
        };
        let (task_c, ctrl_c, mut obs_rx_c) = cluster_c.start_with(opts_c, None);
        // Wait until preemption reaches victim 1's DisruptionTarget patch.
        tokio::time::timeout(Duration::from_secs(5), entered.notified())
            .await
            .unwrap();
        // Delete preemptor on watch -> cancels preemption token before victim 1 DELETE & victim 2!
        let mut del_pre = pre_c;
        del_pre.metadata.resource_version = next_rv();
        assert!(
            cluster_c
                .pod_watch
                .push_event(ClientWatchEvent::Deleted(raw(&PodObject(del_pre))))
        );
        // Give the scheduler loop a tick to process the delete & drop the cancel token, then release patch.
        tokio::time::sleep(Duration::from_millis(25)).await;
        gate.add_permits(4);
        let ev_c = tokio::time::timeout(Duration::from_secs(5), obs_rx_c.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            ev_c,
            SchedulerEvent::PreemptionCancelled {
                pod: "ns/preemptor-cancel".to_owned(),
            }
        );
        ctrl_c.shutdown();
        let stats_c = task_c.await.unwrap();
        assert_eq!(stats_c.preemptions_cancelled, 1);
        assert_eq!(
            stats_c.victims_evicted, 0,
            "cancelled before victim 1 DELETE"
        );
        assert!(
            !cluster_c
                .router
                .pods
                .recorded_calls()
                .iter()
                .any(|c| c.verb == MockVerb::Delete),
            "no victim DELETE may be issued after preemptor cancellation"
        );
    }

    // ========================================================================
    // Real in-process `rk-apiserver` integration tests (with_dynamic_resources)
    // ========================================================================

    fn api_node(name: &str, cpu: &str, mem: &str) -> Node {
        let mut n = node(name, cpu, mem);
        n.metadata.uid.clear();
        n.metadata.resource_version.clear();
        n
    }

    fn qty(s: &str) -> Quantity {
        Quantity::parse(s).unwrap()
    }

    fn api_client() -> rk_apiserver::LoopbackClient<rk_mvcc_cacher::MvccCacher> {
        let pipe = Arc::new(
            rk_apiserver::ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new())
                .with_dynamic_resources(),
        );
        rk_apiserver::LoopbackClient::new(pipe)
    }

    fn admin_ctx() -> RequestContext {
        RequestContext::new(Identity::new("system:admin").with_group("system:masters"))
    }

    async fn create_ns(
        client: &rk_apiserver::LoopbackClient<rk_mvcc_cacher::MvccCacher>,
        ctx: &RequestContext,
        name: &str,
    ) {
        let mut ns = Namespace::default();
        ns.metadata.name = name.to_owned();
        let _ = client
            .create_typed(ctx, &NamespaceObject(ns), &CreateOptions::default())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn apiserver_dra_finalizer_allocation_consumed_capacity_uuid_and_deleting_claim() {
        use rk_api_meta::RawExtension;
        use rk_api_resource::{
            CapacityRequestPolicy, CapacityRequestPolicyRange, CapacityRequirements,
            DeviceClaimConfiguration, DeviceClassConfiguration, DeviceConfiguration,
            DeviceToleration, OpaqueDeviceConfiguration,
        };
        use rk_scheduler_core::{DELETE_PROTECTION_FINALIZER, is_lowercase_uuid};

        let client = api_client();
        let ctx = admin_ctx();
        create_ns(&client, &ctx, "ns").await;

        let n1 = client
            .create_typed(
                &ctx,
                &NodeObject(api_node("n1", "4", "8Gi")),
                &CreateOptions::default(),
            )
            .await
            .unwrap()
            .0;

        // Create a real ResourceClaim in `rk-apiserver` with capacity request,
        // toleration, and claim-level opaque config.
        let mut claim = mk_claim("ns", "c-shared", "gpu", &[], 1, "ExactCount");
        claim.metadata.uid.clear();
        claim.metadata.resource_version.clear();
        if let Some(ex) = claim
            .spec
            .devices
            .requests
            .as_mut()
            .and_then(|r| r.first_mut())
            .and_then(|r| r.exactly.as_mut())
        {
            ex.capacity = Some(Box::new(CapacityRequirements {
                requests: Some([("memory".to_owned(), qty("300u"))].into_iter().collect()),
            }));
            ex.tolerations.push(DeviceToleration {
                key: "tier".to_owned(),
                operator: "Equal".to_owned(),
                value: "shared".to_owned(),
                effect: "NoSchedule".to_owned(),
                toleration_seconds: Some(60),
            });
        }
        claim.spec.devices.config.push(DeviceClaimConfiguration {
            requests: vec!["gpu".to_owned()],
            device_configuration: DeviceConfiguration {
                opaque: Some(Box::new(OpaqueDeviceConfiguration {
                    driver: "gpu.example.com".to_owned(),
                    parameters: RawExtension::new(br#"{"from":"claim"}"#.to_vec()),
                })),
            },
        });
        let claim = client
            .create_typed(&ctx, &ResourceClaimObject(claim), &CreateOptions::default())
            .await
            .unwrap()
            .0;

        let mut p1_raw = with_dra_claim(pod("ns", "p1", "500m", "512Mi"), "gpu", "c-shared");
        p1_raw.metadata.uid.clear();
        p1_raw.metadata.resource_version.clear();
        let p1 = client
            .create_typed(&ctx, &PodObject(p1_raw), &CreateOptions::default())
            .await
            .unwrap()
            .0;

        // DeviceClass + shareable ResourceSlice with requestPolicy (min=200u, step=200u, max=800u).
        let mut dc = mk_device_class("gpu", &["device.driver == \"gpu.example.com\""]);
        dc.spec.config.push(DeviceClassConfiguration {
            device_configuration: DeviceConfiguration {
                opaque: Some(Box::new(OpaqueDeviceConfiguration {
                    driver: "gpu.example.com".to_owned(),
                    parameters: RawExtension::new(br#"{"from":"class"}"#.to_vec()),
                })),
            },
        });
        let mut dev = mk_gpu_device("g0", "A100", "1m", true);
        dev.allow_multiple_allocations = Some(true);
        dev.taints.push(rk_api_resource::DeviceTaint {
            key: "tier".to_owned(),
            value: "shared".to_owned(),
            effect: "NoSchedule".to_owned(),
            time_added: None,
        });
        if let Some(cap) = dev.capacity.as_mut().and_then(|m| m.get_mut("memory")) {
            cap.request_policy = Some(Box::new(CapacityRequestPolicy {
                default: Some(qty("200u")),
                valid_values: Vec::new(),
                valid_range: Some(Box::new(CapacityRequestPolicyRange {
                    min: Some(qty("200u")),
                    max: Some(qty("800u")),
                    step: Some(qty("200u")),
                })),
            }));
        }
        let slice = mk_slice(
            "s1",
            "gpu.example.com",
            "n1",
            1,
            Some("n1"),
            None,
            vec![dev],
        );

        let clock = FakeClock::new();
        let mut core = SchedulerCore::new(&opts_preempt_dra(), Arc::clone(&clock));
        core.on_node_event(&added(NodeObject(n1)));
        core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(dc))));
        core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(slice))));
        core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
            claim.clone(),
        ))));
        core.on_pod_event(&added(PodObject(p1.clone())));

        let CycleOutcome::Bind(req) = core.schedule_one().unwrap() else {
            panic!("expected DRA bind");
        };
        let bind_res = Box::pin(prebind_and_bind_with_dra(
            &client,
            &ctx,
            &req,
            None,
            Some(DraOptions::default()),
        ))
        .await
        .expect("DRA PreBind + Pod bind must succeed against real rk-apiserver");
        assert!(bind_res.is_ok());

        // Inspect persisted ResourceClaim directly in real rk-apiserver:
        let stored_claim = client
            .get_typed::<ResourceClaimObject>(
                &ctx,
                NamespaceScope::namespaced("ns"),
                "c-shared",
                &GetOptions::default(),
            )
            .await
            .unwrap()
            .0;
        assert!(
            stored_claim
                .metadata
                .finalizers
                .contains(&DELETE_PROTECTION_FINALIZER.to_owned()),
            "delete-protection finalizer must be persisted on ResourceClaim"
        );
        let alloc = stored_claim
            .status
            .allocation
            .as_deref()
            .expect("status.allocation must be persisted");
        assert_eq!(alloc.devices.results.len(), 1);
        let r0 = &alloc.devices.results[0];
        let sid = r0.share_id.as_deref().expect("shareID must be set");
        assert!(
            is_lowercase_uuid(sid),
            "shareID must be lowercase UUID: {sid}"
        );
        // 300u rounded up by step=200u -> 400u persisted in consumedCapacity!
        let consumed = r0
            .consumed_capacity
            .as_ref()
            .and_then(|m| m.get("memory"))
            .expect("consumedCapacity.memory must be persisted");
        assert_eq!(rk_scheduler::quantity_nanos(consumed), 400_000);
        assert_eq!(r0.tolerations.len(), 1);
        assert_eq!(alloc.devices.config.len(), 2);
        assert_eq!(stored_claim.status.reserved_for.len(), 1);
        assert_eq!(stored_claim.status.reserved_for[0].uid, p1.metadata.uid);

        // Verify Pod is bound to n1 in real rk-apiserver:
        let stored_pod = client
            .get_typed::<PodObject>(
                &ctx,
                NamespaceScope::namespaced("ns"),
                "p1",
                &GetOptions::default(),
            )
            .await
            .unwrap()
            .0;
        assert_eq!(stored_pod.spec.node_name, "n1");

        // Complete the bind in SchedulerCore, then DELETE the ResourceClaim in rk-apiserver:
        // because of the delete-protection finalizer, rk-apiserver sets deletionTimestamp
        // without removing it. Feed that terminating claim to SchedulerCore: it MUST still
        // charge its 400u capacity (leaving only 600u out of 1m) until deallocated!
        core.on_bind_result(&req.key, &req.uid, req.attempt, BindOutcome::Bound);
        client
            .delete(
                &ctx,
                &ObjectRef::namespaced(ResourceClaimObject::gvr(), "ns", "c-shared"),
                &DeleteOptions::default(),
            )
            .await
            .unwrap();
        let deleting_claim = client
            .get_typed::<ResourceClaimObject>(
                &ctx,
                NamespaceScope::namespaced("ns"),
                "c-shared",
                &GetOptions::default(),
            )
            .await
            .unwrap()
            .0;
        assert!(deleting_claim.metadata.deletion_timestamp.is_some());
        core.on_dra_event(&DraEvent::ResourceClaim(InformerEvent::Modified {
            old: Arc::new(ResourceClaimObject(claim)),
            new: Arc::new(ResourceClaimObject(deleting_claim)),
        }));
        // New claim asking for 800u exceeds remaining 600u -> Unschedulable!
        let mut c2 = mk_claim("ns", "c-too-big", "gpu", &[], 1, "ExactCount");
        if let Some(ex) = c2
            .spec
            .devices
            .requests
            .as_mut()
            .and_then(|r| r.first_mut())
            .and_then(|r| r.exactly.as_mut())
        {
            ex.capacity = Some(Box::new(CapacityRequirements {
                requests: Some([("memory".to_owned(), qty("800u"))].into_iter().collect()),
            }));
            ex.tolerations.push(DeviceToleration {
                key: "tier".to_owned(),
                operator: "Equal".to_owned(),
                value: "shared".to_owned(),
                effect: "NoSchedule".to_owned(),
                toleration_seconds: None,
            });
        }
        core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(c2))));
        core.on_pod_event(&added(PodObject(with_dra_claim(
            pod("ns", "p2", "500m", "512Mi"),
            "gpu",
            "c-too-big",
        ))));
        assert!(
            matches!(core.schedule_one().unwrap(), CycleOutcome::Unschedulable(_)),
            "allocated claim with deletionTimestamp must still consume 400u capacity"
        );
    }

    #[tokio::test]
    async fn apiserver_out_of_order_pod_bind_vs_claim_informer_delivery() {
        let client = api_client();
        let ctx = admin_ctx();
        create_ns(&client, &ctx, "ns").await;

        let n1 = client
            .create_typed(
                &ctx,
                &NodeObject(api_node("n1", "4", "8Gi")),
                &CreateOptions::default(),
            )
            .await
            .unwrap()
            .0;
        let mut c1_raw = mk_claim("ns", "c1", "gpu", &[], 1, "ExactCount");
        c1_raw.metadata.uid.clear();
        c1_raw.metadata.resource_version.clear();
        let c1 = client
            .create_typed(
                &ctx,
                &ResourceClaimObject(c1_raw),
                &CreateOptions::default(),
            )
            .await
            .unwrap()
            .0;
        let mut c2_raw = mk_claim("ns", "c2", "gpu", &[], 1, "ExactCount");
        c2_raw.metadata.uid.clear();
        c2_raw.metadata.resource_version.clear();
        let c2 = client
            .create_typed(
                &ctx,
                &ResourceClaimObject(c2_raw),
                &CreateOptions::default(),
            )
            .await
            .unwrap()
            .0;
        let mut p1_raw = with_dra_claim(pod("ns", "p1", "500m", "512Mi"), "gpu", "c1");
        p1_raw.metadata.uid.clear();
        p1_raw.metadata.resource_version.clear();
        let p1 = client
            .create_typed(&ctx, &PodObject(p1_raw), &CreateOptions::default())
            .await
            .unwrap()
            .0;
        let mut p2_raw = with_dra_claim(pod("ns", "p2", "500m", "512Mi"), "gpu", "c2");
        p2_raw.metadata.uid.clear();
        p2_raw.metadata.resource_version.clear();
        let p2 = client
            .create_typed(&ctx, &PodObject(p2_raw), &CreateOptions::default())
            .await
            .unwrap()
            .0;

        let clock = FakeClock::new();
        let mut core = SchedulerCore::new(&opts_preempt_dra(), Arc::clone(&clock));
        core.on_node_event(&added(NodeObject(n1)));
        core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(
            mk_device_class("gpu", &[]),
        ))));
        core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
            mk_slice(
                "s1",
                "gpu.example.com",
                "n1",
                1,
                Some("n1"),
                None,
                vec![mk_gpu_device("g0", "A100", "40Gi", true)],
            ),
        ))));
        core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
            c1.clone(),
        ))));
        core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(c2))));
        core.on_pod_event(&added(PodObject(p1.clone())));

        let CycleOutcome::Bind(req1) = core.schedule_one().unwrap() else {
            panic!("p1 must bind");
        };
        assert_eq!(core.dra_attempts_in_flight(), 1);
        Box::pin(prebind_and_bind_with_dra(
            &client,
            &ctx,
            &req1,
            None,
            Some(DraOptions::default()),
        ))
        .await
        .unwrap()
        .unwrap();

        // Out-of-order: Pod watch delivers bound `p1` BEFORE `on_bind_completion` AND
        // BEFORE the ResourceClaim informer delivers updated `c1`!
        let bound_p1 = client
            .get_typed::<PodObject>(
                &ctx,
                NamespaceScope::namespaced("ns"),
                "p1",
                &GetOptions::default(),
            )
            .await
            .unwrap()
            .0;
        core.on_pod_event(&InformerEvent::Modified {
            old: Arc::new(PodObject(p1)),
            new: Arc::new(PodObject(bound_p1)),
        });
        assert_eq!(core.take_watch_confirmed().len(), 1);

        // Now `on_bind_completion` arrives (returns AlreadyConfirmed): it MUST still
        // move c1's persisted write (UID + returned RV) into persisted overrides and
        // drop `dra_attempts` without leaking!
        let comp =
            core.on_bind_completion(&req1.key, &req1.uid, req1.attempt, BindOutcome::Bound, None);
        assert_eq!(comp, BindCompletion::AlreadyConfirmed);
        assert_eq!(core.dra_attempts_in_flight(), 0);
        assert_eq!(core.dra_state().unwrap().core().num_assumed_claims(), 0);
        assert_eq!(core.dra_state().unwrap().core().num_persisted_pending(), 1);

        // Claim informer still hasn't delivered updated c1, yet p2 MUST NOT double-book g0!
        core.on_pod_event(&added(PodObject(p2)));
        assert!(
            matches!(core.schedule_one().unwrap(), CycleOutcome::Unschedulable(_)),
            "persisted claim override must prevent double-booking until claim informer catches up"
        );

        // Once the ResourceClaim informer delivers the updated claim from rk-apiserver,
        // the persisted override is retired cleanly!
        let updated_c1 = client
            .get_typed::<ResourceClaimObject>(
                &ctx,
                NamespaceScope::namespaced("ns"),
                "c1",
                &GetOptions::default(),
            )
            .await
            .unwrap()
            .0;
        core.on_dra_event(&DraEvent::ResourceClaim(InformerEvent::Modified {
            old: Arc::new(ResourceClaimObject(c1)),
            new: Arc::new(ResourceClaimObject(updated_c1)),
        }));
        assert_eq!(core.dra_state().unwrap().core().num_persisted_pending(), 0);
    }

    #[tokio::test]
    async fn apiserver_partial_prebind_cancellation_rollback_and_replacement_uid_safety() {
        let client = api_client();
        let ctx = admin_ctx();
        create_ns(&client, &ctx, "ns").await;

        let n1 = client
            .create_typed(
                &ctx,
                &NodeObject(api_node("n1", "4", "8Gi")),
                &CreateOptions::default(),
            )
            .await
            .unwrap()
            .0;
        let mut c1_raw = mk_claim("ns", "c1", "gpu", &[], 1, "ExactCount");
        c1_raw.metadata.uid.clear();
        c1_raw.metadata.resource_version.clear();
        let c1 = client
            .create_typed(
                &ctx,
                &ResourceClaimObject(c1_raw),
                &CreateOptions::default(),
            )
            .await
            .unwrap()
            .0;
        let mut c2_raw = mk_claim("ns", "c2", "gpu", &[], 1, "ExactCount");
        c2_raw.metadata.uid.clear();
        c2_raw.metadata.resource_version.clear();
        let c2 = client
            .create_typed(
                &ctx,
                &ResourceClaimObject(c2_raw),
                &CreateOptions::default(),
            )
            .await
            .unwrap()
            .0;
        let mut p_raw = pod("ns", "p-two", "500m", "512Mi");
        p_raw.metadata.uid.clear();
        p_raw.metadata.resource_version.clear();
        p_raw.spec.resource_claims = vec![
            PodResourceClaim {
                name: "g1".to_owned(),
                resource_claim_name: Some("c1".to_owned()),
                resource_claim_template_name: None,
            },
            PodResourceClaim {
                name: "g2".to_owned(),
                resource_claim_name: Some("c2".to_owned()),
                resource_claim_template_name: None,
            },
        ];
        let p = client
            .create_typed(&ctx, &PodObject(p_raw), &CreateOptions::default())
            .await
            .unwrap()
            .0;

        let clock = FakeClock::new();
        let mut core = SchedulerCore::new(&opts_preempt_dra(), Arc::clone(&clock));
        core.on_node_event(&added(NodeObject(n1)));
        core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(
            mk_device_class("gpu", &[]),
        ))));
        core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
            mk_slice(
                "s1",
                "gpu.example.com",
                "n1",
                1,
                Some("n1"),
                None,
                vec![
                    mk_gpu_device("g0", "A100", "40Gi", true),
                    mk_gpu_device("g1", "A100", "40Gi", true),
                ],
            ),
        ))));
        core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
            c1.clone(),
        ))));
        core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
            c2.clone(),
        ))));
        core.on_pod_event(&added(PodObject(p)));

        let CycleOutcome::Bind(req) = core.schedule_one().unwrap() else {
            panic!("expected bind");
        };
        let plan = req.dra.as_ref().unwrap();
        assert_eq!(plan.updates.len(), 2);

        // Delete c2 in real rk-apiserver BEFORE PreBind runs so c1 succeeds (finalizer +
        // status.allocation + reservedFor) and c2 fails partway through!
        client
            .delete(
                &ctx,
                &ObjectRef::namespaced(ResourceClaimObject::gvr(), "ns", "c2"),
                &DeleteOptions::default(),
            )
            .await
            .unwrap();
        let err = Box::pin(prebind_and_bind_with_dra(
            &client,
            &ctx,
            &req,
            None,
            Some(DraOptions::default()),
        ))
        .await
        .expect_err("PreBind must fail when c2 is missing and roll back c1");
        assert!(err.contains("c2"), "{err}");

        // Verify c1 was COMPLETELY rolled back in real rk-apiserver (allocation cleared,
        // reservedFor empty, delete-protection finalizer removed)!
        let rolled = client
            .get_typed::<ResourceClaimObject>(
                &ctx,
                NamespaceScope::namespaced("ns"),
                "c1",
                &GetOptions::default(),
            )
            .await
            .unwrap()
            .0;
        assert!(rolled.status.allocation.is_none());
        assert!(rolled.status.reserved_for.is_empty());
        assert!(rolled.metadata.finalizers.is_empty());

        // Replacement-claim UID safety: re-write c1, then delete c1 and recreate a NEW
        // claim named `c1` with a DIFFERENT UID and another pod's allocation in real
        // rk-apiserver. Rolling back the old plan MUST NOT touch the replacement claim!
        let mut plan_c1_only = (**plan).clone();
        plan_c1_only.updates.truncate(1);
        plan_c1_only.updates[0].claim = Arc::new(rolled.clone());
        plan_c1_only.log = Arc::new(std::sync::Mutex::new(rk_scheduler::DraWriteLog {
            consumer_uid: plan.consumer.uid.clone(),
            ..rk_scheduler::DraWriteLog::default()
        }));
        bind_pod_dra(&client, &ctx, &plan_c1_only, DraOptions::default())
            .await
            .unwrap();
        // Remove finalizer + delete old c1, create replacement c1 with new UID & foreign allocation.
        let mut del_c1 = client
            .get_typed::<ResourceClaimObject>(
                &ctx,
                NamespaceScope::namespaced("ns"),
                "c1",
                &GetOptions::default(),
            )
            .await
            .unwrap()
            .0;
        del_c1.metadata.finalizers.clear();
        client
            .update_typed(
                &ctx,
                &ResourceClaimObject(del_c1),
                &UpdateOptions::default(),
            )
            .await
            .unwrap();
        client
            .delete(
                &ctx,
                &ObjectRef::namespaced(ResourceClaimObject::gvr(), "ns", "c1"),
                &DeleteOptions::default(),
            )
            .await
            .unwrap();
        let mut repl_raw = mk_claim("ns", "c1", "gpu", &[], 1, "ExactCount");
        repl_raw.metadata.uid.clear();
        repl_raw.metadata.resource_version.clear();
        let mut repl = client
            .create_typed(
                &ctx,
                &ResourceClaimObject(repl_raw),
                &CreateOptions::default(),
            )
            .await
            .unwrap()
            .0;
        assert_ne!(repl.metadata.uid, c1.metadata.uid);
        repl.status.allocation = Some(Box::new(rk_api_resource::AllocationResult {
            devices: rk_api_resource::DeviceAllocationResult {
                results: vec![rk_api_resource::DeviceRequestAllocationResult {
                    request: "gpu".to_owned(),
                    driver: "gpu.example.com".to_owned(),
                    pool: "n1".to_owned(),
                    device: "g0".to_owned(),
                    ..rk_api_resource::DeviceRequestAllocationResult::default()
                }],
                config: Vec::new(),
            },
            ..rk_api_resource::AllocationResult::default()
        }));
        repl.status
            .reserved_for
            .push(ResourceClaimConsumerReference {
                api_group: String::new(),
                resource: "pods".to_owned(),
                name: "foreign".to_owned(),
                uid: "uid-foreign".to_owned(),
            });
        client
            .update_status(
                &ctx,
                &ResourceClaimObject(repl.clone()),
                &UpdateOptions::default(),
            )
            .await
            .unwrap();

        rollback_dra_claims(&client, &ctx, &plan_c1_only, DraOptions::default()).await;
        let after = client
            .get_typed::<ResourceClaimObject>(
                &ctx,
                NamespaceScope::namespaced("ns"),
                "c1",
                &GetOptions::default(),
            )
            .await
            .unwrap()
            .0;
        assert_eq!(after.metadata.uid, repl.metadata.uid);
        assert_eq!(after.status.reserved_for.len(), 1);
        assert_eq!(after.status.reserved_for[0].uid, "uid-foreign");

        // Shared `reservedFor` preservation on real rk-apiserver:
        // write allocation + consumer for our pod, concurrently append a second consumer,
        // then roll back our attempt -> ONLY our consumer is removed; the other consumer,
        // status.allocation, and delete-protection finalizer MUST all remain intact!
        let mut plan_shared = (**plan).clone();
        plan_shared.updates.truncate(1);
        let mut repl_clean = client
            .get_typed::<ResourceClaimObject>(
                &ctx,
                NamespaceScope::namespaced("ns"),
                "c1",
                &GetOptions::default(),
            )
            .await
            .unwrap()
            .0;
        repl_clean.status.reserved_for.clear();
        repl_clean.status.allocation = None;
        let repl_clean = client
            .update_status(
                &ctx,
                &ResourceClaimObject(repl_clean),
                &UpdateOptions::default(),
            )
            .await
            .unwrap()
            .0;
        plan_shared.updates[0].claim = Arc::new(repl_clean);
        plan_shared.log = Arc::new(std::sync::Mutex::new(rk_scheduler::DraWriteLog {
            consumer_uid: plan.consumer.uid.clone(),
            ..rk_scheduler::DraWriteLog::default()
        }));
        bind_pod_dra(&client, &ctx, &plan_shared, DraOptions::default())
            .await
            .unwrap();
        let mut with_other = client
            .get_typed::<ResourceClaimObject>(
                &ctx,
                NamespaceScope::namespaced("ns"),
                "c1",
                &GetOptions::default(),
            )
            .await
            .unwrap()
            .0;
        with_other
            .status
            .reserved_for
            .push(ResourceClaimConsumerReference {
                api_group: String::new(),
                resource: "pods".to_owned(),
                name: "other-pod".to_owned(),
                uid: "uid-other-pod".to_owned(),
            });
        client
            .update_status(
                &ctx,
                &ResourceClaimObject(with_other),
                &UpdateOptions::default(),
            )
            .await
            .unwrap();
        rollback_dra_claims(&client, &ctx, &plan_shared, DraOptions::default()).await;
        let preserved = client
            .get_typed::<ResourceClaimObject>(
                &ctx,
                NamespaceScope::namespaced("ns"),
                "c1",
                &GetOptions::default(),
            )
            .await
            .unwrap()
            .0;
        assert_eq!(preserved.status.reserved_for.len(), 1);
        assert_eq!(preserved.status.reserved_for[0].uid, "uid-other-pod");
        assert!(
            preserved.status.allocation.is_some(),
            "allocation must stay while other reservedFor consumer remains"
        );
        assert!(
            !preserved.metadata.finalizers.is_empty(),
            "finalizer must stay while allocation remains"
        );
    }

    #[tokio::test]
    async fn apiserver_preemption_disruption_target_keep_nomination_and_bind() {
        let client = api_client();
        let ctx = admin_ctx();
        create_ns(&client, &ctx, "ns").await;

        let _ = client
            .create_typed(
                &ctx,
                &NodeObject(api_node("n1", "2", "4Gi")),
                &CreateOptions::default(),
            )
            .await
            .unwrap();
        // Victim has a finalizer so DELETE sets deletionTimestamp (terminating) rather
        // than vanishing instantaneously, letting us verify DisruptionTarget=True AND
        // KeepNomination against the live rk-apiserver!
        let mut low = on_node(pod("ns", "victim", "1500m", "1Gi"), "n1");
        low.metadata.uid.clear();
        low.metadata.resource_version.clear();
        low.metadata.finalizers.push("test.rk/hold".to_owned());
        low.spec.priority = Some(10);
        let _ = client
            .create_typed(&ctx, &PodObject(low), &CreateOptions::default())
            .await
            .unwrap();

        let mut hi = pod("ns", "preemptor", "1500m", "1Gi");
        hi.metadata.uid.clear();
        hi.metadata.resource_version.clear();
        hi.spec.priority = Some(100);
        let _ = client
            .create_typed(&ctx, &PodObject(hi), &CreateOptions::default())
            .await
            .unwrap();

        let (obs_tx, mut obs_rx) = mpsc::channel(64);
        let opts = SchedulerOptions {
            default_spread: false,
            preemption: Some(PreemptionOptions::default()),
            ..SchedulerOptions::default()
        };
        let sched = Scheduler::new(client.clone(), opts)
            .unwrap()
            .with_context(ctx.clone())
            .with_observer(obs_tx);
        let ctrl = ShutdownController::new();
        let sig = ctrl.signal();
        let task = tokio::spawn(async move { sched.run(sig).await.unwrap() });

        // Wait for Preempted event from live rk-apiserver run!
        let ev = tokio::time::timeout(Duration::from_secs(10), obs_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            ev,
            SchedulerEvent::Preempted {
                pod: "ns/preemptor".to_owned(),
                nominated_node: "n1".to_owned(),
                victims: vec!["ns/victim".to_owned()],
            }
        );

        // Verify victim in real rk-apiserver has BOTH DisruptionTarget=True
        // (reason=PreemptionByScheduler) AND deletionTimestamp set!
        let mut victim_stored = client
            .get_typed::<PodObject>(
                &ctx,
                NamespaceScope::namespaced("ns"),
                "victim",
                &GetOptions::default(),
            )
            .await
            .unwrap()
            .0;
        assert!(
            victim_stored.metadata.deletion_timestamp.is_some(),
            "victim must be terminating"
        );
        assert!(
            victim_stored.status.conditions.iter().any(|c| {
                c.type_ == "DisruptionTarget"
                    && c.status == "True"
                    && c.reason == rk_scheduler::REASON_PREEMPTION_BY_SCHEDULER
            }),
            "victim must carry DisruptionTarget=True (PreemptionByScheduler): {:?}",
            victim_stored.status.conditions
        );

        // Verify preemptor in real rk-apiserver has status.nominatedNodeName == "n1"!
        let preemptor_stored = client
            .get_typed::<PodObject>(
                &ctx,
                NamespaceScope::namespaced("ns"),
                "preemptor",
                &GetOptions::default(),
            )
            .await
            .unwrap()
            .0;
        assert_eq!(preemptor_stored.status.nominated_node_name, "n1");

        // Simulate kubelet finishing graceful termination: clear finalizer and
        // complete deletion with gracePeriodSeconds=0 -> preemptor wakes up and binds to n1!
        victim_stored.metadata.finalizers.clear();
        client
            .update_typed(&ctx, &PodObject(victim_stored), &UpdateOptions::default())
            .await
            .unwrap();
        let force_del = DeleteOptions {
            grace_period_seconds: Some(0),
            ..DeleteOptions::default()
        };
        client
            .delete(
                &ctx,
                &ObjectRef::namespaced(PodObject::gvr(), "ns", "victim"),
                &force_del,
            )
            .await
            .unwrap();

        let bound_ev = loop {
            let e = tokio::time::timeout(Duration::from_secs(10), obs_rx.recv())
                .await
                .unwrap()
                .unwrap();
            if matches!(e, SchedulerEvent::Bound { .. }) {
                break e;
            }
        };
        assert_eq!(
            bound_ev,
            SchedulerEvent::Bound {
                pod: "ns/preemptor".to_owned(),
                node: "n1".to_owned(),
            }
        );
        let bound_pod = client
            .get_typed::<PodObject>(
                &ctx,
                NamespaceScope::namespaced("ns"),
                "preemptor",
                &GetOptions::default(),
            )
            .await
            .unwrap()
            .0;
        assert_eq!(bound_pod.spec.node_name, "n1");

        ctrl.shutdown();
        let stats = task.await.unwrap();
        assert_eq!(stats.preemptions, 1);
        assert_eq!(stats.victims_evicted, 1);
        assert_eq!(stats.bound, 1);
    }

    // ========================================================================
    // R3 Comprehensive Regression Tests (all 14 P1s + 5 P2s)
    // ========================================================================

    /// P1-1: Real in-process `rk-apiserver` test — schedule pod for node A using
    /// an already-allocated claim on node A; before PreBind, deallocate the
    /// claim and reallocate the SAME claim UID to node B. PreBind MUST REJECT
    /// the write instead of appending the node-A pod to node B's allocation!
    #[tokio::test]
    async fn apiserver_r3_prebind_rejects_reallocated_claim_to_other_node() {
        use rk_api_core::core_v1::{NodeSelector, NodeSelectorRequirement, NodeSelectorTerm};
        use rk_api_resource::{
            AllocationResult, DeviceAllocationResult, DeviceRequestAllocationResult,
        };
        use rk_scheduler_core::DELETE_PROTECTION_FINALIZER;

        let client = api_client();
        let ctx = admin_ctx();
        create_ns(&client, &ctx, "ns").await;

        let node_a = client
            .create_typed(
                &ctx,
                &NodeObject(api_node("node-a", "4", "8Gi")),
                &CreateOptions::default(),
            )
            .await
            .unwrap()
            .0;
        let node_b = client
            .create_typed(
                &ctx,
                &NodeObject(api_node("node-b", "4", "8Gi")),
                &CreateOptions::default(),
            )
            .await
            .unwrap()
            .0;

        let mut claim_raw = mk_claim("ns", "c-rebind", "gpu", &[], 1, "ExactCount");
        claim_raw.metadata.uid.clear();
        claim_raw.metadata.resource_version.clear();
        let mut claim = client
            .create_typed(
                &ctx,
                &ResourceClaimObject(claim_raw),
                &CreateOptions::default(),
            )
            .await
            .unwrap()
            .0;
        let claim_uid = claim.metadata.uid.clone();

        let mk_node_alloc = |node_name: &str, dev: &str, ts_sec: i64| AllocationResult {
            devices: DeviceAllocationResult {
                results: vec![DeviceRequestAllocationResult {
                    request: "gpu".to_owned(),
                    driver: "gpu.example.com".to_owned(),
                    pool: node_name.to_owned(),
                    device: dev.to_owned(),
                    ..DeviceRequestAllocationResult::default()
                }],
                config: Vec::new(),
            },
            node_selector: Some(Box::new(NodeSelector {
                node_selector_terms: Some(vec![NodeSelectorTerm {
                    match_expressions: Vec::new(),
                    match_fields: vec![NodeSelectorRequirement {
                        key: "metadata.name".to_owned(),
                        operator: "In".to_owned(),
                        values: vec![node_name.to_owned()],
                    }],
                }]),
            })),
            allocation_timestamp: Some(Time::from_unix_seconds(ts_sec)),
        };

        // Allocate claim to node-a initially.
        claim
            .metadata
            .finalizers
            .push(DELETE_PROTECTION_FINALIZER.to_owned());
        claim = client
            .update_typed(&ctx, &ResourceClaimObject(claim), &UpdateOptions::default())
            .await
            .unwrap()
            .0;
        claim.status.allocation = Some(Box::new(mk_node_alloc("node-a", "gpu-a", 1_700_000_001)));
        claim = client
            .update_status(&ctx, &ResourceClaimObject(claim), &UpdateOptions::default())
            .await
            .unwrap()
            .0;

        // Schedule pod-a onto node-a using this allocated claim.
        let mut core = SchedulerCore::new(&opts_preempt_dra(), Arc::new(FakeClock::new()));
        core.on_node_event(&added(NodeObject(node_a)));
        core.on_node_event(&added(NodeObject(node_b)));
        core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(
            mk_device_class("gpu", &[]),
        ))));
        core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
            claim.clone(),
        ))));

        let p = with_dra_claim(pod("ns", "pod-a", "500m", "512Mi"), "gpu", "c-rebind");
        let pod_uid = p.metadata.uid.clone();
        core.on_pod_event(&added(PodObject(p)));
        let CycleOutcome::Bind(req) = core.schedule_one().unwrap() else {
            panic!("expected bind on node-a");
        };
        assert_eq!(req.node, "node-a");
        let plan = req
            .dra
            .as_deref()
            .expect("expected existing-claim PreBind update");

        // Before PreBind runs: deallocate claim and reallocate SAME claim UID to node-b!
        let mut dealloc = claim.clone();
        dealloc.status.allocation = None;
        dealloc.status.reserved_for.clear();
        let mut realloc = client
            .update_status(
                &ctx,
                &ResourceClaimObject(dealloc),
                &UpdateOptions::default(),
            )
            .await
            .unwrap()
            .0;
        assert_eq!(realloc.metadata.uid, claim_uid);
        realloc.status.allocation = Some(Box::new(mk_node_alloc("node-b", "gpu-b", 1_700_000_002)));
        let realloc = client
            .update_status(
                &ctx,
                &ResourceClaimObject(realloc),
                &UpdateOptions::default(),
            )
            .await
            .unwrap()
            .0;
        assert_eq!(realloc.metadata.uid, claim_uid);

        // PreBind hits 409 conflict, refreshes claim via GET, sees node-b allocation != node-a
        // allocation, and MUST REJECT instead of appending pod-a to node-b's allocation!
        let err = bind_pod_dra(&client, &ctx, plan, DraOptions::default())
            .await
            .expect_err("PreBind MUST reject reallocated claim on conflict retry");
        assert!(
            err.contains("allocation changed") || err.contains("no longer allocated"),
            "unexpected PreBind error: {err}"
        );

        let stored = client
            .get_typed::<ResourceClaimObject>(
                &ctx,
                NamespaceScope::namespaced("ns"),
                "c-rebind",
                &GetOptions::default(),
            )
            .await
            .unwrap()
            .0;
        assert!(
            !stored.status.reserved_for.iter().any(|r| r.uid == pod_uid),
            "node-a pod must NOT be appended to node-b allocation: {:?}",
            stored.status.reserved_for
        );
        assert_eq!(
            stored.status.allocation.as_deref().unwrap().devices.results[0].device,
            "gpu-b"
        );
    }

    /// P1-3 through `Scheduler::run` against the real in-process
    /// `rk-apiserver`: the claim's first `/status` write is lost before it
    /// reaches the server and every claim `GET` fails for a while, so only
    /// the run loop's recovery of the unresolved write can settle it (R4:
    /// fence the unchanged claim, roll the attempt back, release). Without
    /// it the pod's retries would keep treating the claim as allocated and
    /// fail PreBind forever. (The unit-level cases — unchanged claim, landed
    /// write, `404`, newer watch event — live in the `r4` module below.)
    #[tokio::test]
    async fn apiserver_r3_run_rereads_unresolved_claim_write_and_recovers() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let client = api_client();
        let ctx = admin_ctx();
        create_ns(&client, &ctx, "ns").await;
        client
            .create_typed(
                &ctx,
                &NodeObject(api_node("n1", "4", "8Gi")),
                &CreateOptions::default(),
            )
            .await
            .unwrap();
        let mut dc_gpu = mk_device_class("gpu", &[]);
        dc_gpu.metadata.uid.clear();
        dc_gpu.metadata.resource_version.clear();
        client
            .create_typed(&ctx, &DeviceClassObject(dc_gpu), &CreateOptions::default())
            .await
            .unwrap();
        let mut slice = mk_slice(
            "s-n1",
            "gpu.example.com",
            "n1",
            1,
            Some("n1"),
            None,
            vec![Device {
                name: "g0".to_owned(),
                ..Device::default()
            }],
        );
        slice.metadata.uid.clear();
        slice.metadata.resource_version.clear();
        client
            .create_typed(&ctx, &ResourceSliceObject(slice), &CreateOptions::default())
            .await
            .unwrap();
        let mut claim_raw = mk_claim("ns", "c-lost", "gpu", &[], 1, "ExactCount");
        claim_raw.metadata.uid.clear();
        claim_raw.metadata.resource_version.clear();
        client
            .create_typed(
                &ctx,
                &ResourceClaimObject(claim_raw),
                &CreateOptions::default(),
            )
            .await
            .unwrap();
        let mut pod_raw = with_dra_claim(pod("ns", "p-lost", "500m", "512Mi"), "gpu", "c-lost");
        pod_raw.metadata.uid.clear();
        pod_raw.metadata.resource_version.clear();
        let created_pod = client
            .create_typed(&ctx, &PodObject(pod_raw), &CreateOptions::default())
            .await
            .unwrap()
            .0;

        // The first claim status write is lost; from then on the next three
        // claim GETs fail (the rollback's reconciliation and two re-reads).
        let status_writes = Arc::new(AtomicUsize::new(0));
        let failing_gets = Arc::new(AtomicUsize::new(0));
        let claim_gets = Arc::new(AtomicUsize::new(0));
        let (writes, failing, gets) = (
            Arc::clone(&status_writes),
            Arc::clone(&failing_gets),
            Arc::clone(&claim_gets),
        );
        let wrapped = FaultyApi::new(client.clone(), move |verb, target, sub| {
            if target.gvr.resource != "resourceclaims" {
                return None;
            }
            match verb {
                ApiVerb::UpdateSubresource
                    if sub == Some(&rk_client_api::Subresource::Status)
                        && writes.fetch_add(1, Ordering::SeqCst) == 0 =>
                {
                    failing.store(3, Ordering::SeqCst);
                    Some(ClientError::timeout("status request lost"))
                }
                ApiVerb::Get => {
                    gets.fetch_add(1, Ordering::SeqCst);
                    take_fault(&failing).then(|| ClientError::transport("claim GET failed"))
                }
                _ => None,
            }
        });
        let (obs_tx, mut obs_rx) = mpsc::channel(32);
        let opts = SchedulerOptions {
            default_spread: false,
            dra: Some(DraOptions::default()),
            ..SchedulerOptions::default()
        };
        let sched = Scheduler::new(wrapped, opts)
            .unwrap()
            .with_context(ctx.clone())
            .with_observer(obs_tx);
        let ctrl = ShutdownController::new();
        let sig = ctrl.signal();
        let task = tokio::spawn(async move { sched.run(sig).await.unwrap() });

        let mut failed = 0;
        loop {
            let ev = tokio::time::timeout(Duration::from_secs(30), obs_rx.recv())
                .await
                .expect("the pod must bind once the unresolved write is re-read")
                .unwrap();
            match ev {
                SchedulerEvent::BindFailed { ref pod, .. } if pod == "ns/p-lost" => failed += 1,
                SchedulerEvent::Bound { ref pod, ref node } => {
                    assert_eq!((pod.as_str(), node.as_str()), ("ns/p-lost", "n1"));
                    break;
                }
                // While its claim's write is being settled the pod is
                // parked as unschedulable.
                SchedulerEvent::Unschedulable { ref pod, .. }
                | SchedulerEvent::ReportObsolete { ref pod }
                    if pod == "ns/p-lost" => {}
                other => panic!("unexpected event {other:?}"),
            }
        }
        assert!(
            failed >= 1,
            "the lost status write must fail the first bind"
        );
        assert_eq!(failing_gets.load(Ordering::SeqCst), 0);
        assert!(
            claim_gets.load(Ordering::SeqCst) >= 4,
            "the unresolved write must be re-read until a GET succeeds"
        );
        let stored = client
            .get_typed::<ResourceClaimObject>(
                &ctx,
                NamespaceScope::namespaced("ns"),
                "c-lost",
                &GetOptions::default(),
            )
            .await
            .unwrap()
            .0;
        let alloc = stored.status.allocation.as_deref().expect("allocated");
        assert_eq!(alloc.devices.results[0].device, "g0");
        assert_eq!(stored.status.reserved_for.len(), 1);
        assert_eq!(stored.status.reserved_for[0].uid, created_pod.metadata.uid);

        ctrl.shutdown();
        let stats = task.await.unwrap();
        assert_eq!(stats.bound, 1);
    }

    /// P1-4 against the real in-process `rk-apiserver`: rollback clears
    /// `status.allocation` only when it equals, in full, the
    /// `AllocationResult` this attempt's status write persisted. A claim
    /// deallocated and allocated again with the very same device (`g0`) but
    /// another `allocationTimestamp` or `devices.config` is somebody else's
    /// allocation and survives; the identical one is cleared.
    #[tokio::test]
    async fn apiserver_r3_rollback_requires_full_allocation_equality() {
        let client = api_client();
        let ctx = admin_ctx();
        create_ns(&client, &ctx, "ns").await;
        let n1 = client
            .create_typed(
                &ctx,
                &NodeObject(api_node("n1", "4", "8Gi")),
                &CreateOptions::default(),
            )
            .await
            .unwrap()
            .0;

        let mut claim_raw = mk_claim("ns", "c-rb", "gpu", &[], 1, "ExactCount");
        claim_raw.metadata.uid.clear();
        claim_raw.metadata.resource_version.clear();
        let claim = client
            .create_typed(
                &ctx,
                &ResourceClaimObject(claim_raw),
                &CreateOptions::default(),
            )
            .await
            .unwrap()
            .0;

        let mut core = SchedulerCore::new(&opts_preempt_dra(), Arc::new(FakeClock::new()));
        core.on_node_event(&added(NodeObject(n1)));
        core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(
            mk_device_class("gpu", &[]),
        ))));
        core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
            mk_slice(
                "s-n1",
                "gpu.example.com",
                "n1",
                1,
                Some("n1"),
                None,
                vec![Device {
                    name: "g0".to_owned(),
                    ..Device::default()
                }],
            ),
        ))));
        core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
            claim.clone(),
        ))));

        let p = with_dra_claim(pod("ns", "p-rb", "500m", "512Mi"), "gpu", "c-rb");
        core.on_pod_event(&added(PodObject(p)));
        let CycleOutcome::Bind(req) = core.schedule_one().unwrap() else {
            panic!("expected bind");
        };
        let plan = req.dra.as_deref().unwrap();

        // PreBind succeeds and persists status.allocation (+ timestamp).
        bind_pod_dra(&client, &ctx, plan, DraOptions::default())
            .await
            .unwrap();
        let persisted = client
            .get_typed::<ResourceClaimObject>(
                &ctx,
                NamespaceScope::namespaced("ns"),
                "c-rb",
                &GetOptions::default(),
            )
            .await
            .unwrap()
            .0;
        assert!(persisted.status.allocation.is_some());

        // Deallocates the claim, allocates it again with `allocation` (same
        // claim UID, nobody in `reservedFor`), then rolls the older PreBind
        // attempt back: returns the allocation the rollback left behind.
        // A rollback settles its attempt's ownership for good (R4), so each
        // scenario starts from the log the PreBind left (`written`).
        let written = plan.log_snapshot();
        async fn reallocate_then_rollback<C: RkClient>(
            client: &C,
            ctx: &RequestContext,
            (plan, written): (&rk_scheduler::DraPreBindPlan, &rk_scheduler::DraWriteLog),
            allocation: &rk_api_resource::AllocationResult,
        ) -> Option<rk_api_resource::AllocationResult> {
            *plan.lock_log() = written.clone();
            let get = || async {
                client
                    .get_typed::<ResourceClaimObject>(
                        ctx,
                        NamespaceScope::namespaced("ns"),
                        "c-rb",
                        &GetOptions::default(),
                    )
                    .await
                    .unwrap()
                    .0
            };
            let mut c = get().await;
            if c.status.allocation.is_some() {
                c.status.reserved_for.clear();
                c.status.allocation = None;
                c = client
                    .update_status(ctx, &ResourceClaimObject(c), &UpdateOptions::default())
                    .await
                    .unwrap()
                    .0;
            }
            c.status.allocation = Some(Box::new(allocation.clone()));
            client
                .update_status(ctx, &ResourceClaimObject(c), &UpdateOptions::default())
                .await
                .unwrap();
            rollback_dra_claims(client, ctx, plan, DraOptions::default()).await;
            get().await.status.allocation.map(|a| *a)
        }

        let ours = (*persisted.status.allocation.as_deref().unwrap()).clone();
        // Same device, same config, another allocationTimestamp.
        let mut other_time = ours.clone();
        other_time.allocation_timestamp = Some(Time::from_unix_seconds(1_999_999_999));
        let plan = (plan, &written);
        assert_eq!(
            Box::pin(reallocate_then_rollback(&client, &ctx, plan, &other_time)).await,
            Some(other_time),
            "a reallocation with another allocationTimestamp is not ours to clear"
        );
        // Same device, same timestamp, another devices.config.
        let mut other_config = ours.clone();
        other_config
            .devices
            .config
            .push(rk_api_resource::DeviceAllocationConfiguration {
                source: "FromClaim".to_owned(),
                requests: Vec::new(),
                device_configuration: rk_api_resource::DeviceConfiguration {
                    opaque: Some(Box::new(rk_api_resource::OpaqueDeviceConfiguration {
                        driver: "gpu.example.com".to_owned(),
                        parameters: rk_api_meta::RawExtension::new(br#"{"mode":"x"}"#.to_vec()),
                    })),
                },
            });
        assert_eq!(
            Box::pin(reallocate_then_rollback(&client, &ctx, plan, &other_config)).await,
            Some(other_config),
            "a reallocation with another devices.config is not ours to clear"
        );
        // R4 P1-5: same device, config and timestamp, one result field
        // differs in a way the allocator does not see (`adminAccess: false`
        // against an absent `adminAccess`; the kernel type folds both to
        // `false`).
        let mut other_field = ours.clone();
        other_field.devices.results[0].admin_access = Some(false);
        assert_eq!(
            Box::pin(reallocate_then_rollback(&client, &ctx, plan, &other_field)).await,
            Some(other_field),
            "a reallocation differing in one result field is not ours to clear"
        );
        // Control: the allocation this attempt wrote (equal in full) is
        // rolled back.
        assert_eq!(
            Box::pin(reallocate_then_rollback(&client, &ctx, plan, &ours)).await,
            None,
            "the attempt's own allocation must be rolled back"
        );
    }

    /// Request kinds [`FaultyApi`] can fail.
    #[derive(Copy, Clone, Debug, Eq, PartialEq)]
    enum ApiVerb {
        Get,
        UpdateSubresource,
        CreateSubresource,
    }

    type ApiFault = dyn Fn(ApiVerb, &ObjectRef, Option<&rk_client_api::Subresource>) -> Option<ClientError>
        + Send
        + Sync;

    /// The real in-process `rk-apiserver` loopback client with client-side
    /// fault injection: when `fault` returns an error for a request, the
    /// request never reaches the server (a lost request / client timeout).
    #[derive(Clone)]
    struct FaultyApi {
        inner: rk_apiserver::LoopbackClient<rk_mvcc_cacher::MvccCacher>,
        fault: Arc<ApiFault>,
    }

    impl FaultyApi {
        fn new(
            inner: rk_apiserver::LoopbackClient<rk_mvcc_cacher::MvccCacher>,
            fault: impl Fn(
                ApiVerb,
                &ObjectRef,
                Option<&rk_client_api::Subresource>,
            ) -> Option<ClientError>
            + Send
            + Sync
            + 'static,
        ) -> Self {
            Self {
                inner,
                fault: Arc::new(fault),
            }
        }
    }

    impl RkClient for FaultyApi {
        type Watch = <rk_apiserver::LoopbackClient<rk_mvcc_cacher::MvccCacher> as RkClient>::Watch;
        type TypedWatch<T: rk_client_api::ResourceObject> =
            <rk_apiserver::LoopbackClient<rk_mvcc_cacher::MvccCacher> as RkClient>::TypedWatch<T>;

        fn get(
            &self,
            ctx: &RequestContext,
            target: &ObjectRef,
            opts: &GetOptions,
        ) -> impl std::future::Future<Output = Result<rk_client_api::RawObject, ClientError>> + Send
        {
            let fault = (self.fault)(ApiVerb::Get, target, None);
            let fut = self.inner.get(ctx, target, opts);
            async move {
                match fault {
                    Some(e) => Err(e),
                    None => fut.await,
                }
            }
        }
        fn list(
            &self,
            ctx: &RequestContext,
            target: &rk_client_api::CollectionRef,
            opts: &rk_api_meta::ListOptions,
        ) -> impl std::future::Future<
            Output = Result<rk_client_api::ListResult<rk_client_api::RawObject>, ClientError>,
        > + Send {
            self.inner.list(ctx, target, opts)
        }
        fn create(
            &self,
            ctx: &RequestContext,
            target: &rk_client_api::CollectionRef,
            body: rk_client_api::EncodedBody,
            opts: &CreateOptions,
        ) -> impl std::future::Future<Output = Result<rk_client_api::RawObject, ClientError>> + Send
        {
            self.inner.create(ctx, target, body, opts)
        }
        fn update(
            &self,
            ctx: &RequestContext,
            target: &ObjectRef,
            body: rk_client_api::EncodedBody,
            opts: &UpdateOptions,
        ) -> impl std::future::Future<Output = Result<rk_client_api::RawObject, ClientError>> + Send
        {
            self.inner.update(ctx, target, body, opts)
        }
        fn patch(
            &self,
            ctx: &RequestContext,
            target: &ObjectRef,
            body: rk_client_api::PatchBody,
            opts: &rk_api_meta::PatchOptions,
        ) -> impl std::future::Future<Output = Result<rk_client_api::RawObject, ClientError>> + Send
        {
            self.inner.patch(ctx, target, body, opts)
        }
        fn delete(
            &self,
            ctx: &RequestContext,
            target: &ObjectRef,
            opts: &DeleteOptions,
        ) -> impl std::future::Future<
            Output = Result<rk_client_api::DeleteResult<rk_client_api::RawObject>, ClientError>,
        > + Send {
            self.inner.delete(ctx, target, opts)
        }
        fn delete_collection(
            &self,
            ctx: &RequestContext,
            target: &rk_client_api::CollectionRef,
            opts: &rk_client_api::DeleteCollectionOptions,
        ) -> impl std::future::Future<
            Output = Result<rk_client_api::DeleteCollectionResult, ClientError>,
        > + Send {
            self.inner.delete_collection(ctx, target, opts)
        }
        fn watch(
            &self,
            ctx: &RequestContext,
            target: &rk_client_api::CollectionRef,
            opts: &rk_client_api::WatchOptions,
        ) -> impl std::future::Future<Output = Result<Self::Watch, ClientError>> + Send {
            self.inner.watch(ctx, target, opts)
        }
        fn get_subresource(
            &self,
            ctx: &RequestContext,
            target: &ObjectRef,
            sub: &rk_client_api::Subresource,
            opts: &GetOptions,
        ) -> impl std::future::Future<Output = Result<rk_client_api::RawObject, ClientError>> + Send
        {
            self.inner.get_subresource(ctx, target, sub, opts)
        }
        fn update_subresource(
            &self,
            ctx: &RequestContext,
            target: &ObjectRef,
            sub: &rk_client_api::Subresource,
            body: rk_client_api::EncodedBody,
            opts: &UpdateOptions,
        ) -> impl std::future::Future<Output = Result<rk_client_api::RawObject, ClientError>> + Send
        {
            let fault = (self.fault)(ApiVerb::UpdateSubresource, target, Some(sub));
            let inner = self.inner.clone();
            let ctx = ctx.clone();
            let target = target.clone();
            let sub = sub.clone();
            let opts = opts.clone();
            async move {
                if let Some(e) = fault {
                    return Err(e);
                }
                inner
                    .update_subresource(&ctx, &target, &sub, body, &opts)
                    .await
            }
        }
        fn patch_subresource(
            &self,
            ctx: &RequestContext,
            target: &ObjectRef,
            sub: &rk_client_api::Subresource,
            body: rk_client_api::PatchBody,
            opts: &rk_api_meta::PatchOptions,
        ) -> impl std::future::Future<Output = Result<rk_client_api::RawObject, ClientError>> + Send
        {
            self.inner.patch_subresource(ctx, target, sub, body, opts)
        }
        fn create_subresource(
            &self,
            ctx: &RequestContext,
            target: &ObjectRef,
            sub: &rk_client_api::Subresource,
            body: rk_client_api::EncodedBody,
            opts: &CreateOptions,
        ) -> impl std::future::Future<Output = Result<rk_client_api::RawObject, ClientError>> + Send
        {
            let fault = (self.fault)(ApiVerb::CreateSubresource, target, Some(sub));
            let inner = self.inner.clone();
            let ctx = ctx.clone();
            let target = target.clone();
            let sub = sub.clone();
            let opts = opts.clone();
            async move {
                if let Some(e) = fault {
                    return Err(e);
                }
                inner
                    .create_subresource(&ctx, &target, &sub, body, &opts)
                    .await
            }
        }
        fn watch_typed<T: rk_client_api::ResourceObject>(
            &self,
            ctx: &RequestContext,
            scope: NamespaceScope,
            opts: &rk_client_api::WatchOptions,
        ) -> impl std::future::Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send
        {
            self.inner.watch_typed::<T>(ctx, scope, opts)
        }
    }

    /// P1-5: After an ambiguous binding timeout, a reconciliation GET observing
    /// the same pod UID still pending (`spec.nodeName` empty) MUST classify as
    /// `BindUnknown` and MUST NOT prematurely roll back the DRA claim!
    #[tokio::test]
    async fn dra_r3_ambiguous_bind_timeout_pending_same_uid_does_not_rollback_claim() {
        let client = api_client();
        let ctx = admin_ctx();
        create_ns(&client, &ctx, "ns").await;
        client
            .create_typed(
                &ctx,
                &NodeObject(api_node("n1", "4", "8Gi")),
                &CreateOptions::default(),
            )
            .await
            .unwrap();
        let mut dc_gpu = mk_device_class("gpu", &[]);
        dc_gpu.metadata.uid.clear();
        dc_gpu.metadata.resource_version.clear();
        client
            .create_typed(&ctx, &DeviceClassObject(dc_gpu), &CreateOptions::default())
            .await
            .unwrap();
        let mut slice = mk_slice(
            "s-n1",
            "gpu.example.com",
            "n1",
            1,
            Some("n1"),
            None,
            vec![Device {
                name: "g0".to_owned(),
                ..Device::default()
            }],
        );
        slice.metadata.uid.clear();
        slice.metadata.resource_version.clear();
        client
            .create_typed(&ctx, &ResourceSliceObject(slice), &CreateOptions::default())
            .await
            .unwrap();
        let mut claim_raw = mk_claim("ns", "c-ambig", "gpu", &[], 1, "ExactCount");
        claim_raw.metadata.uid.clear();
        claim_raw.metadata.resource_version.clear();
        client
            .create_typed(
                &ctx,
                &ResourceClaimObject(claim_raw),
                &CreateOptions::default(),
            )
            .await
            .unwrap();
        let mut pod_raw = with_dra_claim(pod("ns", "p-ambig", "500m", "512Mi"), "gpu", "c-ambig");
        pod_raw.metadata.uid.clear();
        pod_raw.metadata.resource_version.clear();
        let created_pod = client
            .create_typed(&ctx, &PodObject(pod_raw), &CreateOptions::default())
            .await
            .unwrap()
            .0;

        // The first `pods/binding` call times out client-side without reaching
        // the server, so the reconciliation GET sees the pod still pending.
        let injected = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let wrapped = FaultyApi::new(client.clone(), move |verb, target, sub| {
            (verb == ApiVerb::CreateSubresource
                && sub == Some(&rk_client_api::Subresource::Binding)
                && target.name == "p-ambig"
                && !injected.swap(true, std::sync::atomic::Ordering::SeqCst))
            .then(|| ClientError::timeout("binding request timed out"))
        });
        let (obs_tx, mut obs_rx) = mpsc::channel(32);
        let opts = SchedulerOptions {
            default_spread: false,
            dra: Some(DraOptions::default()),
            assume_ttl: Duration::from_secs(30),
            ..SchedulerOptions::default()
        };
        let sched = Scheduler::new(wrapped, opts)
            .unwrap()
            .with_context(ctx.clone())
            .with_observer(obs_tx);
        let ctrl = ShutdownController::new();
        let sig = ctrl.signal();
        let task = tokio::spawn(async move { sched.run(sig).await.unwrap() });

        // First bind times out; reconciliation GET returns the same pod UID
        // still pending -> MUST be BindUnknown, NOT BindFailed!
        let ev = tokio::time::timeout(Duration::from_secs(10), obs_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(ev, SchedulerEvent::BindUnknown { ref pod, .. } if pod == "ns/p-ambig"),
            "pending same-UID GET after binding timeout must yield BindUnknown, got {ev:?}"
        );

        // Verify the DRA ResourceClaim in rk-apiserver was NOT rolled back!
        let stored_claim = client
            .get_typed::<ResourceClaimObject>(
                &ctx,
                NamespaceScope::namespaced("ns"),
                "c-ambig",
                &GetOptions::default(),
            )
            .await
            .unwrap()
            .0;
        assert!(
            stored_claim.status.allocation.is_some(),
            "DRA claim allocation MUST NOT be rolled back while binding outcome is Unknown"
        );
        assert!(
            stored_claim
                .status
                .reserved_for
                .iter()
                .any(|r| r.uid == created_pod.metadata.uid),
            "DRA claim reservedFor MUST remain intact: {:?}",
            stored_claim.status.reserved_for
        );

        // Simulate the in-flight bind actually committing on the apiserver!
        let binding = BindingObject(rk_api_core::core_v1::Binding {
            type_meta: BindingObject::type_meta(),
            metadata: ObjectMeta {
                namespace: "ns".to_owned(),
                name: "p-ambig".to_owned(),
                uid: created_pod.metadata.uid.clone(),
                ..ObjectMeta::default()
            },
            target: rk_api_core::core_v1::ObjectReference {
                kind: "Node".to_owned(),
                name: "n1".to_owned(),
                ..rk_api_core::core_v1::ObjectReference::default()
            },
        });
        client
            .bind_pod(&ctx, "ns", "p-ambig", &binding, &CreateOptions::default())
            .await
            .unwrap();

        let bound_ev = tokio::time::timeout(Duration::from_secs(10), obs_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            bound_ev,
            SchedulerEvent::Bound {
                pod: "ns/p-ambig".to_owned(),
                node: "n1".to_owned(),
            }
        );

        ctrl.shutdown();
        let stats = task.await.unwrap();
        assert_eq!(stats.bind_unknown, 1);
        assert_eq!(stats.bind_failures, 0);
        assert_eq!(stats.bound, 1);
    }

    /// The upstream bootstrap RBAC policy (`rk_authz::bootstrap`) as the
    /// loopback apiserver's authorizer.
    struct BootstrapRbac(rk_authz::RbacSnapshot);

    impl rk_apiserver::Authorizer for BootstrapRbac {
        fn authorize(&self, a: &rk_apiserver::AuthzAttributes<'_>) -> rk_apiserver::Decision {
            let target = if a.resource_request {
                rk_authz::Target::Resource(rk_authz::ResourceAttrs {
                    group: a.api_group,
                    resource: a.resource,
                    subresource: a.subresource,
                    name: a.name,
                })
            } else {
                rk_authz::Target::NonResource { path: a.path }
            };
            let req = rk_authz::AuthzRequest {
                user: rk_authz::user_info(a.identity),
                verb: a.verb,
                namespace: a.namespace,
                target,
            };
            if self.0.authorize(&req) == rk_authz::Decision::Allow {
                rk_apiserver::Decision::Allow
            } else {
                rk_apiserver::Decision::Deny(String::new())
            }
        }
    }

    /// [`api_client`] authorizing every request with the bootstrap RBAC
    /// policy instead of `AlwaysAllow`.
    fn rbac_api_client() -> rk_apiserver::LoopbackClient<rk_mvcc_cacher::MvccCacher> {
        use rk_authz::bootstrap;
        let rbac = BootstrapRbac(rk_authz::compile_snapshot(
            &bootstrap::cluster_roles(),
            &bootstrap::cluster_role_bindings(),
            &bootstrap::roles(),
            &bootstrap::role_bindings(),
        ));
        let pipe = Arc::new(
            rk_apiserver::ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new())
                .with_dynamic_resources()
                .with_authorizer(rbac),
        );
        rk_apiserver::LoopbackClient::new(pipe)
    }

    /// P1-7: Full end-to-end `Scheduler::run` against loopback
    /// `ApiPipeline::with_dynamic_resources()` creating `DeviceClass`,
    /// `ResourceSlice`, `ResourceClaimTemplate`, `ResourceClaim`, and `Pod`
    /// from scratch, asserting clean bind and persisted claim status with zero
    /// 404s!
    ///
    /// R4 P1-11: the apiserver authorizes with the bootstrap RBAC policy and
    /// the scheduler runs with its normal `system:kube-scheduler` identity
    /// (only the fixtures are created by an admin). As upstream, that role
    /// grants nothing on `resourceclaimtemplates`, so the scheduler must
    /// start, allocate and bind without a template informer.
    #[tokio::test]
    async fn apiserver_r3_full_scheduler_run_with_dynamic_resources_e2e() {
        use rk_api_resource::{
            DeviceClaim, DeviceRequest, ExactDeviceRequest, ResourceClaimSpec,
            ResourceClaimTemplate, ResourceClaimTemplateSpec,
        };
        use rk_scheduler::ResourceClaimTemplateObject;
        use rk_scheduler_core::DELETE_PROTECTION_FINALIZER;

        let client = rbac_api_client();
        let ctx = admin_ctx();
        let scheduler_ctx = RequestContext::new(Identity::kube_scheduler());
        // The role under test is upstream's: no access to templates.
        let denied = client
            .list_typed::<ResourceClaimTemplateObject>(
                &scheduler_ctx,
                NamespaceScope::Cluster,
                &ListOptions::default(),
            )
            .await
            .unwrap_err();
        assert!(denied.is_forbidden(), "{denied:?}");
        create_ns(&client, &ctx, "ns").await;

        client
            .create_typed(
                &ctx,
                &NodeObject(api_node("n1", "4", "8Gi")),
                &CreateOptions::default(),
            )
            .await
            .unwrap();
        let mut dc_gpu = mk_device_class("gpu", &[]);
        dc_gpu.metadata.uid.clear();
        dc_gpu.metadata.resource_version.clear();
        client
            .create_typed(&ctx, &DeviceClassObject(dc_gpu), &CreateOptions::default())
            .await
            .unwrap();
        let mut slice = mk_slice(
            "slice-n1",
            "gpu.example.com",
            "n1",
            1,
            Some("n1"),
            None,
            vec![Device {
                name: "gpu-0".to_owned(),
                ..Device::default()
            }],
        );
        slice.metadata.uid.clear();
        slice.metadata.resource_version.clear();
        client
            .create_typed(&ctx, &ResourceSliceObject(slice), &CreateOptions::default())
            .await
            .unwrap();
        let tpl = ResourceClaimTemplate {
            metadata: ObjectMeta {
                namespace: "ns".to_owned(),
                name: "gpu-tpl".to_owned(),
                ..ObjectMeta::default()
            },
            spec: ResourceClaimTemplateSpec {
                metadata: ObjectMeta::default(),
                spec: ResourceClaimSpec {
                    devices: DeviceClaim {
                        requests: Some(vec![DeviceRequest {
                            name: "gpu".to_owned(),
                            exactly: Some(Box::new(ExactDeviceRequest {
                                device_class_name: "gpu".to_owned(),
                                allocation_mode: "ExactCount".to_owned(),
                                count: 1,
                                ..ExactDeviceRequest::default()
                            })),
                            ..DeviceRequest::default()
                        }]),
                        ..DeviceClaim::default()
                    },
                },
            },
            ..ResourceClaimTemplate::default()
        };
        client
            .create_typed(
                &ctx,
                &ResourceClaimTemplateObject(tpl),
                &CreateOptions::default(),
            )
            .await
            .unwrap();
        let mut claim_raw = mk_claim("ns", "c-e2e", "gpu", &[], 1, "ExactCount");
        claim_raw.metadata.uid.clear();
        claim_raw.metadata.resource_version.clear();
        client
            .create_typed(
                &ctx,
                &ResourceClaimObject(claim_raw),
                &CreateOptions::default(),
            )
            .await
            .unwrap();

        let (obs_tx, mut obs_rx) = mpsc::channel(32);
        let opts = SchedulerOptions {
            default_spread: false,
            dra: Some(DraOptions::default()),
            ..SchedulerOptions::default()
        };
        // No `with_context`: every scheduler request (informer LIST / WATCH,
        // claim finalizer and `/status` writes, binding, events) is made as
        // `system:kube-scheduler`.
        let sched = Scheduler::new(client.clone(), opts)
            .unwrap()
            .with_observer(obs_tx);
        let ctrl = ShutdownController::new();
        let sig = ctrl.signal();
        let task = tokio::spawn(async move { sched.run(sig).await.unwrap() });

        let mut p = with_dra_claim(pod("ns", "p-e2e", "500m", "512Mi"), "gpu", "c-e2e");
        p.metadata.uid.clear();
        p.metadata.resource_version.clear();
        let created_pod = client
            .create_typed(&ctx, &PodObject(p), &CreateOptions::default())
            .await
            .unwrap()
            .0;

        let ev = tokio::time::timeout(Duration::from_secs(10), obs_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            ev,
            SchedulerEvent::Bound {
                pod: "ns/p-e2e".to_owned(),
                node: "n1".to_owned(),
            }
        );

        let bound_pod = client
            .get_typed::<PodObject>(
                &ctx,
                NamespaceScope::namespaced("ns"),
                "p-e2e",
                &GetOptions::default(),
            )
            .await
            .unwrap()
            .0;
        assert_eq!(bound_pod.spec.node_name, "n1");

        let stored_claim = client
            .get_typed::<ResourceClaimObject>(
                &ctx,
                NamespaceScope::namespaced("ns"),
                "c-e2e",
                &GetOptions::default(),
            )
            .await
            .unwrap()
            .0;
        assert!(
            stored_claim
                .metadata
                .finalizers
                .iter()
                .any(|f| f == DELETE_PROTECTION_FINALIZER)
        );
        let alloc = stored_claim
            .status
            .allocation
            .as_deref()
            .expect("claim must be persisted as allocated");
        assert_eq!(alloc.devices.results.len(), 1);
        assert_eq!(alloc.devices.results[0].device, "gpu-0");
        assert_eq!(stored_claim.status.reserved_for.len(), 1);
        assert_eq!(
            stored_claim.status.reserved_for[0].uid,
            created_pod.metadata.uid
        );

        ctrl.shutdown();
        let stats = task.await.unwrap();
        assert_eq!(stats.bound, 1);
        assert_eq!(stats.bind_failures, 0);
        assert_eq!(stats.scheduling_errors, 0);
    }

    /// P1-9 & P1-10: Devices with `consumesCounters` / `sharedCounters` are
    /// translated and (R5) accounted against the pool's counters; CEL lookup of an absent domain on
    /// `device.attributes` / `device.capacity` returns `{}` while missing keys
    /// within a domain still error cleanly!
    #[test]
    fn dra_r3_consumes_counters_and_cel_absent_domain_empty_map() {
        use rk_api_resource::{Counter, CounterSet, DeviceCounterConsumption};
        use rk_scheduler::DraCelEvaluator;
        use rk_scheduler_core::{DeviceSelectorEval, DraCapacity, DraDeviceInput, DraDeviceView};

        // P1-10: Absent CEL attribute/capacity domain returns empty map `{}`.
        let mut eval = DraCelEvaluator::new();
        eval.begin(1);
        let dev = DraDeviceInput {
            name: "g0".to_owned(),
            attributes: vec![(
                "gpu.example.com/model".to_owned(),
                rk_scheduler_core::DraAttributeValue::String("H100".to_owned()),
            )],
            capacity: vec![DraCapacity::new(
                "memory",
                80 * rk_scheduler_core::NANO,
                "80Gi",
            )],
            ..DraDeviceInput::default()
        };
        let view = DraDeviceView {
            driver: "gpu.example.com",
            pool: "n1",
            device: &dev,
        };
        assert!(
            eval.eval_selector(
                r#"size(device.attributes["unpublished.example"]) == 0"#,
                view
            )
            .unwrap()
        );
        assert!(
            eval.eval_selector(r#"size(device.capacity["unpublished.example"]) == 0"#, view)
                .unwrap()
        );
        assert!(
            eval.eval_selector(
                r#"!("missing" in device.attributes["unpublished.example"])"#,
                view
            )
            .unwrap()
        );
        assert!(
            eval.eval_selector(
                r#"!("memory" in device.capacity["unpublished.example"])"#,
                view
            )
            .unwrap()
        );
        // Missing keys WITHIN a domain (published or unpublished) MUST error!
        assert!(
            eval.eval_selector(
                r#"device.attributes["unpublished.example"]["missing"] == "x""#,
                view
            )
            .is_err(),
            "missing attribute key inside unpublished domain must error"
        );
        assert!(
            eval.eval_selector(
                r#"device.attributes["gpu.example.com"]["missing"] == "x""#,
                view
            )
            .is_err(),
            "missing attribute key inside published domain must error"
        );
        assert!(
            eval.eval_selector(
                r#"device.capacity["gpu.example.com"]["missing"] >= quantity("1Gi")"#,
                view
            )
            .is_err(),
            "missing capacity key inside published domain must error"
        );

        // P1-9 (R5 finding 12): a pool publishing `sharedCounters` (one
        // slice) and devices declaring `consumesCounters` (another slice)
        // is translated and allocated from within its counters: `cs0` holds
        // 40Gi, each partition consumes 40Gi, so exactly one claim gets one.
        let mut core = SchedulerCore::new(&opts_preempt_dra(), Arc::new(FakeClock::new()));
        core.on_node_event(&added(NodeObject(node("n1", "4", "8Gi"))));
        core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(
            mk_device_class("gpu", &[]),
        ))));
        let mem_40gi = || {
            Some(std::collections::BTreeMap::from([(
                "mem".to_owned(),
                Counter { value: qty("40Gi") },
            )]))
        };
        let partition = |name: &str| {
            let mut d = Device {
                name: name.to_owned(),
                ..Device::default()
            };
            d.consumes_counters.push(DeviceCounterConsumption {
                counter_set: "cs0".to_owned(),
                counters: mem_40gi(),
                ..DeviceCounterConsumption::default()
            });
            d
        };
        let mut devices = mk_slice(
            "s-ctr-devices",
            "gpu.example.com",
            "n1",
            1,
            Some("n1"),
            None,
            vec![partition("part-0"), partition("part-1")],
        );
        devices.spec.pool.resource_slice_count = 2;
        let mut counters = mk_slice(
            "s-ctr-counters",
            "gpu.example.com",
            "n1",
            1,
            Some("n1"),
            None,
            Vec::new(),
        );
        counters.spec.pool.resource_slice_count = 2;
        counters.spec.shared_counters.push(CounterSet {
            name: "cs0".to_owned(),
            counters: mem_40gi(),
        });
        core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
            devices,
        ))));
        core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
            counters,
        ))));
        for (claim, pod_name) in [("c-ctr", "p-ctr"), ("c-ctr-2", "p-ctr-2")] {
            core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
                mk_claim("ns", claim, "gpu", &[], 1, "ExactCount"),
            ))));
            core.on_pod_event(&added(PodObject(with_dra_claim(
                pod("ns", pod_name, "500m", "512Mi"),
                "gpu",
                claim,
            ))));
        }
        let CycleOutcome::Bind(req) = core.schedule_one().unwrap() else {
            panic!("a device consuming shared counters must be allocatable");
        };
        let plan = req.dra.as_deref().unwrap();
        assert_eq!(
            plan.updates[0]
                .set_allocation
                .as_ref()
                .unwrap()
                .results
                .iter()
                .map(|r| r.device.as_str())
                .collect::<Vec<_>>(),
            ["part-0"]
        );
        let out = core.schedule_one().unwrap();
        assert!(
            matches!(out, CycleOutcome::Unschedulable(_)),
            "the second partition would over-allocate counter set cs0: {out:?}"
        );
    }

    /// P1-12 & P2-4: Unique monotonic `attempt_id` prevents a late `Cancelled`
    /// completion from attempt #1 from tearing down attempt #2's token or
    /// nomination on the same `(pod_uid, node)`; and when watch RV >= ack RV
    /// with a cleared or moved nomination, `on_preemption_done` applies it
    /// immediately instead of keeping the stale old node name!
    #[test]
    fn preemption_r3_attempt_id_isolation_and_watch_nomination_clear_or_move() {
        use rk_scheduler::PreemptionResult;
        let clock = Arc::new(FakeClock::new());
        let mut core = SchedulerCore::new(&opts_preempt_dra(), Arc::clone(&clock));
        core.on_node_event(&added(NodeObject(node("n1", "2", "4Gi"))));
        core.on_node_event(&added(NodeObject(node("n2", "2", "4Gi"))));

        let mut low = on_node(pod("ns", "low", "1500m", "1Gi"), "n1");
        low.spec.priority = Some(10);
        core.on_pod_event(&added(PodObject(low)));
        let mut high_n2 = on_node(pod("ns", "high-n2", "1500m", "1Gi"), "n2");
        high_n2.spec.priority = Some(200);
        core.on_pod_event(&added(PodObject(high_n2)));

        let mut pre = pod("ns", "pre", "1500m", "1Gi");
        pre.spec.priority = Some(100);
        let pre_uid = pre.metadata.uid.clone();
        core.on_pod_event(&added(PodObject(pre.clone())));

        // Attempt #1 preempts on n1.
        let CycleOutcome::Preempt(req1) = core.schedule_one().unwrap() else {
            panic!("expected attempt #1 preemption on n1");
        };
        assert_eq!(req1.nominated_node, "n1");
        let cancel1 = req1
            .cancel
            .clone()
            .expect("a preemption cancellation channel");

        // P1-14: an update of nothing a plugin reads keeps attempt #1 running.
        let mut pre_v1 = pre.clone();
        pre_v1.metadata.resource_version = next_rv();
        core.on_pod_event(&InformerEvent::Modified {
            old: Arc::new(PodObject(pre.clone())),
            new: Arc::new(PodObject(pre_v1.clone())),
        });
        assert!(cancel1.has_changed().is_ok(), "still live");

        // Trigger a scheduling-relevant update so `pre` re-enters activeQ and
        // starts attempt #2 on the SAME `(pod_uid, "n1")` before attempt #1's
        // late Cancelled completion arrives!
        let mut pre_v2 = pre.clone();
        pre_v2.metadata.resource_version = next_rv();
        pre_v2
            .metadata
            .labels
            .get_or_insert_with(Default::default)
            .insert("gen".to_owned(), "2".to_owned());
        core.on_pod_event(&InformerEvent::Modified {
            old: Arc::new(PodObject(pre_v1)),
            new: Arc::new(PodObject(pre_v2.clone())),
        });
        // P1-14: attempt #1 was computed for the stale pod — it is cancelled
        // by the update itself, before any new attempt replaces it.
        assert!(
            cancel1.has_changed().is_err(),
            "a scheduling-relevant pod update must cancel the running preemption"
        );
        clock.advance(Duration::from_secs(2));
        let CycleOutcome::Preempt(req2) = core.schedule_one().unwrap() else {
            panic!("expected attempt #2 preemption on n1");
        };
        assert_eq!(req2.nominated_node, "n1");
        assert!(req2.attempt_id > req1.attempt_id);
        assert!(core.preemption_running("ns/pre"));
        assert_eq!(core.active_nomination("ns/pre"), Some("n1"));

        // Late Cancelled completion from attempt #1 MUST NOT remove attempt #2's
        // token or active nomination!
        core.on_preemption_done(
            "ns/pre",
            &pre_uid,
            req1.attempt_id,
            "n1",
            &PreemptionResult::Cancelled,
        );
        assert!(
            core.preemption_running("ns/pre"),
            "late Cancelled from attempt #1 must NOT remove attempt #2's token"
        );
        assert_eq!(
            core.active_nomination("ns/pre"),
            Some("n1"),
            "late Cancelled from attempt #1 must NOT remove attempt #2's nomination"
        );
        assert_eq!(core.snapshot().nominated_node(&pre_uid), Some("n1"));

        // P2-4 (clear): Watch observes RV >= ack_rv with cleared nominatedNodeName=""
        // BEFORE on_preemption_done reports ack_rv.
        let ack1: u64 = next_rv().parse().unwrap();
        let rv_after_ack1 = next_rv();
        let mut pre_cleared = pre_v2.clone();
        pre_cleared.metadata.resource_version = rv_after_ack1;
        pre_cleared.status.nominated_node_name.clear();
        core.on_pod_event(&InformerEvent::Modified {
            old: Arc::new(PodObject(pre_v2.clone())),
            new: Arc::new(PodObject(pre_cleared.clone())),
        });
        core.on_preemption_done(
            "ns/pre",
            &pre_uid,
            req2.attempt_id,
            "n1",
            &PreemptionResult::Nominated { ack_rv: Some(ack1) },
        );
        assert_eq!(core.active_nomination("ns/pre"), None);
        assert_eq!(
            core.snapshot().nominated_node(&pre_uid),
            None,
            "observed watch clear at RV >= ack_rv must be applied, not stale n1"
        );

        // P2-4 (move): Start attempt #3 on n1; watch observes RV >= ack2 with moved
        // nominatedNodeName="n2" BEFORE on_preemption_done reports ack_rv=Some(ack2).
        let mut pre_v3 = pre_cleared.clone();
        pre_v3.metadata.resource_version = next_rv();
        pre_v3
            .metadata
            .labels
            .get_or_insert_with(Default::default)
            .insert("gen".to_owned(), "3".to_owned());
        core.on_pod_event(&InformerEvent::Modified {
            old: Arc::new(PodObject(pre_cleared)),
            new: Arc::new(PodObject(pre_v3.clone())),
        });
        clock.advance(Duration::from_secs(5));
        let CycleOutcome::Preempt(req3) = core.schedule_one().unwrap() else {
            panic!("expected attempt #3 preemption on n1");
        };
        let ack2: u64 = next_rv().parse().unwrap();
        let rv_after_ack2 = next_rv();
        let mut pre_moved = pre_v3.clone();
        pre_moved.metadata.resource_version = rv_after_ack2;
        pre_moved.status.nominated_node_name = "n2".to_owned();
        core.on_pod_event(&InformerEvent::Modified {
            old: Arc::new(PodObject(pre_v3)),
            new: Arc::new(PodObject(pre_moved)),
        });
        core.on_preemption_done(
            "ns/pre",
            &pre_uid,
            req3.attempt_id,
            "n1",
            &PreemptionResult::Nominated { ack_rv: Some(ack2) },
        );
        assert_eq!(core.active_nomination("ns/pre"), None);
        assert_eq!(
            core.snapshot().nominated_node(&pre_uid),
            Some("n2"),
            "observed watch move to n2 at RV >= ack_rv must be applied, not stale n1"
        );
    }

    /// P1-13 & P1-14:
    /// 1. A `409 Conflict` on a victim's `DisruptionTarget` patch is verified
    ///    with a `GET`: while the original victim UID is still active the
    ///    patch is retried and the victim only counts as evicted once its
    ///    `DELETE` was issued; a conflict that persists fails the preemption
    ///    with no `DELETE` and nothing counted.
    /// 2. Changing the preemptor's `status.resourceClaimStatuses` before the
    ///    victim `DELETE` cancels the preemption without issuing it.
    #[tokio::test]
    async fn preemption_r3_victim_409_and_resource_claim_statuses_revalidation() {
        use rk_api_core::core_v1::PodResourceClaimStatus;
        use std::sync::atomic::Ordering;

        // 1. P1-13: `conflicts` 409s on the victim's status patch.
        for (conflicts, evicted) in [(1usize, true), (usize::MAX, false)] {
            let n1 = node("n1", "2", "4Gi");
            let mut victim = on_node(pod("ns", "v-409", "1500m", "1Gi"), "n1");
            victim.spec.priority = Some(10);
            let mut pre = pod("ns", "pre-409", "1500m", "1Gi");
            pre.spec.priority = Some(100);
            // `Cluster::new` seeds the victim: the verification GET finds
            // the original UID still active (not terminating).
            let cluster = Cluster::new(&[n1], &[victim, pre]);
            let (_pdb_h, pdb_s) = MockWatchStream::pair();
            let (_pc_h, pc_s) = MockWatchStream::pair();
            cluster.router.pdbs.enqueue_watch(pdb_s);
            cluster.router.pcs.enqueue_watch(pc_s);
            cluster
                .router
                .pod_status_conflicts
                .store(conflicts, Ordering::SeqCst);
            let opts = SchedulerOptions {
                default_spread: false,
                preemption: Some(PreemptionOptions::default()),
                ..SchedulerOptions::default()
            };
            let (task, ctrl, mut obs_rx) = cluster.start_with(opts, None);
            let ev = tokio::time::timeout(Duration::from_secs(5), obs_rx.recv())
                .await
                .unwrap()
                .unwrap();
            // Nothing else may conflict once the outcome is reported.
            cluster
                .router
                .pod_status_conflicts
                .store(0, Ordering::SeqCst);
            ctrl.shutdown();
            let stats = task.await.unwrap();
            let calls = cluster.router.pods.recorded_calls();
            let deletes = calls.iter().filter(|c| c.verb == MockVerb::Delete).count();
            assert!(
                calls
                    .iter()
                    .any(|c| c.verb == MockVerb::Get && c.path.ends_with("/pods/v-409")),
                "a 409 must be verified with a GET of the victim"
            );
            if evicted {
                assert!(
                    matches!(ev, SchedulerEvent::Preempted { ref pod, .. } if pod == "ns/pre-409"),
                    "a transient 409 must be retried, got {ev:?}"
                );
                assert_eq!(deletes, 1, "an evicted victim must have been DELETEd");
                assert_eq!(stats.victims_evicted, 1);
            } else {
                assert!(
                    matches!(
                        ev,
                        SchedulerEvent::PreemptionFailed { ref pod, .. } if pod == "ns/pre-409"
                    ),
                    "a persistent 409 on an active victim must fail, got {ev:?}"
                );
                assert_eq!(
                    deletes, 0,
                    "no DELETE after a failed DisruptionTarget patch"
                );
                assert_eq!(
                    stats.victims_evicted, 0,
                    "an active victim must not count as evicted on a 409"
                );
            }
        }

        // 2. P1-14: Changing preemptor's `status.resourceClaimStatuses` before
        //    victim DELETE immediately cancels preemption without issuing DELETE!
        {
            let n1 = node("n1", "2", "4Gi");
            let mut victim = on_node(pod("ns", "v-rcs", "1500m", "1Gi"), "n1");
            victim.spec.priority = Some(10);
            let mut pre = pod("ns", "pre-rcs", "1500m", "1Gi");
            pre.spec.priority = Some(100);
            let mut cluster = Cluster::new(&[n1], &[victim, pre.clone()]);
            let (_pdb_h, pdb_s) = MockWatchStream::pair();
            let (_pc_h, pc_s) = MockWatchStream::pair();
            cluster.router.pdbs.enqueue_watch(pdb_s);
            cluster.router.pcs.enqueue_watch(pc_s);
            let entered = Arc::new(tokio::sync::Notify::new());
            let gate = Arc::new(Semaphore::new(0));
            cluster.router.patch_entered = Some(Arc::clone(&entered));
            cluster.router.patch_gate = Some(Arc::clone(&gate));
            let opts = SchedulerOptions {
                default_spread: false,
                preemption: Some(PreemptionOptions::default()),
                ..SchedulerOptions::default()
            };
            let (task, ctrl, mut obs_rx) = cluster.start_with(opts, None);
            tokio::time::timeout(Duration::from_secs(5), entered.notified())
                .await
                .unwrap();

            // Mutate preemptor's `status.resourceClaimStatuses` on watch BEFORE
            // victim DELETE is issued!
            let mut pre_mut = pre;
            pre_mut.metadata.resource_version = next_rv();
            pre_mut
                .status
                .resource_claim_statuses
                .push(PodResourceClaimStatus {
                    name: "gpu".to_owned(),
                    resource_claim_name: Some("pre-rcs-gpu-xyz".to_owned()),
                });
            assert!(
                cluster
                    .pod_watch
                    .push_event(ClientWatchEvent::Modified(raw(&PodObject(pre_mut))))
            );
            // Release the gate only once the scheduler has applied that
            // watch event (no timing assumption).
            r4::pod_watch_barrier(&cluster, &mut obs_rx, "marker-rcs").await;
            gate.add_permits(4);

            let ev = tokio::time::timeout(Duration::from_secs(5), obs_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                ev,
                SchedulerEvent::PreemptionCancelled {
                    pod: "ns/pre-rcs".to_owned(),
                }
            );
            ctrl.shutdown();
            let stats = task.await.unwrap();
            assert_eq!(stats.preemptions_cancelled, 1);
            assert_eq!(stats.victims_evicted, 0);
            assert!(
                !cluster
                    .router
                    .pods
                    .recorded_calls()
                    .iter()
                    .any(|c| c.verb == MockVerb::Delete),
                "no victim DELETE may be issued after resourceClaimStatuses changed"
            );
        }
    }

    /// P2-2: Normalized `DraFilter::score` gives `100` vs `87` for 2
    /// `firstAvailable` alternatives (matching upstream Kubernetes
    /// `FirstAvailableDeviceRequestMaxSize - index`: 8 vs 7), before the
    /// plugin weight (R5: `DRA_SCORE_WEIGHT`) is applied.
    #[test]
    fn dra_r3_first_available_normalized_score_100_vs_87() {
        use rk_api_resource::{DeviceClaim, DeviceRequest, DeviceSubRequest, ResourceClaimSpec};
        use rk_scheduler::{DRA_SCORE_WEIGHT, DraControllerState, DraCycleResources, DraFilter};
        use rk_scheduler_core::{ClusterSnapshot, NodeExtension};

        let mut snap = ClusterSnapshot::new();
        let n1 = snap
            .upsert_node(&rk_scheduler_core::NodeInput::new(
                "n1",
                4_000,
                8 * (1 << 30),
                110,
            ))
            .unwrap();
        let n2 = snap
            .upsert_node(&rk_scheduler_core::NodeInput::new(
                "n2",
                4_000,
                8 * (1 << 30),
                110,
            ))
            .unwrap();

        let mut state = DraControllerState::new(DraOptions::default());
        state.apply(&DraEvent::DeviceClass(added(DeviceClassObject(
            mk_device_class("fast", &["device.driver == \"fast.example.com\""]),
        ))));
        state.apply(&DraEvent::DeviceClass(added(DeviceClassObject(
            mk_device_class("slow", &["device.driver == \"slow.example.com\""]),
        ))));
        state.apply(&DraEvent::ResourceSlice(added(ResourceSliceObject(
            mk_slice(
                "s1",
                "fast.example.com",
                "n1",
                1,
                Some("n1"),
                None,
                vec![Device {
                    name: "f0".to_owned(),
                    ..Device::default()
                }],
            ),
        ))));
        state.apply(&DraEvent::ResourceSlice(added(ResourceSliceObject(
            mk_slice(
                "s2",
                "slow.example.com",
                "n2",
                1,
                Some("n2"),
                None,
                vec![Device {
                    name: "s0".to_owned(),
                    ..Device::default()
                }],
            ),
        ))));
        let claim = ResourceClaim {
            metadata: ObjectMeta {
                namespace: "ns".to_owned(),
                name: "c-score".to_owned(),
                uid: "uid-c-score".to_owned(),
                resource_version: next_rv(),
                ..ObjectMeta::default()
            },
            spec: ResourceClaimSpec {
                devices: DeviceClaim {
                    requests: Some(vec![DeviceRequest {
                        name: "gpu".to_owned(),
                        first_available: vec![
                            DeviceSubRequest {
                                name: "opt0".to_owned(),
                                device_class_name: "fast".to_owned(),
                                allocation_mode: "ExactCount".to_owned(),
                                count: 1,
                                ..DeviceSubRequest::default()
                            },
                            DeviceSubRequest {
                                name: "opt1".to_owned(),
                                device_class_name: "slow".to_owned(),
                                allocation_mode: "ExactCount".to_owned(),
                                count: 1,
                                ..DeviceSubRequest::default()
                            },
                        ],
                        ..DeviceRequest::default()
                    }]),
                    ..DeviceClaim::default()
                },
            },
            ..ResourceClaim::default()
        };
        state.apply(&DraEvent::ResourceClaim(added(ResourceClaimObject(claim))));

        let p = with_dra_claim(pod("ns", "p-score", "500m", "512Mi"), "gpu", "c-score");
        let pf = state.prefilter_pod(&p).unwrap().unwrap();
        let mut res = DraCycleResources::new();
        let mut filter = DraFilter::new(&snap, &state, &pf, &mut res);
        assert!(filter.filter_late(n1, "n1").is_pass());
        assert!(filter.filter_late(n2, "n2").is_pass());
        filter.prepare_score(&[n1.index(), n2.index()]);
        assert_eq!(filter.score(n1, "n1"), 100 * DRA_SCORE_WEIGHT);
        assert_eq!(filter.score(n2, "n2"), 87 * DRA_SCORE_WEIGHT);
    }

    /// R5 finding 13. Invariant: `DynamicResources` scores with upstream's
    /// default weight `2` (`getDefaultPlugins`), so in the combined result
    /// its normalized `100` vs `87` (26 weighted points) outweighs a
    /// 20-point lead the other plugins give the second node.
    ///
    /// `n1` holds the device of the first `firstAvailable` alternative,
    /// `n2` the second one's; the pod fills 40 % of `n1` and 20 % of `n2`
    /// (CPU and memory alike), i.e. `NodeResourcesFit` gives `n2` 20 more
    /// points and `NodeResourcesBalancedAllocation` the same on both.
    #[test]
    fn dra_r5_13_score_weight_two_outweighs_a_twenty_point_lead_elsewhere() {
        use rk_api_resource::DeviceSubRequest;

        let cluster = || {
            let mut core = SchedulerCore::new(&opts_preempt_dra(), FakeClock::new());
            core.on_node_event(&added(NodeObject(node("n1", "2500m", "2560Mi"))));
            core.on_node_event(&added(NodeObject(node("n2", "5", "5120Mi"))));
            core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(
                mk_device_class("fast", &["device.driver == \"fast.example.com\""]),
            ))));
            core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(
                mk_device_class("slow", &["device.driver == \"slow.example.com\""]),
            ))));
            for (slice, driver, node_name, device) in [
                ("s1", "fast.example.com", "n1", "f0"),
                ("s2", "slow.example.com", "n2", "s0"),
            ] {
                core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
                    mk_slice(
                        slice,
                        driver,
                        node_name,
                        1,
                        Some(node_name),
                        None,
                        vec![Device {
                            name: device.to_owned(),
                            ..Device::default()
                        }],
                    ),
                ))));
            }
            let mut claim = mk_claim("ns", "c-score", "fast", &[], 1, "ExactCount");
            let alternative = |name: &str, class: &str| DeviceSubRequest {
                name: name.to_owned(),
                device_class_name: class.to_owned(),
                allocation_mode: "ExactCount".to_owned(),
                count: 1,
                ..DeviceSubRequest::default()
            };
            let request = &mut claim.spec.devices.requests.as_mut().unwrap()[0];
            request.exactly = None;
            request.first_available =
                vec![alternative("opt0", "fast"), alternative("opt1", "slow")];
            core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(claim))));
            core
        };
        let bind = |core: &mut Core, p: Pod| {
            core.on_pod_event(&added(PodObject(p)));
            match core.schedule_one() {
                Some(CycleOutcome::Bind(req)) => req,
                other => panic!("the pod must be schedulable, got {other:?}"),
            }
        };

        // Control: without the claim the other plugins prefer n2.
        let control = bind(&mut cluster(), pod("ns", "p-plain", "1", "1024Mi"));
        assert_eq!(control.node, "n2");

        let chosen = bind(
            &mut cluster(),
            with_dra_claim(pod("ns", "p-score", "1", "1024Mi"), "gpu", "c-score"),
        );
        assert_eq!(
            chosen.node, "n1",
            "DRA (weight 2: 200 vs 174) must outweigh the 20-point lead of n2"
        );
        // The fixture really is "20 points elsewhere": n1's total without
        // its DRA share (100 * 2) is 20 below n2's plain total.
        assert_eq!(control.score - (chosen.score - 200), 20);
    }

    // ========================================================================
    // R4: unresolved-write state machine, live PreBind verification, full
    // allocation identity, binding conditions, preemption basis
    // ========================================================================
    mod r4 {
        use super::*;
        use rk_api_meta::Condition;
        use rk_api_resource::AllocatedDeviceStatus;
        use rk_scheduler::{BindRequest, DraRecoveryJob, DraRecoveryOutcome, recover_claim};
        use rk_scheduler_core::DELETE_PROTECTION_FINALIZER;
        use std::collections::VecDeque;
        use std::sync::Mutex;

        type Api = rk_apiserver::LoopbackClient<rk_mvcc_cacher::MvccCacher>;

        /// `ResourceClaim` requests [`ScriptedApi`] can script.
        #[derive(Copy, Clone, Debug, Eq, PartialEq)]
        pub(super) enum ClaimOp {
            Get,
            Update,
            UpdateStatus,
        }

        /// What happens to one scripted `ResourceClaim` request.
        pub(super) enum Fate {
            /// Never reaches the server (lost request / client timeout).
            Lost(ClientError),
            /// Reaches the server and takes effect; the response is lost.
            ResponseLost(ClientError),
            /// Never completes, never reaches the server.
            Stall,
            /// Stays **in flight** — even after the caller gave up — until a
            /// permit is added, then reaches the server. Its outcome is
            /// reported on the channel returned by [`ScriptedApi::new`]
            /// (`Err(true)`: `409 Conflict`).
            Hold(Arc<Semaphore>),
            /// (`Update` only.) The server elides the update as a no-op: it
            /// answers `200` with the claim as stored, `resourceVersion`
            /// unchanged.
            Unchanged,
        }

        /// A request kind the server rejects with `(code, reason)`.
        type Rejection = (ClaimOp, i32, &'static str);

        /// Scripted fates, FIFO per request kind.
        type FateScript = Vec<(ClaimOp, VecDeque<Fate>)>;

        /// The real in-process `rk-apiserver` loopback client with scripted
        /// fates for `ResourceClaim` requests (FIFO per [`ClaimOp`];
        /// unscripted requests pass through).
        #[derive(Clone)]
        pub(super) struct ScriptedApi {
            inner: Api,
            fates: Arc<Mutex<FateScript>>,
            calls: Arc<Mutex<Vec<ClaimOp>>>,
            held: mpsc::Sender<Result<(), bool>>,
            /// Request kinds the server rejects for good until
            /// [`ScriptedApi::allow`].
            rejecting: Arc<Mutex<Vec<Rejection>>>,
            /// One permit per rejected request.
            rejected: Arc<Semaphore>,
            /// One permit per request that entered a [`Fate::Stall`] or
            /// [`Fate::Hold`] (it is now in flight).
            entered: Arc<Semaphore>,
        }

        impl ScriptedApi {
            fn new(inner: Api) -> (Self, mpsc::Receiver<Result<(), bool>>) {
                let (held, held_rx) = mpsc::channel(16);
                (
                    Self {
                        inner,
                        fates: Arc::default(),
                        calls: Arc::default(),
                        held,
                        rejecting: Arc::default(),
                        rejected: Arc::new(Semaphore::new(0)),
                        entered: Arc::new(Semaphore::new(0)),
                    },
                    held_rx,
                )
            }

            /// Scripts the next not-yet-scripted `op` request.
            fn then(&self, op: ClaimOp, fate: Fate) {
                let mut fates = self.fates.lock().unwrap();
                match fates.iter_mut().find(|(o, _)| *o == op) {
                    Some((_, q)) => q.push_back(fate),
                    None => fates.push((op, VecDeque::from([fate]))),
                }
            }

            /// From now on the server rejects every `op` request with
            /// `code` / `reason` (it changes nothing).
            fn reject_all(&self, op: ClaimOp, code: i32, reason: &'static str) {
                self.rejecting.lock().unwrap().push((op, code, reason));
            }

            /// Ends [`Self::reject_all`] for `op`.
            fn allow(&self, op: ClaimOp) {
                self.rejecting.lock().unwrap().retain(|(o, _, _)| *o != op);
            }

            /// Waits until `n` more requests were rejected.
            async fn wait_rejected(&self, n: u32) {
                tokio::time::timeout(Duration::from_secs(20), self.rejected.acquire_many(n))
                    .await
                    .expect("requests must keep being issued (and rejected)")
                    .unwrap()
                    .forget();
            }

            /// Forgets the stalled / held requests seen so far.
            fn reset_entered(&self) {
                self.entered
                    .forget_permits(self.entered.available_permits());
            }

            /// Waits until one more request entered a [`Fate::Stall`] or
            /// [`Fate::Hold`].
            async fn wait_entered(&self) {
                tokio::time::timeout(Duration::from_secs(20), self.entered.acquire())
                    .await
                    .expect("the scripted request must be issued")
                    .unwrap()
                    .forget();
            }

            /// Number of `op` requests issued so far.
            fn count(&self, op: ClaimOp) -> usize {
                self.calls
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|o| **o == op)
                    .count()
            }

            fn fate(&self, op: ClaimOp, target: &ObjectRef) -> Option<Fate> {
                if target.gvr.resource != "resourceclaims" {
                    return None;
                }
                self.calls.lock().unwrap().push(op);
                let rejection = self
                    .rejecting
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|(o, _, _)| *o == op)
                    .map(|(_, code, reason)| (*code, *reason));
                if let Some((code, reason)) = rejection {
                    self.rejected.add_permits(1);
                    return Some(Fate::Lost(ClientError::from_status(
                        rk_api_meta::Status::failure(code, reason, "scripted rejection"),
                    )));
                }
                let fate = self
                    .fates
                    .lock()
                    .unwrap()
                    .iter_mut()
                    .find(|(o, _)| *o == op)
                    .and_then(|(_, q)| q.pop_front());
                if matches!(fate, Some(Fate::Stall | Fate::Hold(_))) {
                    self.entered.add_permits(1);
                }
                fate
            }

            /// Applies `fate` to `send` (the request itself).
            async fn apply<F>(
                fate: Option<Fate>,
                held: mpsc::Sender<Result<(), bool>>,
                send: F,
            ) -> Result<RawObject, ClientError>
            where
                F: Future<Output = Result<RawObject, ClientError>> + Send + 'static,
            {
                match fate {
                    None | Some(Fate::Unchanged) => send.await,
                    Some(Fate::Lost(e)) => Err(e),
                    Some(Fate::ResponseLost(e)) => {
                        drop(send.await);
                        Err(e)
                    }
                    Some(Fate::Stall) => std::future::pending().await,
                    Some(Fate::Hold(gate)) => {
                        let (tx, rx) = tokio::sync::oneshot::channel();
                        tokio::spawn(async move {
                            gate.acquire().await.unwrap().forget();
                            let res = send.await;
                            let verdict =
                                res.as_ref().map(|_| ()).map_err(ClientError::is_conflict);
                            held.try_send(verdict).ok();
                            drop(tx.send(res));
                        });
                        rx.await
                            .unwrap_or_else(|_| Err(ClientError::transport("held request dropped")))
                    }
                }
            }
        }

        impl RkClient for ScriptedApi {
            type Watch = <Api as RkClient>::Watch;
            type TypedWatch<T: ResourceObject> = <Api as RkClient>::TypedWatch<T>;

            fn get(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                opts: &GetOptions,
            ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                let fate = self.fate(ClaimOp::Get, target);
                let (inner, ctx, target, opts) = (
                    self.inner.clone(),
                    ctx.clone(),
                    target.clone(),
                    opts.clone(),
                );
                Self::apply(fate, self.held.clone(), async move {
                    inner.get(&ctx, &target, &opts).await
                })
            }
            fn list(
                &self,
                ctx: &RequestContext,
                target: &CollectionRef,
                opts: &ListOptions,
            ) -> impl Future<Output = Result<ListResult<RawObject>, ClientError>> + Send
            {
                self.inner.list(ctx, target, opts)
            }
            fn create(
                &self,
                ctx: &RequestContext,
                target: &CollectionRef,
                body: EncodedBody,
                opts: &CreateOptions,
            ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                self.inner.create(ctx, target, body, opts)
            }
            fn update(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                body: EncodedBody,
                opts: &UpdateOptions,
            ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                let fate = self.fate(ClaimOp::Update, target);
                let unchanged = matches!(fate, Some(Fate::Unchanged));
                let (inner, ctx, target, opts) = (
                    self.inner.clone(),
                    ctx.clone(),
                    target.clone(),
                    opts.clone(),
                );
                Self::apply(fate, self.held.clone(), async move {
                    if unchanged {
                        return inner.get(&ctx, &target, &GetOptions::default()).await;
                    }
                    inner.update(&ctx, &target, body, &opts).await
                })
            }
            fn patch(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                body: PatchBody,
                opts: &PatchOptions,
            ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                self.inner.patch(ctx, target, body, opts)
            }
            fn delete(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                opts: &DeleteOptions,
            ) -> impl Future<Output = Result<DeleteResult<RawObject>, ClientError>> + Send
            {
                self.inner.delete(ctx, target, opts)
            }
            fn delete_collection(
                &self,
                ctx: &RequestContext,
                target: &CollectionRef,
                opts: &DeleteCollectionOptions,
            ) -> impl Future<Output = Result<DeleteCollectionResult, ClientError>> + Send
            {
                self.inner.delete_collection(ctx, target, opts)
            }
            fn watch(
                &self,
                ctx: &RequestContext,
                target: &CollectionRef,
                opts: &WatchOptions,
            ) -> impl Future<Output = Result<Self::Watch, ClientError>> + Send {
                self.inner.watch(ctx, target, opts)
            }
            fn get_subresource(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                sub: &Subresource,
                opts: &GetOptions,
            ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                self.inner.get_subresource(ctx, target, sub, opts)
            }
            fn update_subresource(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                sub: &Subresource,
                body: EncodedBody,
                opts: &UpdateOptions,
            ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                let fate = if *sub == Subresource::Status {
                    self.fate(ClaimOp::UpdateStatus, target)
                } else {
                    None
                };
                let (inner, ctx, target, sub, opts) = (
                    self.inner.clone(),
                    ctx.clone(),
                    target.clone(),
                    sub.clone(),
                    opts.clone(),
                );
                Self::apply(fate, self.held.clone(), async move {
                    inner
                        .update_subresource(&ctx, &target, &sub, body, &opts)
                        .await
                })
            }
            fn patch_subresource(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                sub: &Subresource,
                body: PatchBody,
                opts: &PatchOptions,
            ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                self.inner.patch_subresource(ctx, target, sub, body, opts)
            }
            fn create_subresource(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                sub: &Subresource,
                body: EncodedBody,
                opts: &CreateOptions,
            ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                self.inner.create_subresource(ctx, target, sub, body, opts)
            }
            fn watch_typed<T: ResourceObject>(
                &self,
                ctx: &RequestContext,
                scope: NamespaceScope,
                opts: &WatchOptions,
            ) -> impl Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send {
                self.inner.watch_typed::<T>(ctx, scope, opts)
            }
        }

        fn rv_of(c: &ResourceClaim) -> u64 {
            c.metadata.resource_version.parse().unwrap()
        }

        async fn get_claim(client: &Api, ctx: &RequestContext, name: &str) -> ResourceClaim {
            client
                .get_typed::<ResourceClaimObject>(
                    ctx,
                    NamespaceScope::namespaced("ns"),
                    name,
                    &GetOptions::default(),
                )
                .await
                .unwrap()
                .0
        }

        /// Creates claim `name` (class `gpu`, one device) in the API,
        /// already carrying the delete-protection finalizer so that the
        /// status update is the only write of a PreBind attempt.
        async fn create_claim(client: &Api, ctx: &RequestContext, name: &str) -> ResourceClaim {
            let mut c = mk_claim("ns", name, "gpu", &[], 1, "ExactCount");
            c.metadata.uid.clear();
            c.metadata.resource_version.clear();
            c.metadata
                .finalizers
                .push(DELETE_PROTECTION_FINALIZER.to_owned());
            client
                .create_typed(ctx, &ResourceClaimObject(c), &CreateOptions::default())
                .await
                .unwrap()
                .0
        }

        fn devices_of(c: &ResourceClaim) -> Vec<&str> {
            c.status
                .allocation
                .as_deref()
                .map(|a| {
                    a.devices
                        .results
                        .iter()
                        .map(|r| r.device.as_str())
                        .collect()
                })
                .unwrap_or_default()
        }

        /// One node `n1` with one exclusive device `g0`, and claims `c1` and
        /// `c2` (real API objects) that both need it.
        struct Fx {
            client: Api,
            api: ScriptedApi,
            held: mpsc::Receiver<Result<(), bool>>,
            ctx: RequestContext,
            core: Core,
            clock: Arc<FakeClock>,
        }

        impl Fx {
            async fn new() -> Self {
                let client = api_client();
                let ctx = admin_ctx();
                create_ns(&client, &ctx, "ns").await;
                let clock = FakeClock::new();
                let mut core = SchedulerCore::new(&opts_preempt_dra(), Arc::clone(&clock));
                core.on_node_event(&added(NodeObject(node("n1", "4", "8Gi"))));
                core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(
                    mk_device_class("gpu", &[]),
                ))));
                core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
                    mk_slice(
                        "s-n1",
                        "gpu.example.com",
                        "n1",
                        1,
                        Some("n1"),
                        None,
                        vec![Device {
                            name: "g0".to_owned(),
                            ..Device::default()
                        }],
                    ),
                ))));
                for name in ["c1", "c2"] {
                    let c = create_claim(&client, &ctx, name).await;
                    core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(c))));
                }
                let (api, held) = ScriptedApi::new(client.clone());
                Self {
                    client,
                    api,
                    held,
                    ctx,
                    core,
                    clock,
                }
            }

            fn add_pod(&mut self, name: &str, claim: &str) -> Pod {
                let p = with_dra_claim(pod("ns", name, "500m", "512Mi"), "gpu", claim);
                self.core.on_pod_event(&added(PodObject(p.clone())));
                p
            }

            fn remove_pod(&mut self, p: &Pod) {
                self.core.on_pod_event(&deleted(PodObject(p.clone())));
            }

            /// The next cycle must assume `key` onto `n1`.
            fn bind_request(&mut self, key: &str) -> BindRequest {
                self.clock.advance(Duration::from_secs(60));
                match self.core.schedule_one() {
                    Some(CycleOutcome::Bind(req))
                        if req.key.as_ref() == key && req.node == "n1" =>
                    {
                        req
                    }
                    other => panic!("{key} must be assumed on n1, got {other:?}"),
                }
            }

            /// The next cycle must find `key` unschedulable.
            fn unschedulable(&mut self, key: &str) -> String {
                self.clock.advance(Duration::from_secs(60));
                match self.core.schedule_one() {
                    Some(CycleOutcome::Unschedulable(rep)) if rep.key.as_ref() == key => {
                        rep.message
                    }
                    other => panic!("{key} must be unschedulable, got {other:?}"),
                }
            }

            /// Runs `req`'s PreBind (which must fail), its rollback and its
            /// failed bind completion; returns the claim recovery it left.
            async fn fail_attempt(
                &mut self,
                req: &BindRequest,
                opts: DraOptions,
            ) -> DraRecoveryJob {
                let plan = req.dra.as_deref().expect("a DRA PreBind plan");
                bind_pod_dra(&self.api, &self.ctx, plan, opts)
                    .await
                    .expect_err("PreBind must fail");
                rollback_dra_claims(&self.api, &self.ctx, plan, opts).await;
                assert!(self.core.on_bind_result(
                    &req.key,
                    &req.uid,
                    req.attempt,
                    BindOutcome::Failed
                ));
                assert_eq!(self.core.dra_attempts_in_flight(), 0);
                let mut jobs = self.core.take_dra_recoveries();
                assert_eq!(jobs.len(), 1, "one claim recovery expected: {jobs:?}");
                assert!(self.core.take_dra_recoveries().is_empty(), "queued once");
                jobs.remove(0)
            }

            fn unresolved(&self) -> (usize, usize) {
                let dra = self.core.dra_state().unwrap();
                (dra.num_recoveries(), dra.core().num_unresolved_claims())
            }

            /// `key` binds on `n1` and its PreBind gives claim `c2` device `g0`.
            async fn p2_takes_g0(&mut self) {
                let req = self.bind_request("ns/p2");
                bind_pod_dra(
                    &self.client,
                    &self.ctx,
                    req.dra.as_deref().unwrap(),
                    DraOptions::default(),
                )
                .await
                .unwrap();
                assert_eq!(
                    devices_of(&get_claim(&self.client, &self.ctx, "c2").await),
                    ["g0"]
                );
            }
        }

        fn quick() -> DraOptions {
            DraOptions {
                prebind_timeout: Duration::from_millis(150),
                claim_request_timeout: Duration::from_millis(100),
                ..DraOptions::default()
            }
        }

        async fn recover(fx: &Fx, job: DraRecoveryJob, opts: DraOptions) -> DraRecoveryOutcome {
            tokio::time::timeout(
                Duration::from_secs(20),
                recover_claim(&fx.api, &fx.ctx, job, opts),
            )
            .await
            .expect("the recovery must settle")
        }

        /// P0-1. Invariant: a claim read at the version an unsettled write
        /// was issued against proves nothing — the write may still commit —
        /// so the device stays charged until the claim's resourceVersion has
        /// moved (here: by fencing the unchanged claim with a write
        /// conditional on that same version).
        ///
        /// p1's `/status` write is held in flight across the rollback's
        /// `GET` (which returns the claim unchanged, at the base version).
        /// B (p2 via c2) must not get `g0` meanwhile, and once the write is
        /// settled the original, released at last, must be rejected.
        #[tokio::test]
        async fn dra_r4_p0_1_base_version_read_never_releases_a_write_still_in_flight() {
            let mut fx = Box::pin(Fx::new()).await;
            let gate = Arc::new(Semaphore::new(0));
            fx.api
                .then(ClaimOp::UpdateStatus, Fate::Hold(Arc::clone(&gate)));
            // The rollback's own fencing write (a metadata update) does not
            // get through either.
            fx.api.then(
                ClaimOp::Update,
                Fate::Lost(ClientError::timeout("fence lost")),
            );
            let p1 = fx.add_pod("p1", "c1");
            let req1 = fx.bind_request("ns/p1");
            let job = fx.fail_attempt(&req1, quick()).await;
            let id = job.id;
            let base_rv = job.recovery.in_flight.as_ref().expect("in flight").base_rv;

            // The rollback did read the claim: unchanged, at the base version.
            assert_eq!(fx.api.count(ClaimOp::Get), 1);
            let unchanged = get_claim(&fx.client, &fx.ctx, "c1").await;
            assert_eq!(rv_of(&unchanged), base_rv);
            assert!(unchanged.status.allocation.is_none());
            assert_eq!(fx.unresolved(), (1, 1));

            // B wants the same exclusive device: it must not get it.
            fx.remove_pod(&p1);
            fx.add_pod("p2", "c2");
            fx.unschedulable("ns/p2");

            // The recovery fences the unchanged claim (its resourceVersion
            // advances), rolls its own write back and only then releases.
            let outcome = recover(&fx, job, quick()).await;
            let DraRecoveryOutcome::Settled(Some(last)) = &outcome else {
                panic!("unexpected outcome {outcome:?}");
            };
            assert!(
                rv_of(last) > base_rv,
                "settling must move the claim past the write's base version"
            );
            assert!(last.status.allocation.is_none() && last.status.reserved_for.is_empty());
            assert!(fx.core.on_dra_recovered(id, &outcome));
            assert!(!fx.core.on_dra_recovered(id, &outcome), "released once");
            assert_eq!(fx.unresolved(), (0, 0));

            // The original write reaches the server only now: it must lose.
            gate.add_permits(1);
            let late = tokio::time::timeout(Duration::from_secs(5), fx.held.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(late, Err(true), "the held write must get 409 Conflict");
            let c1 = get_claim(&fx.client, &fx.ctx, "c1").await;
            assert!(c1.status.allocation.is_none() && c1.status.reserved_for.is_empty());

            // g0 is free for B, and for B only.
            fx.p2_takes_g0().await;
            assert!(devices_of(&get_claim(&fx.client, &fx.ctx, "c1").await).is_empty());
        }

        /// Annotation of the metadata fence (kept as a literal: it is part
        /// of what the scheduler writes to the API).
        const FENCE: &str = "scheduler.rustkube.io/claim-write-fence";

        fn fenced(c: &ResourceClaim) -> bool {
            c.metadata
                .annotations
                .as_ref()
                .is_some_and(|a| a.contains_key(FENCE))
        }

        /// p1's `/status` write on `c1` gets no answer and the rollback's
        /// read fails: one recovery, with that write still in flight.
        async fn unsettled_write(fx: &mut Fx) -> (Pod, DraRecoveryJob) {
            fx.api.then(
                ClaimOp::UpdateStatus,
                Fate::Lost(ClientError::timeout("status request lost")),
            );
            fx.api.then(
                ClaimOp::Get,
                Fate::Lost(ClientError::transport("reconcile GET failed")),
            );
            let p1 = fx.add_pod("p1", "c1");
            let req1 = fx.bind_request("ns/p1");
            let job = fx.fail_attempt(&req1, quick()).await;
            assert!(job.recovery.in_flight.is_some());
            (p1, job)
        }

        /// R5 P1-8. Invariant: settling an unresolved write never depends
        /// on the server accepting that write (or any `/status` write)
        /// again — the fence is a `metadata` update conditional on the
        /// claim's UID and the write's base `resourceVersion`.
        ///
        /// p1's status write is unsettled; from then on the server rejects
        /// every `/status` update for good — `422 Invalid` (what the write
        /// says is no longer valid) or `403 Forbidden` (status-specific;
        /// metadata updates stay permitted). The recovery must still settle
        /// and release `g0`, without ever issuing the write again.
        #[tokio::test]
        async fn dra_r5_p1_8_fence_settles_a_write_the_server_rejects_for_good() {
            for (code, reason) in [(422, "Invalid"), (403, "Forbidden")] {
                let mut fx = Box::pin(Fx::new()).await;
                let (p1, job) = unsettled_write(&mut fx).await;
                let id = job.id;
                let base_rv = job.recovery.in_flight.as_ref().unwrap().base_rv;
                let claim_uid = job.recovery.entry.uid.clone();
                fx.api.reject_all(ClaimOp::UpdateStatus, code, reason);
                fx.remove_pod(&p1);
                fx.add_pod("p2", "c2");
                fx.unschedulable("ns/p2");
                let status_writes = fx.api.count(ClaimOp::UpdateStatus);

                let outcome = tokio::time::timeout(
                    Duration::from_secs(5),
                    recover_claim(&fx.api, &fx.ctx, job, quick()),
                )
                .await
                .unwrap_or_else(|_| {
                    panic!("a {code} on /status must not keep the write unsettled for ever")
                });
                let DraRecoveryOutcome::Settled(Some(last)) = &outcome else {
                    panic!("unexpected outcome {outcome:?}");
                };
                assert_eq!(last.metadata.uid, claim_uid);
                assert!(
                    rv_of(last) > base_rv,
                    "{code}: settled without moving the claim past the write's base version"
                );
                assert!(last.status.allocation.is_none() && last.status.reserved_for.is_empty());
                assert!(!fenced(last), "the fence annotation is removed again");
                assert_eq!(
                    fx.api.count(ClaimOp::UpdateStatus),
                    status_writes,
                    "{code}: the unsettled write must never be issued again"
                );
                assert!(fx.core.on_dra_recovered(id, &outcome));
                assert_eq!(fx.unresolved(), (0, 0));
                assert!(!fenced(&get_claim(&fx.client, &fx.ctx, "c1").await));
                fx.api.allow(ClaimOp::UpdateStatus);
                fx.p2_takes_g0().await;
            }
        }

        /// R5 P1-8. Invariant: a rejected fence proves nothing — while the
        /// scheduler cannot update the claim at all, the write may still
        /// commit and its device stays charged; the charge is released
        /// only once a fence did land.
        #[tokio::test]
        async fn dra_r5_p1_8_total_loss_of_write_access_keeps_the_charge() {
            let mut fx = Box::pin(Fx::new()).await;
            let (p1, job) = unsettled_write(&mut fx).await;
            let id = job.id;
            let base_rv = job.recovery.in_flight.as_ref().unwrap().base_rv;
            fx.api.reject_all(ClaimOp::Update, 403, "Forbidden");
            fx.api.reject_all(ClaimOp::UpdateStatus, 403, "Forbidden");
            fx.remove_pod(&p1);
            fx.add_pod("p2", "c2");
            fx.unschedulable("ns/p2");

            let (api, ctx) = (fx.api.clone(), fx.ctx.clone());
            let task = tokio::spawn(async move { recover_claim(&api, &ctx, job, quick()).await });
            // Three fencing attempts, all refused.
            fx.api.wait_rejected(3).await;
            assert!(!task.is_finished(), "a refused fence must not settle");
            assert_eq!(fx.unresolved(), (1, 1), "g0 stays charged");
            let c1 = get_claim(&fx.client, &fx.ctx, "c1").await;
            assert_eq!(rv_of(&c1), base_rv);
            assert!(!fenced(&c1) && c1.status.allocation.is_none());

            // Access is back: fenced, settled, released.
            fx.api.allow(ClaimOp::Update);
            fx.api.allow(ClaimOp::UpdateStatus);
            let outcome = tokio::time::timeout(Duration::from_secs(20), task)
                .await
                .expect("the recovery must settle once writes are accepted")
                .unwrap();
            let DraRecoveryOutcome::Settled(Some(last)) = &outcome else {
                panic!("unexpected outcome {outcome:?}");
            };
            assert!(rv_of(last) > base_rv && !fenced(last));
            assert!(fx.core.on_dra_recovered(id, &outcome));
            assert_eq!(fx.unresolved(), (0, 0));
            fx.p2_takes_g0().await;
        }

        /// R5 P1-8. Invariant: a fence counts only when the server returns
        /// the same claim at a `resourceVersion` strictly newer than the
        /// write's base — a `200` carrying the base version (an update the
        /// server elided as a no-op) leaves the write able to commit.
        #[tokio::test]
        async fn dra_r5_p1_8_fence_counts_only_at_a_strictly_newer_resource_version() {
            let mut fx = Box::pin(Fx::new()).await;
            let gate = Arc::new(Semaphore::new(0));
            fx.api
                .then(ClaimOp::UpdateStatus, Fate::Hold(Arc::clone(&gate)));
            // The rollback's fence is answered `200`, claim unchanged.
            fx.api.then(ClaimOp::Update, Fate::Unchanged);
            let p1 = fx.add_pod("p1", "c1");
            let req1 = fx.bind_request("ns/p1");
            let job = fx.fail_attempt(&req1, quick()).await;
            let id = job.id;
            let base_rv = job.recovery.in_flight.as_ref().expect("in flight").base_rv;
            assert_eq!(fx.api.count(ClaimOp::Update), 1, "the fence was attempted");
            assert_eq!(rv_of(&get_claim(&fx.client, &fx.ctx, "c1").await), base_rv);
            assert_eq!(
                fx.unresolved(),
                (1, 1),
                "an unproven fence releases nothing"
            );
            fx.remove_pod(&p1);
            fx.add_pod("p2", "c2");
            fx.unschedulable("ns/p2");

            let outcome = recover(&fx, job, quick()).await;
            let DraRecoveryOutcome::Settled(Some(last)) = &outcome else {
                panic!("unexpected outcome {outcome:?}");
            };
            assert!(rv_of(last) > base_rv);
            assert!(fx.core.on_dra_recovered(id, &outcome));
            gate.add_permits(1);
            let late = tokio::time::timeout(Duration::from_secs(5), fx.held.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(late, Err(true), "the held write must get 409 Conflict");
            fx.p2_takes_g0().await;
            assert!(devices_of(&get_claim(&fx.client, &fx.ctx, "c1").await).is_empty());
        }

        // -------------------------------------------------------------
        // R5 P0-7: two scheduler instances, one API
        // -------------------------------------------------------------

        async fn api_slice(client: &Api, ctx: &RequestContext, node: &str, dev: &str) {
            let mut slice = mk_slice(
                &format!("s-{node}"),
                "gpu.example.com",
                node,
                1,
                Some(node),
                None,
                vec![Device {
                    name: dev.to_owned(),
                    ..Device::default()
                }],
            );
            slice.metadata.uid.clear();
            slice.metadata.resource_version.clear();
            client
                .create_typed(ctx, &ResourceSliceObject(slice), &CreateOptions::default())
                .await
                .unwrap();
        }

        /// A real API with namespace `ns`, node `n1` offering the one
        /// exclusive device `g0`, and device class `gpu`.
        async fn api_cluster() -> (Api, RequestContext) {
            let client = api_client();
            let ctx = admin_ctx();
            create_ns(&client, &ctx, "ns").await;
            client
                .create_typed(
                    &ctx,
                    &NodeObject(api_node("n1", "4", "8Gi")),
                    &CreateOptions::default(),
                )
                .await
                .unwrap();
            let mut class = mk_device_class("gpu", &[]);
            class.metadata.uid.clear();
            class.metadata.resource_version.clear();
            client
                .create_typed(&ctx, &DeviceClassObject(class), &CreateOptions::default())
                .await
                .unwrap();
            Box::pin(api_slice(&client, &ctx, "n1", "g0")).await;
            (client, ctx)
        }

        async fn api_pod(client: &Api, ctx: &RequestContext, name: &str, claim: &str) -> Pod {
            let mut p = with_dra_claim(pod("ns", name, "500m", "512Mi"), "gpu", claim);
            p.metadata.uid.clear();
            p.metadata.resource_version.clear();
            client
                .create_typed(ctx, &PodObject(p), &CreateOptions::default())
                .await
                .unwrap()
                .0
        }

        async fn delete_api_pod(client: &Api, ctx: &RequestContext, name: &str) {
            client
                .delete_typed::<PodObject>(
                    ctx,
                    NamespaceScope::namespaced("ns"),
                    name,
                    &DeleteOptions::default(),
                )
                .await
                .unwrap();
        }

        type Running = (
            ShutdownController,
            tokio::task::JoinHandle<rk_scheduler::RunStats>,
            mpsc::Receiver<SchedulerEvent>,
        );

        /// One scheduler instance on `client`.
        fn run_scheduler<C>(client: C, ctx: &RequestContext, opts: SchedulerOptions) -> Running
        where
            C: RkClient + Clone + Send + Sync + 'static,
        {
            let (obs_tx, obs_rx) = mpsc::channel(64);
            let sched = Scheduler::new(client, opts)
                .unwrap()
                .with_context(ctx.clone())
                .with_observer(obs_tx);
            let ctrl = ShutdownController::new();
            let sig = ctrl.signal();
            let task = tokio::spawn(async move { sched.run(sig).await.unwrap() });
            (ctrl, task, obs_rx)
        }

        fn dra_only() -> SchedulerOptions {
            SchedulerOptions {
                default_spread: false,
                dra: Some(DraOptions::default()),
                ..SchedulerOptions::default()
            }
        }

        /// Waits for `pod`'s `Bound` event (other events are skipped);
        /// returns the node.
        async fn bound_node(rx: &mut mpsc::Receiver<SchedulerEvent>, pod: &str) -> String {
            tokio::time::timeout(Duration::from_secs(20), async {
                loop {
                    match rx.recv().await.expect("scheduler events") {
                        SchedulerEvent::Bound { pod: p, node } if p == pod => return node,
                        _ => {}
                    }
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{pod} must be bound"))
        }

        /// Scheduler A assumes p1 and issues c1's allocation of `g0`; that
        /// status write stays **in flight** (held by the returned gate).
        /// Returns c1 as stored at that moment (unallocated).
        async fn instance_a_with_a_write_in_flight(
            client: &Api,
            ctx: &RequestContext,
        ) -> (
            Running,
            Arc<Semaphore>,
            mpsc::Receiver<Result<(), bool>>,
            ResourceClaim,
        ) {
            create_claim(client, ctx, "c1").await;
            create_claim(client, ctx, "c2").await;
            Box::pin(api_pod(client, ctx, "p1", "c1")).await;
            let (api, held) = ScriptedApi::new(client.clone());
            let gate = Arc::new(Semaphore::new(0));
            api.then(ClaimOp::UpdateStatus, Fate::Hold(Arc::clone(&gate)));
            let a = run_scheduler(api.clone(), ctx, dra_only());
            api.wait_entered().await;
            let c1 = get_claim(client, ctx, "c1").await;
            assert!(c1.status.allocation.is_none());
            (a, gate, held, c1)
        }

        /// Scheduler B (a fresh instance on the same API) binds p2, whose
        /// claim c2 needs the same device; only then is A's held write let
        /// through. It must lose, and `g0` must end up allocated once.
        async fn instance_b_takes_g0_and_the_held_write_loses(
            client: &Api,
            ctx: &RequestContext,
            gate: &Semaphore,
            held: &mut mpsc::Receiver<Result<(), bool>>,
        ) {
            delete_api_pod(client, ctx, "p1").await;
            Box::pin(api_pod(client, ctx, "p2", "c2")).await;
            let (ctrl_b, task_b, mut rx_b) = run_scheduler(client.clone(), ctx, dra_only());
            assert_eq!(bound_node(&mut rx_b, "ns/p2").await, "n1");
            assert_eq!(devices_of(&get_claim(client, ctx, "c2").await), ["g0"]);

            gate.add_permits(1);
            let late = tokio::time::timeout(Duration::from_secs(10), held.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                late,
                Err(true),
                "the previous instance's write must be rejected, not allocate g0 a second time"
            );
            let c1 = get_claim(client, ctx, "c1").await;
            assert!(c1.status.allocation.is_none() && c1.status.reserved_for.is_empty());
            assert_eq!(devices_of(&get_claim(client, ctx, "c2").await), ["g0"]);
            ctrl_b.shutdown();
            task_b.await.unwrap();
        }

        /// R5 P0-7 (orderly stop). Invariant: when a scheduler returns from
        /// an orderly stop, none of its claim writes can commit any more —
        /// a write still in flight is fenced before `run` returns, not
        /// abandoned.
        #[tokio::test]
        async fn dra_r5_p0_7_orderly_stop_settles_the_claim_write_still_in_flight() {
            let (client, ctx) = Box::pin(api_cluster()).await;
            let ((ctrl_a, task_a, _rx_a), gate, mut held, before) =
                Box::pin(instance_a_with_a_write_in_flight(&client, &ctx)).await;

            ctrl_a.shutdown();
            tokio::time::timeout(Duration::from_secs(20), task_a)
                .await
                .expect("an orderly stop must return")
                .unwrap();
            let after = get_claim(&client, &ctx, "c1").await;
            assert!(
                rv_of(&after) > rv_of(&before),
                "the stop must leave c1 past the version its in-flight write was issued against"
            );
            assert!(after.status.allocation.is_none() && !fenced(&after));

            Box::pin(instance_b_takes_g0_and_the_held_write_loses(
                &client, &ctx, &gate, &mut held,
            ))
            .await;
        }

        /// R5 P0-7 (crash). Invariant: a scheduler admits no allocation
        /// before every claim a previous instance may still be writing —
        /// every claim unallocated at start-up — is past the version such a
        /// write was issued against.
        ///
        /// A is killed (no shutdown at all) with c1's allocation of `g0` in
        /// flight. B must not hand `g0` to c2 while that write can commit.
        #[tokio::test]
        async fn dra_r5_p0_7_startup_fences_a_crashed_instances_write_before_allocating() {
            let (client, ctx) = Box::pin(api_cluster()).await;
            let ((_ctrl_a, task_a, _rx_a), gate, mut held, before) =
                Box::pin(instance_a_with_a_write_in_flight(&client, &ctx)).await;

            task_a.abort();
            assert!(task_a.await.unwrap_err().is_cancelled());
            let crashed = get_claim(&client, &ctx, "c1").await;
            assert_eq!(rv_of(&crashed), rv_of(&before), "a crash settles nothing");

            Box::pin(instance_b_takes_g0_and_the_held_write_loses(
                &client, &ctx, &gate, &mut held,
            ))
            .await;
            assert!(!fenced(&get_claim(&client, &ctx, "c1").await));
        }

        /// P0-2. Invariant: a recovery releases exactly the reservation of
        /// the write it settled — `(pod, attempt, claim UID)` — never
        /// another incarnation's at the same key.
        ///
        /// Claim UID A's write is unresolved; the claim is replaced by UID B
        /// which gets its own unresolved reservation on `g0`. A's delayed
        /// completion then arrives.
        #[tokio::test]
        async fn dra_r4_p0_2_delayed_completion_of_replaced_claim_keeps_the_replacements_charge() {
            let mut fx = Box::pin(Fx::new()).await;
            let lost = || {
                (
                    Fate::Lost(ClientError::timeout("status request lost")),
                    Fate::Lost(ClientError::transport("reconcile GET failed")),
                )
            };
            let (w, g) = lost();
            fx.api.then(ClaimOp::UpdateStatus, w);
            fx.api.then(ClaimOp::Get, g);
            let p1 = fx.add_pod("p1", "c1");
            let req1 = fx.bind_request("ns/p1");
            let job_a = fx.fail_attempt(&req1, quick()).await;
            let id_a = job_a.id;
            fx.remove_pod(&p1);

            // c1 is deleted and re-created (UID B); the watch delivers both.
            let mut old = get_claim(&fx.client, &fx.ctx, "c1").await;
            old.metadata.finalizers.clear();
            let old = fx
                .client
                .update_typed(
                    &fx.ctx,
                    &ResourceClaimObject(old),
                    &UpdateOptions::default(),
                )
                .await
                .unwrap()
                .0;
            fx.client
                .delete_typed::<ResourceClaimObject>(
                    &fx.ctx,
                    NamespaceScope::namespaced("ns"),
                    "c1",
                    &DeleteOptions::default(),
                )
                .await
                .unwrap();
            let new = create_claim(&fx.client, &fx.ctx, "c1").await;
            assert_ne!(new.metadata.uid, old.metadata.uid);
            let mut gone = old;
            gone.metadata.resource_version = (rv_of(&new) - 1).to_string();
            fx.core
                .on_dra_event(&DraEvent::ResourceClaim(deleted(ResourceClaimObject(gone))));
            fx.core
                .on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(new))));
            assert_eq!(fx.unresolved(), (0, 0), "A is settled by its deletion");

            // B: p3's write on the replacement is unresolved in turn.
            let (w, g) = lost();
            fx.api.then(ClaimOp::UpdateStatus, w);
            fx.api.then(ClaimOp::Get, g);
            let p3 = fx.add_pod("p3", "c1");
            let req3 = fx.bind_request("ns/p3");
            let job_b = fx.fail_attempt(&req3, quick()).await;
            let id_b = job_b.id;
            assert_ne!(id_a, id_b);
            fx.remove_pod(&p3);
            assert_eq!(fx.unresolved(), (1, 1));

            // A's delayed completion arrives (its read found the claim
            // replaced), in both shapes a late task can produce.
            assert!(
                !fx.core
                    .on_dra_recovered(id_a, &DraRecoveryOutcome::Settled(None))
            );
            let late = recover(&fx, job_a, quick()).await;
            assert!(matches!(late, DraRecoveryOutcome::Retired), "{late:?}");
            assert!(!fx.core.on_dra_recovered(id_a, &late));
            assert_eq!(fx.unresolved(), (1, 1), "B's reservation was released");
            fx.add_pod("p2", "c2");
            fx.unschedulable("ns/p2");

            // B's own completion releases it.
            let outcome = recover(&fx, job_b, quick()).await;
            assert!(matches!(outcome, DraRecoveryOutcome::Settled(Some(_))));
            assert!(fx.core.on_dra_recovered(id_b, &outcome));
            assert_eq!(fx.unresolved(), (0, 0));
            fx.p2_takes_g0().await;
        }

        /// P1-6. Invariant: a write that landed after its PreBind failed is
        /// never just "recorded": its consumer, exact allocation and attempt
        /// ownership are kept until a conditional rollback removed them, and
        /// only then is the device released.
        ///
        /// p1's `/status` write commits but its response is lost and the
        /// reconciliation `GET` fails. p1 can never return to `n1` (the node
        /// gets a taint it does not tolerate), so nothing but the recovery
        /// can free `g0`.
        #[tokio::test]
        async fn dra_r4_p1_6_landed_write_is_rolled_back_before_its_device_is_released() {
            let mut fx = Box::pin(Fx::new()).await;
            fx.api.then(
                ClaimOp::UpdateStatus,
                Fate::ResponseLost(ClientError::timeout("status response lost")),
            );
            fx.api.then(
                ClaimOp::Get,
                Fate::Lost(ClientError::transport("reconcile GET failed")),
            );
            let p1 = fx.add_pod("p1", "c1");
            let req1 = fx.bind_request("ns/p1");
            let job = fx.fail_attempt(&req1, quick()).await;
            let id = job.id;

            let landed = get_claim(&fx.client, &fx.ctx, "c1").await;
            assert_eq!(devices_of(&landed), ["g0"], "the write did land");
            assert_eq!(landed.status.reserved_for.len(), 1);
            assert_eq!(landed.status.reserved_for[0].uid, p1.metadata.uid);

            // The claim watch delivers the landed write: ownership stays
            // with the recovery (the claim is not usable, g0 not free).
            fx.core
                .on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(landed))));
            assert_eq!(fx.unresolved(), (1, 1));

            // p1 cannot retry on n1; p2 (tolerating) wants g0 through c2.
            fx.core.on_node_event(&added(NodeObject(taint_node(
                node("n1", "4", "8Gi"),
                "dedicated",
                "NoSchedule",
            ))));
            let mut p2 = with_dra_claim(pod("ns", "p2", "500m", "512Mi"), "gpu", "c2");
            p2.spec.tolerations.push(Toleration {
                key: "dedicated".to_owned(),
                operator: "Exists".to_owned(),
                effect: "NoSchedule".to_owned(),
                ..Toleration::default()
            });
            fx.core.on_pod_event(&added(PodObject(p2)));
            fx.clock.advance(Duration::from_secs(60));
            let mut parked = Vec::new();
            while let Some(out) = fx.core.schedule_one() {
                match out {
                    CycleOutcome::Unschedulable(rep) => parked.push(rep.key.to_string()),
                    other => panic!("nothing may be scheduled yet, got {other:?}"),
                }
            }
            parked.sort();
            assert_eq!(parked, ["ns/p1", "ns/p2"]);

            // The recovery rolls the landed write back, then releases.
            let outcome = recover(&fx, job, quick()).await;
            let DraRecoveryOutcome::Settled(Some(last)) = &outcome else {
                panic!("unexpected outcome {outcome:?}");
            };
            assert!(last.status.allocation.is_none() && last.status.reserved_for.is_empty());
            assert!(fx.core.on_dra_recovered(id, &outcome));
            assert_eq!(fx.unresolved(), (0, 0));
            let c1 = get_claim(&fx.client, &fx.ctx, "c1").await;
            assert!(c1.status.allocation.is_none() && c1.status.reserved_for.is_empty());
            assert!(
                c1.metadata
                    .finalizers
                    .iter()
                    .any(|f| f == DELETE_PROTECTION_FINALIZER),
                "a finalizer the attempt did not add must stay"
            );

            // The device is available again: p2 gets it (p1 stays parked).
            fx.clock.advance(Duration::from_secs(60));
            let mut bound = None;
            while let Some(out) = fx.core.schedule_one() {
                match out {
                    CycleOutcome::Bind(req) => bound = Some(req),
                    CycleOutcome::Unschedulable(rep) => assert_eq!(rep.key.as_ref(), "ns/p1"),
                    other => panic!("unexpected {other:?}"),
                }
            }
            let req2 = bound.expect("p2 must get g0 once c1 is rolled back");
            assert_eq!((req2.key.as_ref(), req2.node.as_str()), ("ns/p2", "n1"));
            bind_pod_dra(
                &fx.client,
                &fx.ctx,
                req2.dra.as_deref().unwrap(),
                DraOptions::default(),
            )
            .await
            .unwrap();
            assert_eq!(
                devices_of(&get_claim(&fx.client, &fx.ctx, "c2").await),
                ["g0"]
            );
        }

        /// P1-7. Invariant: no single request can hold an unresolved
        /// reservation for ever — every recovery request is bounded and
        /// retried — and a recovery task ends as soon as the claim watch
        /// settled its write.
        #[tokio::test]
        async fn dra_r4_p1_7_stalled_reread_is_bounded_retried_and_retired_by_the_watch() {
            let unresolved = |fx: &Fx| {
                fx.api.then(
                    ClaimOp::UpdateStatus,
                    Fate::Lost(ClientError::timeout("status request lost")),
                );
                fx.api.then(
                    ClaimOp::Get,
                    Fate::Lost(ClientError::transport("reconcile GET failed")),
                );
            };

            // (a) The first re-read stalls for ever: it is abandoned after
            // `claim_request_timeout` and the next one settles the write.
            let mut fx = Box::pin(Fx::new()).await;
            unresolved(&fx);
            fx.api.then(ClaimOp::Get, Fate::Stall);
            let p1 = fx.add_pod("p1", "c1");
            let req1 = fx.bind_request("ns/p1");
            let job = fx.fail_attempt(&req1, quick()).await;
            let id = job.id;
            fx.remove_pod(&p1);
            fx.add_pod("p2", "c2");
            fx.unschedulable("ns/p2");
            let gets = fx.api.count(ClaimOp::Get);
            let outcome = recover(&fx, job, quick()).await;
            assert!(
                matches!(outcome, DraRecoveryOutcome::Settled(Some(_))),
                "{outcome:?}"
            );
            assert!(
                fx.api.count(ClaimOp::Get) >= gets + 2,
                "the stalled GET must be retried"
            );
            assert!(fx.core.on_dra_recovered(id, &outcome));
            fx.p2_takes_g0().await;

            // (b) Every re-read stalls. A claim watch event past the
            // write's base version (showing nothing of it) settles the
            // write and retires the task.
            let mut fx = Box::pin(Fx::new()).await;
            unresolved(&fx);
            for _ in 0..64 {
                fx.api.then(ClaimOp::Get, Fate::Stall);
            }
            let p1 = fx.add_pod("p1", "c1");
            let req1 = fx.bind_request("ns/p1");
            let job = fx.fail_attempt(&req1, quick()).await;
            let id = job.id;
            fx.remove_pod(&p1);
            fx.add_pod("p2", "c2");
            fx.unschedulable("ns/p2");
            fx.api.reset_entered();
            let (api, ctx) = (fx.api.clone(), fx.ctx.clone());
            let task = tokio::spawn(async move { recover_claim(&api, &ctx, job, quick()).await });
            // Barrier: the recovery task is inside a stalled re-read before
            // the watch event is delivered, so the retirement is known to
            // interrupt a read in flight (not a task that never started).
            fx.api.wait_entered().await;
            assert!(!task.is_finished());
            let mut touched = get_claim(&fx.client, &fx.ctx, "c1").await;
            touched.metadata.labels = Some(smap(&[("touched", "yes")]));
            let newer = fx
                .client
                .update_typed(
                    &fx.ctx,
                    &ResourceClaimObject(touched),
                    &UpdateOptions::default(),
                )
                .await
                .unwrap()
                .0;
            assert_eq!(fx.unresolved(), (1, 1));
            fx.core
                .on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(newer))));
            assert_eq!(fx.unresolved(), (0, 0), "settled by the newer watch event");
            let outcome = tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .expect("the stalled recovery task must be retired")
                .unwrap();
            assert!(
                matches!(outcome, DraRecoveryOutcome::Retired),
                "{outcome:?}"
            );
            assert!(!fx.core.on_dra_recovered(id, &outcome));
            fx.p2_takes_g0().await;

            // (c) The claim is gone (`404`): settled, released.
            let mut fx = Box::pin(Fx::new()).await;
            unresolved(&fx);
            let p1 = fx.add_pod("p1", "c1");
            let req1 = fx.bind_request("ns/p1");
            let job = fx.fail_attempt(&req1, quick()).await;
            let id = job.id;
            fx.remove_pod(&p1);
            let mut old = get_claim(&fx.client, &fx.ctx, "c1").await;
            old.metadata.finalizers.clear();
            fx.client
                .update_typed(
                    &fx.ctx,
                    &ResourceClaimObject(old),
                    &UpdateOptions::default(),
                )
                .await
                .unwrap();
            fx.client
                .delete_typed::<ResourceClaimObject>(
                    &fx.ctx,
                    NamespaceScope::namespaced("ns"),
                    "c1",
                    &DeleteOptions::default(),
                )
                .await
                .unwrap();
            let outcome = recover(&fx, job, quick()).await;
            assert!(
                matches!(outcome, DraRecoveryOutcome::Settled(None)),
                "{outcome:?}"
            );
            assert!(fx.core.on_dra_recovered(id, &outcome));
            assert_eq!(fx.unresolved(), (0, 0));
            fx.add_pod("p2", "c2");
            fx.p2_takes_g0().await;
        }

        fn node_a_allocation(dev: &str, node: &str, ts_sec: i64) -> AllocationResult {
            AllocationResult {
                devices: DeviceAllocationResult {
                    results: vec![DeviceRequestAllocationResult {
                        request: "gpu".to_owned(),
                        driver: "gpu.example.com".to_owned(),
                        pool: node.to_owned(),
                        device: dev.to_owned(),
                        ..DeviceRequestAllocationResult::default()
                    }],
                    config: Vec::new(),
                },
                node_selector: Some(Box::new(NodeSelector {
                    node_selector_terms: Some(vec![NodeSelectorTerm {
                        match_expressions: Vec::new(),
                        match_fields: vec![NodeSelectorRequirement {
                            key: "metadata.name".to_owned(),
                            operator: "In".to_owned(),
                            values: vec![node.to_owned()],
                        }],
                    }]),
                })),
                allocation_timestamp: Some(Time::from_unix_seconds(ts_sec)),
            }
        }

        async fn put_status(client: &Api, ctx: &RequestContext, c: ResourceClaim) -> ResourceClaim {
            client
                .update_status(ctx, &ResourceClaimObject(c), &UpdateOptions::default())
                .await
                .unwrap()
                .0
        }

        fn consumer(p: &Pod) -> ResourceClaimConsumerReference {
            ResourceClaimConsumerReference {
                api_group: String::new(),
                resource: "pods".to_owned(),
                name: p.metadata.name.clone(),
                uid: p.metadata.uid.clone(),
            }
        }

        /// A core knowing `node-a` / `node-b`, class `gpu` and `claim`.
        fn two_node_core(claim: &ResourceClaim) -> Core {
            let mut core = SchedulerCore::new(&opts_preempt_dra(), FakeClock::new());
            core.on_node_event(&added(NodeObject(node("node-a", "4", "8Gi"))));
            core.on_node_event(&added(NodeObject(node("node-b", "4", "8Gi"))));
            core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(
                mk_device_class("gpu", &[]),
            ))));
            core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
                claim.clone(),
            ))));
            core
        }

        /// P0-3 (already-reserved variant of
        /// `apiserver_r3_prebind_rejects_reallocated_claim_to_other_node`).
        /// Invariant: PreBind never binds on a Filter-time snapshot — a
        /// claim that already lists the pod in `reservedFor` is still
        /// carried in the plan and verified against live state (same UID,
        /// same allocation, pod still reserved).
        #[tokio::test]
        async fn dra_r4_p0_3_already_reserved_claim_is_verified_live_before_binding() {
            let client = api_client();
            let ctx = admin_ctx();
            create_ns(&client, &ctx, "ns").await;
            let p = with_dra_claim(pod("ns", "pod-a", "500m", "512Mi"), "gpu", "c-held");
            let mut claim = create_claim(&client, &ctx, "c-held").await;
            claim.status.allocation = Some(Box::new(node_a_allocation(
                "gpu-a",
                "node-a",
                1_700_000_001,
            )));
            claim.status.reserved_for.push(consumer(&p));
            let claim = put_status(&client, &ctx, claim).await;

            let mut core = two_node_core(&claim);
            core.on_pod_event(&added(PodObject(p.clone())));
            let CycleOutcome::Bind(req) = core.schedule_one().unwrap() else {
                panic!("expected bind on node-a");
            };
            assert_eq!(req.node, "node-a");
            let plan = req.dra.as_deref().expect("a DRA PreBind plan");

            // Control: nothing changed — PreBind verifies and writes nothing.
            bind_pod_dra(&client, &ctx, plan, DraOptions::default())
                .await
                .unwrap();
            assert_eq!(
                get_claim(&client, &ctx, "c-held")
                    .await
                    .metadata
                    .resource_version,
                claim.metadata.resource_version
            );

            // Since Filter: unreserved, deallocated, reallocated to node-b.
            let mut dealloc = claim.clone();
            dealloc.status.allocation = None;
            dealloc.status.reserved_for.clear();
            let mut realloc = put_status(&client, &ctx, dealloc).await;
            realloc.status.allocation = Some(Box::new(node_a_allocation(
                "gpu-b",
                "node-b",
                1_700_000_002,
            )));
            let realloc = put_status(&client, &ctx, realloc).await;
            assert_eq!(realloc.metadata.uid, claim.metadata.uid);

            let err = bind_pod_dra(&client, &ctx, plan, DraOptions::default())
                .await
                .expect_err("PreBind must verify an already-reserved claim against live state");
            assert!(
                err.contains("allocation changed"),
                "unexpected error: {err}"
            );
            let stored = get_claim(&client, &ctx, "c-held").await;
            assert!(stored.status.reserved_for.is_empty());
            assert_eq!(devices_of(&stored), ["gpu-b"]);

            // Same allocation again, but the pod is no longer reserved: the
            // reservation is written (conditionally), not assumed.
            let mut back = stored;
            back.status.allocation = None;
            let mut back = put_status(&client, &ctx, back).await;
            back.status.allocation = Some(Box::new(node_a_allocation(
                "gpu-a",
                "node-a",
                1_700_000_001,
            )));
            put_status(&client, &ctx, back).await;
            bind_pod_dra(&client, &ctx, plan, DraOptions::default())
                .await
                .unwrap();
            let stored = get_claim(&client, &ctx, "c-held").await;
            assert_eq!(stored.status.reserved_for, vec![consumer(&p)]);
        }

        /// P1-5. Invariant: "the same allocation" means equal in **every**
        /// API field of `devices` and `nodeSelector` (plus the timestamp at
        /// wire precision), not equal after projection to the fields the
        /// allocator reads.
        ///
        /// The claim is reallocated between Filter and PreBind to an
        /// allocation that differs in a single result field in a way the
        /// kernel type does not carry: `adminAccess: false` against an absent
        /// `adminAccess` (both are `false` to the allocator). The field is
        /// one the API server stores under the default feature gates
        /// (`skipNodeOperations`, used here before, is dropped on write
        /// because `DRAOptionalNodeOperations` is off).
        #[tokio::test]
        async fn dra_r4_p1_5_allocation_identity_compares_every_api_field() {
            let client = api_client();
            let ctx = admin_ctx();
            create_ns(&client, &ctx, "ns").await;
            let mut claim = create_claim(&client, &ctx, "c-ident").await;
            let original = node_a_allocation("gpu-a", "node-a", 1_700_000_001);
            claim.status.allocation = Some(Box::new(original.clone()));
            let claim = put_status(&client, &ctx, claim).await;

            let mut core = two_node_core(&claim);
            let p = with_dra_claim(pod("ns", "pod-a", "500m", "512Mi"), "gpu", "c-ident");
            core.on_pod_event(&added(PodObject(p.clone())));
            let CycleOutcome::Bind(req) = core.schedule_one().unwrap() else {
                panic!("expected bind on node-a");
            };
            let plan = req.dra.as_deref().expect("a DRA PreBind plan");

            let mut dealloc = claim.clone();
            dealloc.status.allocation = None;
            let mut realloc = put_status(&client, &ctx, dealloc).await;
            let mut replacement = original;
            assert_eq!(replacement.devices.results[0].admin_access, None);
            replacement.devices.results[0].admin_access = Some(false);
            realloc.status.allocation = Some(Box::new(replacement));
            let realloc = put_status(&client, &ctx, realloc).await;
            assert_eq!(
                realloc
                    .status
                    .allocation
                    .as_deref()
                    .unwrap()
                    .devices
                    .results[0]
                    .admin_access,
                Some(false),
                "fixture: the server must keep the differing field"
            );

            let err = bind_pod_dra(&client, &ctx, plan, DraOptions::default())
                .await
                .expect_err("a replacement differing in one result field is another allocation");
            assert!(
                err.contains("allocation changed"),
                "unexpected error: {err}"
            );
            let stored = get_claim(&client, &ctx, "c-ident").await;
            assert!(
                stored.status.reserved_for.is_empty(),
                "the pod was reserved on a different allocation: {:?}",
                stored.status.reserved_for
            );
        }

        fn fpga_device() -> Device {
            Device {
                name: "f0".to_owned(),
                binding_conditions: vec!["Ready".to_owned()],
                binding_failure_conditions: vec!["Failed".to_owned()],
                ..Device::default()
            }
        }

        fn fpga_allocation(ts: Time) -> AllocationResult {
            let mut a = node_a_allocation("f0", "n1", 0);
            a.allocation_timestamp = Some(ts);
            a.devices.results[0].driver = "fpga.example.com".to_owned();
            a.devices.results[0].binding_conditions = vec!["Ready".to_owned()];
            a.devices.results[0].binding_failure_conditions = vec!["Failed".to_owned()];
            a
        }

        fn fpga_status(condition: &str) -> AllocatedDeviceStatus {
            AllocatedDeviceStatus {
                driver: "fpga.example.com".to_owned(),
                pool: "n1".to_owned(),
                device: "f0".to_owned(),
                conditions: Some(vec![Condition {
                    type_: condition.to_owned(),
                    status: "True".to_owned(),
                    reason: "Reported".to_owned(),
                    message: "reported by the driver".to_owned(),
                    last_transition_time: Time::from_unix_seconds(1_700_000_000),
                    ..Condition::default()
                }]),
                ..AllocatedDeviceStatus::default()
            }
        }

        /// A core with node `n1`, class `gpu` and the FPGA slice: device `f0`
        /// with binding conditions (allocated like any other device, and
        /// first in name order) and the plain device `f1`.
        fn fpga_core() -> (Core, Arc<FakeClock>) {
            let clock = FakeClock::new();
            let mut core = SchedulerCore::new(&opts_preempt_dra(), Arc::clone(&clock));
            core.on_node_event(&added(NodeObject(node("n1", "4", "8Gi"))));
            core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(
                mk_device_class("gpu", &[]),
            ))));
            core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
                mk_slice(
                    "s-fpga",
                    "fpga.example.com",
                    "n1",
                    1,
                    Some("n1"),
                    None,
                    vec![
                        fpga_device(),
                        Device {
                            name: "f1".to_owned(),
                            ..Device::default()
                        },
                    ],
                ),
            ))));
            (core, clock)
        }

        /// Waits until the stored claim satisfies `pred`.
        async fn claim_when(
            client: &Api,
            ctx: &RequestContext,
            name: &str,
            pred: impl Fn(&ResourceClaim) -> bool,
        ) -> ResourceClaim {
            tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    let c = get_claim(client, ctx, name).await;
                    if pred(&c) {
                        return c;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("claim state")
        }

        fn poll_fast() -> DraOptions {
            DraOptions {
                binding_poll_interval: Duration::from_millis(10),
                ..DraOptions::default()
            }
        }

        /// P1-8, pending and failure paths of an **already-allocated**
        /// claim. Invariant (upstream v1.37.3): Filter only rejects a claim
        /// whose device binding failed or timed out; PreBind reserves the
        /// claim, then waits on its **current** device status — ready
        /// binds, a failure condition fails the attempt — and a claim left
        /// unavailable is deallocated (PostFilter) so it can be allocated
        /// again.
        ///
        /// R5: every step is observed through the read barrier of
        /// [`r5c::GatedApi`] (no sleep), the failure carries the driver's
        /// reason and message, and the re-allocation gets `f0` — binding
        /// conditions included — like any other device.
        #[tokio::test]
        async fn dra_r4_p1_8_prebind_waits_on_binding_conditions_of_allocated_claims() {
            let client = api_client();
            let ctx = admin_ctx();
            create_ns(&client, &ctx, "ns").await;
            let now = Time::from_system_time(std::time::SystemTime::now());
            let is_reserved = |c: &ResourceClaim, p: &Pod| {
                c.status
                    .reserved_for
                    .iter()
                    .any(|r| r.uid == p.metadata.uid)
            };

            // ---- Pending, then ready: the pod binds.
            let mut claim = create_claim(&client, &ctx, "c-wait").await;
            claim.status.allocation = Some(Box::new(fpga_allocation(now)));
            let claim = put_status(&client, &ctx, claim).await;
            let (mut core, _clock) = fpga_core();
            core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(claim))));
            let mut p_in = with_dra_claim(pod("ns", "p-wait", "500m", "512Mi"), "gpu", "c-wait");
            p_in.metadata.uid.clear();
            p_in.metadata.resource_version.clear();
            let p = client
                .create_typed(&ctx, &PodObject(p_in), &CreateOptions::default())
                .await
                .unwrap()
                .0;
            core.on_pod_event(&added(PodObject(p.clone())));
            let Some(CycleOutcome::Bind(req)) = core.schedule_one() else {
                panic!("pending bindingConditions must pass Filter (PreBind waits)");
            };
            let plan = Arc::clone(req.dra.as_ref().unwrap());
            let (gated, mut reads) = r5c::GatedApi::new(client.clone());
            let (g2, x2) = (gated.clone(), ctx.clone());
            let prebind =
                tokio::spawn(async move { bind_pod_dra(&g2, &x2, &plan, poll_fast()).await });
            // First pass of the wait: the claim is reserved, nothing reported.
            assert_eq!(r5c::next_read(&mut reads).await, "c-wait");
            let reserved = get_claim(&client, &ctx, "c-wait").await;
            assert!(is_reserved(&reserved, &p));
            gated.release(1);
            // A second pass proves PreBind kept waiting on the pending
            // device instead of finishing.
            assert_eq!(r5c::next_read(&mut reads).await, "c-wait");
            assert!(
                !prebind.is_finished(),
                "PreBind must wait while bindingConditions are pending"
            );
            let mut ready = reserved;
            ready.status.devices = vec![fpga_status("Ready")];
            put_status(&client, &ctx, ready).await;
            gated.open();
            tokio::time::timeout(Duration::from_secs(10), prebind)
                .await
                .expect("PreBind must finish once the device is ready")
                .unwrap()
                .expect("ready bindingConditions must let the pod bind");

            // ---- Pending, then a failure condition: the attempt fails.
            let mut claim = create_claim(&client, &ctx, "c-fail").await;
            claim.status.allocation = Some(Box::new(fpga_allocation(now)));
            let claim = put_status(&client, &ctx, claim).await;
            let (mut core, clock) = fpga_core();
            core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(claim))));
            let mut p_in = with_dra_claim(pod("ns", "p-fail", "500m", "512Mi"), "gpu", "c-fail");
            p_in.metadata.uid.clear();
            p_in.metadata.resource_version.clear();
            let p = client
                .create_typed(&ctx, &PodObject(p_in), &CreateOptions::default())
                .await
                .unwrap()
                .0;
            core.on_pod_event(&added(PodObject(p.clone())));
            let Some(CycleOutcome::Bind(req)) = core.schedule_one() else {
                panic!("pending bindingConditions must pass Filter (PreBind waits)");
            };
            let plan = Arc::clone(req.dra.as_ref().unwrap());
            let (gated, mut reads) = r5c::GatedApi::new(client.clone());
            let (g2, x2, plan2) = (gated.clone(), ctx.clone(), Arc::clone(&plan));
            let prebind =
                tokio::spawn(async move { bind_pod_dra(&g2, &x2, &plan2, poll_fast()).await });
            assert_eq!(r5c::next_read(&mut reads).await, "c-fail");
            let mut failed = get_claim(&client, &ctx, "c-fail").await;
            assert!(is_reserved(&failed, &p));
            failed.status.devices = vec![fpga_status("Failed")];
            put_status(&client, &ctx, failed).await;
            gated.open();
            let err = tokio::time::timeout(Duration::from_secs(10), prebind)
                .await
                .expect("PreBind must finish once the binding failed")
                .unwrap()
                .expect_err("a bindingFailureCondition must fail PreBind");
            assert_eq!(
                err,
                "device binding failed: claim=c-fail, reason=Reported, \
                 message=\"reported by the driver\""
            );
            rollback_dra_claims(&client, &ctx, &plan, DraOptions::default()).await;
            assert!(core.on_bind_result(&req.key, &req.uid, req.attempt, BindOutcome::Failed));
            let unreserved = get_claim(&client, &ctx, "c-fail").await;
            assert!(unreserved.status.reserved_for.is_empty());
            assert_eq!(
                devices_of(&unreserved),
                ["f0"],
                "an allocation the attempt did not write is not its to clear"
            );
            assert!(
                core.take_dra_recoveries().is_empty(),
                "nothing left to recover"
            );

            // Next cycle: the failed claim is unavailable (Filter) and gets
            // deallocated (PostFilter).
            core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
                unreserved,
            ))));
            clock.advance(Duration::from_secs(60));
            let Some(CycleOutcome::Unschedulable(rep)) = core.schedule_one() else {
                panic!("a claim whose binding failed is unavailable");
            };
            assert!(
                rep.message
                    .contains("resourceclaim not available on the node"),
                "{}",
                rep.message
            );
            let mut jobs = core.take_dra_recoveries();
            assert_eq!(jobs.len(), 1, "the unavailable claim must be deallocated");
            let job = jobs.remove(0);
            let id = job.id;
            let outcome = recover_claim(&client, &ctx, job, DraOptions::default()).await;
            assert!(core.on_dra_recovered(id, &outcome));
            let freed = get_claim(&client, &ctx, "c-fail").await;
            assert!(freed.status.allocation.is_none() && freed.status.devices.is_empty());

            // It can then be allocated afresh: `f0` again, whose binding
            // conditions PreBind waits for on the new allocation.
            clock.advance(Duration::from_secs(60));
            let Some(CycleOutcome::Bind(req)) = core.schedule_one() else {
                panic!("the deallocated claim must be allocatable again");
            };
            assert_eq!(req.node, "n1");
            let plan = Arc::clone(req.dra.as_ref().unwrap());
            let (gated, mut reads) = r5c::GatedApi::new(client.clone());
            let (g2, x2) = (gated.clone(), ctx.clone());
            let prebind =
                tokio::spawn(async move { bind_pod_dra(&g2, &x2, &plan, poll_fast()).await });
            assert_eq!(r5c::next_read(&mut reads).await, "c-fail");
            let mut again = get_claim(&client, &ctx, "c-fail").await;
            assert_eq!(devices_of(&again), ["f0"]);
            assert_eq!(
                again.status.allocation.as_deref().unwrap().devices.results[0].binding_conditions,
                ["Ready"]
            );
            again.status.devices = vec![fpga_status("Ready")];
            put_status(&client, &ctx, again).await;
            gated.open();
            tokio::time::timeout(Duration::from_secs(10), prebind)
                .await
                .expect("PreBind must finish once the device is ready")
                .unwrap()
                .expect("the re-allocated claim binds once its device is ready");
        }

        /// P1-8, timeout paths. Invariant: a claim not ready
        /// `bindingTimeout` after its `allocationTimestamp` is failed by
        /// PreBind (and unavailable to Filter), exactly like upstream
        /// `isClaimTimeout`.
        ///
        /// R5: PreBind's wall clock is controlled by the test and its claim
        /// reads go through the read barrier of [`r5c::GatedApi`] — no real
        /// waiting, no elapsed-time assertion — and the timeout is judged
        /// at sub-second precision.
        #[tokio::test]
        async fn dra_r4_p1_8_binding_conditions_time_out_in_prebind_and_filter() {
            use rk_scheduler::bind_pod_dra_at;

            let client = api_client();
            let ctx = admin_ctx();
            create_ns(&client, &ctx, "ns").await;

            // ---- PreBind: the claim was allocated just now (Filter
            // passes: pending), the device never reports: PreBind gives up
            // once the wall clock is past `allocationTimestamp +
            // bindingTimeout`.
            let allocated_at = std::time::SystemTime::now();
            let mut claim = create_claim(&client, &ctx, "c-slow").await;
            claim.status.allocation = Some(Box::new(fpga_allocation(Time::from_system_time(
                allocated_at,
            ))));
            let claim = put_status(&client, &ctx, claim).await;
            let stored_at = claim
                .status
                .allocation
                .as_deref()
                .and_then(|a| a.allocation_timestamp)
                .and_then(|t| t.to_system_time())
                .expect("a stored allocationTimestamp");
            let (mut core, _clock) = fpga_core();
            core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(claim))));
            let mut p_in = with_dra_claim(pod("ns", "p-slow", "500m", "512Mi"), "gpu", "c-slow");
            p_in.metadata.uid.clear();
            p_in.metadata.resource_version.clear();
            let p = client
                .create_typed(&ctx, &PodObject(p_in), &CreateOptions::default())
                .await
                .unwrap()
                .0;
            core.on_pod_event(&added(PodObject(p.clone())));
            let Some(CycleOutcome::Bind(req)) = core.schedule_one() else {
                panic!("pending bindingConditions must pass Filter (PreBind waits)");
            };
            let plan = Arc::clone(req.dra.as_ref().unwrap());
            let opts = poll_fast();
            let wall = Arc::new(Mutex::new(allocated_at));
            let (gated, mut reads) = r5c::GatedApi::new(client.clone());
            let (g2, x2, plan2, wall2) = (
                gated.clone(),
                ctx.clone(),
                Arc::clone(&plan),
                Arc::clone(&wall),
            );
            let prebind = tokio::spawn(async move {
                bind_pod_dra_at(&g2, &x2, &plan2, opts, move || *wall2.lock().unwrap()).await
            });
            // First pass, at the allocation time: pending, so PreBind polls
            // again (the second read) instead of finishing.
            assert_eq!(r5c::next_read(&mut reads).await, "c-slow");
            gated.release(1);
            assert_eq!(r5c::next_read(&mut reads).await, "c-slow");
            assert!(!prebind.is_finished());
            // Half a second past the timeout is past the timeout.
            *wall.lock().unwrap() = stored_at + opts.binding_timeout + Duration::from_millis(500);
            gated.open();
            let err = tokio::time::timeout(Duration::from_secs(20), prebind)
                .await
                .expect("PreBind must give up at the binding timeout")
                .unwrap()
                .expect_err("bindingConditions that never report must time out");
            assert_eq!(err, "device binding timeout: claim=c-slow");
            let waiting = get_claim(&client, &ctx, "c-slow").await;
            assert_eq!(waiting.status.reserved_for, vec![consumer(&p)]);
            rollback_dra_claims(&client, &ctx, &plan, opts).await;
            let rolled = get_claim(&client, &ctx, "c-slow").await;
            assert!(rolled.status.reserved_for.is_empty());
            assert_eq!(devices_of(&rolled), ["f0"]);

            // ---- Filter: a claim allocated long ago whose device still has
            // not reported is unavailable, and is deallocated.
            let mut claim = create_claim(&client, &ctx, "c-stale").await;
            let long_ago =
                Time::from_system_time(std::time::SystemTime::now() - Duration::from_secs(3_600));
            claim.status.allocation = Some(Box::new(fpga_allocation(long_ago)));
            let claim = put_status(&client, &ctx, claim).await;
            let (mut core, clock) = fpga_core();
            core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(claim))));
            let p = with_dra_claim(pod("ns", "p-stale", "500m", "512Mi"), "gpu", "c-stale");
            core.on_pod_event(&added(PodObject(p)));
            let Some(CycleOutcome::Unschedulable(rep)) = core.schedule_one() else {
                panic!("a claim whose binding timed out is unavailable");
            };
            assert!(
                rep.message
                    .contains("resourceclaim not available on the node"),
                "{}",
                rep.message
            );
            let mut jobs = core.take_dra_recoveries();
            assert_eq!(jobs.len(), 1, "the timed-out claim must be deallocated");
            let job = jobs.remove(0);
            let id = job.id;
            let outcome = recover_claim(&client, &ctx, job, DraOptions::default()).await;
            assert!(core.on_dra_recovered(id, &outcome));
            assert!(
                get_claim(&client, &ctx, "c-stale")
                    .await
                    .status
                    .allocation
                    .is_none()
            );
            clock.advance(Duration::from_secs(60));
            assert!(
                matches!(core.schedule_one(), Some(CycleOutcome::Bind(_))),
                "the deallocated claim must be allocatable again"
            );
        }

        /// R5 P1-10 (a). Invariant (upstream Filter `unavailableClaims` +
        /// PostFilter): an allocated claim whose node selector rejects a
        /// node the DRA Filter ran on is **unavailable**, and when the pod
        /// is unschedulable such a claim is deallocated if it is reserved
        /// for nobody (or only this pod) — it is not left pinned for ever.
        ///
        /// `c1` is still allocated for node `gone`, which no longer exists,
        /// and nobody uses it. The only node left is `n1`.
        #[tokio::test]
        async fn dra_r5_p1_10_idle_claim_pinned_to_a_vanished_node_is_deallocated() {
            let mut fx = Box::pin(Fx::new()).await;
            let pin = |fx: &Fx, name: &'static str, users: Vec<ResourceClaimConsumerReference>| {
                let (client, ctx) = (fx.client.clone(), fx.ctx.clone());
                async move {
                    let mut c = get_claim(&client, &ctx, name).await;
                    c.status.allocation =
                        Some(Box::new(node_a_allocation("g0", "gone", 1_700_000_000)));
                    c.status.reserved_for = users;
                    put_status(&client, &ctx, c).await
                }
            };

            // A claim somebody else still uses is never deallocated.
            let other = pod("ns", "other", "500m", "512Mi");
            let busy = Box::pin(pin(&fx, "c2", vec![consumer(&other)])).await;
            fx.core
                .on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(busy))));
            let p2 = fx.add_pod("p2", "c2");
            let msg = fx.unschedulable("ns/p2");
            assert!(
                msg.contains("didn't match allocated resource claim node selector"),
                "{msg}"
            );
            assert!(
                fx.core.take_dra_recoveries().is_empty(),
                "a claim reserved for another pod must stay allocated"
            );
            fx.remove_pod(&p2);

            // The idle one is.
            let pinned = Box::pin(pin(&fx, "c1", Vec::new())).await;
            fx.core
                .on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(pinned))));
            fx.add_pod("p1", "c1");
            let msg = fx.unschedulable("ns/p1");
            assert!(
                msg.contains("didn't match allocated resource claim node selector"),
                "{msg}"
            );
            let mut jobs = fx.core.take_dra_recoveries();
            assert_eq!(
                jobs.len(),
                1,
                "the idle claim pinned to a vanished node must be deallocated"
            );
            let job = jobs.remove(0);
            let id = job.id;
            let outcome = recover(&fx, job, quick()).await;
            assert!(fx.core.on_dra_recovered(id, &outcome));
            let freed = get_claim(&fx.client, &fx.ctx, "c1").await;
            assert!(freed.status.allocation.is_none() && freed.status.reserved_for.is_empty());

            // It is allocated afresh on the node that exists.
            let req = fx.bind_request("ns/p1");
            bind_pod_dra(
                &fx.client,
                &fx.ctx,
                req.dra.as_deref().unwrap(),
                DraOptions::default(),
            )
            .await
            .unwrap();
            let c1 = get_claim(&fx.client, &fx.ctx, "c1").await;
            assert_eq!(devices_of(&c1), ["g0"]);
            assert_eq!(
                c1.status.allocation.as_deref().unwrap().devices.results[0].pool,
                "n1"
            );
        }

        /// R5 P1-10 (b). Invariant: a PostFilter deallocation acts on the
        /// claim **version** it judged. The write is conditional on that
        /// `resourceVersion`; when the claim moved, availability and
        /// consumers are judged again on the live object before anything
        /// is cleared.
        #[tokio::test]
        async fn dra_r5_p1_10_deallocation_is_conditional_on_the_judged_claim_version() {
            let client = api_client();
            let ctx = admin_ctx();
            create_ns(&client, &ctx, "ns").await;
            let long_ago =
                Time::from_system_time(std::time::SystemTime::now() - Duration::from_secs(3_600));
            // A claim allocated long ago whose device never reported (binding
            // timed out), judged unavailable by `pod`'s cycle: returns the
            // core and the queued deallocation.
            async fn judged_timed_out(
                client: &Api,
                ctx: &RequestContext,
                name: &str,
                pod_name: &str,
                long_ago: Time,
            ) -> (Core, Arc<FakeClock>, DraRecoveryJob) {
                let mut claim = create_claim(client, ctx, name).await;
                claim.status.allocation = Some(Box::new(fpga_allocation(long_ago)));
                let claim = put_status(client, ctx, claim).await;
                let (mut core, clock) = fpga_core();
                core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(claim))));
                let p = with_dra_claim(pod("ns", pod_name, "500m", "512Mi"), "gpu", name);
                core.on_pod_event(&added(PodObject(p)));
                let Some(CycleOutcome::Unschedulable(rep)) = core.schedule_one() else {
                    panic!("a claim whose binding timed out is unavailable");
                };
                assert!(
                    rep.message
                        .contains("resourceclaim not available on the node"),
                    "{}",
                    rep.message
                );
                let mut jobs = core.take_dra_recoveries();
                assert_eq!(jobs.len(), 1, "the timed-out claim must be deallocated");
                (core, clock, jobs.remove(0))
            }

            // ---- The driver reports Ready after the timeout was judged:
            // the claim is available again and must keep its allocation.
            let (mut core, clock, job) = Box::pin(judged_timed_out(
                &client, &ctx, "c-late", "p-late", long_ago,
            ))
            .await;
            let id = job.id;
            let mut ready = get_claim(&client, &ctx, "c-late").await;
            ready.status.devices = vec![fpga_status("Ready")];
            let ready = put_status(&client, &ctx, ready).await;
            let outcome = recover_claim(&client, &ctx, job, DraOptions::default()).await;
            let kept = get_claim(&client, &ctx, "c-late").await;
            assert_eq!(
                devices_of(&kept),
                ["f0"],
                "a claim that became ready after it was judged must keep its allocation"
            );
            assert_eq!(kept.status.devices.len(), 1, "the device status must stay");
            assert_eq!(rv_of(&kept), rv_of(&ready), "nothing may be written");
            assert!(core.on_dra_recovered(id, &outcome));
            assert_eq!(core.dra_state().unwrap().num_recoveries(), 0);
            // The claim watch delivers the driver's update; the pod then
            // simply uses the ready claim.
            core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(ready))));
            clock.advance(Duration::from_secs(60));
            let Some(CycleOutcome::Bind(req)) = core.schedule_one() else {
                panic!("the ready claim must be usable");
            };
            let plan = req.dra.as_deref().unwrap();
            assert!(plan.updates.iter().all(|u| u.set_allocation.is_none()));

            // ---- Another pod reserved the claim after it was judged: not
            // this pod's to deallocate any more.
            let (mut core, _clock, job) = Box::pin(judged_timed_out(
                &client, &ctx, "c-taken", "p-taken", long_ago,
            ))
            .await;
            let id = job.id;
            let mut taken = get_claim(&client, &ctx, "c-taken").await;
            let other = pod("ns", "other", "500m", "512Mi");
            taken.status.reserved_for.push(consumer(&other));
            let taken = put_status(&client, &ctx, taken).await;
            let outcome = recover_claim(&client, &ctx, job, DraOptions::default()).await;
            let kept = get_claim(&client, &ctx, "c-taken").await;
            assert_eq!(devices_of(&kept), ["f0"]);
            assert_eq!(kept.status.reserved_for, vec![consumer(&other)]);
            assert_eq!(rv_of(&kept), rv_of(&taken), "nothing may be written");
            assert!(core.on_dra_recovered(id, &outcome));

            // ---- The claim merely moved (a label) and is still timed out
            // and idle: judged again on the live object, then deallocated.
            let (mut core, clock, job) = Box::pin(judged_timed_out(
                &client, &ctx, "c-moved", "p-moved", long_ago,
            ))
            .await;
            let id = job.id;
            let mut moved = get_claim(&client, &ctx, "c-moved").await;
            moved.metadata.labels = Some(smap(&[("touched", "yes")]));
            let moved = client
                .update_typed(&ctx, &ResourceClaimObject(moved), &UpdateOptions::default())
                .await
                .unwrap()
                .0;
            let outcome = recover_claim(&client, &ctx, job, DraOptions::default()).await;
            let freed = get_claim(&client, &ctx, "c-moved").await;
            assert!(freed.status.allocation.is_none() && freed.status.devices.is_empty());
            assert!(rv_of(&freed) > rv_of(&moved));
            assert!(core.on_dra_recovered(id, &outcome));
            clock.advance(Duration::from_secs(60));
            assert!(
                matches!(core.schedule_one(), Some(CycleOutcome::Bind(_))),
                "the deallocated claim must be allocatable again"
            );
        }

        // -------------------------------------------------------------
        // R5 P1-9: unknown bind results
        // -------------------------------------------------------------

        /// p1's PreBind persists c1's allocation of `g0` and its
        /// reservation; `pods/binding` then ends without a verdict.
        async fn unknown_bind(fx: &mut Fx, p1: &Pod) -> BindRequest {
            fx.core.on_pod_event(&added(PodObject(p1.clone())));
            let req = fx.bind_request("ns/p1");
            bind_pod_dra(
                &fx.client,
                &fx.ctx,
                req.dra.as_deref().unwrap(),
                DraOptions::default(),
            )
            .await
            .unwrap();
            assert!(
                fx.core
                    .on_bind_result(&req.key, &req.uid, req.attempt, BindOutcome::Unknown)
            );
            let c1 = get_claim(&fx.client, &fx.ctx, "c1").await;
            assert_eq!(devices_of(&c1), ["g0"]);
            assert!(c1.status.reserved_for.iter().any(|r| r.uid == *req.uid));
            req
        }

        /// R5 P1-9 (late successful bind). Invariant: what a bind attempt
        /// wrote to its claims has an owner until the pod is known bound
        /// (adopted) or known not bound (released) — an unknown bind
        /// result keeps the attempt record.
        ///
        /// The binding lands after its request gave no verdict; the Pod
        /// watch then shows the pod on the assumed node. The kept attempt
        /// is adopted: nothing is removed from the claim.
        #[tokio::test]
        async fn dra_r5_p1_9_unknown_bind_keeps_the_attempt_and_a_late_bind_adopts_it() {
            let mut fx = Box::pin(Fx::new()).await;
            let p1 = with_dra_claim(pod("ns", "p1", "500m", "512Mi"), "gpu", "c1");
            let req = unknown_bind(&mut fx, &p1).await;
            assert_eq!(
                fx.core.dra_attempts_in_flight(),
                1,
                "the attempt record must outlive an unknown bind result"
            );
            assert!(fx.core.take_dra_recoveries().is_empty());
            fx.add_pod("p2", "c2");
            fx.unschedulable("ns/p2");

            fx.core
                .on_pod_event(&added(PodObject(on_node(p1.clone(), "n1"))));
            assert_eq!(fx.core.dra_attempts_in_flight(), 0, "adopted");
            assert!(fx.core.bind_ticket("ns/p1").is_none());
            assert!(
                fx.core.take_dra_recoveries().is_empty(),
                "a bound pod keeps what its attempt wrote"
            );
            let c1 = get_claim(&fx.client, &fx.ctx, "c1").await;
            assert_eq!(devices_of(&c1), ["g0"]);
            assert!(c1.status.reserved_for.iter().any(|r| r.uid == *req.uid));
            let dra = fx.core.dra_state().unwrap();
            assert!(dra.core().effective_allocation("ns/c1").is_some());
        }

        /// R5 P1-9 (established failure). Invariant: once an ambiguous bind
        /// is known to have failed, everything its attempt wrote to the
        /// claim is removed — nothing is left behind without an owner.
        ///
        /// The pod is deleted while its bind result is unknown: no binding
        /// can land any more. Its reservation and the allocation the
        /// attempt wrote are removed and `g0` becomes available.
        #[tokio::test]
        async fn dra_r5_p1_9_pod_deleted_during_an_unknown_bind_releases_its_claim() {
            let mut fx = Box::pin(Fx::new()).await;
            let p1 = with_dra_claim(pod("ns", "p1", "500m", "512Mi"), "gpu", "c1");
            unknown_bind(&mut fx, &p1).await;
            fx.remove_pod(&p1);
            let mut jobs = fx.core.take_dra_recoveries();
            assert_eq!(
                jobs.len(),
                1,
                "the claim writes of the dropped ambiguous attempt must be cleaned up"
            );
            assert_eq!(fx.core.dra_attempts_in_flight(), 0);
            assert_eq!(fx.unresolved(), (1, 1), "charged until the cleanup is done");
            fx.add_pod("p2", "c2");
            fx.unschedulable("ns/p2");

            let job = jobs.remove(0);
            let id = job.id;
            let outcome = recover(&fx, job, quick()).await;
            let DraRecoveryOutcome::Settled(Some(last)) = &outcome else {
                panic!("unexpected outcome {outcome:?}");
            };
            assert!(last.status.allocation.is_none() && last.status.reserved_for.is_empty());
            assert!(fx.core.on_dra_recovered(id, &outcome));
            assert_eq!(fx.unresolved(), (0, 0));
            fx.p2_takes_g0().await;
        }

        /// R5 P1-9 (lost bind, then loss of the selected node), through the
        /// run loop. Invariant: when the assumption TTL of an ambiguous
        /// bind expires, the scheduler establishes with a fresh read that
        /// the binding did not land and only then releases the claim.
        ///
        /// The binding request never reaches the server. The selected node
        /// `n1` — the only node — disappears. After the TTL the claim must
        /// be free again (before any other node exists), and the pod is
        /// then placed on `n2` with a fresh allocation.
        #[tokio::test]
        async fn dra_r5_p1_9_lost_bind_then_loss_of_the_selected_node_releases_the_claim() {
            let (client, ctx) = Box::pin(api_cluster()).await;
            create_claim(&client, &ctx, "c1").await;
            let p1 = Box::pin(api_pod(&client, &ctx, "p1", "c1")).await;
            let lost = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let api = FaultyApi::new(client.clone(), move |verb, target, sub| {
                (verb == ApiVerb::CreateSubresource
                    && sub == Some(&Subresource::Binding)
                    && target.name == "p1"
                    && !lost.swap(true, std::sync::atomic::Ordering::SeqCst))
                .then(|| ClientError::timeout("binding request lost"))
            });
            let opts = SchedulerOptions {
                assume_ttl: Duration::from_millis(500),
                ..dra_only()
            };
            let (ctrl, task, mut rx) = run_scheduler(api, &ctx, opts);
            let ev = tokio::time::timeout(Duration::from_secs(10), rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(
                matches!(ev, SchedulerEvent::BindUnknown { ref pod, .. } if pod == "ns/p1"),
                "{ev:?}"
            );
            let held_claim = get_claim(&client, &ctx, "c1").await;
            assert_eq!(devices_of(&held_claim), ["g0"]);
            assert!(
                held_claim
                    .status
                    .reserved_for
                    .iter()
                    .any(|r| r.uid == p1.metadata.uid)
            );

            // The selected node is lost.
            client
                .delete_typed::<NodeObject>(
                    &ctx,
                    NamespaceScope::cluster(),
                    "n1",
                    &DeleteOptions::default(),
                )
                .await
                .unwrap();
            client
                .delete_typed::<ResourceSliceObject>(
                    &ctx,
                    NamespaceScope::cluster(),
                    "s-n1",
                    &DeleteOptions::default(),
                )
                .await
                .unwrap();

            // The assumption expires; the bind is established as not landed
            // and the claim is released — with no node left to filter.
            let freed = claim_when(&client, &ctx, "c1", |c| {
                c.status.allocation.is_none() && c.status.reserved_for.is_empty()
            })
            .await;
            assert!(rv_of(&freed) > rv_of(&held_claim));

            client
                .create_typed(
                    &ctx,
                    &NodeObject(api_node("n2", "4", "8Gi")),
                    &CreateOptions::default(),
                )
                .await
                .unwrap();
            Box::pin(api_slice(&client, &ctx, "n2", "g1")).await;
            assert_eq!(bound_node(&mut rx, "ns/p1").await, "n2");
            let c1 = get_claim(&client, &ctx, "c1").await;
            assert_eq!(devices_of(&c1), ["g1"]);
            assert!(
                c1.status
                    .reserved_for
                    .iter()
                    .any(|r| r.uid == p1.metadata.uid)
            );
            ctrl.shutdown();
            let stats = task.await.unwrap();
            assert_eq!(
                (stats.bind_unknown, stats.assume_expirations, stats.bound),
                (1, 1, 1)
            );
        }

        /// Tests of the bind-establishing API added in R5 (they do not
        /// compile against earlier revisions).
        mod r5_api {
            use super::*;
            use rk_scheduler::{BindCompletion, BindEstablished, establish_bind};

            async fn bind_in_api(fx: &Fx, p: &Pod, node: &str) {
                let binding = BindingObject(rk_api_core::core_v1::Binding {
                    type_meta: BindingObject::type_meta(),
                    metadata: ObjectMeta {
                        namespace: p.metadata.namespace.clone(),
                        name: p.metadata.name.clone(),
                        uid: p.metadata.uid.clone(),
                        ..ObjectMeta::default()
                    },
                    target: rk_api_core::core_v1::ObjectReference {
                        kind: "Node".to_owned(),
                        name: node.to_owned(),
                        ..rk_api_core::core_v1::ObjectReference::default()
                    },
                });
                fx.client
                    .bind_pod(
                        &fx.ctx,
                        &p.metadata.namespace,
                        &p.metadata.name,
                        &binding,
                        &CreateOptions::default(),
                    )
                    .await
                    .unwrap();
            }

            /// R5 P1-9. Invariant: the assumption TTL of an ambiguous bind
            /// with persisted claim writes does not decide anything by
            /// itself — the node assumption and the attempt are kept until a
            /// fresh read of the pod established whether the binding
            /// landed; then the attempt is adopted or released, once.
            #[tokio::test]
            async fn dra_r5_p1_9_bind_is_established_when_the_assumption_ttl_expires() {
                // (a) The binding landed late and the Pod watch is silent:
                // the read finds the pod bound — adopted.
                let mut fx = Box::pin(Fx::new()).await;
                let p1 = Box::pin(api_pod(&fx.client, &fx.ctx, "p1", "c1")).await;
                let req = unknown_bind(&mut fx, &p1).await;
                bind_in_api(&fx, &p1, "n1").await;
                fx.clock.advance(Duration::from_secs(31));
                assert_eq!(fx.core.expire_assumed(), 1);
                assert!(
                    fx.core.bind_ticket("ns/p1").is_some(),
                    "the node assumption is kept while the bind is being established"
                );
                assert_eq!(fx.core.dra_attempts_in_flight(), 1);
                let checks = fx.core.take_bind_checks();
                assert_eq!(checks.len(), 1);
                assert_eq!(fx.core.expire_assumed(), 0, "queued once");
                assert!(fx.core.take_bind_checks().is_empty());
                let check = &checks[0];
                assert_eq!((&*check.key, check.attempt), ("ns/p1", req.attempt));
                let est = establish_bind(&fx.client, &fx.ctx, check, Duration::from_secs(5))
                    .await
                    .expect("an answer");
                assert_eq!(
                    est,
                    BindEstablished::BoundOn("n1".to_owned(), vec!["c1".to_owned()])
                );
                assert_eq!(
                    fx.core.on_bind_established(check, &est),
                    BindCompletion::Applied
                );
                assert_eq!(fx.core.dra_attempts_in_flight(), 0);
                assert!(fx.core.take_dra_recoveries().is_empty(), "adopted");
                let confirmed = fx.core.take_watch_confirmed();
                assert_eq!(confirmed.len(), 1, "reported bound exactly once");
                assert_eq!(
                    (&*confirmed[0].key, confirmed[0].node.as_str()),
                    ("ns/p1", "n1")
                );
                assert_eq!(
                    fx.core.on_bind_established(check, &est),
                    BindCompletion::Stale,
                    "resolved once"
                );
                let c1 = get_claim(&fx.client, &fx.ctx, "c1").await;
                assert_eq!(devices_of(&c1), ["g0"]);
                assert!(c1.status.reserved_for.iter().any(|r| r.uid == *req.uid));

                // (b) The binding was lost: the read finds the pod pending a
                // full TTL later — failure is established, the claim is
                // cleaned up, and after the loss of the selected node the
                // pod is placed elsewhere with a fresh allocation.
                let mut fx = Box::pin(Fx::new()).await;
                let p1 = Box::pin(api_pod(&fx.client, &fx.ctx, "p1", "c1")).await;
                let req = unknown_bind(&mut fx, &p1).await;
                fx.clock.advance(Duration::from_secs(31));
                assert_eq!(fx.core.expire_assumed(), 1);
                let checks = fx.core.take_bind_checks();
                let check = &checks[0];
                let est = establish_bind(&fx.client, &fx.ctx, check, Duration::from_secs(5))
                    .await
                    .expect("an answer");
                assert_eq!(est, BindEstablished::NotBound);
                assert_eq!(
                    fx.core.on_bind_established(check, &est),
                    BindCompletion::Applied
                );
                assert!(fx.core.bind_ticket("ns/p1").is_none());
                assert_eq!(fx.core.dra_attempts_in_flight(), 0);
                assert!(fx.core.take_watch_confirmed().is_empty());
                let mut jobs = fx.core.take_dra_recoveries();
                assert_eq!(jobs.len(), 1, "established failure cleans the claim up");
                assert_eq!(fx.unresolved(), (1, 1));
                let job = jobs.remove(0);
                let id = job.id;
                let outcome = recover(&fx, job, quick()).await;
                let DraRecoveryOutcome::Settled(Some(last)) = &outcome else {
                    panic!("unexpected outcome {outcome:?}");
                };
                assert!(last.status.allocation.is_none() && last.status.reserved_for.is_empty());
                assert!(fx.core.on_dra_recovered(id, &outcome));
                assert_eq!(fx.unresolved(), (0, 0));

                fx.core
                    .on_node_event(&deleted(NodeObject(node("n1", "4", "8Gi"))));
                fx.core
                    .on_dra_event(&DraEvent::ResourceSlice(deleted(ResourceSliceObject(
                        mk_slice(
                            "s-n1",
                            "gpu.example.com",
                            "n1",
                            1,
                            Some("n1"),
                            None,
                            vec![Device {
                                name: "g0".to_owned(),
                                ..Device::default()
                            }],
                        ),
                    ))));
                fx.core
                    .on_node_event(&added(NodeObject(node("n2", "4", "8Gi"))));
                fx.core
                    .on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
                        mk_slice(
                            "s-n2",
                            "gpu.example.com",
                            "n2",
                            1,
                            Some("n2"),
                            None,
                            vec![Device {
                                name: "g1".to_owned(),
                                ..Device::default()
                            }],
                        ),
                    ))));
                fx.clock.advance(Duration::from_secs(60));
                let retry = match fx.core.schedule_one() {
                    Some(CycleOutcome::Bind(r)) if r.node == "n2" && *r.uid == *req.uid => r,
                    other => panic!("p1 must be placed on n2, got {other:?}"),
                };
                bind_pod_dra(
                    &fx.client,
                    &fx.ctx,
                    retry.dra.as_deref().unwrap(),
                    DraOptions::default(),
                )
                .await
                .unwrap();
                assert_eq!(
                    devices_of(&get_claim(&fx.client, &fx.ctx, "c1").await),
                    ["g1"]
                );
            }
        }

        // ====================================================================
        // R5 (findings 5, 6, 11, 12): PreBind re-verifies every claim under
        // one deadline, template claims resolve through the pod status only,
        // binding-condition and counter-backed devices are allocated.
        // ====================================================================
        pub(super) mod r5c {
            use super::*;
            use rk_api_resource::{Counter, CounterSet, DeviceCounterConsumption};
            use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
            use std::time::SystemTime;

            struct Gate {
                armed: AtomicBool,
                entered: mpsc::Sender<String>,
                permits: Semaphore,
                failing_read: AtomicBool,
                binds: AtomicUsize,
            }

            /// The real in-process `rk-apiserver` loopback client with a
            /// **read barrier** on `ResourceClaim` `GET`s: while the gate is
            /// armed every such read first reports the claim name on the
            /// channel returned by [`GatedApi::new`], then stays in flight
            /// (it has not reached the server) until a permit is released.
            /// A test therefore knows exactly where PreBind is, without
            /// sleeping. `pods/binding` requests are counted.
            #[derive(Clone)]
            pub(super) struct GatedApi {
                inner: Api,
                gate: Arc<Gate>,
            }

            impl GatedApi {
                pub(super) fn new(inner: Api) -> (Self, mpsc::Receiver<String>) {
                    let (entered, reads) = mpsc::channel(64);
                    let gate = Arc::new(Gate {
                        armed: AtomicBool::new(true),
                        entered,
                        permits: Semaphore::new(0),
                        failing_read: AtomicBool::new(false),
                        binds: AtomicUsize::new(0),
                    });
                    (Self { inner, gate }, reads)
                }

                /// Lets `n` held (or future) claim reads through.
                pub(super) fn release(&self, n: usize) {
                    self.gate.permits.add_permits(n);
                }

                /// Disarms the gate: held and future reads pass.
                pub(super) fn open(&self) {
                    self.gate.armed.store(false, Ordering::SeqCst);
                    self.gate.permits.add_permits(1 << 16);
                }

                /// The next claim read fails client-side (never sent).
                fn fail_next_read(&self) {
                    self.gate.failing_read.store(true, Ordering::SeqCst);
                }

                /// `pods/binding` requests issued so far.
                fn binds(&self) -> usize {
                    self.gate.binds.load(Ordering::SeqCst)
                }
            }

            /// The claim whose read PreBind is now held at.
            pub(super) async fn next_read(reads: &mut mpsc::Receiver<String>) -> String {
                tokio::time::timeout(Duration::from_secs(20), reads.recv())
                    .await
                    .expect("PreBind must read a claim")
                    .expect("gate alive")
            }

            impl RkClient for GatedApi {
                type Watch = <Api as RkClient>::Watch;
                type TypedWatch<T: ResourceObject> = <Api as RkClient>::TypedWatch<T>;

                fn get(
                    &self,
                    ctx: &RequestContext,
                    target: &ObjectRef,
                    opts: &GetOptions,
                ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                    let (inner, gate, ctx, target, opts) = (
                        self.inner.clone(),
                        Arc::clone(&self.gate),
                        ctx.clone(),
                        target.clone(),
                        opts.clone(),
                    );
                    async move {
                        if target.gvr.resource == "resourceclaims" {
                            if gate.failing_read.swap(false, Ordering::SeqCst) {
                                return Err(ClientError::transport("claim read lost"));
                            }
                            if gate.armed.load(Ordering::SeqCst) {
                                gate.entered.try_send(target.name.clone()).ok();
                                gate.permits.acquire().await.unwrap().forget();
                            }
                        }
                        inner.get(&ctx, &target, &opts).await
                    }
                }
                fn list(
                    &self,
                    ctx: &RequestContext,
                    target: &CollectionRef,
                    opts: &ListOptions,
                ) -> impl Future<Output = Result<ListResult<RawObject>, ClientError>> + Send
                {
                    self.inner.list(ctx, target, opts)
                }
                fn create(
                    &self,
                    ctx: &RequestContext,
                    target: &CollectionRef,
                    body: EncodedBody,
                    opts: &CreateOptions,
                ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                    self.inner.create(ctx, target, body, opts)
                }
                fn update(
                    &self,
                    ctx: &RequestContext,
                    target: &ObjectRef,
                    body: EncodedBody,
                    opts: &UpdateOptions,
                ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                    self.inner.update(ctx, target, body, opts)
                }
                fn patch(
                    &self,
                    ctx: &RequestContext,
                    target: &ObjectRef,
                    body: PatchBody,
                    opts: &PatchOptions,
                ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                    self.inner.patch(ctx, target, body, opts)
                }
                fn delete(
                    &self,
                    ctx: &RequestContext,
                    target: &ObjectRef,
                    opts: &DeleteOptions,
                ) -> impl Future<Output = Result<DeleteResult<RawObject>, ClientError>> + Send
                {
                    self.inner.delete(ctx, target, opts)
                }
                fn delete_collection(
                    &self,
                    ctx: &RequestContext,
                    target: &CollectionRef,
                    opts: &DeleteCollectionOptions,
                ) -> impl Future<Output = Result<DeleteCollectionResult, ClientError>> + Send
                {
                    self.inner.delete_collection(ctx, target, opts)
                }
                fn watch(
                    &self,
                    ctx: &RequestContext,
                    target: &CollectionRef,
                    opts: &WatchOptions,
                ) -> impl Future<Output = Result<Self::Watch, ClientError>> + Send {
                    self.inner.watch(ctx, target, opts)
                }
                fn get_subresource(
                    &self,
                    ctx: &RequestContext,
                    target: &ObjectRef,
                    sub: &Subresource,
                    opts: &GetOptions,
                ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                    self.inner.get_subresource(ctx, target, sub, opts)
                }
                fn update_subresource(
                    &self,
                    ctx: &RequestContext,
                    target: &ObjectRef,
                    sub: &Subresource,
                    body: EncodedBody,
                    opts: &UpdateOptions,
                ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                    self.inner.update_subresource(ctx, target, sub, body, opts)
                }
                fn patch_subresource(
                    &self,
                    ctx: &RequestContext,
                    target: &ObjectRef,
                    sub: &Subresource,
                    body: PatchBody,
                    opts: &PatchOptions,
                ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                    self.inner.patch_subresource(ctx, target, sub, body, opts)
                }
                fn create_subresource(
                    &self,
                    ctx: &RequestContext,
                    target: &ObjectRef,
                    sub: &Subresource,
                    body: EncodedBody,
                    opts: &CreateOptions,
                ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                    if target.gvr.resource == "pods" && *sub == Subresource::Binding {
                        self.gate.binds.fetch_add(1, Ordering::SeqCst);
                    }
                    self.inner.create_subresource(ctx, target, sub, body, opts)
                }
                fn watch_typed<T: ResourceObject>(
                    &self,
                    ctx: &RequestContext,
                    scope: NamespaceScope,
                    opts: &WatchOptions,
                ) -> impl Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send
                {
                    self.inner.watch_typed::<T>(ctx, scope, opts)
                }
            }

            fn reserved_for(c: &ResourceClaim, p: &Pod) -> bool {
                c.status
                    .reserved_for
                    .iter()
                    .any(|r| r.uid == p.metadata.uid)
            }

            /// Claim `name` in the API, already allocated on the FPGA device
            /// `f0` (binding conditions, nothing reported yet); a core that
            /// knows it; and pod `p-<name>` using it, assumed on `n1`.
            async fn waiting_attempt(
                client: &Api,
                ctx: &RequestContext,
                name: &str,
                devices: Vec<AllocatedDeviceStatus>,
            ) -> (Pod, BindRequest) {
                let mut claim = create_claim(client, ctx, name).await;
                claim.status.allocation = Some(Box::new(fpga_allocation(Time::from_system_time(
                    SystemTime::now(),
                ))));
                claim.status.devices = devices;
                let claim = put_status(client, ctx, claim).await;
                let (mut core, _clock) = fpga_core();
                core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(claim))));
                let mut p_in = with_dra_claim(
                    pod("ns", &format!("p-{name}"), "500m", "512Mi"),
                    "gpu",
                    name,
                );
                p_in.metadata.uid.clear();
                p_in.metadata.resource_version.clear();
                let p = client
                    .create_typed(ctx, &PodObject(p_in), &CreateOptions::default())
                    .await
                    .unwrap()
                    .0;
                core.on_pod_event(&added(PodObject(p.clone())));
                let Some(CycleOutcome::Bind(req)) = core.schedule_one() else {
                    panic!("pending bindingConditions must pass Filter (PreBind waits)");
                };
                (p, req)
            }

            /// Finding 5 (P0). Invariant: once any claim of the pod makes
            /// PreBind wait, the pod binds only on a pass that found
            /// **every** planned claim — also those without binding
            /// conditions — still the claim Filter chose: same UID, same
            /// allocation, this pod in `reservedFor`.
            ///
            /// The pod uses A (plain device `f1`, allocated by this attempt)
            /// and B (already allocated on `f0`, binding conditions pending).
            /// While the wait is held A is deallocated and B's device
            /// reports ready. The attempt must fail and must not issue any
            /// `pods/binding` request.
            #[tokio::test]
            async fn dra_r5_5_claim_deallocated_while_another_claim_waits_is_not_bound_on() {
                let client = api_client();
                let ctx = admin_ctx();
                create_ns(&client, &ctx, "ns").await;
                let mut b = create_claim(&client, &ctx, "c-b").await;
                b.status.allocation = Some(Box::new(fpga_allocation(Time::from_system_time(
                    SystemTime::now(),
                ))));
                let b = put_status(&client, &ctx, b).await;
                let a = create_claim(&client, &ctx, "c-a").await;
                let (mut core, _clock) = fpga_core();
                for c in [a, b] {
                    core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(c))));
                }
                let mut p_in = with_dra_claim(
                    with_dra_claim(pod("ns", "p-mixed", "500m", "512Mi"), "a", "c-a"),
                    "b",
                    "c-b",
                );
                p_in.metadata.uid.clear();
                p_in.metadata.resource_version.clear();
                let p = client
                    .create_typed(&ctx, &PodObject(p_in), &CreateOptions::default())
                    .await
                    .unwrap()
                    .0;
                core.on_pod_event(&added(PodObject(p.clone())));
                let Some(CycleOutcome::Bind(req)) = core.schedule_one() else {
                    panic!("A is allocatable (f1) and B's pending binding passes Filter");
                };

                let (gated, mut reads) = GatedApi::new(client.clone());
                let (g2, x2, r2) = (gated.clone(), ctx.clone(), req.clone());
                let attempt = tokio::spawn(async move {
                    Box::pin(prebind_and_bind_with_dra(
                        &g2,
                        &x2,
                        &r2,
                        None,
                        Some(poll_fast()),
                    ))
                    .await
                });

                // PreBind wrote both claims and is held at a read of its wait.
                next_read(&mut reads).await;
                let a_now = get_claim(&client, &ctx, "c-a").await;
                assert_eq!(devices_of(&a_now), ["f1"]);
                assert!(reserved_for(&a_now, &p));
                let b_now = get_claim(&client, &ctx, "c-b").await;
                assert!(reserved_for(&b_now, &p));

                // Meanwhile A loses its allocation, and B becomes ready.
                let mut gone = a_now;
                gone.status.allocation = None;
                gone.status.reserved_for.clear();
                put_status(&client, &ctx, gone).await;
                let mut ready = b_now;
                ready.status.devices = vec![fpga_status("Ready")];
                put_status(&client, &ctx, ready).await;
                gated.open();

                let outcome = tokio::time::timeout(Duration::from_secs(20), attempt)
                    .await
                    .expect("the attempt must finish")
                    .unwrap();
                let binds = gated.binds();
                let err = outcome.expect_err(
                    "PreBind must fail: claim A was deallocated while the wait on B was running",
                );
                assert!(
                    err.contains("ns/c-a") && err.contains("changed while waiting"),
                    "unexpected error: {err}"
                );
                assert_eq!(binds, 0, "no pods/binding request may be issued");
            }

            /// Finding 6 (P0). Invariant (upstream `resourceclaim.Name`): a
            /// `resourceClaimTemplateName` slot resolves **only** through
            /// `pod.status.resourceClaimStatuses`. Until the ResourceClaim
            /// controller has published it the pod is unschedulable
            /// ("ResourceClaim not created yet") — however many claims the
            /// pod owns that look like the slot's — and the status update
            /// publishing it requeues the pod, which then uses exactly the
            /// published claim.
            #[test]
            fn dra_r5_6_template_claim_resolves_only_through_the_pod_status() {
                use rk_scheduler::POD_CLAIM_NAME_ANNOTATION;

                let clock = FakeClock::new();
                let mut core = SchedulerCore::new(&opts_preempt_dra(), Arc::clone(&clock));
                core.on_node_event(&added(NodeObject(node("n1", "4", "8Gi"))));
                core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(
                    mk_device_class("gpu", &[]),
                ))));
                core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
                    mk_slice(
                        "s1",
                        "gpu.example.com",
                        "n1",
                        1,
                        Some("n1"),
                        None,
                        vec![
                            mk_gpu_device("g0", "A100", "40Gi", true),
                            mk_gpu_device("g1", "A100", "40Gi", true),
                        ],
                    ),
                ))));
                let mut p = pod("ns", "p-tpl", "500m", "512Mi");
                p.spec.resource_claims = vec![PodResourceClaim {
                    name: "gpu".to_owned(),
                    resource_claim_name: None,
                    resource_claim_template_name: Some("tpl".to_owned()),
                }];
                // Two claims generated for the slot and controller-owned by
                // the pod: a leftover that sorts first, and the one the
                // controller is going to publish.
                for name in ["p-tpl-gpu-aaaaa", "p-tpl-gpu-zzzzz"] {
                    let mut c = mk_claim("ns", name, "gpu", &[], 1, "ExactCount");
                    c.metadata.annotations = Some(smap(&[(POD_CLAIM_NAME_ANNOTATION, "gpu")]));
                    c.metadata.owner_references = vec![OwnerReference {
                        api_version: "v1".to_owned(),
                        kind: "Pod".to_owned(),
                        name: "p-tpl".to_owned(),
                        uid: p.metadata.uid.clone(),
                        controller: Some(true),
                        block_owner_deletion: Some(true),
                    }];
                    core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(c))));
                }
                core.on_pod_event(&added(PodObject(p.clone())));

                let rep = match core.schedule_one() {
                    Some(CycleOutcome::Unschedulable(rep)) => rep,
                    other => panic!(
                        "an unpublished template slot must not be guessed from the pod's claims: \
                         {other:?}"
                    ),
                };
                assert_eq!(
                    rep.message,
                    "0/1 nodes are available: pod \"ns/p-tpl\": ResourceClaim not created yet."
                );
                assert!(rep.plugins.contains(Plugin::DynamicResources));
                assert_eq!(
                    core.queue().location("ns/p-tpl"),
                    Some(QueueLocation::Unschedulable)
                );

                // The mapping arrives (a status-only pod update).
                clock.advance(Duration::from_secs(2));
                let mut published = p.clone();
                published.metadata.resource_version = next_rv();
                published.status.resource_claim_statuses = vec![PodResourceClaimStatus {
                    name: "gpu".to_owned(),
                    resource_claim_name: Some("p-tpl-gpu-zzzzz".to_owned()),
                }];
                core.on_pod_event(&InformerEvent::Modified {
                    old: Arc::new(PodObject(p)),
                    new: Arc::new(PodObject(published)),
                });
                assert_eq!(
                    core.queue().location("ns/p-tpl"),
                    Some(QueueLocation::Active)
                );
                let Some(CycleOutcome::Bind(req)) = core.schedule_one() else {
                    panic!("the pod must schedule once its claim is published");
                };
                let claims: Vec<&str> = req
                    .dra
                    .as_deref()
                    .unwrap()
                    .updates
                    .iter()
                    .map(|u| u.claim.metadata.name.as_str())
                    .collect();
                assert_eq!(
                    claims,
                    ["p-tpl-gpu-zzzzz"],
                    "only the published claim is used"
                );
            }

            /// Finding 11 (deadline). Invariant: **one** deadline —
            /// `bindingTimeout`, started when the wait starts — bounds the
            /// whole binding-condition wait, claim reads included. A read
            /// still in flight at the deadline is abandoned; its answer can
            /// neither prolong the wait nor become a late success.
            ///
            /// The device reports ready in time, but the read that would
            /// see it is held past the deadline (tokio clock paused and
            /// advanced by the test; no real waiting).
            #[tokio::test(start_paused = true)]
            async fn dra_r5_11_one_deadline_bounds_the_whole_wait_reads_included() {
                let client = api_client();
                let ctx = admin_ctx();
                create_ns(&client, &ctx, "ns").await;
                let (_p, req) =
                    Box::pin(waiting_attempt(&client, &ctx, "c-late", Vec::new())).await;
                let plan = Arc::clone(req.dra.as_ref().unwrap());
                let opts = DraOptions {
                    binding_timeout: Duration::from_secs(5),
                    ..DraOptions::default()
                };
                assert!(opts.claim_request_timeout > opts.binding_timeout);
                let (gated, mut reads) = GatedApi::new(client.clone());
                let (g2, x2) = (gated.clone(), ctx.clone());
                let mut prebind =
                    tokio::spawn(async move { bind_pod_dra(&g2, &x2, &plan, opts).await });
                assert_eq!(next_read(&mut reads).await, "c-late");
                let mut ready = get_claim(&client, &ctx, "c-late").await;
                ready.status.devices = vec![fpga_status("Ready")];
                put_status(&client, &ctx, ready).await;

                tokio::time::advance(Duration::from_secs(6)).await;
                // The deadline alone ends the wait while the read is held
                // (1 ms of virtual time is the bound of this check)...
                let at_deadline =
                    tokio::time::timeout(Duration::from_millis(1), &mut prebind).await;
                // ...and only then does the slow read get its answer.
                gated.open();
                let outcome = match at_deadline {
                    Ok(joined) => joined,
                    Err(_) => prebind.await,
                }
                .unwrap();
                let err = outcome.expect_err(
                    "a read that outlives the deadline must not turn into a late success",
                );
                assert_eq!(err, "device binding timeout: context deadline exceeded");
            }

            /// Finding 11 (read errors). Invariant: a claim read that fails
            /// tells nothing about the claim, so it fails the attempt — it
            /// never counts as "binding conditions still pending".
            #[tokio::test]
            async fn dra_r5_11_failed_claim_read_fails_the_attempt_instead_of_counting_as_pending()
            {
                let client = api_client();
                let ctx = admin_ctx();
                create_ns(&client, &ctx, "ns").await;
                let (_p, req) = Box::pin(waiting_attempt(
                    &client,
                    &ctx,
                    "c-read",
                    vec![fpga_status("Ready")],
                ))
                .await;
                let (gated, _reads) = GatedApi::new(client.clone());
                gated.open();
                gated.fail_next_read();
                let err = tokio::time::timeout(
                    Duration::from_secs(20),
                    bind_pod_dra(&gated, &ctx, req.dra.as_deref().unwrap(), poll_fast()),
                )
                .await
                .expect("PreBind must finish")
                .expect_err("a failed claim read is not a pending binding condition");
                assert!(
                    err.contains("reading ResourceClaim ns/c-read")
                        && err.contains("claim read lost"),
                    "unexpected error: {err}"
                );
            }

            /// Finding 11 (clock). Invariant: `DraOptions::binding_clock`
            /// keeps the sub-second part of the wall clock, like upstream
            /// `allocationTimestamp.Add(bindingTimeout).Before(time.Now())`.
            #[test]
            fn dra_r5_11_binding_clock_does_not_truncate_the_wall_clock() {
                use rk_scheduler_core::{
                    DraAllocatedDevice, DraBindingState, DraClaimAllocation, claim_binding_state,
                };

                let opts = DraOptions::default();
                assert_eq!(opts.binding_timeout, Duration::from_secs(600));
                let alloc = DraClaimAllocation {
                    results: vec![DraAllocatedDevice {
                        request: "gpu".to_owned(),
                        driver: "fpga.example.com".to_owned(),
                        pool: "n1".to_owned(),
                        device: "f0".to_owned(),
                        binding_conditions: vec!["Ready".to_owned()],
                        ..DraAllocatedDevice::default()
                    }],
                    node_selector: None,
                };
                let allocated_at = 1_700_000_000_i64;
                let state = |millis_past_timeout: u64| {
                    let now = SystemTime::UNIX_EPOCH
                        + Duration::from_secs(1_700_000_600)
                        + Duration::from_millis(millis_past_timeout);
                    claim_binding_state(
                        &alloc,
                        &[],
                        Some(allocated_at),
                        Some(opts.binding_clock(now)),
                    )
                };
                assert_eq!(state(0), DraBindingState::Pending);
                assert_eq!(state(1), DraBindingState::TimedOut);
                assert_eq!(state(999), DraBindingState::TimedOut);
            }

            /// `status.devices` entry of `f0` with a driver-provided
            /// condition.
            fn device_condition(
                condition: &str,
                reason: &str,
                message: &str,
            ) -> AllocatedDeviceStatus {
                let mut s = fpga_status(condition);
                if let Some(c) = s.conditions.as_mut().and_then(|c| c.first_mut()) {
                    reason.clone_into(&mut c.reason);
                    message.clone_into(&mut c.message);
                }
                s
            }

            /// The shipped scheduler loop (`Scheduler::run`, identity
            /// `system:kube-scheduler`, bootstrap RBAC) against the
            /// loopback apiserver: node `n1` whose only device `f0` has
            /// binding conditions, claim `c-live` and pod `p-live` using it.
            /// The scheduler's claim reads go through a [`GatedApi`].
            struct Live {
                client: Api,
                ctx: RequestContext,
                gated: GatedApi,
                reads: mpsc::Receiver<String>,
                events: mpsc::Receiver<SchedulerEvent>,
                ctrl: ShutdownController,
                task: tokio::task::JoinHandle<RunStats>,
                pod: Pod,
            }

            impl Live {
                /// `allocated`: the claim is already allocated on `f0`
                /// (binding pending) instead of unallocated.
                async fn start(allocated: bool) -> Self {
                    let client = rbac_api_client();
                    let ctx = admin_ctx();
                    create_ns(&client, &ctx, "ns").await;
                    client
                        .create_typed(
                            &ctx,
                            &NodeObject(api_node("n1", "4", "8Gi")),
                            &CreateOptions::default(),
                        )
                        .await
                        .unwrap();
                    let mut class = mk_device_class("gpu", &[]);
                    class.metadata.uid.clear();
                    class.metadata.resource_version.clear();
                    client
                        .create_typed(&ctx, &DeviceClassObject(class), &CreateOptions::default())
                        .await
                        .unwrap();
                    let mut slice = mk_slice(
                        "s-fpga",
                        "fpga.example.com",
                        "n1",
                        1,
                        Some("n1"),
                        None,
                        vec![fpga_device()],
                    );
                    slice.metadata.uid.clear();
                    slice.metadata.resource_version.clear();
                    client
                        .create_typed(&ctx, &ResourceSliceObject(slice), &CreateOptions::default())
                        .await
                        .unwrap();
                    let mut claim = create_claim(&client, &ctx, "c-live").await;
                    if allocated {
                        claim.status.allocation = Some(Box::new(fpga_allocation(
                            Time::from_system_time(SystemTime::now()),
                        )));
                        put_status(&client, &ctx, claim).await;
                    }

                    let (gated, reads) = GatedApi::new(client.clone());
                    let (obs_tx, events) = mpsc::channel(32);
                    let opts = SchedulerOptions {
                        default_spread: false,
                        dra: Some(poll_fast()),
                        ..SchedulerOptions::default()
                    };
                    let sched = Scheduler::new(gated.clone(), opts)
                        .unwrap()
                        .with_observer(obs_tx);
                    let ctrl = ShutdownController::new();
                    let sig = ctrl.signal();
                    let task = tokio::spawn(async move { sched.run(sig).await.unwrap() });

                    let mut p =
                        with_dra_claim(pod("ns", "p-live", "500m", "512Mi"), "gpu", "c-live");
                    p.metadata.uid.clear();
                    p.metadata.resource_version.clear();
                    let pod = client
                        .create_typed(&ctx, &PodObject(p), &CreateOptions::default())
                        .await
                        .unwrap()
                        .0;
                    Self {
                        client,
                        ctx,
                        gated,
                        reads,
                        events,
                        ctrl,
                        task,
                        pod,
                    }
                }

                async fn pod(&self) -> Pod {
                    self.client
                        .get_typed::<PodObject>(
                            &self.ctx,
                            NamespaceScope::namespaced("ns"),
                            "p-live",
                            &GetOptions::default(),
                        )
                        .await
                        .unwrap()
                        .0
                }

                async fn claim(&self) -> ResourceClaim {
                    get_claim(&self.client, &self.ctx, "c-live").await
                }

                /// Events about the pod with `reason`.
                async fn pod_events(&self, reason: &str) -> Vec<rk_api_core::core_v1::Event> {
                    self.client
                        .list_typed::<EventObject>(
                            &self.ctx,
                            NamespaceScope::namespaced("ns"),
                            &ListOptions::default(),
                        )
                        .await
                        .unwrap()
                        .items
                        .into_iter()
                        .map(|e| e.0)
                        .filter(|e| {
                            e.reason == reason && e.involved_object.uid == self.pod.metadata.uid
                        })
                        .collect()
                }

                async fn next_event(&mut self) -> SchedulerEvent {
                    tokio::time::timeout(Duration::from_secs(20), self.events.recv())
                        .await
                        .expect("a scheduler event")
                        .expect("observer open")
                }

                /// Stops the scheduler (joining its bind and report tasks).
                async fn stop(&mut self) -> RunStats {
                    self.gated.open();
                    self.ctrl.shutdown();
                    (&mut self.task).await.unwrap()
                }
            }

            /// Finding 11 (what the wait publishes). Invariant (upstream
            /// v1.37.3 `bindingCycle` + `PreBind`): while PreBind waits for
            /// binding conditions the pod's expected node is published as
            /// `status.nominatedNodeName` and a `BindingConditionsPending`
            /// Event names it; once the pod is bound the expectation is
            /// gone.
            ///
            /// Pod status and Events are read while the wait is held at its
            /// first claim read (read barrier, no sleep).
            #[tokio::test]
            async fn dra_r5_11_expected_node_and_pending_event_are_published_while_prebind_waits() {
                let mut live = Box::pin(Live::start(true)).await;
                assert_eq!(next_read(&mut live.reads).await, "c-live");
                let claim = live.claim().await;
                assert!(
                    reserved_for(&claim, &live.pod),
                    "the wait follows the reservation"
                );

                let waiting = live.pod().await;
                assert_eq!(waiting.status.nominated_node_name, "n1");
                assert!(waiting.spec.node_name.is_empty(), "not bound while waiting");
                let pending = live.pod_events("BindingConditionsPending").await;
                assert_eq!(pending.len(), 1, "{pending:?}");
                let e = &pending[0];
                assert_eq!(
                    (
                        e.type_.as_str(),
                        e.action.as_str(),
                        e.message.as_str(),
                        e.reporting_component.as_str(),
                    ),
                    (
                        "Normal",
                        "Scheduling",
                        "waiting for binding conditions for device on node n1",
                        "default-scheduler",
                    )
                );

                // The device reports: the pod binds and the expectation is
                // withdrawn.
                let mut ready = claim;
                ready.status.devices = vec![fpga_status("Ready")];
                put_status(&live.client, &live.ctx, ready).await;
                live.gated.open();
                assert_eq!(
                    live.next_event().await,
                    SchedulerEvent::Bound {
                        pod: "ns/p-live".to_owned(),
                        node: "n1".to_owned(),
                    }
                );
                let bound = live.pod().await;
                assert_eq!(bound.spec.node_name, "n1");
                assert_eq!(bound.status.nominated_node_name, "");
                let stats = live.stop().await;
                assert_eq!((stats.bound, stats.bind_failures), (1, 0));
            }

            /// Findings 12 + 11 through the shipped loop. Invariants: an
            /// initially unallocated claim is allocated on a device with
            /// binding conditions (conditions copied into the result) and
            /// PreBind waits for it; when the driver reports a binding
            /// failure, its `reason` and `message` reach the pod's
            /// `PodScheduled` condition and `FailedScheduling` Event, and
            /// the expected-node nomination is cleared.
            #[tokio::test]
            async fn dra_r5_12_fresh_binding_condition_allocation_waits_and_reports_driver_failure()
            {
                let mut live = Box::pin(Live::start(false)).await;
                // Start-up fencing (R5 P0-7) reads the seeded, unallocated
                // claim through the same gate before any allocation is
                // admitted: those reads are let through one at a time. A
                // read held once the claim is allocated is PreBind's wait.
                let claim = loop {
                    assert_eq!(next_read(&mut live.reads).await, "c-live");
                    let claim = live.claim().await;
                    if claim.status.allocation.is_some() {
                        break claim;
                    }
                    live.gated.release(1);
                };
                let res = &claim
                    .status
                    .allocation
                    .as_deref()
                    .expect("PreBind allocated the claim")
                    .devices
                    .results[0];
                assert_eq!(res.device, "f0");
                assert_eq!(res.binding_conditions, ["Ready"]);
                assert_eq!(res.binding_failure_conditions, ["Failed"]);
                assert!(reserved_for(&claim, &live.pod));
                assert_eq!(live.pod().await.status.nominated_node_name, "n1");

                let mut failed = claim;
                failed.status.devices =
                    vec![device_condition("Failed", "AttachFailed", "port 7 is down")];
                put_status(&live.client, &live.ctx, failed).await;
                live.gated.open();
                let failure = "running PreBind plugin: device binding failed: claim=c-live, \
                               reason=AttachFailed, message=\"port 7 is down\"";
                assert_eq!(
                    live.next_event().await,
                    SchedulerEvent::BindFailed {
                        pod: "ns/p-live".to_owned(),
                        message: failure.to_owned(),
                    }
                );
                let stats = live.stop().await;
                assert!(stats.bind_failures >= 1);

                let reported = format!("binding rejected: {failure}");
                let pod = live.pod().await;
                assert!(pod.spec.node_name.is_empty());
                assert_eq!(pod.status.nominated_node_name, "");
                let scheduled: Vec<(&str, &str, &str)> = pod
                    .status
                    .conditions
                    .iter()
                    .filter(|c| c.type_ == "PodScheduled")
                    .map(|c| (c.status.as_str(), c.reason.as_str(), c.message.as_str()))
                    .collect();
                assert_eq!(scheduled, [("False", "SchedulerError", reported.as_str())]);
                let events = live.pod_events("FailedScheduling").await;
                assert!(
                    events
                        .iter()
                        .any(|e| e.type_ == "Warning" && e.message == reported),
                    "{events:?}"
                );
            }

            fn counter_gi(name: &str, gi: u32) -> Option<BTreeMap<String, Counter>> {
                Some(BTreeMap::from([(
                    name.to_owned(),
                    Counter {
                        value: qty(&format!("{gi}Gi")),
                    },
                )]))
            }

            /// A board partition consuming `gi` of counter set `board`.
            fn partition(name: &str, gi: u32) -> Device {
                let mut d = Device {
                    name: name.to_owned(),
                    ..Device::default()
                };
                d.consumes_counters.push(DeviceCounterConsumption {
                    counter_set: "board".to_owned(),
                    counters: counter_gi("memory", gi),
                    ..DeviceCounterConsumption::default()
                });
                d
            }

            /// The two slices of pool `n1`: its counter set (`board`:
            /// `memory = 8Gi`) and `devices`.
            fn board_slices(devices: Vec<Device>) -> [ResourceSlice; 2] {
                let mut counters = mk_slice(
                    "s-board-counters",
                    "gpu.example.com",
                    "n1",
                    1,
                    Some("n1"),
                    None,
                    Vec::new(),
                );
                counters.spec.shared_counters.push(CounterSet {
                    name: "board".to_owned(),
                    counters: counter_gi("memory", 8),
                });
                let mut parts = mk_slice(
                    "s-board-devices",
                    "gpu.example.com",
                    "n1",
                    1,
                    Some("n1"),
                    None,
                    devices,
                );
                for s in [&mut counters, &mut parts] {
                    s.spec.pool.resource_slice_count = 2;
                    s.metadata.uid.clear();
                    s.metadata.resource_version.clear();
                }
                [counters, parts]
            }

            /// Finding 12 (shared counters). Invariant (upstream
            /// `checkAvailableCounters`): the devices allocated from a pool
            /// never consume more than its `sharedCounters` — across claims
            /// and within one claim.
            ///
            /// The slices and claims are created through the apiserver (the
            /// fixture is a valid partitionable-device pool: one slice with
            /// the counter set, one with the devices), then observed by the
            /// scheduler core; allocations are written by PreBind.
            #[tokio::test]
            async fn dra_r5_12_shared_counters_are_never_over_allocated() {
                let client = api_client();
                let ctx = admin_ctx();
                create_ns(&client, &ctx, "ns").await;
                let mut core = SchedulerCore::new(&opts_preempt_dra(), FakeClock::new());
                core.on_node_event(&added(NodeObject(node("n1", "4", "8Gi"))));
                core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(
                    mk_device_class("gpu", &[]),
                ))));
                for slice in board_slices(vec![
                    partition("part-a", 4),
                    partition("part-b", 4),
                    partition("part-c", 4),
                ]) {
                    let stored = client
                        .create_typed(&ctx, &ResourceSliceObject(slice), &CreateOptions::default())
                        .await
                        .expect("a valid partitionable-device slice");
                    core.on_dra_event(&DraEvent::ResourceSlice(added(stored)));
                }
                for (name, count) in [("c1", 1), ("c2", 1), ("c3", 1), ("c-three", 3)] {
                    let mut c = mk_claim("ns", name, "gpu", &[], count, "ExactCount");
                    c.metadata.uid.clear();
                    c.metadata.resource_version.clear();
                    let stored = client
                        .create_typed(&ctx, &ResourceClaimObject(c), &CreateOptions::default())
                        .await
                        .unwrap();
                    core.on_dra_event(&DraEvent::ResourceClaim(added(stored)));
                }
                let attempt = |core: &mut Core, pod_name: &str, claim: &str| {
                    let p = with_dra_claim(pod("ns", pod_name, "100m", "64Mi"), "gpu", claim);
                    core.on_pod_event(&added(PodObject(p)));
                    let out = core.schedule_one().expect("a cycle");
                    match &out {
                        CycleOutcome::Bind(req) => assert_eq!(&*req.key, format!("ns/{pod_name}")),
                        CycleOutcome::Unschedulable(rep) => {
                            assert_eq!(&*rep.key, format!("ns/{pod_name}"));
                        }
                        other => panic!("unexpected outcome {other:?}"),
                    }
                    out
                };

                // Within one claim: three partitions need 12Gi of 8Gi.
                let out = attempt(&mut core, "p-three", "c-three");
                let CycleOutcome::Unschedulable(rep) = out else {
                    panic!("three partitions would over-allocate the board: {out:?}");
                };
                assert!(rep.plugins.contains(Plugin::DynamicResources));

                // Across claims: two partitions fit, the third does not.
                for (pod_name, claim, device) in [("p1", "c1", "part-a"), ("p2", "c2", "part-b")] {
                    let CycleOutcome::Bind(req) = attempt(&mut core, pod_name, claim) else {
                        panic!("{claim} must get a counter-backed device");
                    };
                    bind_pod_dra(
                        &client,
                        &ctx,
                        req.dra.as_deref().unwrap(),
                        DraOptions::default(),
                    )
                    .await
                    .unwrap();
                    assert_eq!(devices_of(&get_claim(&client, &ctx, claim).await), [device]);
                }
                let out = attempt(&mut core, "p3", "c3");
                let CycleOutcome::Unschedulable(rep) = out else {
                    panic!("a third partition would over-allocate the board: {out:?}");
                };
                assert!(rep.plugins.contains(Plugin::DynamicResources));
                assert!(
                    get_claim(&client, &ctx, "c3")
                        .await
                        .status
                        .allocation
                        .is_none()
                );
            }

            /// Finding 12 (compatibility groups). Invariant: with
            /// `DRADeviceCompatibilityGroups` off (the v1.37.3 default)
            /// upstream ignores a slice whose devices use
            /// `consumesCounters[].compatibilityGroups`; its pool is then
            /// incomplete and nothing is allocated from it.
            #[test]
            fn dra_r5_12_slices_using_compatibility_groups_are_ignored() {
                let schedules = |grouped: bool| {
                    let mut core = SchedulerCore::new(&opts_preempt_dra(), FakeClock::new());
                    core.on_node_event(&added(NodeObject(node("n1", "4", "8Gi"))));
                    core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(
                        mk_device_class("gpu", &[]),
                    ))));
                    let mut part = partition("part-a", 4);
                    if grouped {
                        part.consumes_counters[0]
                            .compatibility_groups
                            .push("group-a".to_owned());
                    }
                    for mut slice in board_slices(vec![part]) {
                        slice.metadata.uid = format!("uid-{}", slice.metadata.name);
                        slice.metadata.resource_version = next_rv();
                        core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
                            slice,
                        ))));
                    }
                    core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
                        mk_claim("ns", "c1", "gpu", &[], 1, "ExactCount"),
                    ))));
                    core.on_pod_event(&added(PodObject(with_dra_claim(
                        pod("ns", "p1", "100m", "64Mi"),
                        "gpu",
                        "c1",
                    ))));
                    matches!(core.schedule_one(), Some(CycleOutcome::Bind(_)))
                };
                assert!(
                    schedules(false),
                    "control: the plain partition is allocatable"
                );
                assert!(
                    !schedules(true),
                    "a slice using compatibility groups is ignored"
                );
            }

            /// R6 Finding 10 (P1): If another writer changes `status.nominatedNodeName`
            /// from `n1` to `n2` while PreBind waits on binding conditions, a failed
            /// PreBind must NOT erase `n2` with a UID-only fallback patch.
            #[tokio::test]
            async fn dra_r6_f10_failed_prebind_does_not_erase_newer_nomination() {
                let mut live = Box::pin(Live::start(true)).await;
                assert_eq!(next_read(&mut live.reads).await, "c-live");
                let waiting = live.pod().await;
                assert_eq!(waiting.status.nominated_node_name, "n1");

                // Another writer changes the nomination from n1 to n2.
                let target = ObjectRef::namespaced(PodObject::gvr(), "ns", "p-live");
                let patch = format!(
                    r#"{{"metadata":{{"uid":"{}"}},"status":{{"nominatedNodeName":"n2"}}}}"#,
                    waiting.metadata.uid
                );
                live.client
                    .patch_subresource(
                        &live.ctx,
                        &target,
                        &Subresource::Status,
                        PatchBody::strategic_merge_patch(patch.into_bytes()),
                        &PatchOptions::default(),
                    )
                    .await
                    .unwrap();
                assert_eq!(live.pod().await.status.nominated_node_name, "n2");

                // Now fail the device binding condition so PreBind fails and calls end_expected_node.
                let mut failed = live.claim().await;
                failed.status.devices = vec![fpga_status("Failed")];
                put_status(&live.client, &live.ctx, failed).await;
                live.gated.open();

                // Wait for BindFailed event.
                loop {
                    let ev = live.next_event().await;
                    if matches!(ev, SchedulerEvent::BindFailed { ref pod, .. } if pod == "ns/p-live")
                    {
                        break;
                    }
                }
                let after = live.pod().await;
                assert_eq!(
                    after.status.nominated_node_name, "n2",
                    "failed PreBind must not erase a newer nomination owned by another writer"
                );
                live.stop().await;
            }
        }

        // ====================================================================
        // R6 (Astra R5 findings 1, 2, 3, 4, 5, 8, 11, 15, 17)
        // ====================================================================
        mod r6_findings {
            use super::*;
            use rk_api_core::core_v1::{PodAffinityTerm, PodAntiAffinity, PodResourceClaim};
            use rk_api_meta::LabelSelector;
            use rk_api_resource::{Counter, CounterSet, DeviceCounterConsumption};
            use rk_scheduler::{BindCompletion, BindEstablished, establish_bind};
            use std::time::SystemTime;

            /// R6 Finding 1 (P0):
            /// (a) `binding_for` retains `pod.metadata.resourceVersion`.
            /// (b) `dra_outstanding()` counts completed ambiguous tickets.
            /// (c) At expiry, `establish_bind` conditionally advances pod RV before
            ///     returning `NotBound`, so a late `pods/binding` POST carrying the
            ///     original RV can NEVER commit after devices are released.
            #[tokio::test]
            async fn dra_r6_f1_late_bind_fenced_by_pod_rv_and_shutdown_preserves_ambiguous() {
                let mut fx = Box::pin(Fx::new()).await;
                let p1 = Box::pin(api_pod(&fx.client, &fx.ctx, "p1", "c1")).await;
                assert!(!p1.metadata.resource_version.is_empty());

                // (a) binding_for carries the pod's resourceVersion.
                let late_binding = rk_scheduler::report::binding_for(&p1, "n1");
                assert_eq!(
                    late_binding.0.metadata.resource_version, p1.metadata.resource_version,
                    "binding_for must retain pod.metadata.resourceVersion"
                );

                // (b) Completed ambiguous ticket is still outstanding work.
                let _req = unknown_bind(&mut fx, &p1).await;
                assert_eq!(
                    fx.core.dra_outstanding(),
                    1,
                    "completed ambiguous DRA ticket must be counted in dra_outstanding()"
                );

                // (c) At expiry, establish_bind advances pod RV before returning NotBound
                // so a late binding POST with the original RV is rejected with 409.
                fx.clock.advance(Duration::from_secs(31));
                assert_eq!(fx.core.expire_assumed(), 1);
                let checks = fx.core.take_bind_checks();
                assert_eq!(checks.len(), 1);
                let est = establish_bind(&fx.client, &fx.ctx, &checks[0], Duration::from_secs(5))
                    .await
                    .expect("establish_bind must resolve");
                assert_eq!(est, BindEstablished::NotBound);
                assert_eq!(
                    fx.core.on_bind_established(&checks[0], &est),
                    BindCompletion::Applied
                );

                // Now simulate the late binding POST arriving AFTER establish_bind returned NotBound.
                let late_res = fx
                    .client
                    .bind_pod(
                        &fx.ctx,
                        &p1.metadata.namespace,
                        &p1.metadata.name,
                        &late_binding,
                        &CreateOptions::default(),
                    )
                    .await;
                assert!(
                    late_res.is_err(),
                    "late pods/binding with stale RV must be rejected after establish_bind fenced the pod"
                );
                let live_pod = fx
                    .client
                    .get_typed::<PodObject>(
                        &fx.ctx,
                        NamespaceScope::namespaced("ns"),
                        "p1",
                        &GetOptions::default(),
                    )
                    .await
                    .unwrap()
                    .0;
                assert!(
                    live_pod.spec.node_name.is_empty(),
                    "late bind must not have assigned the pod after claim release"
                );

                // (d) Orderly shutdown with an unresolved ambiguous bind (pod GET
                // fails / cannot fence): claims must be preserved (NOT released).
                #[derive(Clone)]
                struct AmbiguousBindNoGetApi {
                    inner: Api,
                    bind_fired: Arc<std::sync::atomic::AtomicBool>,
                }
                impl RkClient for AmbiguousBindNoGetApi {
                    type Watch = <Api as RkClient>::Watch;
                    type TypedWatch<T: ResourceObject> = <Api as RkClient>::TypedWatch<T>;
                    fn get(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        opts: &GetOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        let inner = self.inner.clone();
                        let ctx = ctx.clone();
                        let target = target.clone();
                        let opts = opts.clone();
                        let fired = self.bind_fired.load(std::sync::atomic::Ordering::SeqCst);
                        async move {
                            if fired && target.gvr.resource == "pods" && target.name == "p-shut" {
                                return Err(ClientError::timeout(
                                    "api unreachable during shutdown",
                                ));
                            }
                            inner.get(&ctx, &target, &opts).await
                        }
                    }
                    fn list(
                        &self,
                        ctx: &RequestContext,
                        target: &CollectionRef,
                        opts: &ListOptions,
                    ) -> impl Future<Output = Result<ListResult<RawObject>, ClientError>> + Send
                    {
                        self.inner.list(ctx, target, opts)
                    }
                    fn create(
                        &self,
                        ctx: &RequestContext,
                        target: &CollectionRef,
                        body: EncodedBody,
                        opts: &CreateOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        self.inner.create(ctx, target, body, opts)
                    }
                    fn update(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        body: EncodedBody,
                        opts: &UpdateOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        self.inner.update(ctx, target, body, opts)
                    }
                    fn patch(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        body: PatchBody,
                        opts: &PatchOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        self.inner.patch(ctx, target, body, opts)
                    }
                    fn delete(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        opts: &DeleteOptions,
                    ) -> impl Future<Output = Result<DeleteResult<RawObject>, ClientError>> + Send
                    {
                        self.inner.delete(ctx, target, opts)
                    }
                    fn delete_collection(
                        &self,
                        ctx: &RequestContext,
                        target: &CollectionRef,
                        opts: &DeleteCollectionOptions,
                    ) -> impl Future<Output = Result<DeleteCollectionResult, ClientError>> + Send
                    {
                        self.inner.delete_collection(ctx, target, opts)
                    }
                    fn watch(
                        &self,
                        ctx: &RequestContext,
                        target: &CollectionRef,
                        opts: &WatchOptions,
                    ) -> impl Future<Output = Result<Self::Watch, ClientError>> + Send
                    {
                        self.inner.watch(ctx, target, opts)
                    }
                    fn watch_typed<T: ResourceObject>(
                        &self,
                        ctx: &RequestContext,
                        scope: NamespaceScope,
                        opts: &WatchOptions,
                    ) -> impl Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send
                    {
                        self.inner.watch_typed(ctx, scope, opts)
                    }
                    fn get_subresource(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        sub: &Subresource,
                        opts: &GetOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        self.inner.get_subresource(ctx, target, sub, opts)
                    }
                    fn update_subresource(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        sub: &Subresource,
                        body: EncodedBody,
                        opts: &UpdateOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        self.inner.update_subresource(ctx, target, sub, body, opts)
                    }
                    fn patch_subresource(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        sub: &Subresource,
                        body: PatchBody,
                        opts: &PatchOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        self.inner.patch_subresource(ctx, target, sub, body, opts)
                    }
                    fn create_subresource(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        sub: &Subresource,
                        body: EncodedBody,
                        opts: &CreateOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        let inner = self.inner.clone();
                        let ctx = ctx.clone();
                        let target = target.clone();
                        let sub = sub.clone();
                        let opts = opts.clone();
                        let fired = Arc::clone(&self.bind_fired);
                        async move {
                            if matches!(sub, Subresource::Binding) && target.name == "p-shut" {
                                fired.store(true, std::sync::atomic::Ordering::SeqCst);
                                return Err(ClientError::timeout("ambiguous bind timeout"));
                            }
                            inner
                                .create_subresource(&ctx, &target, &sub, body, &opts)
                                .await
                        }
                    }
                }
                let shut_client = api_client();
                let shut_ctx = admin_ctx();
                create_ns(&shut_client, &shut_ctx, "ns").await;
                shut_client
                    .create_typed(
                        &shut_ctx,
                        &NodeObject(api_node("n1", "4", "8Gi")),
                        &CreateOptions::default(),
                    )
                    .await
                    .unwrap();
                let mut dc_s = mk_device_class("gpu", &[]);
                dc_s.metadata.uid.clear();
                dc_s.metadata.resource_version.clear();
                shut_client
                    .create_typed(
                        &shut_ctx,
                        &DeviceClassObject(dc_s),
                        &CreateOptions::default(),
                    )
                    .await
                    .unwrap();
                let mut sl_s = mk_slice(
                    "s-shut",
                    "gpu.example.com",
                    "n1",
                    1,
                    Some("n1"),
                    None,
                    vec![Device {
                        name: "g0".to_owned(),
                        ..Device::default()
                    }],
                );
                sl_s.metadata.uid.clear();
                sl_s.metadata.resource_version.clear();
                shut_client
                    .create_typed(
                        &shut_ctx,
                        &ResourceSliceObject(sl_s),
                        &CreateOptions::default(),
                    )
                    .await
                    .unwrap();
                let _c_shut = create_claim(&shut_client, &shut_ctx, "c-shut").await;
                let p_shut = Box::pin(api_pod(&shut_client, &shut_ctx, "p-shut", "c-shut")).await;
                let bind_fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
                let shut_api = AmbiguousBindNoGetApi {
                    inner: shut_client.clone(),
                    bind_fired: Arc::clone(&bind_fired),
                };
                let shut_opts = SchedulerOptions {
                    assume_ttl: Duration::from_millis(150),
                    dra: Some(DraOptions {
                        prebind_timeout: Duration::from_millis(300),
                        claim_request_timeout: Duration::from_millis(100),
                        ..DraOptions::default()
                    }),
                    ..dra_only()
                };
                let (ctrl, task, _rx) = run_scheduler(shut_api, &shut_ctx, shut_opts);
                tokio::time::timeout(Duration::from_secs(10), async {
                    while !bind_fired.load(std::sync::atomic::Ordering::SeqCst) {
                        tokio::time::sleep(Duration::from_millis(15)).await;
                    }
                    tokio::time::sleep(Duration::from_millis(150)).await;
                })
                .await
                .unwrap();
                ctrl.shutdown();
                let _stats = tokio::time::timeout(Duration::from_secs(10), task)
                    .await
                    .expect("orderly shutdown must return within drain timeout")
                    .unwrap();
                // Claim must still keep its allocation & reservation (NOT rolled back while bind is unresolved).
                let c_shut_after = get_claim(&shut_client, &shut_ctx, "c-shut").await;
                assert_eq!(
                    devices_of(&c_shut_after),
                    ["g0"],
                    "orderly shutdown must preserve unresolved ambiguous claim allocation"
                );
                assert!(
                    c_shut_after
                        .status
                        .reserved_for
                        .iter()
                        .any(|r| r.uid == p_shut.metadata.uid),
                    "orderly shutdown must preserve unresolved ambiguous claim reservedFor"
                );
            }

            /// R6 Finding 2 (P0): When immediate bind-error reconciliation finds the
            /// same UID bound on another node (both on ambiguous bind error and on
            /// definite 409 conflict), the scheduler must preserve the running pod's
            /// claim reservations instead of rolling them back.
            #[tokio::test]
            async fn dra_r6_f2_competing_bind_on_another_node_preserves_claims() {
                // Pure helper check: same UID bound on another node is NOT NotBound.
                let bound_n2 = on_node(pod("ns", "p-other", "500m", "512Mi"), "n2");
                assert_ne!(
                    bind_verdict(Some(&bound_n2), &bound_n2.metadata.uid, "n1"),
                    BindVerdict::NotBound,
                    "same UID bound on another node must not classify as NotBound"
                );

                // End-to-end: pod bound on n2 by competing writer right as scheduler's
                // pods/binding for n1 hits a transport error (or 409). Claim c1 must keep
                // its allocation and reservedFor!
                #[derive(Clone)]
                struct CompetingBindApi {
                    inner: Api,
                    p1: Pod,
                    ctx: RequestContext,
                    fired: Arc<std::sync::atomic::AtomicBool>,
                    return_conflict: bool,
                }
                impl RkClient for CompetingBindApi {
                    type Watch = <Api as RkClient>::Watch;
                    type TypedWatch<T: ResourceObject> = <Api as RkClient>::TypedWatch<T>;
                    fn get(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        opts: &GetOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        self.inner.get(ctx, target, opts)
                    }
                    fn list(
                        &self,
                        ctx: &RequestContext,
                        target: &CollectionRef,
                        opts: &ListOptions,
                    ) -> impl Future<Output = Result<ListResult<RawObject>, ClientError>> + Send
                    {
                        self.inner.list(ctx, target, opts)
                    }
                    fn create(
                        &self,
                        ctx: &RequestContext,
                        target: &CollectionRef,
                        body: EncodedBody,
                        opts: &CreateOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        self.inner.create(ctx, target, body, opts)
                    }
                    fn update(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        body: EncodedBody,
                        opts: &UpdateOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        self.inner.update(ctx, target, body, opts)
                    }
                    fn patch(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        body: PatchBody,
                        opts: &PatchOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        self.inner.patch(ctx, target, body, opts)
                    }
                    fn delete(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        opts: &DeleteOptions,
                    ) -> impl Future<Output = Result<DeleteResult<RawObject>, ClientError>> + Send
                    {
                        self.inner.delete(ctx, target, opts)
                    }
                    fn delete_collection(
                        &self,
                        ctx: &RequestContext,
                        target: &CollectionRef,
                        opts: &DeleteCollectionOptions,
                    ) -> impl Future<Output = Result<DeleteCollectionResult, ClientError>> + Send
                    {
                        self.inner.delete_collection(ctx, target, opts)
                    }
                    fn watch(
                        &self,
                        ctx: &RequestContext,
                        target: &CollectionRef,
                        opts: &WatchOptions,
                    ) -> impl Future<Output = Result<Self::Watch, ClientError>> + Send
                    {
                        self.inner.watch(ctx, target, opts)
                    }
                    fn watch_typed<T: ResourceObject>(
                        &self,
                        ctx: &RequestContext,
                        scope: NamespaceScope,
                        opts: &WatchOptions,
                    ) -> impl Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send
                    {
                        self.inner.watch_typed(ctx, scope, opts)
                    }
                    fn get_subresource(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        sub: &Subresource,
                        opts: &GetOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        self.inner.get_subresource(ctx, target, sub, opts)
                    }
                    fn update_subresource(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        sub: &Subresource,
                        body: EncodedBody,
                        opts: &UpdateOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        self.inner.update_subresource(ctx, target, sub, body, opts)
                    }
                    fn patch_subresource(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        sub: &Subresource,
                        body: PatchBody,
                        opts: &PatchOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        self.inner.patch_subresource(ctx, target, sub, body, opts)
                    }
                    fn create_subresource(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        sub: &Subresource,
                        body: EncodedBody,
                        opts: &CreateOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        let inner = self.inner.clone();
                        let ctx_req = ctx.clone();
                        let ctx_comp = self.ctx.clone();
                        let target = target.clone();
                        let sub = sub.clone();
                        let opts = opts.clone();
                        let p1 = self.p1.clone();
                        let fired = Arc::clone(&self.fired);
                        let return_conflict = self.return_conflict;
                        async move {
                            if matches!(sub, Subresource::Binding)
                                && target.name == "p1"
                                && !fired.swap(true, std::sync::atomic::Ordering::SeqCst)
                            {
                                let chosen = BindingObject::decode(&body)
                                    .map(|b| b.0.target.name)
                                    .unwrap_or_default();
                                let other = if chosen == "n1" { "n2" } else { "n1" };
                                let live = inner
                                    .get_typed::<PodObject>(
                                        &ctx_comp,
                                        NamespaceScope::namespaced("ns"),
                                        "p1",
                                        &GetOptions::default(),
                                    )
                                    .await
                                    .unwrap()
                                    .0;
                                let mut b = rk_scheduler::report::binding_for(&live, other);
                                b.0.metadata.uid = p1.metadata.uid;
                                inner
                                    .bind_pod(&ctx_comp, "ns", "p1", &b, &CreateOptions::default())
                                    .await
                                    .unwrap();
                                if return_conflict {
                                    return inner
                                        .create_subresource(&ctx_req, &target, &sub, body, &opts)
                                        .await;
                                }
                                return Err(ClientError::timeout(
                                    "binding lost after competing bind",
                                ));
                            }
                            inner
                                .create_subresource(&ctx_req, &target, &sub, body, &opts)
                                .await
                        }
                    }
                }

                for return_conflict in [false, true] {
                    let client = api_client();
                    let ctx = admin_ctx();
                    create_ns(&client, &ctx, "ns").await;
                    for name in ["n1", "n2"] {
                        client
                            .create_typed(
                                &ctx,
                                &NodeObject(api_node(name, "4", "8Gi")),
                                &CreateOptions::default(),
                            )
                            .await
                            .unwrap();
                    }
                    let mut dc = mk_device_class("gpu", &[]);
                    dc.metadata.uid.clear();
                    dc.metadata.resource_version.clear();
                    client
                        .create_typed(&ctx, &DeviceClassObject(dc), &CreateOptions::default())
                        .await
                        .unwrap();
                    // Make slice visible on ALL nodes so the allocated claim is valid on n2 too.
                    let mut sl = mk_slice(
                        "s-all",
                        "gpu.example.com",
                        "shared-pool",
                        1,
                        None,
                        None,
                        vec![Device {
                            name: "g0".to_owned(),
                            ..Device::default()
                        }],
                    );
                    sl.spec.all_nodes = Some(true);
                    sl.metadata.uid.clear();
                    sl.metadata.resource_version.clear();
                    client
                        .create_typed(&ctx, &ResourceSliceObject(sl), &CreateOptions::default())
                        .await
                        .unwrap();
                    let _c1 = create_claim(&client, &ctx, "c1").await;
                    let p1 = Box::pin(api_pod(&client, &ctx, "p1", "c1")).await;

                    let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
                    let api = CompetingBindApi {
                        inner: client.clone(),
                        p1: p1.clone(),
                        ctx: ctx.clone(),
                        fired: Arc::clone(&fired),
                        return_conflict,
                    };
                    let opts = SchedulerOptions {
                        assume_ttl: Duration::from_secs(5),
                        ..dra_only()
                    };
                    let (ctrl, task, _rx) = run_scheduler(api, &ctx, opts);
                    tokio::time::timeout(Duration::from_secs(10), async {
                        loop {
                            if fired.load(std::sync::atomic::Ordering::SeqCst) {
                                tokio::time::sleep(Duration::from_millis(300)).await;
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                    })
                    .await
                    .unwrap();
                    ctrl.shutdown();
                    let _stats = task.await.unwrap();

                    let c1_after = get_claim(&client, &ctx, "c1").await;
                    assert_eq!(
                        devices_of(&c1_after),
                        ["g0"],
                        "competing bind on another node (return_conflict={return_conflict}) must preserve claim allocation"
                    );
                    assert!(
                        c1_after
                            .status
                            .reserved_for
                            .iter()
                            .any(|r| r.uid == p1.metadata.uid),
                        "competing bind on another node (return_conflict={return_conflict}) must preserve pod's reservedFor entry"
                    );
                }
            }

            /// R6 Finding 3 (P0): While claim B waits for a driver binding condition,
            /// the controller changes pod.status.resourceClaimStatuses for slot `a`
            /// from generated claim A to unallocated claim C. PreBind must re-resolve
            /// the live pod's slots and fail instead of binding against stale claim A.
            #[tokio::test]
            async fn dra_r6_f3_prebind_rejects_superseded_template_claim() {
                let client = api_client();
                let ctx = admin_ctx();
                create_ns(&client, &ctx, "ns").await;

                // Create pod with template slot `a` and direct claim `b` (binding conditions).
                let mut p_in = pod("ns", "p-tpl-race", "500m", "512Mi");
                p_in.metadata.uid.clear();
                p_in.metadata.resource_version.clear();
                p_in.spec.resource_claims = vec![
                    PodResourceClaim {
                        name: "a".to_owned(),
                        resource_claim_name: None,
                        resource_claim_template_name: Some("tpl-a".to_owned()),
                    },
                    PodResourceClaim {
                        name: "b".to_owned(),
                        resource_claim_name: Some("c-b".to_owned()),
                        resource_claim_template_name: None,
                    },
                ];
                let p_created = client
                    .create_typed(&ctx, &PodObject(p_in), &CreateOptions::default())
                    .await
                    .unwrap()
                    .0;
                // Publish slot `a` -> `c-a` in pod status.
                let pod_ref = ObjectRef::namespaced(PodObject::gvr(), "ns", "p-tpl-race");
                let status_a = format!(
                    r#"{{"metadata":{{"uid":"{}"}},"status":{{"resourceClaimStatuses":[{{"name":"a","resourceClaimName":"c-a"}}]}}}}"#,
                    p_created.metadata.uid
                );
                let raw_p = client
                    .patch_subresource(
                        &ctx,
                        &pod_ref,
                        &Subresource::Status,
                        PatchBody::strategic_merge_patch(status_a.into_bytes()),
                        &PatchOptions::default(),
                    )
                    .await
                    .unwrap();
                let p_a = PodObject::decode(&raw_p.body).unwrap().0;

                // Create controller-owned claims `c-a` and `c-c`, plus pending-condition `c-b`.
                let make_owned = |name: &str| {
                    let mut c = mk_claim("ns", name, "gpu", &[], 1, "ExactCount");
                    c.metadata.uid.clear();
                    c.metadata.resource_version.clear();
                    c.metadata.owner_references = vec![OwnerReference {
                        api_version: "v1".to_owned(),
                        kind: "Pod".to_owned(),
                        name: "p-tpl-race".to_owned(),
                        uid: p_a.metadata.uid.clone(),
                        controller: Some(true),
                        block_owner_deletion: Some(true),
                    }];
                    c
                };
                let c_a = client
                    .create_typed(
                        &ctx,
                        &ResourceClaimObject(make_owned("c-a")),
                        &CreateOptions::default(),
                    )
                    .await
                    .unwrap()
                    .0;
                let _c_c = client
                    .create_typed(
                        &ctx,
                        &ResourceClaimObject(make_owned("c-c")),
                        &CreateOptions::default(),
                    )
                    .await
                    .unwrap()
                    .0;
                let mut c_b = create_claim(&client, &ctx, "c-b").await;
                c_b.status.allocation = Some(Box::new(fpga_allocation(Time::from_system_time(
                    SystemTime::now(),
                ))));
                let c_b = put_status(&client, &ctx, c_b).await;

                let (mut core, _clock) = fpga_core();
                for c in [c_a, c_b] {
                    core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(c))));
                }
                core.on_pod_event(&added(PodObject(p_a.clone())));
                let Some(CycleOutcome::Bind(req)) = core.schedule_one() else {
                    panic!("pod with template claim c-a and pending c-b must schedule");
                };

                let (gated, mut reads) = r5c::GatedApi::new(client.clone());
                let (g2, x2, r2) = (gated.clone(), ctx.clone(), req.clone());
                let attempt = tokio::spawn(async move {
                    Box::pin(prebind_and_bind_with_dra(
                        &g2,
                        &x2,
                        &r2,
                        None,
                        Some(poll_fast()),
                    ))
                    .await
                });

                // Hold PreBind at the readiness poll read.
                r5c::next_read(&mut reads).await;

                // Controller switches slot `a` from `c-a` -> `c-c` (unallocated), while `c-b` becomes Ready!
                let status_c = format!(
                    r#"{{"metadata":{{"uid":"{}"}},"status":{{"resourceClaimStatuses":[{{"name":"a","resourceClaimName":"c-c"}}]}}}}"#,
                    p_a.metadata.uid
                );
                client
                    .patch_subresource(
                        &ctx,
                        &pod_ref,
                        &Subresource::Status,
                        PatchBody::strategic_merge_patch(status_c.into_bytes()),
                        &PatchOptions::default(),
                    )
                    .await
                    .unwrap();
                let mut ready_b = get_claim(&client, &ctx, "c-b").await;
                ready_b.status.devices = vec![fpga_status("Ready")];
                put_status(&client, &ctx, ready_b).await;
                gated.open();

                let outcome = tokio::time::timeout(Duration::from_secs(20), attempt)
                    .await
                    .expect("attempt must finish")
                    .unwrap();
                assert!(
                    outcome.is_err(),
                    "PreBind must fail when template slot switched from c-a to unallocated c-c: {outcome:?}"
                );
                let live_pod = client
                    .get_typed::<PodObject>(
                        &ctx,
                        NamespaceScope::namespaced("ns"),
                        "p-tpl-race",
                        &GetOptions::default(),
                    )
                    .await
                    .unwrap()
                    .0;
                assert!(
                    live_pod.spec.node_name.is_empty(),
                    "pod must NOT be bound after its template slot switched from c-a to c-c"
                );
            }

            /// R6 Finding 4 (P1 scheduler side): Explicitly empty or invalid
            /// `resourceClaimName` in `pod.status.resourceClaimStatuses` must be
            /// rejected rather than treated as absent (waived).
            #[test]
            fn dra_r6_f4_empty_or_invalid_status_claim_name_rejected() {
                let mut core = SchedulerCore::new(&opts_preempt_dra(), FakeClock::new());
                core.on_node_event(&added(NodeObject(node("n1", "4", "8Gi"))));
                core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(
                    mk_device_class("gpu", &[]),
                ))));
                core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
                    mk_slice(
                        "s1",
                        "gpu.example.com",
                        "n1",
                        1,
                        Some("n1"),
                        None,
                        vec![mk_gpu_device("g0", "A100", "40Gi", true)],
                    ),
                ))));

                // Case 1: Explicitly empty `Some("")`.
                let mut p_empty = pod("ns", "p-empty-claim", "500m", "512Mi");
                p_empty.spec.resource_claims = vec![PodResourceClaim {
                    name: "gpu".to_owned(),
                    resource_claim_name: None,
                    resource_claim_template_name: Some("tpl".to_owned()),
                }];
                p_empty.status.resource_claim_statuses = vec![PodResourceClaimStatus {
                    name: "gpu".to_owned(),
                    resource_claim_name: Some(String::new()),
                }];
                core.on_pod_event(&added(PodObject(p_empty)));
                assert!(
                    matches!(core.schedule_one(), Some(CycleOutcome::Unschedulable(_))),
                    "explicitly empty resourceClaimName must NOT waive the template slot"
                );

                // Case 2: Invalid DNS-1123 subdomain name `Some("INVALID_CLAIM")`.
                let mut p_bad = pod("ns", "p-bad-claim", "500m", "512Mi");
                p_bad.spec.resource_claims = vec![PodResourceClaim {
                    name: "gpu".to_owned(),
                    resource_claim_name: None,
                    resource_claim_template_name: Some("tpl".to_owned()),
                }];
                p_bad.status.resource_claim_statuses = vec![PodResourceClaimStatus {
                    name: "gpu".to_owned(),
                    resource_claim_name: Some("INVALID_CLAIM".to_owned()),
                }];
                core.on_pod_event(&added(PodObject(p_bad)));
                assert!(
                    matches!(core.schedule_one(), Some(CycleOutcome::Unschedulable(_))),
                    "invalid resourceClaimName in pod status must be rejected"
                );
            }

            /// R6 Finding 5 (P1): A valid unallocated claim at the 256 KiB annotation
            /// size limit rejects the added fence annotation with 422. Startup fencing
            /// must fall back to a conditional metadata write that advances RV without
            /// exceeding the annotation limit so an unrelated claim can allocate after restart.
            #[tokio::test]
            async fn dra_r6_f5_startup_fence_falls_back_when_annotations_at_256k_limit() {
                let client = api_client();
                let ctx = admin_ctx();
                create_ns(&client, &ctx, "ns").await;

                // Create a valid unallocated claim right at the 256 KiB annotation limit.
                let key = "user.example.com/pad";
                let pad_len = 256 * 1024 - key.len();
                let mut full = mk_claim("ns", "c-full", "gpu", &[], 1, "ExactCount");
                full.metadata.uid.clear();
                full.metadata.resource_version.clear();
                full.metadata.annotations =
                    Some(BTreeMap::from([(key.to_owned(), "a".repeat(pad_len))]));
                let c_full = client
                    .create_typed(&ctx, &ResourceClaimObject(full), &CreateOptions::default())
                    .await
                    .unwrap()
                    .0;
                let base_rv = rv_of(&c_full);
                let c_other = create_claim(&client, &ctx, "c-other").await;

                // Simulate scheduler restart: seed claims and call fence_startup_claims().
                let mut core = SchedulerCore::new(&opts_preempt_dra(), FakeClock::new());
                core.on_node_event(&added(NodeObject(node("n1", "4", "8Gi"))));
                core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(
                    mk_device_class("gpu", &[]),
                ))));
                core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
                    mk_slice(
                        "s1",
                        "gpu.example.com",
                        "n1",
                        1,
                        Some("n1"),
                        None,
                        vec![mk_gpu_device("g0", "A100", "40Gi", true)],
                    ),
                ))));
                core.seed_dra(
                    rk_scheduler::DraKind::ResourceClaim,
                    [
                        DraEvent::ResourceClaim(added(ResourceClaimObject(c_full.clone()))),
                        DraEvent::ResourceClaim(added(ResourceClaimObject(c_other.clone()))),
                    ],
                    &rv_of(&c_other).to_string(),
                );

                // Drive all startup fences within a tight timeout (must not spin on 422!).
                let jobs = core.take_dra_recoveries();
                assert_eq!(jobs.len(), 2);
                for job in jobs {
                    let id = job.id;
                    let outcome = tokio::time::timeout(
                        Duration::from_secs(5),
                        recover_claim(&client, &ctx, job, quick()),
                    )
                    .await
                    .expect("startup fence must not loop indefinitely on 256 KiB annotations");
                    assert!(core.on_dra_recovered(id, &outcome));
                }
                let fenced_full = get_claim(&client, &ctx, "c-full").await;
                assert!(
                    rv_of(&fenced_full) > base_rv,
                    "fallback conditional metadata write must advance c-full RV"
                );
                assert_eq!(
                    fenced_full
                        .metadata
                        .annotations
                        .as_ref()
                        .and_then(|a| a.get(key))
                        .map(String::len),
                    Some(pad_len),
                    "user annotations on c-full must be preserved intact"
                );

                // Unrelated claim c-other must now allocate cleanly!
                let p_other =
                    with_dra_claim(pod("ns", "p-other", "500m", "512Mi"), "gpu", "c-other");
                core.on_pod_event(&added(PodObject(p_other)));
                assert!(
                    matches!(core.schedule_one(), Some(CycleOutcome::Bind(_))),
                    "unrelated claim c-other must allocate once startup fencing finishes"
                );
            }

            /// R6 Finding 8 (P1): DRA Filter must run AFTER PodTopologySpread and
            /// InterPodAffinity (upstream default_plugins.go:90), so on nominated
            /// node A where a terminating preempted victim, a resolvable anti-affinity
            /// conflict, and an unavailable DRA device coexist, Filter records
            /// anti-affinity (Unschedulable) first and preemption waits on A instead
            /// of evicting a victim on node B.
            #[test]
            fn dra_r6_f8_dra_filter_runs_after_interpod_affinity_so_nominated_node_waits() {
                let mut core = SchedulerCore::new(&opts_preempt_dra(), FakeClock::new());
                let mut n_a = node("node-a", "4", "8Gi");
                n_a.metadata.labels = Some(smap(&[("kubernetes.io/hostname", "node-a")]));
                let mut n_b = node("node-b", "4", "8Gi");
                n_b.metadata.labels = Some(smap(&[("kubernetes.io/hostname", "node-b")]));
                core.on_node_event(&added(NodeObject(n_a)));
                core.on_node_event(&added(NodeObject(n_b)));

                core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(
                    mk_device_class("gpu", &[]),
                ))));
                // Only node-b has a free GPU; node-a has NO GPU (DRA unavailable on node-a).
                core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
                    mk_slice(
                        "s-b",
                        "gpu.example.com",
                        "node-b",
                        1,
                        Some("node-b"),
                        None,
                        vec![mk_gpu_device("g0", "A100", "40Gi", true)],
                    ),
                ))));
                core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
                    mk_claim("ns", "c-pre", "gpu", &[], 1, "ExactCount"),
                ))));

                // Terminating preempted victim on node-a carrying label app=conflict.
                let mut term_a = labeled(
                    on_node(pod("ns", "v-term-a", "500m", "512Mi"), "node-a"),
                    "app",
                    "conflict",
                );
                term_a.spec.priority = Some(10);
                term_a.metadata.deletion_timestamp =
                    Some(Time::from_system_time(SystemTime::now()));
                term_a.status.conditions = vec![rk_api_core::core_v1::PodCondition {
                    type_: "DisruptionTarget".to_owned(),
                    status: "True".to_owned(),
                    reason: rk_scheduler::REASON_PREEMPTION_BY_SCHEDULER.to_owned(),
                    ..rk_api_core::core_v1::PodCondition::default()
                }];
                core.on_pod_event(&added(PodObject(term_a)));

                // Active low-priority pod on node-b consuming all CPU on node-b.
                let mut victim_b = on_node(pod("ns", "v-active-b", "3500m", "1Gi"), "node-b");
                victim_b.spec.priority = Some(10);
                core.on_pod_event(&added(PodObject(victim_b)));

                // High-priority preemptor nominated on node-a, with anti-affinity against
                // app=conflict on hostname AND DRA claim c-pre.
                let mut pre = with_dra_claim(pod("ns", "hi-pre", "1000m", "512Mi"), "gpu", "c-pre");
                pre.spec.priority = Some(100);
                pre.status.nominated_node_name = "node-a".to_owned();
                pre.spec.affinity = Some(Box::new(rk_api_core::core_v1::Affinity {
                    pod_anti_affinity: Some(Box::new(PodAntiAffinity {
                        required_during_scheduling_ignored_during_execution: vec![
                            PodAffinityTerm {
                                label_selector: Some(Box::new(LabelSelector {
                                    match_labels: Some(smap(&[("app", "conflict")])),
                                    ..LabelSelector::default()
                                })),
                                topology_key: "kubernetes.io/hostname".to_owned(),
                                ..PodAffinityTerm::default()
                            },
                        ],
                        ..PodAntiAffinity::default()
                    })),
                    ..rk_api_core::core_v1::Affinity::default()
                }));
                core.on_pod_event(&added(PodObject(pre)));

                // Because InterPodAffinity runs BEFORE DynamicResources, node-a fails
                // with Unschedulable (not UnschedulableAndUnresolvable), so preemption
                // must keep nomination on node-a (Unschedulable, clear_nominated_node=false)
                // and NOT evict v-active-b on node-b!
                let out = core.schedule_one();
                match out {
                    Some(CycleOutcome::Unschedulable(rep)) => {
                        assert!(
                            !rep.clear_nominated_node,
                            "nominated node-a must wait on terminating victim, not clear nomination"
                        );
                    }
                    other => {
                        panic!("expected Unschedulable (KeepNomination on node-a), got {other:?}")
                    }
                }
            }

            /// R6 Finding 11 (P1): On a 409 Conflict during a PostFilter NodeSelector
            /// deallocation PUT, the recovery must NOT retry and clear the allocation —
            /// it must return to a fresh scheduling cycle so node feasibility (e.g. a
            /// concurrent node-label update) is rechecked first.
            #[tokio::test]
            async fn dra_r6_f11_postfilter_node_selector_conflict_returns_to_fresh_cycle() {
                let client = api_client();
                let ctx = admin_ctx();
                create_ns(&client, &ctx, "ns").await;

                // Create allocated claim pinned to zone=west.
                let mut c = create_claim(&client, &ctx, "c-sel").await;
                c.status.allocation = Some(Box::new(rk_api_resource::AllocationResult {
                    devices: rk_api_resource::DeviceAllocationResult {
                        results: vec![rk_api_resource::DeviceRequestAllocationResult {
                            request: "gpu".to_owned(),
                            driver: "gpu.example.com".to_owned(),
                            pool: "west".to_owned(),
                            device: "g0".to_owned(),
                            ..rk_api_resource::DeviceRequestAllocationResult::default()
                        }],
                        ..rk_api_resource::DeviceAllocationResult::default()
                    },
                    node_selector: Some(Box::new(rk_api_core::core_v1::NodeSelector {
                        node_selector_terms: Some(vec![rk_api_core::core_v1::NodeSelectorTerm {
                            match_expressions: vec![
                                rk_api_core::core_v1::NodeSelectorRequirement {
                                    key: "zone".to_owned(),
                                    operator: "In".to_owned(),
                                    values: vec!["west".to_owned()],
                                },
                            ],
                            ..rk_api_core::core_v1::NodeSelectorTerm::default()
                        }]),
                    })),
                    ..rk_api_resource::AllocationResult::default()
                }));
                let c = put_status(&client, &ctx, c).await;

                let mut core = SchedulerCore::new(&opts_preempt_dra(), FakeClock::new());
                // Node initially labeled zone=east -> selector mismatch triggers PostFilter.
                let mut n1 = node("n1", "4", "8Gi");
                n1.metadata.labels = Some(smap(&[("zone", "east")]));
                core.on_node_event(&added(NodeObject(n1)));
                core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(
                    mk_device_class("gpu", &[]),
                ))));
                core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
                    c.clone(),
                ))));
                let p = with_dra_claim(pod("ns", "p-sel", "500m", "512Mi"), "gpu", "c-sel");
                core.on_pod_event(&added(PodObject(p)));

                assert!(matches!(
                    core.schedule_one(),
                    Some(CycleOutcome::Unschedulable(_))
                ));
                let mut jobs = core.take_dra_recoveries();
                assert_eq!(jobs.len(), 1, "PostFilter must queue selector deallocation");
                let job = jobs.remove(0);
                let id = job.id;

                // Before the deallocation write runs, c-sel gets a metadata update (bumping RV
                // so the deallocation PUT hits 409 Conflict) while n1 is relabeled to zone=west!
                let mut touched = get_claim(&client, &ctx, "c-sel").await;
                touched.metadata.labels = Some(smap(&[("k", "v")]));
                client
                    .update_typed(
                        &ctx,
                        &ResourceClaimObject(touched),
                        &UpdateOptions::default(),
                    )
                    .await
                    .unwrap();

                let outcome = recover_claim(&client, &ctx, job, quick()).await;
                assert!(core.on_dra_recovered(id, &outcome));

                // The allocation MUST still be intact (NOT cleared on 409 retry)!
                let after = get_claim(&client, &ctx, "c-sel").await;
                assert!(
                    after.status.allocation.is_some(),
                    "conflicted PostFilter NodeSelector deallocation must return to a fresh scheduling cycle without clearing the allocation"
                );
            }

            /// R6 Finding 15 (P1): Counter demand `2e30` vs supply `1e30` must NOT
            /// saturate to `i128::MAX` and admit an impossible allocation.
            #[test]
            fn dra_r6_f15_counter_2e30_vs_1e30_does_not_saturate_and_admit() {
                let mut core = SchedulerCore::new(&opts_preempt_dra(), FakeClock::new());
                core.on_node_event(&added(NodeObject(node("n1", "4", "8Gi"))));
                core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(
                    mk_device_class("gpu", &[]),
                ))));
                let mut ctr_slice = mk_slice(
                    "s-ctr",
                    "gpu.example.com",
                    "n1",
                    1,
                    Some("n1"),
                    None,
                    Vec::new(),
                );
                ctr_slice.spec.pool.resource_slice_count = 2;
                ctr_slice.spec.shared_counters = vec![CounterSet {
                    name: "board".to_owned(),
                    counters: Some(BTreeMap::from([(
                        "mem".to_owned(),
                        Counter {
                            value: Quantity::parse("1e30").unwrap(),
                        },
                    )])),
                }];
                let mut dev_slice = mk_slice(
                    "s-dev",
                    "gpu.example.com",
                    "n1",
                    1,
                    Some("n1"),
                    None,
                    vec![Device {
                        name: "g0".to_owned(),
                        consumes_counters: vec![DeviceCounterConsumption {
                            counter_set: "board".to_owned(),
                            counters: Some(BTreeMap::from([(
                                "mem".to_owned(),
                                Counter {
                                    value: Quantity::parse("2e30").unwrap(),
                                },
                            )])),
                            compatibility_groups: Vec::new(),
                        }],
                        ..Device::default()
                    }],
                );
                dev_slice.spec.pool.resource_slice_count = 2;
                core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
                    ctr_slice,
                ))));
                core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
                    dev_slice,
                ))));
                core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
                    mk_claim("ns", "c-huge", "gpu", &[], 1, "ExactCount"),
                ))));
                core.on_pod_event(&added(PodObject(with_dra_claim(
                    pod("ns", "p-huge", "100m", "64Mi"),
                    "gpu",
                    "c-huge",
                ))));
                let out = core.schedule_one();
                assert!(
                    matches!(out, Some(CycleOutcome::Unschedulable(_))),
                    "counter demand 2e30 vs supply 1e30 must NOT saturate and admit: {out:?}"
                );

                // Positive control: same 2-slice pool with 10 vs 10 MUST schedule cleanly.
                let mut ok_core = SchedulerCore::new(&opts_preempt_dra(), FakeClock::new());
                ok_core.on_node_event(&added(NodeObject(node("n1", "4", "8Gi"))));
                ok_core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(
                    mk_device_class("gpu", &[]),
                ))));
                let mut ok_ctr = mk_slice(
                    "s-ctr",
                    "gpu.example.com",
                    "n1",
                    1,
                    Some("n1"),
                    None,
                    Vec::new(),
                );
                ok_ctr.spec.pool.resource_slice_count = 2;
                ok_ctr.spec.shared_counters = vec![CounterSet {
                    name: "board".to_owned(),
                    counters: Some(BTreeMap::from([(
                        "mem".to_owned(),
                        Counter {
                            value: Quantity::parse("10").unwrap(),
                        },
                    )])),
                }];
                let mut ok_dev = mk_slice(
                    "s-dev",
                    "gpu.example.com",
                    "n1",
                    1,
                    Some("n1"),
                    None,
                    vec![Device {
                        name: "g0".to_owned(),
                        consumes_counters: vec![DeviceCounterConsumption {
                            counter_set: "board".to_owned(),
                            counters: Some(BTreeMap::from([(
                                "mem".to_owned(),
                                Counter {
                                    value: Quantity::parse("10").unwrap(),
                                },
                            )])),
                            compatibility_groups: Vec::new(),
                        }],
                        ..Device::default()
                    }],
                );
                ok_dev.spec.pool.resource_slice_count = 2;
                ok_core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(ok_ctr))));
                ok_core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(ok_dev))));
                ok_core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
                    mk_claim("ns", "c-ok", "gpu", &[], 1, "ExactCount"),
                ))));
                ok_core.on_pod_event(&added(PodObject(with_dra_claim(
                    pod("ns", "p-ok", "100m", "64Mi"),
                    "gpu",
                    "c-ok",
                ))));
                assert!(
                    matches!(ok_core.schedule_one(), Some(CycleOutcome::Bind(_))),
                    "2-slice shared-counter pool control (10 vs 10) must schedule"
                );
            }

            /// R6 Finding 17 (P1): A DeviceClass with `spec.extendedResourceName`
            /// allows a pod without explicit `spec.resourceClaims` requesting that
            /// extended resource to pass NodeResourcesFit, allocate via DRA, create
            /// the implicit ResourceClaim in PreBind, patch
            /// `pod.status.extendedResourceClaimStatus`, and bind.
            #[tokio::test]
            async fn dra_r6_f17_device_class_extended_resource_schedules_with_implicit_claim() {
                let client = api_client();
                let ctx = admin_ctx();
                create_ns(&client, &ctx, "ns").await;

                // Node has NO example.com/gpu in status.allocatable.
                let n1 = client
                    .create_typed(
                        &ctx,
                        &NodeObject(api_node("n1", "4", "8Gi")),
                        &CreateOptions::default(),
                    )
                    .await
                    .unwrap()
                    .0;
                let mut dc = mk_device_class("gpu-ext", &[]);
                dc.metadata.uid.clear();
                dc.metadata.resource_version.clear();
                dc.spec.extended_resource_name = Some("example.com/gpu".to_owned());
                let dc = client
                    .create_typed(&ctx, &DeviceClassObject(dc), &CreateOptions::default())
                    .await
                    .unwrap()
                    .0;
                let mut sl = mk_slice(
                    "s-ext",
                    "gpu.example.com",
                    "n1",
                    1,
                    Some("n1"),
                    None,
                    vec![mk_gpu_device("g0", "A100", "40Gi", true)],
                );
                sl.metadata.uid.clear();
                sl.metadata.resource_version.clear();
                let sl = client
                    .create_typed(&ctx, &ResourceSliceObject(sl), &CreateOptions::default())
                    .await
                    .unwrap()
                    .0;

                // Pod with NO spec.resourceClaims, requesting example.com/gpu: 1.
                let mut p_in = pod("ns", "p-ext", "500m", "512Mi");
                p_in.metadata.uid.clear();
                p_in.metadata.resource_version.clear();
                let c = p_in.spec.containers.as_mut().unwrap().first_mut().unwrap();
                let reqs = c.resources.requests.get_or_insert_with(BTreeMap::new);
                reqs.insert("example.com/gpu".to_owned(), Quantity::parse("1").unwrap());
                let lims = c.resources.limits.get_or_insert_with(BTreeMap::new);
                lims.insert("example.com/gpu".to_owned(), Quantity::parse("1").unwrap());
                let p = client
                    .create_typed(&ctx, &PodObject(p_in), &CreateOptions::default())
                    .await
                    .unwrap()
                    .0;

                let mut core = SchedulerCore::new(&opts_preempt_dra(), FakeClock::new());
                core.on_node_event(&added(NodeObject(n1)));
                core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(dc))));
                core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(sl))));
                core.on_pod_event(&added(PodObject(p.clone())));

                let req = match core.schedule_one() {
                    Some(CycleOutcome::Bind(req)) => req,
                    other => panic!(
                        "pod requesting DeviceClass-backed extended resource must schedule: {other:?}"
                    ),
                };
                assert_eq!(req.node, "n1");

                Box::pin(prebind_and_bind_with_dra(
                    &client,
                    &ctx,
                    &req,
                    None,
                    Some(DraOptions::default()),
                ))
                .await
                .expect("PreBind for implicit extended-resource claim must succeed")
                .expect("pods/binding must succeed");

                let bound = client
                    .get_typed::<PodObject>(
                        &ctx,
                        NamespaceScope::namespaced("ns"),
                        "p-ext",
                        &GetOptions::default(),
                    )
                    .await
                    .unwrap()
                    .0;
                assert_eq!(bound.spec.node_name, "n1");
                let ext_status = bound
                    .status
                    .extended_resource_claim_status
                    .as_deref()
                    .expect("pod.status.extendedResourceClaimStatus must be populated");
                assert!(
                    !ext_status.resource_claim_name.is_empty(),
                    "implicit ResourceClaim name must be recorded on pod status"
                );
                let mappings = ext_status
                    .request_mappings
                    .as_deref()
                    .expect("requestMappings must be set");
                assert_eq!(mappings.len(), 1);
                assert_eq!(mappings[0].container_name, "app");
                assert_eq!(mappings[0].resource_name, "example.com/gpu");

                // Verify the created implicit ResourceClaim exists, is owned by pod, allocated, and reserved.
                let claim = get_claim(&client, &ctx, &ext_status.resource_claim_name).await;
                assert_eq!(
                    claim
                        .metadata
                        .annotations
                        .as_ref()
                        .and_then(|a| a.get("resource.kubernetes.io/extended-resource-claim"))
                        .map(String::as_str),
                    Some("true")
                );
                assert_eq!(devices_of(&claim), ["g0"]);
                assert!(
                    claim
                        .status
                        .reserved_for
                        .iter()
                        .any(|r| r.uid == p.metadata.uid)
                );

                // Sub-case (b): Implicit `deviceclass.resource.kubernetes.io/<class>` name
                // schedules cleanly without explicit `spec.extendedResourceName`.
                let mut dc_imp = mk_device_class("tpu-implicit", &[]);
                dc_imp.metadata.uid.clear();
                dc_imp.metadata.resource_version.clear();
                let dc_imp = client
                    .create_typed(&ctx, &DeviceClassObject(dc_imp), &CreateOptions::default())
                    .await
                    .unwrap()
                    .0;
                let mut sl_imp = mk_slice(
                    "s-tpu",
                    "tpu.example.com",
                    "n1",
                    1,
                    Some("n1"),
                    None,
                    vec![mk_gpu_device("t0", "TPU", "16Gi", true)],
                );
                sl_imp.metadata.uid.clear();
                sl_imp.metadata.resource_version.clear();
                let sl_imp = client
                    .create_typed(
                        &ctx,
                        &ResourceSliceObject(sl_imp),
                        &CreateOptions::default(),
                    )
                    .await
                    .unwrap()
                    .0;
                core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(dc_imp))));
                core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(sl_imp))));
                let mut p_imp = pod("ns", "p-ext-implicit", "500m", "512Mi");
                p_imp.metadata.uid.clear();
                p_imp.metadata.resource_version.clear();
                let c_imp = p_imp.spec.containers.as_mut().unwrap().first_mut().unwrap();
                c_imp
                    .resources
                    .requests
                    .get_or_insert_with(BTreeMap::new)
                    .insert(
                        "deviceclass.resource.kubernetes.io/tpu-implicit".to_owned(),
                        Quantity::parse("1").unwrap(),
                    );
                c_imp
                    .resources
                    .limits
                    .get_or_insert_with(BTreeMap::new)
                    .insert(
                        "deviceclass.resource.kubernetes.io/tpu-implicit".to_owned(),
                        Quantity::parse("1").unwrap(),
                    );
                let p_imp = client
                    .create_typed(&ctx, &PodObject(p_imp), &CreateOptions::default())
                    .await
                    .unwrap()
                    .0;
                core.on_pod_event(&added(PodObject(p_imp)));
                let req_imp = match core.schedule_one() {
                    Some(CycleOutcome::Bind(req)) => req,
                    other => panic!(
                        "implicit deviceclass.resource.kubernetes.io/<class> must schedule: {other:?}"
                    ),
                };
                assert!(req_imp.dra.is_some());

                // Sub-case (c): Device-plugin precedence — a node that advertises
                // `example.com/gpu: 1` in `status.allocatable` satisfies the pod via
                // NodeResourcesFit without creating an implicit DRA claim.
                let mut n_dp = node("n-dp", "4", "8Gi");
                n_dp.status
                    .allocatable
                    .get_or_insert_with(BTreeMap::new)
                    .insert("example.com/gpu".to_owned(), Quantity::parse("1").unwrap());
                n_dp.status
                    .capacity
                    .get_or_insert_with(BTreeMap::new)
                    .insert("example.com/gpu".to_owned(), Quantity::parse("1").unwrap());
                let mut dp_core = SchedulerCore::new(&opts_preempt_dra(), FakeClock::new());
                dp_core.on_node_event(&added(NodeObject(n_dp)));
                let mut dc_dp = mk_device_class("gpu-ext", &[]);
                dc_dp.spec.extended_resource_name = Some("example.com/gpu".to_owned());
                dp_core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(dc_dp))));
                // Note: NO ResourceSlice on n-dp at all!
                let mut p_dp = pod("ns", "p-dp", "500m", "512Mi");
                let c_dp = p_dp.spec.containers.as_mut().unwrap().first_mut().unwrap();
                c_dp.resources
                    .requests
                    .get_or_insert_with(BTreeMap::new)
                    .insert("example.com/gpu".to_owned(), Quantity::parse("1").unwrap());
                dp_core.on_pod_event(&added(PodObject(p_dp)));
                let req_dp = match dp_core.schedule_one() {
                    Some(CycleOutcome::Bind(req)) => req,
                    other => panic!(
                        "node with device-plugin allocatable must satisfy extended resource without DRA: {other:?}"
                    ),
                };
                assert_eq!(req_dp.node, "n-dp");
                assert!(
                    req_dp.dra.is_none(),
                    "device-plugin-backed node must not create an implicit DRA claim"
                );
            }
        }

        #[allow(clippy::large_futures)]
        mod r7_findings {
            use super::*;
            use rk_api_core::core_v1::{
                Affinity, PodAffinityTerm, PodAntiAffinity, PodResourceClaim,
            };
            use rk_api_meta::{LabelSelector, Preconditions};
            use rk_scheduler::{
                BindEstablished, BindOutcome, DraRecoveryOutcome, bind_pod_dra, establish_bind,
                recover_claim, rollback_dra_claims,
            };
            use rk_scheduler_core::{
                DELETE_PROTECTION_FINALIZER, EXTENDED_RESOURCE_CLAIM_ANNOTATION,
            };
            use std::sync::atomic::{AtomicBool, Ordering};
            use std::time::SystemTime;

            /// Helper: creates a pending Pod requesting 1 unit of `example.com/gpu`.
            async fn create_ext_pod(client: &Api, ctx: &RequestContext, name: &str) -> Pod {
                let mut p = pod("ns", name, "500m", "512Mi");
                p.metadata.uid.clear();
                p.metadata.resource_version.clear();
                let c = p.spec.containers.as_mut().unwrap().first_mut().unwrap();
                c.resources
                    .requests
                    .get_or_insert_with(BTreeMap::new)
                    .insert("example.com/gpu".to_owned(), Quantity::parse("1").unwrap());
                c.resources
                    .limits
                    .get_or_insert_with(BTreeMap::new)
                    .insert("example.com/gpu".to_owned(), Quantity::parse("1").unwrap());
                client
                    .create_typed(ctx, &PodObject(p), &CreateOptions::default())
                    .await
                    .unwrap()
                    .0
            }

            /// Helper: sets up a cluster with 1 node (`n1`), `DeviceClass` `gpu-ext`
            /// mapping `example.com/gpu`, and 1 exclusive GPU `g0` on `n1`.
            async fn setup_ext_cluster(
                binding_conditions: Vec<String>,
            ) -> (Api, RequestContext, Node, DeviceClass, ResourceSlice) {
                let client = api_client();
                let ctx = admin_ctx();
                create_ns(&client, &ctx, "ns").await;
                let n1 = client
                    .create_typed(
                        &ctx,
                        &NodeObject(api_node("n1", "4", "8Gi")),
                        &CreateOptions::default(),
                    )
                    .await
                    .unwrap()
                    .0;
                let mut dc = mk_device_class("gpu-ext", &[]);
                dc.metadata.uid.clear();
                dc.metadata.resource_version.clear();
                dc.spec.extended_resource_name = Some("example.com/gpu".to_owned());
                let dc = client
                    .create_typed(&ctx, &DeviceClassObject(dc), &CreateOptions::default())
                    .await
                    .unwrap()
                    .0;
                let mut dev = mk_gpu_device("g0", "A100", "40Gi", false);
                if !binding_conditions.is_empty() {
                    dev.binding_failure_conditions = vec!["BindingFailed".to_owned()];
                }
                dev.binding_conditions = binding_conditions;
                let mut sl = mk_slice(
                    "s-ext",
                    "gpu.example.com",
                    "n1",
                    1,
                    Some("n1"),
                    None,
                    vec![dev],
                );
                sl.metadata.uid.clear();
                sl.metadata.resource_version.clear();
                let sl = client
                    .create_typed(&ctx, &ResourceSliceObject(sl), &CreateOptions::default())
                    .await
                    .unwrap()
                    .0;
                (client, ctx, n1, dc, sl)
            }

            /// Helper: creates a scheduler-style allocated implicit extended-resource
            /// ResourceClaim owned by `owner_pod` with optional extra finalizers.
            async fn create_allocated_ext_claim(
                client: &Api,
                ctx: &RequestContext,
                claim_name: &str,
                owner_pod: &Pod,
                extra_finalizers: &[&str],
            ) -> ResourceClaim {
                let mut finalizers = vec![DELETE_PROTECTION_FINALIZER.to_owned()];
                finalizers.extend(extra_finalizers.iter().map(|s| (*s).to_owned()));
                let mut rc = mk_claim("ns", claim_name, "gpu-ext", &[], 1, "ExactCount");
                rc.metadata.uid.clear();
                rc.metadata.resource_version.clear();
                rc.metadata.annotations = Some(BTreeMap::from([(
                    EXTENDED_RESOURCE_CLAIM_ANNOTATION.to_owned(),
                    "true".to_owned(),
                )]));
                rc.metadata.finalizers = finalizers;
                rc.metadata.owner_references = vec![OwnerReference {
                    api_version: "v1".to_owned(),
                    kind: "Pod".to_owned(),
                    name: owner_pod.metadata.name.clone(),
                    uid: owner_pod.metadata.uid.clone(),
                    controller: Some(true),
                    block_owner_deletion: Some(true),
                }];
                let created = client
                    .create_typed(ctx, &ResourceClaimObject(rc), &CreateOptions::default())
                    .await
                    .unwrap()
                    .0;
                let mut alloc = created;
                let req_name = alloc
                    .spec
                    .devices
                    .requests
                    .as_deref()
                    .and_then(|rs| rs.first())
                    .map_or_else(|| "req".to_owned(), |r| r.name.clone());
                alloc.status.allocation = Some(Box::new(AllocationResult {
                    devices: DeviceAllocationResult {
                        results: vec![DeviceRequestAllocationResult {
                            request: req_name,
                            driver: "gpu.example.com".to_owned(),
                            pool: "n1".to_owned(),
                            device: "g0".to_owned(),
                            ..DeviceRequestAllocationResult::default()
                        }],
                        config: Vec::new(),
                    },
                    node_selector: Some(Box::new(NodeSelector {
                        node_selector_terms: Some(vec![NodeSelectorTerm {
                            match_expressions: Vec::new(),
                            match_fields: vec![NodeSelectorRequirement {
                                key: "metadata.name".to_owned(),
                                operator: "In".to_owned(),
                                values: vec!["n1".to_owned()],
                            }],
                        }]),
                    })),
                    allocation_timestamp: Some(Time::from_system_time(SystemTime::now())),
                }));
                alloc.status.reserved_for = vec![ResourceClaimConsumerReference {
                    api_group: String::new(),
                    resource: "pods".to_owned(),
                    name: owner_pod.metadata.name.clone(),
                    uid: owner_pod.metadata.uid.clone(),
                }];
                put_status(client, ctx, alloc).await
            }

            /// P0-1: When an implicit extended-resource claim's allocation `PUT`
            /// times out and rollback cannot establish its outcome, the reservation
            /// must transfer to the generated claim identity and stay charged until
            /// recovery settles — a second Pod must NOT steal the device meanwhile.
            #[tokio::test]
            async fn r7_p0_1_unresolved_implicit_claim_write_keeps_device_charged() {
                #[derive(Clone)]
                struct TimeoutAllocAndFenceApi {
                    inner: Api,
                    fail_claim_writes: Arc<AtomicBool>,
                }
                impl RkClient for TimeoutAllocAndFenceApi {
                    type Watch = <Api as RkClient>::Watch;
                    type TypedWatch<T: ResourceObject> = <Api as RkClient>::TypedWatch<T>;
                    fn get(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        opts: &GetOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        self.inner.get(ctx, target, opts)
                    }
                    fn list(
                        &self,
                        ctx: &RequestContext,
                        target: &CollectionRef,
                        opts: &ListOptions,
                    ) -> impl Future<Output = Result<ListResult<RawObject>, ClientError>> + Send
                    {
                        self.inner.list(ctx, target, opts)
                    }
                    fn create(
                        &self,
                        ctx: &RequestContext,
                        target: &CollectionRef,
                        body: EncodedBody,
                        opts: &CreateOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        self.inner.create(ctx, target, body, opts)
                    }
                    fn update(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        body: EncodedBody,
                        opts: &UpdateOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        let inner = self.inner.clone();
                        let ctx = ctx.clone();
                        let target = target.clone();
                        let opts = opts.clone();
                        let fail = self.fail_claim_writes.load(Ordering::SeqCst);
                        async move {
                            if fail && target.gvr.resource == "resourceclaims" {
                                return Err(ClientError::timeout("fence update timed out"));
                            }
                            inner.update(&ctx, &target, body, &opts).await
                        }
                    }
                    fn patch(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        body: PatchBody,
                        opts: &PatchOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        self.inner.patch(ctx, target, body, opts)
                    }
                    fn delete(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        opts: &DeleteOptions,
                    ) -> impl Future<Output = Result<DeleteResult<RawObject>, ClientError>> + Send
                    {
                        self.inner.delete(ctx, target, opts)
                    }
                    fn delete_collection(
                        &self,
                        ctx: &RequestContext,
                        target: &CollectionRef,
                        opts: &DeleteCollectionOptions,
                    ) -> impl Future<Output = Result<DeleteCollectionResult, ClientError>> + Send
                    {
                        self.inner.delete_collection(ctx, target, opts)
                    }
                    fn watch(
                        &self,
                        ctx: &RequestContext,
                        target: &CollectionRef,
                        opts: &WatchOptions,
                    ) -> impl Future<Output = Result<Self::Watch, ClientError>> + Send
                    {
                        self.inner.watch(ctx, target, opts)
                    }
                    fn watch_typed<T: ResourceObject>(
                        &self,
                        ctx: &RequestContext,
                        scope: NamespaceScope,
                        opts: &WatchOptions,
                    ) -> impl Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send
                    {
                        self.inner.watch_typed(ctx, scope, opts)
                    }
                    fn get_subresource(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        sub: &Subresource,
                        opts: &GetOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        self.inner.get_subresource(ctx, target, sub, opts)
                    }
                    fn update_subresource(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        sub: &Subresource,
                        body: EncodedBody,
                        opts: &UpdateOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        let inner = self.inner.clone();
                        let ctx = ctx.clone();
                        let target = target.clone();
                        let sub = sub.clone();
                        let opts = opts.clone();
                        let fail = self.fail_claim_writes.load(Ordering::SeqCst);
                        async move {
                            if fail
                                && target.gvr.resource == "resourceclaims"
                                && matches!(sub, Subresource::Status)
                            {
                                return Err(ClientError::timeout(
                                    "implicit claim alloc PUT timeout",
                                ));
                            }
                            inner
                                .update_subresource(&ctx, &target, &sub, body, &opts)
                                .await
                        }
                    }
                    fn patch_subresource(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        sub: &Subresource,
                        body: PatchBody,
                        opts: &PatchOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        self.inner.patch_subresource(ctx, target, sub, body, opts)
                    }
                    fn create_subresource(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        sub: &Subresource,
                        body: EncodedBody,
                        opts: &CreateOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        self.inner.create_subresource(ctx, target, sub, body, opts)
                    }
                }

                let (client, ctx, n1, dc, sl) = setup_ext_cluster(Vec::new()).await;
                let p1 = create_ext_pod(&client, &ctx, "p1-ext").await;
                let p2 = create_ext_pod(&client, &ctx, "p2-ext").await;

                let clock = FakeClock::new();
                let mut core = SchedulerCore::new(&opts_preempt_dra(), clock.clone());
                core.on_node_event(&added(NodeObject(n1)));
                core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(dc))));
                core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(sl))));
                core.on_pod_event(&added(PodObject(p1.clone())));

                let Some(CycleOutcome::Bind(req1)) = core.schedule_one() else {
                    panic!("p1 must schedule onto n1");
                };
                let plan1 = req1.dra.as_deref().expect("p1 must have extended DRA plan");

                let fail_flag = Arc::new(AtomicBool::new(true));
                let faulty = TimeoutAllocAndFenceApi {
                    inner: client.clone(),
                    fail_claim_writes: Arc::clone(&fail_flag),
                };
                let fast = DraOptions {
                    prebind_timeout: Duration::from_millis(200),
                    claim_request_timeout: Duration::from_millis(100),
                    ..DraOptions::default()
                };
                // Create succeeds, allocation PUT times out (outcome unknown), rollback fence times out.
                assert!(bind_pod_dra(&faulty, &ctx, plan1, fast).await.is_err());
                rollback_dra_claims(&faulty, &ctx, plan1, fast).await;

                // Complete the failed attempt: synthetic reservation MUST transfer to the
                // generated claim identity and stay unresolved so g0 remains charged!
                core.on_bind_completion(
                    &req1.key,
                    &req1.uid,
                    req1.attempt,
                    BindOutcome::Failed,
                    None,
                );
                let jobs = core.take_dra_recoveries();
                assert_eq!(
                    jobs.len(),
                    1,
                    "unresolved implicit claim write must queue recovery"
                );
                assert_eq!(
                    core.dra_state().unwrap().core().num_unresolved_claims(),
                    1,
                    "implicit claim reservation must stay unresolved"
                );

                // Remove p1 so p2 is next in activeQ; p2 MUST NOT steal g0 while unresolved!
                core.on_pod_event(&deleted(PodObject(p1)));
                core.on_pod_event(&added(PodObject(p2)));
                match core.schedule_one() {
                    Some(CycleOutcome::Unschedulable(_)) => {}
                    other => panic!(
                        "second pod must NOT steal g0 while implicit-claim allocation PUT is unresolved: {other:?}"
                    ),
                }

                // Unblock API so recovery fences, deletes the unallocated implicit claim, and settles.
                fail_flag.store(false, Ordering::SeqCst);
                let job = jobs.into_iter().next().unwrap();
                let job_id = job.id;
                let outcome = recover_claim(&client, &ctx, job, fast).await;
                assert!(matches!(outcome, DraRecoveryOutcome::Settled(None)));
                assert!(core.on_dra_recovered(job_id, &outcome));
                assert_eq!(core.dra_state().unwrap().core().num_unresolved_claims(), 0);

                // Once settled, p2 can cleanly schedule and claim g0!
                clock.advance(Duration::from_secs(5));
                match core.schedule_one() {
                    Some(CycleOutcome::Bind(req2)) => assert_eq!(req2.node, "n1"),
                    other => panic!("p2 must schedule once recovery settles: {other:?}"),
                }
            }

            /// P0-2: Restart stale-claim cleanup must fence the live Pod's
            /// `resourceVersion` before deleting an allocated implicit claim:
            /// (a) if a predecessor's late bind already landed, adopt/preserve the claim;
            /// (b) if cleanup wins first, advancing the Pod RV rejects the late bind.
            #[tokio::test]
            async fn r7_p0_2_restart_stale_extended_claim_cleanup_fences_late_bind() {
                let (client, ctx, n1, dc, sl) = setup_ext_cluster(Vec::new()).await;

                // (a) Late bind lands BEFORE recovery runs -> recovery must preserve claim & status.
                let p1 = create_ext_pod(&client, &ctx, "p1-restart-bound").await;
                let c1 = create_allocated_ext_claim(&client, &ctx, "p1-ext-claim", &p1, &[]).await;
                let patch1 = format!(
                    r#"{{"metadata":{{"uid":"{}"}},"status":{{"extendedResourceClaimStatus":{{"resourceClaimName":"p1-ext-claim","requestMappings":[{{"containerName":"app","resourceName":"example.com/gpu","requestName":"r"}}]}}}}}}"#,
                    p1.metadata.uid
                );
                let p1_ref = ObjectRef::namespaced(PodObject::gvr(), "ns", "p1-restart-bound");
                let raw_p1 = client
                    .patch_subresource(
                        &ctx,
                        &p1_ref,
                        &Subresource::Status,
                        PatchBody::strategic_merge_patch(patch1.into_bytes()),
                        &PatchOptions::default(),
                    )
                    .await
                    .unwrap();
                let p1_pending = PodObject::decode(&raw_p1.body).unwrap().0;
                let late_bind1 = rk_scheduler::report::binding_for(&p1_pending, "n1");

                let mut restarted1 = SchedulerCore::new(&opts_preempt_dra(), FakeClock::new());
                restarted1.on_node_event(&added(NodeObject(n1.clone())));
                restarted1
                    .on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(dc.clone()))));
                restarted1.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
                    sl.clone(),
                ))));
                restarted1.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
                    c1.clone(),
                ))));
                restarted1.on_pod_event(&added(PodObject(p1_pending.clone())));

                assert!(matches!(
                    restarted1.schedule_one(),
                    Some(CycleOutcome::Unschedulable(_))
                ));
                let jobs1 = restarted1.take_dra_recoveries();
                assert_eq!(jobs1.len(), 1);

                // Predecessor's late bind lands BEFORE recovery deletes the claim!
                client
                    .bind_pod(
                        &ctx,
                        "ns",
                        "p1-restart-bound",
                        &late_bind1,
                        &CreateOptions::default(),
                    )
                    .await
                    .expect("predecessor late bind lands");

                let job1 = jobs1.into_iter().next().unwrap();
                let out1 = recover_claim(&client, &ctx, job1, DraOptions::default()).await;
                assert!(
                    matches!(out1, DraRecoveryOutcome::Settled(Some(_))),
                    "recovery must adopt/preserve the claim of a bound pod, got {out1:?}"
                );
                let c1_after = get_claim(&client, &ctx, "p1-ext-claim").await;
                assert_eq!(
                    devices_of(&c1_after),
                    ["g0"],
                    "claim allocation must survive"
                );
                assert!(
                    c1_after.metadata.deletion_timestamp.is_none(),
                    "claim must NOT be deleted when pod is bound"
                );
                let p1_after = client
                    .get_typed::<PodObject>(
                        &ctx,
                        NamespaceScope::namespaced("ns"),
                        "p1-restart-bound",
                        &GetOptions::default(),
                    )
                    .await
                    .unwrap()
                    .0;
                assert_eq!(
                    p1_after
                        .status
                        .extended_resource_claim_status
                        .as_deref()
                        .map(|s| s.resource_claim_name.as_str()),
                    Some("p1-ext-claim"),
                    "bound pod must retain extendedResourceClaimStatus"
                );

                // (b) Cleanup runs BEFORE predecessor's late bind arrives -> Pod RV is fenced
                // so the late bind is rejected with 409 Conflict!
                let p2 = create_ext_pod(&client, &ctx, "p2-restart-fenced").await;
                let c2 = create_allocated_ext_claim(&client, &ctx, "p2-ext-claim", &p2, &[]).await;
                let patch2 = format!(
                    r#"{{"metadata":{{"uid":"{}"}},"status":{{"extendedResourceClaimStatus":{{"resourceClaimName":"p2-ext-claim","requestMappings":[{{"containerName":"app","resourceName":"example.com/gpu","requestName":"r"}}]}}}}}}"#,
                    p2.metadata.uid
                );
                let p2_ref = ObjectRef::namespaced(PodObject::gvr(), "ns", "p2-restart-fenced");
                let raw_p2 = client
                    .patch_subresource(
                        &ctx,
                        &p2_ref,
                        &Subresource::Status,
                        PatchBody::strategic_merge_patch(patch2.into_bytes()),
                        &PatchOptions::default(),
                    )
                    .await
                    .unwrap();
                let p2_pending = PodObject::decode(&raw_p2.body).unwrap().0;
                let late_bind2 = rk_scheduler::report::binding_for(&p2_pending, "n1");

                let mut restarted2 = SchedulerCore::new(&opts_preempt_dra(), FakeClock::new());
                restarted2.on_node_event(&added(NodeObject(n1)));
                restarted2.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(dc))));
                restarted2.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(sl))));
                restarted2.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(c2))));
                restarted2.on_pod_event(&added(PodObject(p2_pending)));

                assert!(matches!(
                    restarted2.schedule_one(),
                    Some(CycleOutcome::Unschedulable(_))
                ));
                let jobs2 = restarted2.take_dra_recoveries();
                assert_eq!(jobs2.len(), 1);

                let job2 = jobs2.into_iter().next().unwrap();
                let out2 = recover_claim(&client, &ctx, job2, DraOptions::default()).await;
                assert!(matches!(out2, DraRecoveryOutcome::Settled(None)));

                // Now predecessor's stale bind arrives late -> MUST fail!
                let late_res = client
                    .bind_pod(
                        &ctx,
                        "ns",
                        "p2-restart-fenced",
                        &late_bind2,
                        &CreateOptions::default(),
                    )
                    .await;
                assert!(
                    late_res.is_err(),
                    "late pods/binding with pre-cleanup RV must be rejected after restart cleanup fenced pod"
                );
                let p2_after = client
                    .get_typed::<PodObject>(
                        &ctx,
                        NamespaceScope::namespaced("ns"),
                        "p2-restart-fenced",
                        &GetOptions::default(),
                    )
                    .await
                    .unwrap()
                    .0;
                assert!(p2_after.spec.node_name.is_empty());
                assert!(
                    p2_after.status.extended_resource_claim_status.is_none(),
                    "cleanup must clear stale extendedResourceClaimStatus on unbound pod"
                );
            }

            /// P0-3: When a competing binder assigns the Pod during PreBind's
            /// driver-condition wait (or causes ticket retirement), PreBind MUST
            /// reconcile live Pod assignment and preserve/adopt the running Pod's
            /// claim reservation instead of rolling it back.
            #[tokio::test]
            async fn r7_p0_3_competing_bind_during_prebind_preserves_running_pod_claims() {
                let client = api_client();
                let ctx = admin_ctx();
                create_ns(&client, &ctx, "ns").await;
                for name in ["n1", "n2"] {
                    client
                        .create_typed(
                            &ctx,
                            &NodeObject(api_node(name, "4", "8Gi")),
                            &CreateOptions::default(),
                        )
                        .await
                        .unwrap();
                }
                let mut dc = mk_device_class("gpu", &[]);
                dc.metadata.uid.clear();
                dc.metadata.resource_version.clear();
                client
                    .create_typed(&ctx, &DeviceClassObject(dc), &CreateOptions::default())
                    .await
                    .unwrap();
                let mut dev = mk_gpu_device("g0", "A100", "40Gi", false);
                dev.binding_conditions = vec!["Ready".to_owned()];
                dev.binding_failure_conditions = vec!["BindingFailed".to_owned()];
                let mut sl = mk_slice("s-all", "gpu.example.com", "all", 1, None, None, vec![dev]);
                sl.spec.all_nodes = Some(true);
                sl.metadata.uid.clear();
                sl.metadata.resource_version.clear();
                client
                    .create_typed(&ctx, &ResourceSliceObject(sl), &CreateOptions::default())
                    .await
                    .unwrap();

                let c1 = create_claim(&client, &ctx, "c-race").await;
                let p1 = Box::pin(api_pod(&client, &ctx, "p-race", "c-race")).await;

                // Part (a): Direct prebind_and_bind_with_dra gated at driver-condition poll.
                let mut core = SchedulerCore::new(&opts_preempt_dra(), FakeClock::new());
                for name in ["n1", "n2"] {
                    let n = client
                        .get_typed::<NodeObject>(
                            &ctx,
                            NamespaceScope::Cluster,
                            name,
                            &GetOptions::default(),
                        )
                        .await
                        .unwrap()
                        .0;
                    core.on_node_event(&added(NodeObject(n)));
                }
                let dc_live = client
                    .get_typed::<DeviceClassObject>(
                        &ctx,
                        NamespaceScope::Cluster,
                        "gpu",
                        &GetOptions::default(),
                    )
                    .await
                    .unwrap()
                    .0;
                let sl_live = client
                    .get_typed::<ResourceSliceObject>(
                        &ctx,
                        NamespaceScope::Cluster,
                        "s-all",
                        &GetOptions::default(),
                    )
                    .await
                    .unwrap()
                    .0;
                core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(dc_live))));
                core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
                    sl_live,
                ))));
                core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
                    c1.clone(),
                ))));
                core.on_pod_event(&added(PodObject(p1.clone())));

                let Some(CycleOutcome::Bind(req)) = core.schedule_one() else {
                    panic!("p-race must schedule");
                };
                let other_node = if req.node == "n1" { "n2" } else { "n1" };

                let (gated, mut reads) = r5c::GatedApi::new(client.clone());
                let (g2, x2, r2) = (gated.clone(), ctx.clone(), req.clone());
                let attempt = tokio::spawn(async move {
                    Box::pin(prebind_and_bind_with_dra(
                        &g2,
                        &x2,
                        &r2,
                        None,
                        Some(poll_fast()),
                    ))
                    .await
                });

                // Hold PreBind inside binding-conditions readiness check (claim c-race is allocated!).
                r5c::next_read(&mut reads).await;
                let mid = get_claim(&client, &ctx, "c-race").await;
                assert_eq!(devices_of(&mid), ["g0"]);

                // Competing binder assigns p-race to `other_node` while PreBind is waiting!
                let competing = rk_scheduler::report::binding_for(&p1, other_node);
                client
                    .bind_pod(&ctx, "ns", "p-race", &competing, &CreateOptions::default())
                    .await
                    .expect("competing bind must succeed");
                let bound_p1 = client
                    .get_typed::<PodObject>(
                        &ctx,
                        NamespaceScope::namespaced("ns"),
                        "p-race",
                        &GetOptions::default(),
                    )
                    .await
                    .unwrap()
                    .0;
                // Also deliver the Pod watch update to SchedulerCore (retires the ticket!).
                core.on_pod_event(&InformerEvent::Modified {
                    old: Arc::new(PodObject(p1.clone())),
                    new: Arc::new(PodObject(bound_p1)),
                });

                gated.open();
                let res = tokio::time::timeout(Duration::from_secs(20), attempt)
                    .await
                    .expect("attempt must finish")
                    .unwrap();
                assert!(res.is_err());

                // Claim c-race MUST keep its allocation and reservedFor for the running pod!
                let after = get_claim(&client, &ctx, "c-race").await;
                assert_eq!(
                    devices_of(&after),
                    ["g0"],
                    "competing bind during PreBind must NOT deallocate running pod's claim"
                );
                assert!(
                    after
                        .status
                        .reserved_for
                        .iter()
                        .any(|r| r.uid == p1.metadata.uid),
                    "competing bind during PreBind must NOT strip running pod's reservedFor"
                );

                // Even if BindDone reports Failed after watch confirmed the competing bind,
                // SchedulerCore must adopt (NOT queue rollback recoveries)!
                core.on_bind_completion(&req.key, &req.uid, req.attempt, BindOutcome::Failed, None);
                assert!(
                    core.take_dra_recoveries().is_empty(),
                    "must NOT queue rollback recovery for a pod already bound elsewhere"
                );
            }

            /// P0-4: An accepted HTTP 200 `DELETE` on a stale implicit claim with a
            /// driver finalizer still attached leaves the claim terminating and
            /// allocated — scheduler accounting MUST keep its device charged until
            /// deletion watch event, definitive 404, or deallocation.
            #[tokio::test]
            async fn r7_p0_4_accepted_delete_with_driver_finalizer_keeps_device_charged() {
                let (client, ctx, n1, dc, sl) = setup_ext_cluster(Vec::new()).await;
                let p1 = create_ext_pod(&client, &ctx, "p1-fin").await;
                let p2 = create_ext_pod(&client, &ctx, "p2-fin").await;
                let c1 = create_allocated_ext_claim(
                    &client,
                    &ctx,
                    "p1-ext-driver-fin",
                    &p1,
                    &["gpu.example.com/driver-cleanup"],
                )
                .await;

                let clock = FakeClock::new();
                let mut core = SchedulerCore::new(&opts_preempt_dra(), clock.clone());
                core.on_node_event(&added(NodeObject(n1)));
                core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(dc))));
                core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(sl))));
                core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
                    c1.clone(),
                ))));
                core.on_pod_event(&added(PodObject(p1.clone())));

                assert!(matches!(
                    core.schedule_one(),
                    Some(CycleOutcome::Unschedulable(_))
                ));
                let jobs = core.take_dra_recoveries();
                assert_eq!(jobs.len(), 1);
                let job = jobs.into_iter().next().unwrap();
                let job_id = job.id;

                // Recovery removes DELETE_PROTECTION_FINALIZER and issues DELETE -> 200 OK,
                // but `gpu.example.com/driver-cleanup` keeps the claim terminating & allocated!
                let outcome = recover_claim(&client, &ctx, job, DraOptions::default()).await;
                assert!(
                    matches!(outcome, DraRecoveryOutcome::Settled(Some(_))),
                    "terminating claim with driver finalizer must settle with live claim state, got {outcome:?}"
                );
                core.on_dra_recovered(job_id, &outcome);

                let live_c1 = get_claim(&client, &ctx, "p1-ext-driver-fin").await;
                assert!(live_c1.metadata.deletion_timestamp.is_some());
                assert_eq!(devices_of(&live_c1), ["g0"]);

                // A second Pod MUST NOT be able to allocate g0 while the terminating claim is allocated!
                core.on_pod_event(&deleted(PodObject(p1)));
                core.on_pod_event(&added(PodObject(p2)));
                match core.schedule_one() {
                    Some(CycleOutcome::Unschedulable(_)) => {}
                    other => panic!(
                        "second pod must NOT allocate g0 while deleting claim still holds allocation under driver finalizer: {other:?}"
                    ),
                }

                // Once the driver removes its finalizer and watch delivers Deleted, g0 is freed!
                let mut cleared = live_c1;
                cleared.metadata.finalizers.clear();
                let final_c1 = client
                    .update_typed(
                        &ctx,
                        &ResourceClaimObject(cleared),
                        &UpdateOptions::default(),
                    )
                    .await
                    .unwrap()
                    .0;
                core.on_dra_event(&DraEvent::ResourceClaim(deleted(ResourceClaimObject(
                    final_c1,
                ))));
                clock.advance(Duration::from_secs(5));
                match core.schedule_one() {
                    Some(CycleOutcome::Bind(req2)) => assert_eq!(req2.node, "n1"),
                    other => panic!(
                        "p2 must schedule after driver finalizer completes deletion: {other:?}"
                    ),
                }
            }

            /// P1-5:
            /// (a) `pod_ready_for_binding` verifies `pod.status.extendedResourceClaimStatus`
            ///     (claim name AND requestMappings) before adopting a newer Pod RV;
            /// (b) rollback conditionally clears `pod.status.extendedResourceClaimStatus`
            ///     ONLY when it still points to this attempt's claim name.
            #[tokio::test]
            async fn r7_p1_5_extended_resource_claim_status_verified_and_cleared_on_rollback() {
                // (a) Clearing/replacing extendedResourceClaimStatus during driver-condition wait
                // must reject binding!
                let (client, ctx, n1, dc, sl) = setup_ext_cluster(vec!["Ready".to_owned()]).await;
                let p1 = create_ext_pod(&client, &ctx, "p1-ext-wait").await;
                let mut core = SchedulerCore::new(&opts_preempt_dra(), FakeClock::new());
                core.on_node_event(&added(NodeObject(n1.clone())));
                core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(dc.clone()))));
                core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
                    sl.clone(),
                ))));
                core.on_pod_event(&added(PodObject(p1.clone())));

                let Some(CycleOutcome::Bind(req1)) = core.schedule_one() else {
                    panic!("p1 must schedule");
                };
                let (gated, mut reads) = r5c::GatedApi::new(client.clone());
                let (g2, x2, r2) = (gated.clone(), ctx.clone(), req1.clone());
                let attempt = tokio::spawn(async move {
                    Box::pin(prebind_and_bind_with_dra(
                        &g2,
                        &x2,
                        &r2,
                        None,
                        Some(poll_fast()),
                    ))
                    .await
                });

                // Hold at first readiness read of the newly created implicit claim.
                let claim_name = r5c::next_read(&mut reads).await;

                // Another writer clears pod.status.extendedResourceClaimStatus while driver marks Ready=True!
                let p1_ref = ObjectRef::namespaced(PodObject::gvr(), "ns", "p1-ext-wait");
                let clear_body = format!(
                    r#"{{"metadata":{{"uid":"{}"}},"status":{{"extendedResourceClaimStatus":null}}}}"#,
                    p1.metadata.uid
                );
                client
                    .patch_subresource(
                        &ctx,
                        &p1_ref,
                        &Subresource::Status,
                        PatchBody::strategic_merge_patch(clear_body.into_bytes()),
                        &PatchOptions::default(),
                    )
                    .await
                    .unwrap();
                let mut ready_claim = get_claim(&client, &ctx, &claim_name).await;
                ready_claim.status.devices = vec![AllocatedDeviceStatus {
                    driver: "gpu.example.com".to_owned(),
                    pool: "n1".to_owned(),
                    device: "g0".to_owned(),
                    conditions: Some(vec![Condition {
                        type_: "Ready".to_owned(),
                        status: "True".to_owned(),
                        reason: "Ready".to_owned(),
                        last_transition_time: Time::from_system_time(SystemTime::now()),
                        ..Condition::default()
                    }]),
                    ..AllocatedDeviceStatus::default()
                }];
                put_status(&client, &ctx, ready_claim).await;
                gated.open();

                let out = tokio::time::timeout(Duration::from_secs(20), attempt)
                    .await
                    .expect("attempt must finish")
                    .unwrap();
                assert!(
                    out.is_err(),
                    "PreBind must reject binding when extendedResourceClaimStatus was cleared: {out:?}"
                );
                let p1_after = client
                    .get_typed::<PodObject>(
                        &ctx,
                        NamespaceScope::namespaced("ns"),
                        "p1-ext-wait",
                        &GetOptions::default(),
                    )
                    .await
                    .unwrap()
                    .0;
                assert!(
                    p1_after.spec.node_name.is_empty(),
                    "pod must NOT bind with missing extendedResourceClaimStatus"
                );

                // (b) Rollback clears extendedResourceClaimStatus when it points to this attempt's claim,
                // and preserves it when another writer replaced it with a different claim name!
                let (client2, ctx2, n2, dc2, sl2) = setup_ext_cluster(Vec::new()).await;
                let p2 = create_ext_pod(&client2, &ctx2, "p2-ext-rb").await;
                let mut core2 = SchedulerCore::new(&opts_preempt_dra(), FakeClock::new());
                core2.on_node_event(&added(NodeObject(n2)));
                core2.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(dc2))));
                core2.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(sl2))));
                core2.on_pod_event(&added(PodObject(p2.clone())));
                let Some(CycleOutcome::Bind(req2)) = core2.schedule_one() else {
                    panic!("p2 must schedule");
                };
                let plan2 = req2.dra.as_deref().unwrap();
                bind_pod_dra(&client2, &ctx2, plan2, DraOptions::default())
                    .await
                    .unwrap();
                let p2_mid = client2
                    .get_typed::<PodObject>(
                        &ctx2,
                        NamespaceScope::namespaced("ns"),
                        "p2-ext-rb",
                        &GetOptions::default(),
                    )
                    .await
                    .unwrap()
                    .0;
                assert!(p2_mid.status.extended_resource_claim_status.is_some());

                rollback_dra_claims(&client2, &ctx2, plan2, DraOptions::default()).await;
                let p2_after = client2
                    .get_typed::<PodObject>(
                        &ctx2,
                        NamespaceScope::namespaced("ns"),
                        "p2-ext-rb",
                        &GetOptions::default(),
                    )
                    .await
                    .unwrap()
                    .0;
                assert!(
                    p2_after.status.extended_resource_claim_status.is_none(),
                    "rollback must clear this attempt's extendedResourceClaimStatus"
                );

                // Conditional guard: do NOT clear a foreign claim name!
                let p3 = create_ext_pod(&client2, &ctx2, "p3-ext-foreign").await;
                core2.on_bind_completion(
                    &req2.key,
                    &req2.uid,
                    req2.attempt,
                    BindOutcome::Failed,
                    None,
                );
                core2.on_pod_event(&deleted(PodObject(p2)));
                core2.on_pod_event(&added(PodObject(p3.clone())));
                let Some(CycleOutcome::Bind(req3)) = core2.schedule_one() else {
                    panic!("p3 must schedule");
                };
                let plan3 = req3.dra.as_deref().unwrap();
                bind_pod_dra(&client2, &ctx2, plan3, DraOptions::default())
                    .await
                    .unwrap();
                let p3_ref = ObjectRef::namespaced(PodObject::gvr(), "ns", "p3-ext-foreign");
                let foreign_body = format!(
                    r#"{{"metadata":{{"uid":"{}"}},"status":{{"extendedResourceClaimStatus":{{"resourceClaimName":"foreign-claim","requestMappings":[]}}}}}}"#,
                    p3.metadata.uid
                );
                client2
                    .patch_subresource(
                        &ctx2,
                        &p3_ref,
                        &Subresource::Status,
                        PatchBody::strategic_merge_patch(foreign_body.into_bytes()),
                        &PatchOptions::default(),
                    )
                    .await
                    .unwrap();
                rollback_dra_claims(&client2, &ctx2, plan3, DraOptions::default()).await;
                let p3_after = client2
                    .get_typed::<PodObject>(
                        &ctx2,
                        NamespaceScope::namespaced("ns"),
                        "p3-ext-foreign",
                        &GetOptions::default(),
                    )
                    .await
                    .unwrap()
                    .0;
                assert_eq!(
                    p3_after
                        .status
                        .extended_resource_claim_status
                        .as_deref()
                        .map(|s| s.resource_claim_name.as_str()),
                    Some("foreign-claim"),
                    "rollback must NOT clear a foreign extendedResourceClaimStatus"
                );
            }

            /// P1-6: Adding an anti-affinity-triggering label during PreBind must
            /// prevent readiness from adopting the newer Pod RV AND retire the live
            /// bind ticket in SchedulerCore.
            #[tokio::test]
            async fn r7_p1_6_label_added_during_prebind_prevents_stale_rv_adoption() {
                let client = api_client();
                let ctx = admin_ctx();
                create_ns(&client, &ctx, "ns").await;
                let mut n1 = api_node("n1", "4", "8Gi");
                n1.metadata
                    .labels
                    .get_or_insert_with(BTreeMap::new)
                    .insert("kubernetes.io/hostname".to_owned(), "n1".to_owned());
                let n1 = client
                    .create_typed(&ctx, &NodeObject(n1), &CreateOptions::default())
                    .await
                    .unwrap()
                    .0;
                let mut dc = mk_device_class("gpu", &[]);
                dc.metadata.uid.clear();
                dc.metadata.resource_version.clear();
                let dc = client
                    .create_typed(&ctx, &DeviceClassObject(dc), &CreateOptions::default())
                    .await
                    .unwrap()
                    .0;
                let mut dev = mk_gpu_device("g0", "A100", "40Gi", false);
                dev.binding_conditions = vec!["Ready".to_owned()];
                dev.binding_failure_conditions = vec!["BindingFailed".to_owned()];
                let mut sl = mk_slice(
                    "s1",
                    "gpu.example.com",
                    "n1",
                    1,
                    Some("n1"),
                    None,
                    vec![dev],
                );
                sl.metadata.uid.clear();
                sl.metadata.resource_version.clear();
                let sl = client
                    .create_typed(&ctx, &ResourceSliceObject(sl), &CreateOptions::default())
                    .await
                    .unwrap()
                    .0;
                let c1 = create_claim(&client, &ctx, "c-lbl").await;

                // Running pod on n1 with anti-affinity against label `app=conflict`.
                let mut blocker = on_node(pod("ns", "blocker", "100m", "64Mi"), "n1");
                blocker.spec.affinity = Some(Box::new(Affinity {
                    pod_anti_affinity: Some(Box::new(PodAntiAffinity {
                        required_during_scheduling_ignored_during_execution: vec![
                            PodAffinityTerm {
                                label_selector: Some(Box::new(LabelSelector {
                                    match_labels: Some(BTreeMap::from([(
                                        "app".to_owned(),
                                        "conflict".to_owned(),
                                    )])),
                                    ..LabelSelector::default()
                                })),
                                topology_key: "kubernetes.io/hostname".to_owned(),
                                ..PodAffinityTerm::default()
                            },
                        ],
                        ..PodAntiAffinity::default()
                    })),
                    ..Affinity::default()
                }));

                // Pending pod initially has NO `app=conflict` label, so Filter accepts n1.
                let p1 = Box::pin(api_pod(&client, &ctx, "p-lbl", "c-lbl")).await;

                let mut core = SchedulerCore::new(&opts_preempt_dra(), FakeClock::new());
                core.on_node_event(&added(NodeObject(n1)));
                core.on_pod_event(&added(PodObject(blocker)));
                core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(dc))));
                core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(sl))));
                core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(c1))));
                core.on_pod_event(&added(PodObject(p1.clone())));

                let Some(CycleOutcome::Bind(req)) = core.schedule_one() else {
                    panic!("p-lbl without conflicting label must schedule onto n1");
                };
                let watch_rx = req
                    .retired
                    .clone()
                    .expect("DRA bind must have retire channel");

                // Gate PreBind at readiness poll, then add label `app=conflict` to p-lbl!
                let (gated, mut reads) = r5c::GatedApi::new(client.clone());
                let (g2, x2, mut r2) = (gated.clone(), ctx.clone(), req.clone());
                // Detach retire channel on r2 so we verify the live Pod check itself rejects the label change.
                r2.retired = None;
                let attempt = tokio::spawn(async move {
                    Box::pin(prebind_and_bind_with_dra(
                        &g2,
                        &x2,
                        &r2,
                        None,
                        Some(poll_fast()),
                    ))
                    .await
                });

                r5c::next_read(&mut reads).await;

                let mut labeled = client
                    .get_typed::<PodObject>(
                        &ctx,
                        NamespaceScope::namespaced("ns"),
                        "p-lbl",
                        &GetOptions::default(),
                    )
                    .await
                    .unwrap()
                    .0;
                labeled
                    .metadata
                    .labels
                    .get_or_insert_with(BTreeMap::new)
                    .insert("app".to_owned(), "conflict".to_owned());
                let labeled = client
                    .update_typed(&ctx, &PodObject(labeled), &UpdateOptions::default())
                    .await
                    .unwrap()
                    .0;
                // Mark c-lbl Ready=True so only the live Pod scheduling-input check blocks bind!
                let mut ready_c = get_claim(&client, &ctx, "c-lbl").await;
                ready_c.status.devices = vec![AllocatedDeviceStatus {
                    driver: "gpu.example.com".to_owned(),
                    pool: "n1".to_owned(),
                    device: "g0".to_owned(),
                    conditions: Some(vec![Condition {
                        type_: "Ready".to_owned(),
                        status: "True".to_owned(),
                        reason: "Ready".to_owned(),
                        last_transition_time: Time::from_system_time(SystemTime::now()),
                        ..Condition::default()
                    }]),
                    ..AllocatedDeviceStatus::default()
                }];
                put_status(&client, &ctx, ready_c).await;
                gated.open();

                let out = tokio::time::timeout(Duration::from_secs(20), attempt)
                    .await
                    .expect("attempt must finish")
                    .unwrap();
                assert!(
                    out.is_err(),
                    "PreBind must reject binding when pod label changed during driver wait: {out:?}"
                );
                let live_p1 = client
                    .get_typed::<PodObject>(
                        &ctx,
                        NamespaceScope::namespaced("ns"),
                        "p-lbl",
                        &GetOptions::default(),
                    )
                    .await
                    .unwrap()
                    .0;
                assert!(live_p1.spec.node_name.is_empty(), "pod must NOT bind to n1");

                // Also verify SchedulerCore watch handler retires the live ticket on label change!
                core.on_pod_event(&InformerEvent::Modified {
                    old: Arc::new(PodObject(p1)),
                    new: Arc::new(PodObject(labeled)),
                });
                assert!(
                    watch_rx.has_changed().is_err(),
                    "SchedulerCore must retire the bind ticket when pod labels change during PreBind"
                );
            }

            /// P1-7: Putting a direct slot BEFORE a template slot referencing the
            /// same claim must still enforce live controller-ownership verification.
            #[tokio::test]
            async fn r7_p1_7_direct_slot_before_template_slot_still_enforces_owner_check() {
                let client = api_client();
                let ctx = admin_ctx();
                create_ns(&client, &ctx, "ns").await;
                let n1 = client
                    .create_typed(
                        &ctx,
                        &NodeObject(api_node("n1", "4", "8Gi")),
                        &CreateOptions::default(),
                    )
                    .await
                    .unwrap()
                    .0;
                let mut dc = mk_device_class("gpu", &[]);
                dc.metadata.uid.clear();
                dc.metadata.resource_version.clear();
                let dc = client
                    .create_typed(&ctx, &DeviceClassObject(dc), &CreateOptions::default())
                    .await
                    .unwrap()
                    .0;
                let mut sl = mk_slice(
                    "s1",
                    "gpu.example.com",
                    "n1",
                    1,
                    Some("n1"),
                    None,
                    vec![mk_gpu_device("g0", "A100", "40Gi", false)],
                );
                sl.metadata.uid.clear();
                sl.metadata.resource_version.clear();
                let sl = client
                    .create_typed(&ctx, &ResourceSliceObject(sl), &CreateOptions::default())
                    .await
                    .unwrap()
                    .0;

                // Pod with direct slot FIRST and template slot SECOND resolving to `c-both`.
                let mut p_in = pod("ns", "p-slot-order", "500m", "512Mi");
                p_in.metadata.uid.clear();
                p_in.metadata.resource_version.clear();
                p_in.spec.resource_claims = vec![
                    PodResourceClaim {
                        name: "direct-first".to_owned(),
                        resource_claim_name: Some("c-both".to_owned()),
                        resource_claim_template_name: None,
                    },
                    PodResourceClaim {
                        name: "tpl-second".to_owned(),
                        resource_claim_name: None,
                        resource_claim_template_name: Some("tpl-gpu".to_owned()),
                    },
                ];
                let p_created = client
                    .create_typed(&ctx, &PodObject(p_in), &CreateOptions::default())
                    .await
                    .unwrap()
                    .0;
                let pod_ref = ObjectRef::namespaced(PodObject::gvr(), "ns", "p-slot-order");
                let status_body = format!(
                    r#"{{"metadata":{{"uid":"{}"}},"status":{{"resourceClaimStatuses":[{{"name":"tpl-second","resourceClaimName":"c-both"}}]}}}}"#,
                    p_created.metadata.uid
                );
                let raw_p = client
                    .patch_subresource(
                        &ctx,
                        &pod_ref,
                        &Subresource::Status,
                        PatchBody::strategic_merge_patch(status_body.into_bytes()),
                        &PatchOptions::default(),
                    )
                    .await
                    .unwrap();
                let p_ready = PodObject::decode(&raw_p.body).unwrap().0;

                let mut c_in = mk_claim("ns", "c-both", "gpu", &[], 1, "ExactCount");
                c_in.metadata.uid.clear();
                c_in.metadata.resource_version.clear();
                c_in.metadata.owner_references = vec![OwnerReference {
                    api_version: "v1".to_owned(),
                    kind: "Pod".to_owned(),
                    name: p_ready.metadata.name.clone(),
                    uid: p_ready.metadata.uid.clone(),
                    controller: Some(true),
                    block_owner_deletion: Some(true),
                }];
                let c_live = client
                    .create_typed(&ctx, &ResourceClaimObject(c_in), &CreateOptions::default())
                    .await
                    .unwrap()
                    .0;

                let mut core = SchedulerCore::new(&opts_preempt_dra(), FakeClock::new());
                core.on_node_event(&added(NodeObject(n1)));
                core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(dc))));
                core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(sl))));
                core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
                    c_live.clone(),
                ))));
                core.on_pod_event(&added(PodObject(p_ready.clone())));

                let Some(CycleOutcome::Bind(req)) = core.schedule_one() else {
                    panic!("pod must schedule");
                };
                let plan = req.dra.as_deref().unwrap();
                assert!(
                    plan.updates[0].from_template,
                    "from_template must be true whenever ANY slot for the claim is template-backed"
                );

                // Strip controller ownership on the live claim before PreBind runs -> PreBind MUST fail!
                let mut stripped = c_live;
                stripped.metadata.owner_references.clear();
                client
                    .update_typed(
                        &ctx,
                        &ResourceClaimObject(stripped),
                        &UpdateOptions::default(),
                    )
                    .await
                    .unwrap();

                let res = prebind_and_bind_with_dra(
                    &client,
                    &ctx,
                    &req,
                    None,
                    Some(DraOptions::default()),
                )
                .await;
                assert!(
                    res.is_err(),
                    "PreBind must reject claim that lost controller ownership even when direct slot came first: {res:?}"
                );
            }

            /// P1-8: Delivering a claim `Deleted` watch event BEFORE delayed `BindDone`
            /// must NOT resurrect the deleted implicit claim's allocation in memory.
            #[tokio::test]
            async fn r7_p1_8_deleted_watch_before_bind_done_does_not_resurrect_claim() {
                let (client, ctx, n1, dc, sl) = setup_ext_cluster(Vec::new()).await;
                let p1 = create_ext_pod(&client, &ctx, "p1-resurrect").await;
                let p2 = create_ext_pod(&client, &ctx, "p2-resurrect").await;

                let mut core = SchedulerCore::new(&opts_preempt_dra(), FakeClock::new());
                core.on_node_event(&added(NodeObject(n1)));
                core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(dc))));
                core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(sl))));
                core.on_pod_event(&added(PodObject(p1.clone())));

                let Some(CycleOutcome::Bind(req1)) = core.schedule_one() else {
                    panic!("p1 must schedule");
                };
                prebind_and_bind_with_dra(&client, &ctx, &req1, None, Some(DraOptions::default()))
                    .await
                    .unwrap()
                    .unwrap();

                let bound_p1 = client
                    .get_typed::<PodObject>(
                        &ctx,
                        NamespaceScope::namespaced("ns"),
                        "p1-resurrect",
                        &GetOptions::default(),
                    )
                    .await
                    .unwrap()
                    .0;
                let ext_claim_name = bound_p1
                    .status
                    .extended_resource_claim_status
                    .as_deref()
                    .expect("extendedResourceClaimStatus must be set")
                    .resource_claim_name
                    .clone();
                let claim_obj = get_claim(&client, &ctx, &ext_claim_name).await;
                let claim_key = format!("ns/{ext_claim_name}");

                // Claim watch delivers Deleted BEFORE delayed BindDone arrives!
                let mut del_claim = claim_obj.clone();
                del_claim.metadata.resource_version = (del_claim
                    .metadata
                    .resource_version
                    .parse::<u64>()
                    .unwrap_or(1)
                    + 1)
                .to_string();
                core.on_dra_event(&DraEvent::ResourceClaim(deleted(ResourceClaimObject(
                    del_claim,
                ))));

                // Now delayed BindDone arrives -> MUST NOT resurrect the deleted allocation!
                core.on_bind_completion(
                    &req1.key,
                    &req1.uid,
                    req1.attempt,
                    BindOutcome::Bound,
                    None,
                );
                let dra_core = core.dra_state().unwrap().core();
                assert!(
                    dra_core.effective_allocation(&claim_key).is_none(),
                    "delayed BindDone must NOT resurrect a deleted claim allocation"
                );
                assert_eq!(
                    dra_core.num_persisted_pending(),
                    0,
                    "no ghost persisted entry may remain for a deleted claim"
                );

                // Second pod must immediately be able to allocate g0!
                core.on_pod_event(&deleted(PodObject(bound_p1)));
                core.on_pod_event(&added(PodObject(p2)));
                match core.schedule_one() {
                    Some(CycleOutcome::Bind(req2)) => assert_eq!(req2.node, "n1"),
                    other => panic!("p2 must schedule on freed g0: {other:?}"),
                }
            }

            /// P1-9 (Scheduler side): Stale-claim `DELETE` must carry exact UID +
            /// `resourceVersion` preconditions so a recreated replacement claim with
            /// the same name is never deleted.
            #[tokio::test]
            async fn r7_p1_9_stale_claim_delete_uses_uid_rv_preconditions_sparing_recreated_claim()
            {
                type RecordedPreconditions = Option<(Option<String>, Option<String>)>;

                #[derive(Clone)]
                struct RecreateBeforeDeleteApi {
                    inner: Api,
                    ctx: RequestContext,
                    target_name: String,
                    old_uid: String,
                    swapped: Arc<AtomicBool>,
                    saw_preconditions: Arc<Mutex<RecordedPreconditions>>,
                    new_uid: Arc<Mutex<Option<String>>>,
                }
                impl RkClient for RecreateBeforeDeleteApi {
                    type Watch = <Api as RkClient>::Watch;
                    type TypedWatch<T: ResourceObject> = <Api as RkClient>::TypedWatch<T>;
                    fn get(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        opts: &GetOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        self.inner.get(ctx, target, opts)
                    }
                    fn list(
                        &self,
                        ctx: &RequestContext,
                        target: &CollectionRef,
                        opts: &ListOptions,
                    ) -> impl Future<Output = Result<ListResult<RawObject>, ClientError>> + Send
                    {
                        self.inner.list(ctx, target, opts)
                    }
                    fn create(
                        &self,
                        ctx: &RequestContext,
                        target: &CollectionRef,
                        body: EncodedBody,
                        opts: &CreateOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        self.inner.create(ctx, target, body, opts)
                    }
                    fn update(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        body: EncodedBody,
                        opts: &UpdateOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        self.inner.update(ctx, target, body, opts)
                    }
                    fn patch(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        body: PatchBody,
                        opts: &PatchOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        self.inner.patch(ctx, target, body, opts)
                    }
                    fn delete(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        opts: &DeleteOptions,
                    ) -> impl Future<Output = Result<DeleteResult<RawObject>, ClientError>> + Send
                    {
                        let inner = self.inner.clone();
                        let admin = self.ctx.clone();
                        let ctx = ctx.clone();
                        let target = target.clone();
                        let opts = opts.clone();
                        let target_name = self.target_name.clone();
                        let old_uid = self.old_uid.clone();
                        let swapped = Arc::clone(&self.swapped);
                        let saw_preconditions = Arc::clone(&self.saw_preconditions);
                        let new_uid = Arc::clone(&self.new_uid);
                        async move {
                            if target.gvr.resource == "resourceclaims"
                                && target.name == target_name
                                && !swapped.swap(true, Ordering::SeqCst)
                            {
                                *saw_preconditions.lock().unwrap() = opts
                                    .preconditions
                                    .as_deref()
                                    .map(|p| (p.uid.clone(), p.resource_version.clone()));
                                // Race: delete old claim (clearing its delete-protection
                                // finalizer so the object is removed) and recreate a
                                // brand-new replacement claim with the EXACT same name
                                // and a new UID right before the scheduler's DELETE!
                                let del_old = DeleteOptions {
                                    preconditions: Some(Box::new(Preconditions {
                                        uid: Some(old_uid),
                                        resource_version: None,
                                    })),
                                    ..DeleteOptions::default()
                                };
                                if let DeleteResult::Object(mut terminating) = inner
                                    .delete_typed::<ResourceClaimObject>(
                                        &admin,
                                        NamespaceScope::namespaced("ns"),
                                        &target_name,
                                        &del_old,
                                    )
                                    .await
                                    .unwrap()
                                {
                                    terminating.0.metadata.finalizers.clear();
                                    inner
                                        .update_typed(
                                            &admin,
                                            &terminating,
                                            &UpdateOptions::default(),
                                        )
                                        .await
                                        .unwrap();
                                }
                                let mut replacement =
                                    mk_claim("ns", &target_name, "gpu-ext", &[], 1, "ExactCount");
                                replacement.metadata.uid.clear();
                                replacement.metadata.resource_version.clear();
                                let created = inner
                                    .create_typed(
                                        &admin,
                                        &ResourceClaimObject(replacement),
                                        &CreateOptions::default(),
                                    )
                                    .await
                                    .unwrap()
                                    .0;
                                *new_uid.lock().unwrap() = Some(created.metadata.uid);
                            }
                            inner.delete(&ctx, &target, &opts).await
                        }
                    }
                    fn delete_collection(
                        &self,
                        ctx: &RequestContext,
                        target: &CollectionRef,
                        opts: &DeleteCollectionOptions,
                    ) -> impl Future<Output = Result<DeleteCollectionResult, ClientError>> + Send
                    {
                        self.inner.delete_collection(ctx, target, opts)
                    }
                    fn watch(
                        &self,
                        ctx: &RequestContext,
                        target: &CollectionRef,
                        opts: &WatchOptions,
                    ) -> impl Future<Output = Result<Self::Watch, ClientError>> + Send
                    {
                        self.inner.watch(ctx, target, opts)
                    }
                    fn watch_typed<T: ResourceObject>(
                        &self,
                        ctx: &RequestContext,
                        scope: NamespaceScope,
                        opts: &WatchOptions,
                    ) -> impl Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send
                    {
                        self.inner.watch_typed(ctx, scope, opts)
                    }
                    fn get_subresource(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        sub: &Subresource,
                        opts: &GetOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        self.inner.get_subresource(ctx, target, sub, opts)
                    }
                    fn update_subresource(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        sub: &Subresource,
                        body: EncodedBody,
                        opts: &UpdateOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        self.inner.update_subresource(ctx, target, sub, body, opts)
                    }
                    fn patch_subresource(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        sub: &Subresource,
                        body: PatchBody,
                        opts: &PatchOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        self.inner.patch_subresource(ctx, target, sub, body, opts)
                    }
                    fn create_subresource(
                        &self,
                        ctx: &RequestContext,
                        target: &ObjectRef,
                        sub: &Subresource,
                        body: EncodedBody,
                        opts: &CreateOptions,
                    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send
                    {
                        self.inner.create_subresource(ctx, target, sub, body, opts)
                    }
                }

                let (client, ctx, n1, dc, sl) = setup_ext_cluster(Vec::new()).await;
                let p1 = create_ext_pod(&client, &ctx, "p1-recreate").await;
                let c1 = create_allocated_ext_claim(&client, &ctx, "p1-ext-same", &p1, &[]).await;
                let old_uid = c1.metadata.uid.clone();

                let mut core = SchedulerCore::new(&opts_preempt_dra(), FakeClock::new());
                core.on_node_event(&added(NodeObject(n1)));
                core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(dc))));
                core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(sl))));
                core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(c1))));
                core.on_pod_event(&added(PodObject(p1)));

                assert!(matches!(
                    core.schedule_one(),
                    Some(CycleOutcome::Unschedulable(_))
                ));
                let job = core.take_dra_recoveries().into_iter().next().unwrap();

                let saw_preconditions = Arc::new(Mutex::new(None));
                let new_uid = Arc::new(Mutex::new(None));
                let racer = RecreateBeforeDeleteApi {
                    inner: client.clone(),
                    ctx: ctx.clone(),
                    target_name: "p1-ext-same".to_owned(),
                    old_uid: old_uid.clone(),
                    swapped: Arc::new(AtomicBool::new(false)),
                    saw_preconditions: Arc::clone(&saw_preconditions),
                    new_uid: Arc::clone(&new_uid),
                };

                let out = recover_claim(&racer, &ctx, job, DraOptions::default()).await;
                assert!(matches!(out, DraRecoveryOutcome::Settled(None)));

                let preconds = saw_preconditions
                    .lock()
                    .unwrap()
                    .clone()
                    .expect("DELETE must supply DeleteOptions::preconditions");
                assert_eq!(preconds.0.as_deref(), Some(old_uid.as_str()));
                assert!(
                    preconds.1.as_deref().is_some_and(|rv| !rv.is_empty()),
                    "DELETE precondition must include resourceVersion"
                );

                // The recreated replacement claim MUST STILL EXIST with its new UID!
                let survivor = get_claim(&client, &ctx, "p1-ext-same").await;
                let expected_new_uid = new_uid.lock().unwrap().clone().unwrap();
                assert_eq!(
                    survivor.metadata.uid, expected_new_uid,
                    "recreated replacement claim with same name must NOT be deleted"
                );
            }

            /// One-shot async hook run against the real API client.
            type R8Hook = Arc<
                Mutex<
                    Option<
                        Box<
                            dyn FnOnce(
                                    Api,
                                    RequestContext,
                                )
                                    -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>>
                                + Send,
                        >,
                    >,
                >,
            >;

            /// Held forward `extendedResourceClaimStatus` patch: `(release,
            /// outcome once sent, body bytes)`.
            type R8HeldPatch = Arc<Mutex<Option<Result<(), bool>>>>;

            /// Real in-process API client with one-shot R8 race hooks.
            #[derive(Clone)]
            struct R8HookApi {
                inner: Api,
                admin: RequestContext,
                /// Fired once right after a Pod `GET` answers (the caller still
                /// receives that, now stale, answer), once `pod_get_skip` earlier
                /// Pod `GET`s went through untouched.
                pod_get_after: R8Hook,
                pod_get_skip: Arc<std::sync::atomic::AtomicUsize>,
                /// Fired once before the first `ResourceClaim` `DELETE` is
                /// forwarded.
                claim_delete_before: R8Hook,
                /// While `true`, every `ResourceClaim` `/status` write times out
                /// client-side (never sent).
                fail_claim_status: Arc<AtomicBool>,
                /// While armed, the first forward `extendedResourceClaimStatus`
                /// patch is answered with a client timeout and only sent once
                /// `hold_release` is notified; its outcome (`Err(true)`: `409`)
                /// is stored in `held_outcome`.
                hold_ext_patch: Arc<AtomicBool>,
                hold_release: Arc<tokio::sync::Notify>,
                held_done: Arc<tokio::sync::Notify>,
                held_outcome: R8HeldPatch,
                held_body: Arc<Mutex<Option<Vec<u8>>>>,
                /// [R9] While armed, the next `pods/binding` is rejected
                /// definitively (`InvalidArgument`, never sent); `bind_rejected`
                /// records that it happened.
                reject_binding: Arc<AtomicBool>,
                bind_rejected: Arc<AtomicBool>,
                /// [R9] When `true`, `pod_get_after` only fires (and
                /// `pod_get_skip` only counts) once `bind_rejected` is set.
                gate_pod_get_on_reject: Arc<AtomicBool>,
                /// [R9] While `true`, every `ResourceClaim` `/status` write is
                /// sent and commits, but its response is lost (client timeout).
                lose_claim_status_response: Arc<AtomicBool>,
                /// [R9] Fired once before the first forward
                /// `extendedResourceClaimStatus` patch is forwarded.
                ext_patch_before: R8Hook,
                /// [R9] Fired once before the first `ResourceClaim` metadata
                /// `update` is forwarded.
                claim_update_before: R8Hook,
                /// [R10] Fired once before the first `ResourceClaim` `/status`
                /// update is forwarded (with `gate_pod_get_on_reject`: only once
                /// `bind_rejected` is set).
                claim_status_before: R8Hook,
                /// [R10] While armed, the next `pods/binding` is answered with a
                /// client timeout and never sent (an ambiguous outcome);
                /// `dropped_binding_rv` records the `resourceVersion` it carried.
                drop_binding: Arc<AtomicBool>,
                dropped_binding_rv: Arc<Mutex<Option<String>>>,
                /// [R11] Name of the first `ResourceClaim` whose `/status` was
                /// written once `bind_rejected` is set (the rollback's first
                /// claim).
                first_rollback_claim: Arc<Mutex<Option<String>>>,
                /// [R11] Fired once before the first `ResourceClaim` `GET` of a
                /// claim other than `first_rollback_claim`: the rollback's
                /// handoff from its first claim to the next one.
                claim_handoff_before: R8Hook,
                /// [R12] While armed, the first `ResourceClaim` `GET` once
                /// `bind_rejected` is set (the rollback's first claim read)
                /// times out client-side (never sent); `failed_rollback_claim`
                /// records that claim's name.
                fail_rollback_claim_get: Arc<AtomicBool>,
                failed_rollback_claim: Arc<Mutex<Option<String>>>,
            }

            impl R8HookApi {
                fn new(inner: Api, admin: RequestContext) -> Self {
                    Self {
                        inner,
                        admin,
                        pod_get_after: Arc::default(),
                        pod_get_skip: Arc::default(),
                        claim_delete_before: Arc::default(),
                        fail_claim_status: Arc::new(AtomicBool::new(false)),
                        hold_ext_patch: Arc::new(AtomicBool::new(false)),
                        hold_release: Arc::new(tokio::sync::Notify::new()),
                        held_done: Arc::new(tokio::sync::Notify::new()),
                        held_outcome: Arc::default(),
                        held_body: Arc::default(),
                        reject_binding: Arc::new(AtomicBool::new(false)),
                        bind_rejected: Arc::new(AtomicBool::new(false)),
                        gate_pod_get_on_reject: Arc::new(AtomicBool::new(false)),
                        lose_claim_status_response: Arc::new(AtomicBool::new(false)),
                        ext_patch_before: Arc::default(),
                        claim_update_before: Arc::default(),
                        claim_status_before: Arc::default(),
                        drop_binding: Arc::new(AtomicBool::new(false)),
                        dropped_binding_rv: Arc::default(),
                        first_rollback_claim: Arc::default(),
                        claim_handoff_before: Arc::default(),
                        fail_rollback_claim_get: Arc::new(AtomicBool::new(false)),
                        failed_rollback_claim: Arc::default(),
                    }
                }

                fn set_hook<F, Fut>(slot: &R8Hook, f: F)
                where
                    F: FnOnce(Api, RequestContext) -> Fut + Send + 'static,
                    Fut: Future<Output = ()> + Send + 'static,
                {
                    *slot.lock().unwrap() =
                        Some(Box::new(move |api, admin| Box::pin(f(api, admin))));
                }

                async fn fire(slot: &R8Hook, api: &Api, admin: &RequestContext) {
                    let hook = slot.lock().unwrap().take();
                    if let Some(h) = hook {
                        h(api.clone(), admin.clone()).await;
                    }
                }
            }

            impl RkClient for R8HookApi {
                type Watch = <Api as RkClient>::Watch;
                type TypedWatch<T: ResourceObject> = <Api as RkClient>::TypedWatch<T>;
                fn get(
                    &self,
                    ctx: &RequestContext,
                    target: &ObjectRef,
                    opts: &GetOptions,
                ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                    let (inner, admin, hook, skip) = (
                        self.inner.clone(),
                        self.admin.clone(),
                        Arc::clone(&self.pod_get_after),
                        Arc::clone(&self.pod_get_skip),
                    );
                    let gated = self.gate_pod_get_on_reject.load(Ordering::SeqCst)
                        && !self.bind_rejected.load(Ordering::SeqCst);
                    let handoff = (target.gvr.resource == "resourceclaims"
                        && self
                            .first_rollback_claim
                            .lock()
                            .unwrap()
                            .as_deref()
                            .is_some_and(|first| first != target.name))
                    .then(|| Arc::clone(&self.claim_handoff_before));
                    let fail_read = target.gvr.resource == "resourceclaims"
                        && self.bind_rejected.load(Ordering::SeqCst)
                        && self.fail_rollback_claim_get.swap(false, Ordering::SeqCst);
                    if fail_read {
                        *self.failed_rollback_claim.lock().unwrap() = Some(target.name.clone());
                    }
                    let (ctx, target, opts) = (ctx.clone(), target.clone(), opts.clone());
                    async move {
                        if fail_read {
                            return Err(ClientError::timeout("r12: rollback claim read timed out"));
                        }
                        if let Some(hook) = handoff {
                            Self::fire(&hook, &inner, &admin).await;
                        }
                        let res = inner.get(&ctx, &target, &opts).await;
                        if target.gvr.resource == "pods" && res.is_ok() && !gated {
                            let mut cur = skip.load(Ordering::SeqCst);
                            let skipped = loop {
                                let Some(next) = cur.checked_sub(1) else {
                                    break false;
                                };
                                match skip.compare_exchange_weak(
                                    cur,
                                    next,
                                    Ordering::SeqCst,
                                    Ordering::SeqCst,
                                ) {
                                    Ok(_) => break true,
                                    Err(actual) => cur = actual,
                                }
                            };
                            if !skipped {
                                Self::fire(&hook, &inner, &admin).await;
                            }
                        }
                        res
                    }
                }
                fn list(
                    &self,
                    ctx: &RequestContext,
                    target: &CollectionRef,
                    opts: &ListOptions,
                ) -> impl Future<Output = Result<ListResult<RawObject>, ClientError>> + Send
                {
                    self.inner.list(ctx, target, opts)
                }
                fn create(
                    &self,
                    ctx: &RequestContext,
                    target: &CollectionRef,
                    body: EncodedBody,
                    opts: &CreateOptions,
                ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                    self.inner.create(ctx, target, body, opts)
                }
                fn update(
                    &self,
                    ctx: &RequestContext,
                    target: &ObjectRef,
                    body: EncodedBody,
                    opts: &UpdateOptions,
                ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                    let (inner, admin, hook) = (
                        self.inner.clone(),
                        self.admin.clone(),
                        Arc::clone(&self.claim_update_before),
                    );
                    let (ctx, target, opts) = (ctx.clone(), target.clone(), opts.clone());
                    async move {
                        if target.gvr.resource == "resourceclaims" {
                            Self::fire(&hook, &inner, &admin).await;
                        }
                        inner.update(&ctx, &target, body, &opts).await
                    }
                }
                fn patch(
                    &self,
                    ctx: &RequestContext,
                    target: &ObjectRef,
                    body: PatchBody,
                    opts: &PatchOptions,
                ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                    self.inner.patch(ctx, target, body, opts)
                }
                fn delete(
                    &self,
                    ctx: &RequestContext,
                    target: &ObjectRef,
                    opts: &DeleteOptions,
                ) -> impl Future<Output = Result<DeleteResult<RawObject>, ClientError>> + Send
                {
                    let (inner, admin, hook) = (
                        self.inner.clone(),
                        self.admin.clone(),
                        Arc::clone(&self.claim_delete_before),
                    );
                    let (ctx, target, opts) = (ctx.clone(), target.clone(), opts.clone());
                    async move {
                        if target.gvr.resource == "resourceclaims" {
                            Self::fire(&hook, &inner, &admin).await;
                        }
                        inner.delete(&ctx, &target, &opts).await
                    }
                }
                fn delete_collection(
                    &self,
                    ctx: &RequestContext,
                    target: &CollectionRef,
                    opts: &DeleteCollectionOptions,
                ) -> impl Future<Output = Result<DeleteCollectionResult, ClientError>> + Send
                {
                    self.inner.delete_collection(ctx, target, opts)
                }
                fn watch(
                    &self,
                    ctx: &RequestContext,
                    target: &CollectionRef,
                    opts: &WatchOptions,
                ) -> impl Future<Output = Result<Self::Watch, ClientError>> + Send {
                    self.inner.watch(ctx, target, opts)
                }
                fn watch_typed<T: ResourceObject>(
                    &self,
                    ctx: &RequestContext,
                    scope: NamespaceScope,
                    opts: &WatchOptions,
                ) -> impl Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send
                {
                    self.inner.watch_typed(ctx, scope, opts)
                }
                fn get_subresource(
                    &self,
                    ctx: &RequestContext,
                    target: &ObjectRef,
                    sub: &Subresource,
                    opts: &GetOptions,
                ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                    self.inner.get_subresource(ctx, target, sub, opts)
                }
                fn update_subresource(
                    &self,
                    ctx: &RequestContext,
                    target: &ObjectRef,
                    sub: &Subresource,
                    body: EncodedBody,
                    opts: &UpdateOptions,
                ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                    let fail = self.fail_claim_status.load(Ordering::SeqCst)
                        && target.gvr.resource == "resourceclaims"
                        && matches!(sub, Subresource::Status);
                    let lose = self.lose_claim_status_response.load(Ordering::SeqCst)
                        && target.gvr.resource == "resourceclaims"
                        && matches!(sub, Subresource::Status);
                    let before = (target.gvr.resource == "resourceclaims"
                        && matches!(sub, Subresource::Status)
                        && (!self.gate_pod_get_on_reject.load(Ordering::SeqCst)
                            || self.bind_rejected.load(Ordering::SeqCst)))
                    .then(|| Arc::clone(&self.claim_status_before));
                    if target.gvr.resource == "resourceclaims"
                        && matches!(sub, Subresource::Status)
                        && self.bind_rejected.load(Ordering::SeqCst)
                    {
                        let mut first = self.first_rollback_claim.lock().unwrap();
                        if first.is_none() {
                            *first = Some(target.name.clone());
                        }
                    }
                    let (inner, admin) = (self.inner.clone(), self.admin.clone());
                    let (ctx, target, sub, opts) =
                        (ctx.clone(), target.clone(), sub.clone(), opts.clone());
                    async move {
                        if fail {
                            return Err(ClientError::timeout("r8: claim status write timed out"));
                        }
                        if let Some(hook) = before {
                            Self::fire(&hook, &inner, &admin).await;
                        }
                        let res = inner
                            .update_subresource(&ctx, &target, &sub, body, &opts)
                            .await;
                        if lose && res.is_ok() {
                            return Err(ClientError::timeout(
                                "r9: claim status response lost after commit",
                            ));
                        }
                        res
                    }
                }
                fn patch_subresource(
                    &self,
                    ctx: &RequestContext,
                    target: &ObjectRef,
                    sub: &Subresource,
                    body: PatchBody,
                    opts: &PatchOptions,
                ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                    let is_forward_ext = target.gvr.resource == "pods"
                        && matches!(sub, Subresource::Status)
                        && body
                            .bytes
                            .windows(br#""extendedResourceClaimStatus":{"resourceClaimName""#.len())
                            .any(|w| w == br#""extendedResourceClaimStatus":{"resourceClaimName""#);
                    let hold = is_forward_ext && self.hold_ext_patch.swap(false, Ordering::SeqCst);
                    let (admin, before) = (
                        self.admin.clone(),
                        is_forward_ext.then(|| Arc::clone(&self.ext_patch_before)),
                    );
                    let (inner, ctx, target, sub, opts) = (
                        self.inner.clone(),
                        ctx.clone(),
                        target.clone(),
                        sub.clone(),
                        opts.clone(),
                    );
                    let (release, done, outcome, held_body) = (
                        Arc::clone(&self.hold_release),
                        Arc::clone(&self.held_done),
                        Arc::clone(&self.held_outcome),
                        Arc::clone(&self.held_body),
                    );
                    async move {
                        if let Some(hook) = before {
                            Self::fire(&hook, &inner, &admin).await;
                        }
                        if hold {
                            *held_body.lock().unwrap() = Some(body.bytes.to_vec());
                            tokio::spawn(async move {
                                release.notified().await;
                                let res = inner
                                    .patch_subresource(&ctx, &target, &sub, body, &opts)
                                    .await;
                                *outcome.lock().unwrap() =
                                    Some(res.map(|_| ()).map_err(|e| e.is_conflict()));
                                done.notify_one();
                            });
                            return Err(ClientError::timeout(
                                "r8: forward pod status patch timed out",
                            ));
                        }
                        inner
                            .patch_subresource(&ctx, &target, &sub, body, &opts)
                            .await
                    }
                }
                fn create_subresource(
                    &self,
                    ctx: &RequestContext,
                    target: &ObjectRef,
                    sub: &Subresource,
                    body: EncodedBody,
                    opts: &CreateOptions,
                ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                    let reject = matches!(sub, Subresource::Binding)
                        && self.reject_binding.swap(false, Ordering::SeqCst);
                    let dropped = matches!(sub, Subresource::Binding)
                        && self.drop_binding.swap(false, Ordering::SeqCst);
                    if dropped {
                        let rv = rk_scheduler::BindingObject::decode(&body)
                            .map(|b| b.0.metadata.resource_version)
                            .unwrap_or_default();
                        *self.dropped_binding_rv.lock().unwrap() = Some(rv);
                    }
                    let rejected = Arc::clone(&self.bind_rejected);
                    let fut = self.inner.create_subresource(ctx, target, sub, body, opts);
                    async move {
                        if reject {
                            rejected.store(true, Ordering::SeqCst);
                            return Err(ClientError::invalid_argument(
                                "r9: pods/binding rejected by admission",
                            ));
                        }
                        if dropped {
                            return Err(ClientError::timeout(
                                "r10: pods/binding timed out (never sent)",
                            ));
                        }
                        fut.await
                    }
                }
            }

            /// [Astra R7 P0-1] A Pod read **unbound** after a DRA PreBind error
            /// proves nothing about the future: a competing bind against that
            /// same Pod RV can commit before rollback strips `reservedFor` and
            /// the allocation. Rollback must first fence the observed RV; when a
            /// competing bind wins, the fence fails and the bound Pod's claims
            /// are adopted instead.
            #[tokio::test]
            async fn r8_p0_1_rollback_fences_pod_rv_and_adopts_if_competing_bind_wins() {
                let client = api_client();
                let ctx = admin_ctx();
                create_ns(&client, &ctx, "ns").await;
                for name in ["n1", "n2"] {
                    client
                        .create_typed(
                            &ctx,
                            &NodeObject(api_node(name, "4", "8Gi")),
                            &CreateOptions::default(),
                        )
                        .await
                        .unwrap();
                }
                let mut dc = mk_device_class("gpu", &[]);
                dc.metadata.uid.clear();
                dc.metadata.resource_version.clear();
                let dc = client
                    .create_typed(&ctx, &DeviceClassObject(dc), &CreateOptions::default())
                    .await
                    .unwrap()
                    .0;
                let mut dev = mk_gpu_device("g0", "A100", "40Gi", false);
                dev.binding_conditions = vec!["Ready".to_owned()];
                dev.binding_failure_conditions = vec!["BindingFailed".to_owned()];
                let mut sl = mk_slice("s-all", "gpu.example.com", "all", 1, None, None, vec![dev]);
                sl.spec.all_nodes = Some(true);
                sl.metadata.uid.clear();
                sl.metadata.resource_version.clear();
                let sl = client
                    .create_typed(&ctx, &ResourceSliceObject(sl), &CreateOptions::default())
                    .await
                    .unwrap()
                    .0;
                let c1 = create_claim(&client, &ctx, "c-r8").await;
                let p1 = Box::pin(api_pod(&client, &ctx, "p-r8", "c-r8")).await;

                let mut core = SchedulerCore::new(&opts_preempt_dra(), FakeClock::new());
                for name in ["n1", "n2"] {
                    let n = client
                        .get_typed::<NodeObject>(
                            &ctx,
                            NamespaceScope::Cluster,
                            name,
                            &GetOptions::default(),
                        )
                        .await
                        .unwrap()
                        .0;
                    core.on_node_event(&added(NodeObject(n)));
                }
                core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(dc))));
                core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(sl))));
                core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(c1))));
                core.on_pod_event(&added(PodObject(p1.clone())));
                let Some(CycleOutcome::Bind(req)) = core.schedule_one() else {
                    panic!("p-r8 must schedule");
                };
                let other = if req.node == "n1" { "n2" } else { "n1" }.to_owned();

                // PreBind writes the claim, then times out waiting for the device's
                // binding conditions. Right after the rollback reconciliation reads
                // the Pod unbound, a competing binder commits against THAT RV.
                let hook = R8HookApi::new(client.clone(), ctx.clone());
                let fired = Arc::new(AtomicBool::new(false));
                {
                    let fired = Arc::clone(&fired);
                    let other = other.clone();
                    R8HookApi::set_hook(&hook.pod_get_after, move |api, admin| async move {
                        let live = api
                            .get_typed::<PodObject>(
                                &admin,
                                NamespaceScope::namespaced("ns"),
                                "p-r8",
                                &GetOptions::default(),
                            )
                            .await
                            .unwrap()
                            .0;
                        assert!(live.spec.node_name.is_empty(), "observed unbound");
                        let mut b = rk_scheduler::report::binding_for(&live, &other);
                        b.0.metadata.resource_version = live.metadata.resource_version.clone();
                        api.bind_pod(&admin, "ns", "p-r8", &b, &CreateOptions::default())
                            .await
                            .expect("competing bind at the observed RV must commit");
                        fired.store(true, Ordering::SeqCst);
                    });
                }
                // One PreBind readiness pass (its live-Pod read is skipped by the
                // hook), then the wait times out long before the next pass.
                hook.pod_get_skip.store(1, Ordering::SeqCst);
                let opts = DraOptions {
                    binding_poll_interval: Duration::from_secs(30),
                    binding_timeout: Duration::from_millis(400),
                    ..DraOptions::default()
                };
                let res = tokio::time::timeout(
                    Duration::from_secs(20),
                    prebind_and_bind_with_dra(&hook, &ctx, &req, None, Some(opts)),
                )
                .await
                .expect("attempt must finish");
                assert!(
                    res.is_err(),
                    "PreBind must fail (binding conditions timed out)"
                );
                assert!(
                    fired.load(Ordering::SeqCst),
                    "competing bind must have raced rollback"
                );

                let plan = req.dra.as_deref().unwrap();
                assert_eq!(
                    plan.pod_bound_on().as_deref(),
                    Some(other.as_str()),
                    "a fence lost to a competing bind must adopt the bound Pod"
                );
                let after = get_claim(&client, &ctx, "c-r8").await;
                assert_eq!(
                    devices_of(&after),
                    ["g0"],
                    "rollback must NOT deallocate the claim of a Pod a competing bind just bound"
                );
                assert!(
                    after
                        .status
                        .reserved_for
                        .iter()
                        .any(|r| r.uid == p1.metadata.uid),
                    "rollback must NOT strip reservedFor of a Pod a competing bind just bound"
                );
                let bound = client
                    .get_typed::<PodObject>(
                        &ctx,
                        NamespaceScope::namespaced("ns"),
                        "p-r8",
                        &GetOptions::default(),
                    )
                    .await
                    .unwrap()
                    .0;
                assert_eq!(bound.spec.node_name, other);
            }

            /// [Astra R7 P0-2] A competing bind can retire PreBind while an
            /// allocation write is in flight. Adopting the bound Pod (`!failed`)
            /// must keep that claim's device charged (rekeyed to the real claim,
            /// unresolved) until the write settles in the informer — never free it.
            #[tokio::test]
            async fn r8_p0_2_adoption_with_inflight_allocation_retains_device_charge_until_settled()
            {
                let (client, ctx, n1, dc, sl) = setup_ext_cluster(Vec::new()).await;
                let p1 = create_ext_pod(&client, &ctx, "p1-r8a").await;
                let p2 = create_ext_pod(&client, &ctx, "p2-r8a").await;

                let clock = FakeClock::new();
                let mut core = SchedulerCore::new(&opts_preempt_dra(), clock.clone());
                core.on_node_event(&added(NodeObject(n1)));
                core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(dc))));
                core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(sl))));
                core.on_pod_event(&added(PodObject(p1.clone())));
                let Some(CycleOutcome::Bind(req1)) = core.schedule_one() else {
                    panic!("p1 must schedule onto n1");
                };
                let plan1 = req1.dra.as_deref().expect("extended DRA plan");

                let hook = R8HookApi::new(client.clone(), ctx.clone());
                hook.fail_claim_status.store(true, Ordering::SeqCst);
                let fast = DraOptions {
                    prebind_timeout: Duration::from_millis(200),
                    claim_request_timeout: Duration::from_millis(100),
                    ..DraOptions::default()
                };
                // Claim created; its allocation write is left in flight.
                assert!(bind_pod_dra(&hook, &ctx, plan1, fast).await.is_err());
                let in_flight = plan1
                    .log_snapshot()
                    .in_flight
                    .expect("allocation write must be in flight");

                // A competing bind won: the attempt is adopted (NOT failed).
                core.on_bind_completion(
                    &req1.key,
                    &req1.uid,
                    req1.attempt,
                    BindOutcome::Bound,
                    None,
                );
                // Adoption never rolls back: the only job queued is the
                // settle-only probe of the in-flight write.
                let mut jobs = core.take_dra_recoveries();
                assert_eq!(jobs.len(), 1, "adoption queues a settle-only probe");
                assert!(
                    jobs[0].recovery.in_flight.as_ref().is_some_and(|f| {
                        f.api_allocation.is_none() && !f.updates_status && !f.adds_finalizer
                    }) && !jobs[0].recovery.entry.owns_anything(),
                    "the adoption probe owns none of the write's effects"
                );
                assert_eq!(
                    core.dra_state().unwrap().core().num_unresolved_claims(),
                    1,
                    "adopted in-flight allocation must keep its device charged"
                );

                core.on_pod_event(&deleted(PodObject(p1)));
                core.on_pod_event(&added(PodObject(p2)));
                match core.schedule_one() {
                    Some(CycleOutcome::Unschedulable(_)) => {}
                    other => panic!(
                        "second pod must NOT get g0 while the adopted allocation write is unsettled: {other:?}"
                    ),
                }

                // [R9 P1-4] No external claim write: the probe itself fences the
                // idle claim past the write's base RV and settles it.
                let job = jobs.remove(0);
                let id = job.id;
                let outcome = tokio::time::timeout(
                    Duration::from_secs(20),
                    recover_claim(&client, &ctx, job, DraOptions::default()),
                )
                .await
                .expect("the settle-only probe must finish on its own");
                assert!(core.on_dra_recovered(id, &outcome));
                assert_eq!(core.dra_state().unwrap().core().num_unresolved_claims(), 0);
                let live = get_claim(&client, &ctx, &in_flight.name).await;
                assert_eq!(live.metadata.uid, in_flight.uid);
                assert!(live.metadata.labels.is_none(), "no external label write");
            }

            /// [Astra R7 P1-3] The forward `pods/status` `extendedResourceClaimStatus`
            /// patch must carry the Pod `resourceVersion`, and cleanup must advance
            /// it, so a timed-out forward patch delayed past cleanup is rejected
            /// with `409` instead of pointing the Pod at the deleted claim.
            #[tokio::test]
            async fn r8_p1_3_forward_pod_status_patch_carries_rv_and_delayed_patch_rejected_after_cleanup()
             {
                let (client, ctx, n1, dc, sl) = setup_ext_cluster(Vec::new()).await;
                let p1 = create_ext_pod(&client, &ctx, "p1-r8c").await;
                let mut core = SchedulerCore::new(&opts_preempt_dra(), FakeClock::new());
                core.on_node_event(&added(NodeObject(n1)));
                core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(dc))));
                core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(sl))));
                core.on_pod_event(&added(PodObject(p1)));
                let Some(CycleOutcome::Bind(req1)) = core.schedule_one() else {
                    panic!("p1 must schedule onto n1");
                };
                let plan1 = req1.dra.as_deref().expect("extended DRA plan");

                let hook = R8HookApi::new(client.clone(), ctx.clone());
                hook.hold_ext_patch.store(true, Ordering::SeqCst);
                let fast = DraOptions {
                    prebind_timeout: Duration::from_secs(5),
                    claim_request_timeout: Duration::from_secs(2),
                    ..DraOptions::default()
                };
                assert!(
                    bind_pod_dra(&hook, &ctx, plan1, fast).await.is_err(),
                    "forward pod status patch timed out"
                );
                let body = hook
                    .held_body
                    .lock()
                    .unwrap()
                    .clone()
                    .expect("forward patch must have been issued");
                let body = String::from_utf8(body).unwrap();
                assert!(
                    body.contains(r#""resourceVersion":""#),
                    "forward pod status patch must carry the Pod resourceVersion: {body}"
                );
                let claim_name = plan1
                    .extended_status_claim()
                    .expect("forward patch target claim recorded");

                // Cleanup deletes the claim while the forward patch is still in flight.
                rollback_dra_claims(&client, &ctx, plan1, fast).await;
                let gone = client
                    .get_typed::<ResourceClaimObject>(
                        &ctx,
                        NamespaceScope::namespaced("ns"),
                        &claim_name,
                        &GetOptions::default(),
                    )
                    .await;
                assert!(
                    gone.as_ref().is_err_and(ClientError::is_not_found),
                    "cleanup must delete the implicit claim"
                );

                // The delayed forward patch now reaches the server.
                hook.hold_release.notify_one();
                tokio::time::timeout(Duration::from_secs(10), hook.held_done.notified())
                    .await
                    .expect("held forward patch must complete");
                let outcome = *hook.held_outcome.lock().unwrap();
                assert_eq!(
                    outcome,
                    Some(Err(true)),
                    "delayed forward patch must be rejected with 409 after cleanup"
                );
                let pod_after = client
                    .get_typed::<PodObject>(
                        &ctx,
                        NamespaceScope::namespaced("ns"),
                        "p1-r8c",
                        &GetOptions::default(),
                    )
                    .await
                    .unwrap()
                    .0;
                assert!(
                    pod_after
                        .status
                        .extended_resource_claim_status
                        .as_deref()
                        .is_none_or(|st| st.resource_claim_name != claim_name),
                    "Pod must never point at the deleted implicit claim"
                );
            }

            /// [Astra R7 P1-4] On a cleanup DELETE `409 Conflict`, the reread claim
            /// must still be owned by the stale Pod and unused before the DELETE is
            /// retried at its newer RV: a claim reassigned in place to another
            /// owner must survive.
            #[tokio::test]
            async fn r8_p1_4_delete_conflict_retry_revalidates_owner_and_spares_reassigned_claim() {
                let (client, ctx, n1, dc, sl) = setup_ext_cluster(Vec::new()).await;
                let p1 = create_ext_pod(&client, &ctx, "p1-r8d").await;
                let p_new = create_ext_pod(&client, &ctx, "p-new-r8d").await;
                let c1 = create_allocated_ext_claim(&client, &ctx, "p1-ext-r8d", &p1, &[]).await;
                let claim_uid = c1.metadata.uid.clone();

                let mut core = SchedulerCore::new(&opts_preempt_dra(), FakeClock::new());
                core.on_node_event(&added(NodeObject(n1)));
                core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(dc))));
                core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(sl))));
                core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(c1))));
                core.on_pod_event(&added(PodObject(p1)));
                assert!(matches!(
                    core.schedule_one(),
                    Some(CycleOutcome::Unschedulable(_))
                ));
                let job = core
                    .take_dra_recoveries()
                    .into_iter()
                    .next()
                    .expect("stale implicit claim cleanup queued");

                // Right before the DELETE lands, the claim is reassigned in place
                // to a new owner Pod (same claim UID, newer RV): the DELETE 409s.
                let hook = R8HookApi::new(client.clone(), ctx.clone());
                let new_owner = p_new.clone();
                R8HookApi::set_hook(&hook.claim_delete_before, move |api, admin| async move {
                    let mut c = api
                        .get_typed::<ResourceClaimObject>(
                            &admin,
                            NamespaceScope::namespaced("ns"),
                            "p1-ext-r8d",
                            &GetOptions::default(),
                        )
                        .await
                        .unwrap()
                        .0;
                    for o in &mut c.metadata.owner_references {
                        if o.kind == "Pod" {
                            o.name.clone_from(&new_owner.metadata.name);
                            o.uid.clone_from(&new_owner.metadata.uid);
                        }
                    }
                    api.update_typed(&admin, &ResourceClaimObject(c), &UpdateOptions::default())
                        .await
                        .expect("in-place owner reassignment");
                });

                let out = recover_claim(&hook, &ctx, job, DraOptions::default()).await;
                assert!(
                    matches!(out, DraRecoveryOutcome::Settled(Some(_))),
                    "reassigned claim settles without deletion: {out:?}"
                );
                let survivor = get_claim(&client, &ctx, "p1-ext-r8d").await;
                assert_eq!(survivor.metadata.uid, claim_uid);
                assert!(
                    survivor
                        .metadata
                        .owner_references
                        .iter()
                        .any(|o| o.uid == p_new.metadata.uid),
                    "claim reassigned to the new owner must NOT be deleted on 409 retry"
                );
            }

            /// [R9] One node `n1` (in the API), class `gpu` and an all-nodes
            /// slice with the plain exclusive device `g0` (no binding
            /// conditions); returns a core that knows all of them.
            async fn r9_explicit_cluster(nodes: &[&str]) -> (Api, RequestContext, Core) {
                let client = api_client();
                let ctx = admin_ctx();
                create_ns(&client, &ctx, "ns").await;
                let mut core = SchedulerCore::new(&opts_preempt_dra(), FakeClock::new());
                for name in nodes {
                    let n = client
                        .create_typed(
                            &ctx,
                            &NodeObject(api_node(name, "4", "8Gi")),
                            &CreateOptions::default(),
                        )
                        .await
                        .unwrap()
                        .0;
                    core.on_node_event(&added(NodeObject(n)));
                }
                let mut dc = mk_device_class("gpu", &[]);
                dc.metadata.uid.clear();
                dc.metadata.resource_version.clear();
                let dc = client
                    .create_typed(&ctx, &DeviceClassObject(dc), &CreateOptions::default())
                    .await
                    .unwrap()
                    .0;
                let dev = mk_gpu_device("g0", "A100", "40Gi", false);
                let mut sl = mk_slice("s-all", "gpu.example.com", "all", 1, None, None, vec![dev]);
                sl.spec.all_nodes = Some(true);
                sl.metadata.uid.clear();
                sl.metadata.resource_version.clear();
                let sl = client
                    .create_typed(&ctx, &ResourceSliceObject(sl), &CreateOptions::default())
                    .await
                    .unwrap()
                    .0;
                core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(dc))));
                core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(sl))));
                (client, ctx, core)
            }

            async fn r9_get_pod(client: &Api, ctx: &RequestContext, name: &str) -> Pod {
                client
                    .get_typed::<PodObject>(
                        ctx,
                        NamespaceScope::namespaced("ns"),
                        name,
                        &GetOptions::default(),
                    )
                    .await
                    .unwrap()
                    .0
            }

            /// [Astra R8 P0-1] After a **definitive** `pods/binding` rejection
            /// the reconciliation GET reads the Pod unbound — and right then a
            /// competing binder commits at that observed Pod resourceVersion.
            /// The rejected-bind rollback must be fenced like the PreBind-error
            /// rollback: it must adopt the bound Pod and never strip the
            /// running Pod's allocation or `reservedFor`.
            #[tokio::test]
            async fn r9_p0_1_rejected_bind_rollback_is_fenced_and_adopts_competing_bind() {
                let (client, ctx, mut core) = Box::pin(r9_explicit_cluster(&["n1", "n2"])).await;
                let c1 = create_claim(&client, &ctx, "c-r9a").await;
                let p1 = Box::pin(api_pod(&client, &ctx, "p-r9a", "c-r9a")).await;
                core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(c1))));
                core.on_pod_event(&added(PodObject(p1.clone())));
                let Some(CycleOutcome::Bind(req)) = core.schedule_one() else {
                    panic!("p-r9a must schedule");
                };
                let other = if req.node == "n1" { "n2" } else { "n1" }.to_owned();

                let hook = R8HookApi::new(client.clone(), ctx.clone());
                hook.reject_binding.store(true, Ordering::SeqCst);
                hook.gate_pod_get_on_reject.store(true, Ordering::SeqCst);
                let fired = Arc::new(AtomicBool::new(false));
                {
                    let fired = Arc::clone(&fired);
                    let other = other.clone();
                    // Right after the first Pod read that follows the rejection
                    // answers "unbound", a competing binder commits at THAT RV.
                    R8HookApi::set_hook(&hook.pod_get_after, move |api, admin| async move {
                        let live = api
                            .get_typed::<PodObject>(
                                &admin,
                                NamespaceScope::namespaced("ns"),
                                "p-r9a",
                                &GetOptions::default(),
                            )
                            .await
                            .unwrap()
                            .0;
                        assert!(live.spec.node_name.is_empty(), "observed unbound");
                        let mut b = rk_scheduler::report::binding_for(&live, &other);
                        b.0.metadata.resource_version = live.metadata.resource_version.clone();
                        api.bind_pod(&admin, "ns", "p-r9a", &b, &CreateOptions::default())
                            .await
                            .expect("competing bind at the observed RV must commit");
                        fired.store(true, Ordering::SeqCst);
                    });
                }
                let (req, outcome) = tokio::time::timeout(
                    Duration::from_secs(20),
                    rk_scheduler::run_bind(
                        &hook,
                        &ctx,
                        req,
                        Duration::from_secs(5),
                        None,
                        Some(DraOptions::default()),
                    ),
                )
                .await
                .expect("attempt must finish");
                assert!(
                    hook.bind_rejected.load(Ordering::SeqCst),
                    "pods/binding must have been rejected definitively"
                );
                assert!(
                    fired.load(Ordering::SeqCst),
                    "competing bind must have raced the rejected-bind rollback"
                );
                assert_eq!(
                    outcome.outcome,
                    BindOutcome::BoundElsewhere,
                    "a fenced rollback that finds the Pod bound elsewhere adopts it"
                );
                let plan = req.dra.as_deref().unwrap();
                assert_eq!(plan.pod_bound_on().as_deref(), Some(other.as_str()));
                let after = get_claim(&client, &ctx, "c-r9a").await;
                assert_eq!(
                    devices_of(&after),
                    ["g0"],
                    "the rejected-bind rollback must NOT deallocate the running Pod's claim"
                );
                assert!(
                    after
                        .status
                        .reserved_for
                        .iter()
                        .any(|r| r.uid == p1.metadata.uid),
                    "the rejected-bind rollback must NOT strip the running Pod's reservedFor"
                );
                assert_eq!(
                    r9_get_pod(&client, &ctx, "p-r9a").await.spec.node_name,
                    other
                );
            }

            /// [Astra R8 P0-2] PostFilter queues the deallocation of an
            /// unavailable claim reserved only for the pod; before the queued
            /// write runs, a competing binder binds the pod (the claim's
            /// resourceVersion is unchanged by `pods/binding`). The worker must
            /// establish the pod's binding state first and leave the running
            /// pod's claim untouched.
            #[tokio::test]
            async fn r9_p0_2_postfilter_deallocation_spares_claim_of_pod_bound_meanwhile() {
                let client = api_client();
                let ctx = admin_ctx();
                create_ns(&client, &ctx, "ns").await;
                client
                    .create_typed(
                        &ctx,
                        &NodeObject(api_node("n1", "4", "8Gi")),
                        &CreateOptions::default(),
                    )
                    .await
                    .unwrap();
                let long_ago =
                    Time::from_system_time(SystemTime::now() - Duration::from_secs(3_600));
                let mut p_in = with_dra_claim(pod("ns", "p-r9b", "500m", "512Mi"), "gpu", "c-r9b");
                p_in.metadata.uid.clear();
                p_in.metadata.resource_version.clear();
                let p = client
                    .create_typed(&ctx, &PodObject(p_in), &CreateOptions::default())
                    .await
                    .unwrap()
                    .0;
                let mut claim = create_claim(&client, &ctx, "c-r9b").await;
                claim.status.allocation = Some(Box::new(fpga_allocation(long_ago)));
                claim.status.reserved_for = vec![consumer(&p)];
                let claim = put_status(&client, &ctx, claim).await;

                let (mut core, _clock) = fpga_core();
                core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(claim))));
                core.on_pod_event(&added(PodObject(p.clone())));
                let Some(CycleOutcome::Unschedulable(rep)) = core.schedule_one() else {
                    panic!("a claim whose binding timed out is unavailable");
                };
                assert!(
                    rep.message
                        .contains("resourceclaim not available on the node"),
                    "{}",
                    rep.message
                );
                let mut jobs = core.take_dra_recoveries();
                assert_eq!(
                    jobs.len(),
                    1,
                    "the unavailable claim's deallocation is queued"
                );
                let job = jobs.remove(0);
                let id = job.id;

                // A competing binder assigns the pod before the queued write runs.
                let live = r9_get_pod(&client, &ctx, "p-r9b").await;
                let mut b = rk_scheduler::report::binding_for(&live, "n1");
                b.0.metadata.resource_version = live.metadata.resource_version.clone();
                client
                    .bind_pod(&ctx, "ns", "p-r9b", &b, &CreateOptions::default())
                    .await
                    .expect("competing bind must commit");
                let before = get_claim(&client, &ctx, "c-r9b").await;

                let outcome = tokio::time::timeout(
                    Duration::from_secs(20),
                    recover_claim(&client, &ctx, job, DraOptions::default()),
                )
                .await
                .expect("the deallocation must settle");
                let after = get_claim(&client, &ctx, "c-r9b").await;
                assert_eq!(
                    devices_of(&after),
                    ["f0"],
                    "PostFilter must NOT deallocate the claim of a pod bound meanwhile"
                );
                assert!(
                    after
                        .status
                        .reserved_for
                        .iter()
                        .any(|r| r.uid == p.metadata.uid),
                    "PostFilter must NOT strip reservedFor of a pod bound meanwhile"
                );
                assert_eq!(
                    rv_of(&after),
                    rv_of(&before),
                    "nothing may be written to the running pod's claim"
                );
                assert!(core.on_dra_recovered(id, &outcome));
                assert_eq!(core.dra_state().unwrap().num_recoveries(), 0);
                assert_eq!(
                    r9_get_pod(&client, &ctx, "p-r9b").await.spec.node_name,
                    "n1"
                );
            }

            /// [R10] The scheduler's cleanup-lease contract is the one
            /// `pods/binding` enforces.
            #[test]
            fn r10_cleanup_lease_constants_match_apiserver() {
                assert_eq!(
                    rk_scheduler::DRA_CLAIM_CLEANUP_CONDITION,
                    rk_apiserver::subresource::DRA_CLAIM_CLEANUP_CONDITION
                );
                assert_eq!(
                    i64::try_from(rk_scheduler::DRA_CLAIM_CLEANUP_LEASE.as_secs()).unwrap(),
                    rk_apiserver::subresource::DRA_CLAIM_CLEANUP_LEASE_SECS
                );
            }

            /// The [`rk_scheduler::DRA_CLAIM_CLEANUP_CONDITION`] lease condition
            /// of `p`, if any.
            fn r10_lease_status(p: &Pod) -> Option<String> {
                p.status
                    .conditions
                    .iter()
                    .find(|c| c.type_ == rk_scheduler::DRA_CLAIM_CLEANUP_CONDITION)
                    .map(|c| c.status.clone())
            }

            /// Run right between the cleanup's successful Pod fence and its
            /// destructive claim `/status` write: a competing binder tries to
            /// bind the (still unbound) Pod `name` onto `node` — once **without**
            /// a `resourceVersion` and once at the Pod's live version. Both must
            /// be refused with `409` while the cleanup lease is held.
            async fn r10_competing_binds_refused(
                api: &Api,
                admin: &RequestContext,
                name: &str,
                node: &str,
            ) {
                let live = r9_get_pod(api, admin, name).await;
                assert!(live.spec.node_name.is_empty(), "fenced Pod is unbound");
                assert_eq!(
                    r10_lease_status(&live).as_deref(),
                    Some("True"),
                    "the destructive claim write must be issued under the cleanup lease"
                );
                let mut b = rk_scheduler::report::binding_for(&live, node);
                b.0.metadata.resource_version.clear();
                let rv_less = api
                    .bind_pod(admin, "ns", name, &b, &CreateOptions::default())
                    .await;
                assert!(
                    rv_less.as_ref().is_err_and(ClientError::is_conflict),
                    "a Binding WITHOUT resourceVersion must be refused during cleanup"
                );
                b.0.metadata
                    .resource_version
                    .clone_from(&live.metadata.resource_version);
                let at_live_rv = api
                    .bind_pod(admin, "ns", name, &b, &CreateOptions::default())
                    .await;
                assert!(
                    at_live_rv.as_ref().is_err_and(ClientError::is_conflict),
                    "a Binding at the fenced Pod's live resourceVersion must be refused \
                     during cleanup"
                );
                assert!(
                    r9_get_pod(api, admin, name).await.spec.node_name.is_empty(),
                    "no competing bind may commit while the claim write is pending"
                );
            }

            /// [Astra R9 P0, rejected-bind rollback] After a definitive
            /// `pods/binding` rejection the rollback fences the Pod and then
            /// strips the claim's `reservedFor` / allocation. Competing bindings
            /// — one without a `resourceVersion`, one at the fenced Pod's live
            /// version — race in between the successful fence and that claim
            /// write: both are refused (cleanup lease), so the Pod can never run
            /// without its devices; once the rollback settled, the lease is
            /// released and the Pod binds again.
            #[tokio::test]
            async fn r10_p0_rejected_bind_rollback_refuses_competing_bind_until_claim_written() {
                let (client, ctx, mut core) = Box::pin(r9_explicit_cluster(&["n1", "n2"])).await;
                let c1 = create_claim(&client, &ctx, "c-r10a").await;
                let p1 = Box::pin(api_pod(&client, &ctx, "p-r10a", "c-r10a")).await;
                core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(c1))));
                core.on_pod_event(&added(PodObject(p1.clone())));
                let Some(CycleOutcome::Bind(req)) = core.schedule_one() else {
                    panic!("p-r10a must schedule");
                };
                let other = if req.node == "n1" { "n2" } else { "n1" }.to_owned();

                let hook = R8HookApi::new(client.clone(), ctx.clone());
                hook.reject_binding.store(true, Ordering::SeqCst);
                // The PreBind's own claim writes go through untouched; the hook
                // fires on the first claim `/status` write after the rejection:
                // the rollback's strip.
                hook.gate_pod_get_on_reject.store(true, Ordering::SeqCst);
                let fired = Arc::new(AtomicBool::new(false));
                {
                    let fired = Arc::clone(&fired);
                    let other = other.clone();
                    R8HookApi::set_hook(&hook.claim_status_before, move |api, admin| async move {
                        r10_competing_binds_refused(&api, &admin, "p-r10a", &other).await;
                        fired.store(true, Ordering::SeqCst);
                    });
                }
                let (_req, report) = tokio::time::timeout(
                    Duration::from_secs(20),
                    rk_scheduler::run_bind(
                        &hook,
                        &ctx,
                        req,
                        Duration::from_secs(5),
                        None,
                        Some(DraOptions::default()),
                    ),
                )
                .await
                .expect("attempt must finish");
                assert!(hook.bind_rejected.load(Ordering::SeqCst));
                assert!(
                    fired.load(Ordering::SeqCst),
                    "competing binds must have raced the rollback's claim write"
                );
                assert_eq!(report.outcome, BindOutcome::Failed);
                let after = get_claim(&client, &ctx, "c-r10a").await;
                assert!(
                    devices_of(&after).is_empty(),
                    "rollback deallocated the claim"
                );
                assert!(
                    after.status.reserved_for.is_empty(),
                    "rollback stripped reservedFor"
                );
                let pod_after = r9_get_pod(&client, &ctx, "p-r10a").await;
                assert!(
                    pod_after.spec.node_name.is_empty(),
                    "no binding committed during the cleanup"
                );
                assert_eq!(
                    r10_lease_status(&pod_after).as_deref(),
                    Some("False"),
                    "the settled rollback releases its cleanup lease"
                );
                let mut b = rk_scheduler::report::binding_for(&pod_after, &other);
                b.0.metadata.resource_version.clear();
                client
                    .bind_pod(&ctx, "ns", "p-r10a", &b, &CreateOptions::default())
                    .await
                    .expect("a released lease no longer blocks pods/binding");
            }

            /// [Astra R10 P1-1] A rejected-bind rollback of a Pod with **two**
            /// claims runs under one cleanup lease for the whole batch: at the
            /// handoff — claim A already rolled back, claim B not yet read —
            /// competing bindings (without a `resourceVersion` and at the live
            /// version) are refused with `409`, so the Pod can never get bound
            /// without claim A. The rollback continues with B and releases the
            /// lease only once both claims settled.
            #[tokio::test]
            async fn r11_p1_1_multi_claim_rollback_holds_lease_across_claim_handoff() {
                let (client, ctx, mut core) = Box::pin(r9_explicit_cluster(&["n1", "n2"])).await;
                // A second exclusive device, so both claims can be allocated.
                let mut sl = mk_slice(
                    "s-all-2",
                    "gpu.example.com",
                    "all-2",
                    1,
                    None,
                    None,
                    vec![mk_gpu_device("g1", "A100", "40Gi", false)],
                );
                sl.spec.all_nodes = Some(true);
                sl.metadata.uid.clear();
                sl.metadata.resource_version.clear();
                let sl = client
                    .create_typed(&ctx, &ResourceSliceObject(sl), &CreateOptions::default())
                    .await
                    .unwrap()
                    .0;
                core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(sl))));
                let ca = create_claim(&client, &ctx, "c-r11a").await;
                let cb = create_claim(&client, &ctx, "c-r11b").await;
                let mut p_in = with_dra_claim(
                    with_dra_claim(pod("ns", "p-r11a", "500m", "512Mi"), "gpu-a", "c-r11a"),
                    "gpu-b",
                    "c-r11b",
                );
                p_in.metadata.uid.clear();
                p_in.metadata.resource_version.clear();
                let p1 = client
                    .create_typed(&ctx, &PodObject(p_in), &CreateOptions::default())
                    .await
                    .unwrap()
                    .0;
                core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(ca))));
                core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(cb))));
                core.on_pod_event(&added(PodObject(p1.clone())));
                let Some(CycleOutcome::Bind(req)) = core.schedule_one() else {
                    panic!("p-r11a must schedule");
                };
                let other = if req.node == "n1" { "n2" } else { "n1" }.to_owned();

                let hook = R8HookApi::new(client.clone(), ctx.clone());
                hook.reject_binding.store(true, Ordering::SeqCst);
                let fired = Arc::new(AtomicBool::new(false));
                {
                    let fired = Arc::clone(&fired);
                    let first = Arc::clone(&hook.first_rollback_claim);
                    let other = other.clone();
                    R8HookApi::set_hook(&hook.claim_handoff_before, move |api, admin| async move {
                        let first = first
                            .lock()
                            .unwrap()
                            .clone()
                            .expect("the rollback wrote its first claim");
                        let a = get_claim(&api, &admin, &first).await;
                        assert!(
                            devices_of(&a).is_empty() && a.status.reserved_for.is_empty(),
                            "at the handoff the first claim is already rolled back"
                        );
                        r10_competing_binds_refused(&api, &admin, "p-r11a", &other).await;
                        fired.store(true, Ordering::SeqCst);
                    });
                }
                let (_req, report) = tokio::time::timeout(
                    Duration::from_secs(20),
                    rk_scheduler::run_bind(
                        &hook,
                        &ctx,
                        req,
                        Duration::from_secs(5),
                        None,
                        Some(DraOptions::default()),
                    ),
                )
                .await
                .expect("attempt must finish");
                assert!(hook.bind_rejected.load(Ordering::SeqCst));
                assert!(
                    fired.load(Ordering::SeqCst),
                    "competing binds must have raced the handoff between the two claims"
                );
                assert_eq!(report.outcome, BindOutcome::Failed);
                for name in ["c-r11a", "c-r11b"] {
                    let after = get_claim(&client, &ctx, name).await;
                    assert!(
                        devices_of(&after).is_empty(),
                        "rollback continued and deallocated {name}"
                    );
                    assert!(
                        after.status.reserved_for.is_empty(),
                        "rollback continued and stripped reservedFor of {name}"
                    );
                }
                let pod_after = r9_get_pod(&client, &ctx, "p-r11a").await;
                assert!(
                    pod_after.spec.node_name.is_empty(),
                    "no binding committed during the multi-claim rollback"
                );
                assert_eq!(
                    r10_lease_status(&pod_after).as_deref(),
                    Some("False"),
                    "the lease is released once every claim of the rollback settled"
                );
                let mut b = rk_scheduler::report::binding_for(&pod_after, &other);
                b.0.metadata.resource_version.clear();
                client
                    .bind_pod(&ctx, "ns", "p-r11a", &b, &CreateOptions::default())
                    .await
                    .expect("a released lease no longer blocks pods/binding");
            }

            /// [R12] A scheduled Pod `pod` holding two exclusive claims
            /// `claims` (a second all-nodes device makes both allocatable):
            /// the client, its context, the bind request and a node other
            /// than the chosen one.
            async fn r12_two_claim_bind(
                pod_name: &str,
                claims: [&str; 2],
            ) -> (Api, RequestContext, Core, rk_scheduler::BindRequest, String) {
                let (client, ctx, mut core) = Box::pin(r9_explicit_cluster(&["n1", "n2"])).await;
                let mut sl = mk_slice(
                    "s-all-2",
                    "gpu.example.com",
                    "all-2",
                    1,
                    None,
                    None,
                    vec![mk_gpu_device("g1", "A100", "40Gi", false)],
                );
                sl.spec.all_nodes = Some(true);
                sl.metadata.uid.clear();
                sl.metadata.resource_version.clear();
                let sl = client
                    .create_typed(&ctx, &ResourceSliceObject(sl), &CreateOptions::default())
                    .await
                    .unwrap()
                    .0;
                core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(sl))));
                let [a, b] = claims;
                for name in claims {
                    let c = create_claim(&client, &ctx, name).await;
                    core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(c))));
                }
                let mut p_in = with_dra_claim(
                    with_dra_claim(pod("ns", pod_name, "500m", "512Mi"), "gpu-a", a),
                    "gpu-b",
                    b,
                );
                p_in.metadata.uid.clear();
                p_in.metadata.resource_version.clear();
                let p1 = client
                    .create_typed(&ctx, &PodObject(p_in), &CreateOptions::default())
                    .await
                    .unwrap()
                    .0;
                core.on_pod_event(&added(PodObject(p1)));
                let Some(CycleOutcome::Bind(req)) = core.schedule_one() else {
                    panic!("{pod_name} must schedule");
                };
                let other = if req.node == "n1" { "n2" } else { "n1" }.to_owned();
                (client, ctx, core, req, other)
            }

            /// [Astra R11 P1-1] Claim A's first read in a two-claim rollback
            /// times out, so A ends `RetryLater` **before** the batch took the
            /// cleanup lease; claim B then takes the lease and rolls back. The
            /// batch must still remember that A is unsettled: it leaves the
            /// lease active (to expire) instead of releasing it, so a competing
            /// `pods/binding` (with or without a `resourceVersion`) is refused
            /// with `409` until A's deferred recovery settled it.
            #[tokio::test]
            async fn r12_p1_1_unsettled_claim_before_lease_keeps_batch_lease() {
                let (client, ctx, _core, req, other) =
                    Box::pin(r12_two_claim_bind("p-r12a", ["c-r12a", "c-r12b"])).await;
                let hook = R8HookApi::new(client.clone(), ctx.clone());
                hook.reject_binding.store(true, Ordering::SeqCst);
                hook.fail_rollback_claim_get.store(true, Ordering::SeqCst);
                let (_req, report) = tokio::time::timeout(
                    Duration::from_secs(20),
                    rk_scheduler::run_bind(
                        &hook,
                        &ctx,
                        req,
                        Duration::from_secs(5),
                        None,
                        Some(DraOptions::default()),
                    ),
                )
                .await
                .expect("attempt must finish");
                assert!(hook.bind_rejected.load(Ordering::SeqCst));
                assert_eq!(report.outcome, BindOutcome::Failed);
                let failed = hook
                    .failed_rollback_claim
                    .lock()
                    .unwrap()
                    .clone()
                    .expect("the rollback's first claim read was failed");
                let settled = if failed == "c-r12a" {
                    "c-r12b"
                } else {
                    "c-r12a"
                };
                let a = get_claim(&client, &ctx, &failed).await;
                assert!(
                    !devices_of(&a).is_empty() && !a.status.reserved_for.is_empty(),
                    "claim {failed} is still unsettled (left for deferred recovery)"
                );
                let b = get_claim(&client, &ctx, settled).await;
                assert!(
                    devices_of(&b).is_empty() && b.status.reserved_for.is_empty(),
                    "claim {settled} was rolled back under the batch lease"
                );
                // Lease still `True` and competing binds refused with `409`.
                r10_competing_binds_refused(&client, &ctx, "p-r12a", &other).await;
            }

            /// [Astra R9 P0, PostFilter deallocation] The queued deallocation of
            /// an unavailable claim reserved only for the pending Pod fences the
            /// Pod and then writes the deallocation. Competing bindings (with and
            /// without a `resourceVersion`) between the successful fence and that
            /// write are refused, so the bound Pod can never lose its devices;
            /// the settled deallocation releases the lease.
            #[tokio::test]
            async fn r10_p0_postfilter_dealloc_refuses_competing_bind_until_claim_written() {
                let client = api_client();
                let ctx = admin_ctx();
                create_ns(&client, &ctx, "ns").await;
                client
                    .create_typed(
                        &ctx,
                        &NodeObject(api_node("n1", "4", "8Gi")),
                        &CreateOptions::default(),
                    )
                    .await
                    .unwrap();
                let long_ago =
                    Time::from_system_time(SystemTime::now() - Duration::from_secs(3_600));
                let mut p_in =
                    with_dra_claim(pod("ns", "p-r10b", "500m", "512Mi"), "gpu", "c-r10b");
                p_in.metadata.uid.clear();
                p_in.metadata.resource_version.clear();
                let p = client
                    .create_typed(&ctx, &PodObject(p_in), &CreateOptions::default())
                    .await
                    .unwrap()
                    .0;
                let mut claim = create_claim(&client, &ctx, "c-r10b").await;
                claim.status.allocation = Some(Box::new(fpga_allocation(long_ago)));
                claim.status.reserved_for = vec![consumer(&p)];
                let claim = put_status(&client, &ctx, claim).await;

                let (mut core, _clock) = fpga_core();
                core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(claim))));
                core.on_pod_event(&added(PodObject(p.clone())));
                let Some(CycleOutcome::Unschedulable(_)) = core.schedule_one() else {
                    panic!("a claim whose binding timed out is unavailable");
                };
                let mut jobs = core.take_dra_recoveries();
                assert_eq!(jobs.len(), 1, "the deallocation is queued");
                let job = jobs.remove(0);
                let id = job.id;

                let hook = R8HookApi::new(client.clone(), ctx.clone());
                let fired = Arc::new(AtomicBool::new(false));
                {
                    let fired = Arc::clone(&fired);
                    R8HookApi::set_hook(&hook.claim_status_before, move |api, admin| async move {
                        r10_competing_binds_refused(&api, &admin, "p-r10b", "n1").await;
                        fired.store(true, Ordering::SeqCst);
                    });
                }
                let outcome = tokio::time::timeout(
                    Duration::from_secs(20),
                    recover_claim(&hook, &ctx, job, DraOptions::default()),
                )
                .await
                .expect("the deallocation must settle");
                assert!(
                    fired.load(Ordering::SeqCst),
                    "competing binds must have raced the deallocation write"
                );
                let after = get_claim(&client, &ctx, "c-r10b").await;
                assert!(devices_of(&after).is_empty(), "deallocated");
                assert!(after.status.reserved_for.is_empty());
                assert!(core.on_dra_recovered(id, &outcome));
                let pod_after = r9_get_pod(&client, &ctx, "p-r10b").await;
                assert!(pod_after.spec.node_name.is_empty());
                assert_eq!(
                    r10_lease_status(&pod_after).as_deref(),
                    Some("False"),
                    "the settled deallocation releases its cleanup lease"
                );
                let mut b = rk_scheduler::report::binding_for(&pod_after, "n1");
                b.0.metadata.resource_version.clear();
                client
                    .bind_pod(&ctx, "ns", "p-r10b", &b, &CreateOptions::default())
                    .await
                    .expect("a released lease no longer blocks pods/binding");
            }

            /// Appends `p` to `claim`'s `status.reservedFor` (another consumer).
            async fn r9_reserve_for(api: &Api, admin: &RequestContext, claim: &str, p: &Pod) {
                let mut c = api
                    .get_typed::<ResourceClaimObject>(
                        admin,
                        NamespaceScope::namespaced("ns"),
                        claim,
                        &GetOptions::default(),
                    )
                    .await
                    .unwrap()
                    .0;
                c.status.reserved_for.push(consumer(p));
                api.update_status(admin, &ResourceClaimObject(c), &UpdateOptions::default())
                    .await
                    .expect("another consumer reserves the claim");
            }

            /// [Astra R8 P1-3] Stale implicit-claim cleanup: another consumer
            /// reserves the claim (a) before recovery reads it, and (b) right
            /// before the conditional DELETE (issued while the protection is
            /// still present, Astra R9 P1-2), which then `409`s and is retried.
            /// In both cases the live owner / consumers are re-checked and the
            /// surviving allocated claim keeps its protection — and is never
            /// left terminating.
            #[tokio::test]
            async fn r9_p1_3_stale_implicit_cleanup_keeps_delete_protection_of_reserved_claim() {
                for retry_409 in [false, true] {
                    let (client, ctx, n1, dc, sl) = setup_ext_cluster(Vec::new()).await;
                    let p1 = create_ext_pod(&client, &ctx, "p1-r9c").await;
                    let other = create_ext_pod(&client, &ctx, "p-other-r9c").await;
                    let c1 =
                        create_allocated_ext_claim(&client, &ctx, "p1-ext-r9c", &p1, &[]).await;
                    let claim_uid = c1.metadata.uid.clone();

                    let mut core = SchedulerCore::new(&opts_preempt_dra(), FakeClock::new());
                    core.on_node_event(&added(NodeObject(n1)));
                    core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(dc))));
                    core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(sl))));
                    core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(c1))));
                    core.on_pod_event(&added(PodObject(p1)));
                    assert!(matches!(
                        core.schedule_one(),
                        Some(CycleOutcome::Unschedulable(_))
                    ));
                    let job = core
                        .take_dra_recoveries()
                        .into_iter()
                        .next()
                        .expect("stale implicit claim cleanup queued");

                    let hook = R8HookApi::new(client.clone(), ctx.clone());
                    let fired = Arc::new(AtomicBool::new(false));
                    if retry_409 {
                        let fired = Arc::clone(&fired);
                        let other = other.clone();
                        R8HookApi::set_hook(
                            &hook.claim_delete_before,
                            move |api, admin| async move {
                                r9_reserve_for(&api, &admin, "p1-ext-r9c", &other).await;
                                fired.store(true, Ordering::SeqCst);
                            },
                        );
                    } else {
                        r9_reserve_for(&client, &ctx, "p1-ext-r9c", &other).await;
                    }

                    let out = tokio::time::timeout(
                        Duration::from_secs(20),
                        recover_claim(&hook, &ctx, job, DraOptions::default()),
                    )
                    .await
                    .expect("cleanup must settle");
                    assert!(
                        matches!(out, DraRecoveryOutcome::Settled(Some(_))),
                        "claim another consumer uses settles without deletion: {out:?}"
                    );
                    if retry_409 {
                        assert!(
                            fired.load(Ordering::SeqCst),
                            "the reservation must have raced the DELETE"
                        );
                    }
                    let survivor = get_claim(&client, &ctx, "p1-ext-r9c").await;
                    assert_eq!(survivor.metadata.uid, claim_uid);
                    assert!(
                        survivor.metadata.deletion_timestamp.is_none(),
                        "(retry_409={retry_409}) a claim another consumer reserved is not deleted"
                    );
                    assert!(
                        survivor
                            .metadata
                            .finalizers
                            .iter()
                            .any(|f| f == DELETE_PROTECTION_FINALIZER),
                        "(retry_409={retry_409}) the surviving claim must keep delete protection"
                    );
                    assert_eq!(devices_of(&survivor), ["g0"]);
                    assert!(
                        survivor
                            .status
                            .reserved_for
                            .iter()
                            .any(|r| r.uid == other.metadata.uid)
                    );
                }
            }

            /// [Astra R9 P1-2] Stale implicit-claim cleanup issues its
            /// conditional DELETE (UID + resourceVersion) **while the delete
            /// protection finalizer is still on the claim**; the finalizer is
            /// removed only once `deletionTimestamp` is set — from then on the
            /// API refuses any new `reservedFor` entry, so no consumer can start
            /// using the claim between the protection removal and its
            /// disappearance.
            #[tokio::test]
            async fn r10_p1_2_implicit_cleanup_deletes_before_removing_protection() {
                let (client, ctx, n1, dc, sl) = setup_ext_cluster(Vec::new()).await;
                let p1 = create_ext_pod(&client, &ctx, "p1-r10c").await;
                let other = create_ext_pod(&client, &ctx, "p-other-r10c").await;
                let c1 = create_allocated_ext_claim(&client, &ctx, "p1-ext-r10c", &p1, &[]).await;

                let mut core = SchedulerCore::new(&opts_preempt_dra(), FakeClock::new());
                core.on_node_event(&added(NodeObject(n1)));
                core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(dc))));
                core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(sl))));
                core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(c1))));
                core.on_pod_event(&added(PodObject(p1)));
                assert!(matches!(
                    core.schedule_one(),
                    Some(CycleOutcome::Unschedulable(_))
                ));
                let job = core
                    .take_dra_recoveries()
                    .into_iter()
                    .next()
                    .expect("stale implicit claim cleanup queued");

                let hook = R8HookApi::new(client.clone(), ctx.clone());
                let deleted_first = Arc::new(AtomicBool::new(false));
                {
                    let deleted_first = Arc::clone(&deleted_first);
                    // Before the DELETE: the protection is still in place.
                    R8HookApi::set_hook(&hook.claim_delete_before, move |api, admin| async move {
                        let c = get_claim(&api, &admin, "p1-ext-r10c").await;
                        assert!(c.metadata.deletion_timestamp.is_none());
                        assert!(
                            c.metadata
                                .finalizers
                                .iter()
                                .any(|f| f == DELETE_PROTECTION_FINALIZER),
                            "the DELETE must be issued while delete protection is present"
                        );
                        deleted_first.store(true, Ordering::SeqCst);
                    });
                }
                let refused = Arc::new(AtomicBool::new(false));
                {
                    let (refused, deleted_first) =
                        (Arc::clone(&refused), Arc::clone(&deleted_first));
                    let other = other.clone();
                    // Right before the finalizer-removal update: the claim is
                    // already terminating, and a new consumer is refused.
                    R8HookApi::set_hook(&hook.claim_update_before, move |api, admin| async move {
                        assert!(
                            deleted_first.load(Ordering::SeqCst),
                            "the protection must not be touched before the DELETE"
                        );
                        let mut c = get_claim(&api, &admin, "p1-ext-r10c").await;
                        assert!(
                            c.metadata.deletion_timestamp.is_some(),
                            "the finalizer is removed only after deletionTimestamp is set"
                        );
                        c.status.reserved_for.push(consumer(&other));
                        let res = api
                            .update_status(
                                &admin,
                                &ResourceClaimObject(c),
                                &UpdateOptions::default(),
                            )
                            .await;
                        assert!(
                            res.is_err(),
                            "a terminating claim must refuse a new reservedFor entry"
                        );
                        refused.store(true, Ordering::SeqCst);
                    });
                }
                let out = tokio::time::timeout(
                    Duration::from_secs(20),
                    recover_claim(&hook, &ctx, job, DraOptions::default()),
                )
                .await
                .expect("cleanup must settle");
                assert!(matches!(out, DraRecoveryOutcome::Settled(None)), "{out:?}");
                assert!(deleted_first.load(Ordering::SeqCst));
                assert!(refused.load(Ordering::SeqCst));
                let gone = client
                    .get_typed::<ResourceClaimObject>(
                        &ctx,
                        NamespaceScope::namespaced("ns"),
                        "p1-ext-r10c",
                        &GetOptions::default(),
                    )
                    .await;
                assert!(
                    gone.as_ref().is_err_and(ClientError::is_not_found),
                    "the stale implicit claim is deleted"
                );
            }

            /// [Astra R9 P1-3] A losing attempt created and allocated the
            /// implicit extended-resource claim A; before its forward
            /// `extendedResourceClaimStatus` patch, another writer selects claim
            /// B for the Pod and binds it. Adoption of the bound Pod keeps only
            /// what the Pod references: A (unreferenced) is released and
            /// deleted, while the Pod keeps B.
            #[tokio::test]
            async fn r10_p1_3_adoption_releases_unreferenced_implicit_claim() {
                let (client, ctx, n1, dc, sl) = setup_ext_cluster(Vec::new()).await;
                let p1 = create_ext_pod(&client, &ctx, "p1-r10d").await;
                let mut core = SchedulerCore::new(&opts_preempt_dra(), FakeClock::new());
                core.on_node_event(&added(NodeObject(n1)));
                core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(dc))));
                core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(sl))));
                core.on_pod_event(&added(PodObject(p1.clone())));
                let Some(CycleOutcome::Bind(req1)) = core.schedule_one() else {
                    panic!("p1 must schedule onto n1");
                };
                let (key, uid, attempt) =
                    (Arc::clone(&req1.key), Arc::clone(&req1.uid), req1.attempt);

                let hook = R8HookApi::new(client.clone(), ctx.clone());
                let fired = Arc::new(AtomicBool::new(false));
                {
                    let fired = Arc::clone(&fired);
                    let uid = p1.metadata.uid.clone();
                    R8HookApi::set_hook(&hook.ext_patch_before, move |api, admin| async move {
                        let body = format!(
                            r#"{{"metadata":{{"uid":"{uid}"}},"status":{{"extendedResourceClaimStatus":{{"resourceClaimName":"claim-b-r10d","requestMappings":[]}}}}}}"#
                        );
                        let target = ObjectRef::namespaced(PodObject::gvr(), "ns", "p1-r10d");
                        api.patch_subresource(
                            &admin,
                            &target,
                            &Subresource::Status,
                            PatchBody::strategic_merge_patch(body.into_bytes()),
                            &PatchOptions::default(),
                        )
                        .await
                        .expect("another writer selects claim B");
                        let live = r9_get_pod(&api, &admin, "p1-r10d").await;
                        let mut b = rk_scheduler::report::binding_for(&live, "n1");
                        b.0.metadata.resource_version.clear();
                        api.bind_pod(&admin, "ns", "p1-r10d", &b, &CreateOptions::default())
                            .await
                            .expect("the other writer binds the Pod");
                        fired.store(true, Ordering::SeqCst);
                    });
                }
                let (req1, report) = tokio::time::timeout(
                    Duration::from_secs(20),
                    rk_scheduler::run_bind(
                        &hook,
                        &ctx,
                        req1,
                        Duration::from_secs(5),
                        None,
                        Some(DraOptions::default()),
                    ),
                )
                .await
                .expect("attempt must finish");
                assert!(fired.load(Ordering::SeqCst), "B selected and bound first");
                assert_eq!(
                    report.outcome,
                    BindOutcome::Bound,
                    "the Pod is bound (adopted)"
                );
                let claim_a = req1
                    .dra
                    .as_deref()
                    .unwrap()
                    .log_snapshot()
                    .entries
                    .iter()
                    .find(|e| e.is_extended)
                    .map(|e| e.name.clone())
                    .expect("the attempt created implicit claim A");
                assert_ne!(claim_a, "claim-b-r10d");
                assert!(
                    get_claim(&client, &ctx, &claim_a)
                        .await
                        .status
                        .allocation
                        .is_some(),
                    "A was allocated by the losing attempt"
                );

                core.on_bind_completion(&key, &uid, attempt, report, None);
                let jobs: Vec<_> = core
                    .take_dra_recoveries()
                    .into_iter()
                    .filter(|j| j.recovery.entry.name == claim_a)
                    .collect();
                assert_eq!(
                    jobs.len(),
                    1,
                    "adoption must release the claim the bound Pod does not reference"
                );
                for job in jobs {
                    let id = job.id;
                    let out = tokio::time::timeout(
                        Duration::from_secs(20),
                        recover_claim(&client, &ctx, job, DraOptions::default()),
                    )
                    .await
                    .expect("release must settle");
                    core.on_dra_recovered(id, &out);
                }
                let gone = client
                    .get_typed::<ResourceClaimObject>(
                        &ctx,
                        NamespaceScope::namespaced("ns"),
                        &claim_a,
                        &GetOptions::default(),
                    )
                    .await;
                assert!(
                    gone.as_ref().is_err_and(ClientError::is_not_found),
                    "the losing attempt's unreferenced implicit claim A is deleted"
                );
                let pod_after = r9_get_pod(&client, &ctx, "p1-r10d").await;
                assert_eq!(pod_after.spec.node_name, "n1");
                assert_eq!(
                    pod_after
                        .status
                        .extended_resource_claim_status
                        .as_deref()
                        .map(|st| st.resource_claim_name.as_str()),
                    Some("claim-b-r10d"),
                    "the bound Pod keeps B"
                );
            }

            /// [Astra R10 P1-2] A losing attempt created, allocated and selected
            /// implicit claim A, but its `pods/binding` answer was lost
            /// (ambiguous). Another writer then selects claim B and binds the
            /// Pod. Whichever path first confirms the competing bind — (a) the
            /// Pod watch or (b) the bind check run once the assumption expired
            /// — must carry the bound Pod's claim references into the
            /// adoption, so A (unreferenced) is released instead of leaking
            /// its device for the Pod's lifetime.
            #[tokio::test]
            async fn r11_p1_2_ambiguous_adoption_releases_losing_claim_on_watch_and_bind_check() {
                for via_watch in [true, false] {
                    Box::pin(r11_ambiguous_adoption_releases_losing_claim(via_watch)).await;
                }
            }

            #[allow(clippy::cognitive_complexity)]
            async fn r11_ambiguous_adoption_releases_losing_claim(via_watch: bool) {
                let name = if via_watch { "p1-r11w" } else { "p1-r11c" };
                let claim_b = format!("claim-b-{name}");
                let (client, ctx, n1, dc, sl) = setup_ext_cluster(Vec::new()).await;
                let p1 = create_ext_pod(&client, &ctx, name).await;
                let mut core = SchedulerCore::new(&opts_preempt_dra(), FakeClock::new());
                core.on_node_event(&added(NodeObject(n1)));
                core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(dc))));
                core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(sl))));
                core.on_pod_event(&added(PodObject(p1.clone())));
                let Some(CycleOutcome::Bind(req1)) = core.schedule_one() else {
                    panic!("{name} must schedule onto n1");
                };
                let (key, uid, attempt) =
                    (Arc::clone(&req1.key), Arc::clone(&req1.uid), req1.attempt);
                let plan = req1.dra.as_deref().expect("extended DRA plan");

                // The losing attempt's PreBind: creates, allocates and selects A.
                bind_pod_dra(&client, &ctx, plan, DraOptions::default())
                    .await
                    .expect("the PreBind of the losing attempt succeeds");
                let claim_a = plan
                    .log_snapshot()
                    .entries
                    .iter()
                    .find(|e| e.is_extended)
                    .map(|e| e.name.clone())
                    .expect("the attempt created implicit claim A");
                assert_ne!(claim_a, claim_b);
                assert!(
                    get_claim(&client, &ctx, &claim_a)
                        .await
                        .status
                        .allocation
                        .is_some(),
                    "A was allocated by the losing attempt"
                );
                // Its `pods/binding` answer is lost: the attempt stays ambiguous.
                assert_eq!(
                    core.on_bind_completion(&key, &uid, attempt, BindOutcome::Unknown, None),
                    BindCompletion::Applied
                );
                assert_eq!(core.dra_attempts_in_flight(), 1);

                // Another writer selects claim B and binds the Pod.
                let body = format!(
                    r#"{{"metadata":{{"uid":"{}"}},"status":{{"extendedResourceClaimStatus":{{"resourceClaimName":"{claim_b}","requestMappings":[]}}}}}}"#,
                    p1.metadata.uid
                );
                let target = ObjectRef::namespaced(PodObject::gvr(), "ns", name);
                client
                    .patch_subresource(
                        &ctx,
                        &target,
                        &Subresource::Status,
                        PatchBody::strategic_merge_patch(body.into_bytes()),
                        &PatchOptions::default(),
                    )
                    .await
                    .expect("another writer selects claim B");
                let live = r9_get_pod(&client, &ctx, name).await;
                let mut b = rk_scheduler::report::binding_for(&live, "n1");
                b.0.metadata.resource_version.clear();
                client
                    .bind_pod(&ctx, "ns", name, &b, &CreateOptions::default())
                    .await
                    .expect("the competing binder binds the Pod");
                let bound = r9_get_pod(&client, &ctx, name).await;
                assert_eq!(bound.spec.node_name, "n1");

                if via_watch {
                    // (a) The Pod watch confirms the competing bind first.
                    core.on_pod_event(&InformerEvent::Modified {
                        old: Arc::new(PodObject(p1.clone())),
                        new: Arc::new(PodObject(bound.clone())),
                    });
                } else {
                    // (b) The bind check confirms it first.
                    core.queue_ambiguous_bind_checks();
                    let checks = core.take_bind_checks();
                    assert_eq!(checks.len(), 1);
                    let est = establish_bind(&client, &ctx, &checks[0], Duration::from_secs(5))
                        .await
                        .expect("establish_bind must resolve");
                    assert_eq!(
                        est,
                        BindEstablished::BoundOn("n1".to_owned(), vec![claim_b.clone()]),
                        "the bind check reports the bound Pod's claim references"
                    );
                    assert_eq!(
                        core.on_bind_established(&checks[0], &est),
                        BindCompletion::Applied
                    );
                }
                assert_eq!(
                    core.dra_attempts_in_flight(),
                    0,
                    "(via_watch={via_watch}) the ambiguous attempt is adopted"
                );
                let jobs: Vec<_> = core
                    .take_dra_recoveries()
                    .into_iter()
                    .filter(|j| j.recovery.entry.name == claim_a)
                    .collect();
                assert_eq!(
                    jobs.len(),
                    1,
                    "(via_watch={via_watch}) adoption must release the losing attempt's claim A"
                );
                for job in jobs {
                    let id = job.id;
                    let out = tokio::time::timeout(
                        Duration::from_secs(20),
                        recover_claim(&client, &ctx, job, DraOptions::default()),
                    )
                    .await
                    .expect("release must settle");
                    core.on_dra_recovered(id, &out);
                }
                let a_after = client
                    .get_typed::<ResourceClaimObject>(
                        &ctx,
                        NamespaceScope::namespaced("ns"),
                        &claim_a,
                        &GetOptions::default(),
                    )
                    .await;
                match a_after {
                    Err(e) => assert!(e.is_not_found(), "{e:?}"),
                    Ok(a) => {
                        assert!(
                            a.0.status.allocation.is_none(),
                            "(via_watch={via_watch}) A's allocation must be released"
                        );
                        assert!(
                            a.0.status
                                .reserved_for
                                .iter()
                                .all(|r| r.uid != p1.metadata.uid),
                            "(via_watch={via_watch}) A must no longer be reserved for the Pod"
                        );
                    }
                }
                let pod_after = r9_get_pod(&client, &ctx, name).await;
                assert_eq!(pod_after.spec.node_name, "n1");
                assert_eq!(
                    pod_after
                        .status
                        .extended_resource_claim_status
                        .as_deref()
                        .map(|st| st.resource_claim_name.as_str()),
                    Some(claim_b.as_str()),
                    "the bound Pod keeps B"
                );
            }

            /// [Astra R9 P1-4] The public `run_bind` → `on_bind_completion`
            /// path: the expected-node nomination advances the Pod's
            /// `resourceVersion` before `pods/binding`, whose answer is then
            /// lost (ambiguous). The [`rk_scheduler::BindReport`] carries the
            /// version the binding was actually sent with, the completion
            /// records it on the ticket, and the bind check fences exactly that
            /// version: the delayed binding can never commit afterwards.
            #[tokio::test]
            async fn r10_p1_4_run_bind_report_records_sent_rv_and_bind_check_fences_it() {
                let (client, ctx, mut core) = Box::pin(r9_explicit_cluster(&["n1"])).await;
                let c1 = create_claim(&client, &ctx, "c-r10e").await;
                let p1 = Box::pin(api_pod(&client, &ctx, "p-r10e", "c-r10e")).await;
                core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(c1))));
                core.on_pod_event(&added(PodObject(p1.clone())));
                let Some(CycleOutcome::Bind(req)) = core.schedule_one() else {
                    panic!("p-r10e must schedule");
                };
                let scheduled_rv = req.pod.0.metadata.resource_version.clone();
                let (key, uid, attempt) = (Arc::clone(&req.key), Arc::clone(&req.uid), req.attempt);

                let hook = R8HookApi::new(client.clone(), ctx.clone());
                hook.drop_binding.store(true, Ordering::SeqCst);
                let (_req, report) = tokio::time::timeout(
                    Duration::from_secs(20),
                    rk_scheduler::run_bind(
                        &hook,
                        &ctx,
                        req,
                        Duration::from_secs(5),
                        None,
                        Some(DraOptions::default()),
                    ),
                )
                .await
                .expect("attempt must finish");
                let sent = hook
                    .dropped_binding_rv
                    .lock()
                    .unwrap()
                    .clone()
                    .expect("pods/binding must have been issued");
                assert!(!sent.is_empty());
                assert_ne!(
                    sent, scheduled_rv,
                    "the nomination advanced the Pod version before pods/binding"
                );
                assert_eq!(report.outcome, BindOutcome::Unknown, "ambiguous");
                assert_eq!(
                    report.bind_rv.as_deref(),
                    Some(sent.as_str()),
                    "the report carries the version pods/binding was sent with"
                );

                core.on_bind_completion(&key, &uid, attempt, report, None);
                core.queue_ambiguous_bind_checks();
                let checks = core.take_bind_checks();
                assert_eq!(checks.len(), 1);
                assert_eq!(
                    checks[0].resource_version, sent,
                    "the bind check must fence the version the binding can commit at"
                );
                let est = establish_bind(&client, &ctx, &checks[0], Duration::from_secs(5))
                    .await
                    .expect("establish_bind must resolve");
                assert_eq!(est, BindEstablished::NotBound);

                // The lost binding arrives late, at the version it was sent with.
                let live = r9_get_pod(&client, &ctx, "p-r10e").await;
                let mut late = rk_scheduler::report::binding_for(&live, "n1");
                late.0.metadata.resource_version.clone_from(&sent);
                let res = client
                    .bind_pod(&ctx, "ns", "p-r10e", &late, &CreateOptions::default())
                    .await;
                assert!(
                    res.is_err(),
                    "a late binding at the fenced version must never commit"
                );
                assert!(
                    r9_get_pod(&client, &ctx, "p-r10e")
                        .await
                        .spec
                        .node_name
                        .is_empty()
                );
            }

            /// [Astra R8 P1-4] An adopted attempt whose explicit-claim
            /// allocation write is unsettled must settle **without any external
            /// claim write** (no label edit): adoption queues a settle-only
            /// probe that observes or fences the write's base version. (a) The
            /// write never reached the server: the idle claim is fenced and the
            /// device released. (b) The write committed but its response was
            /// lost: the committed allocation and reservation are preserved and
            /// stay charged.
            #[tokio::test]
            async fn r9_p1_4_adopted_inflight_write_settles_without_external_write() {
                for committed in [false, true] {
                    let (client, ctx, mut core) = Box::pin(r9_explicit_cluster(&["n1"])).await;
                    let c1 = create_claim(&client, &ctx, "c-r9d").await;
                    let p1 = Box::pin(api_pod(&client, &ctx, "p-r9d", "c-r9d")).await;
                    core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(c1))));
                    core.on_pod_event(&added(PodObject(p1.clone())));
                    let Some(CycleOutcome::Bind(req)) = core.schedule_one() else {
                        panic!("p-r9d must schedule");
                    };
                    let plan = req.dra.as_deref().expect("DRA plan");

                    let hook = R8HookApi::new(client.clone(), ctx.clone());
                    if committed {
                        hook.lose_claim_status_response
                            .store(true, Ordering::SeqCst);
                    } else {
                        hook.fail_claim_status.store(true, Ordering::SeqCst);
                    }
                    let fast = DraOptions {
                        prebind_timeout: Duration::from_millis(500),
                        claim_request_timeout: Duration::from_millis(250),
                        ..DraOptions::default()
                    };
                    assert!(bind_pod_dra(&hook, &ctx, plan, fast).await.is_err());
                    let in_flight = plan
                        .log_snapshot()
                        .in_flight
                        .expect("allocation write must be in flight");
                    assert_eq!(in_flight.name, "c-r9d");

                    // A competing bind won: the attempt is adopted, never rolled back.
                    core.on_bind_completion(
                        &req.key,
                        &req.uid,
                        req.attempt,
                        BindOutcome::Bound,
                        None,
                    );
                    assert_eq!(
                        core.dra_state().unwrap().core().num_unresolved_claims(),
                        1,
                        "the adopted in-flight write keeps the device charged"
                    );
                    let mut jobs = core.take_dra_recoveries();
                    assert_eq!(jobs.len(), 1, "adoption queues a settle-only probe");
                    let job = jobs.remove(0);
                    let id = job.id;

                    // No claim watch event and no external write: the probe alone settles it.
                    let outcome = tokio::time::timeout(
                        Duration::from_secs(20),
                        recover_claim(&client, &ctx, job, DraOptions::default()),
                    )
                    .await
                    .expect("the settle-only probe must finish on its own");
                    assert!(matches!(outcome, DraRecoveryOutcome::Settled(Some(_))));
                    assert!(core.on_dra_recovered(id, &outcome));
                    assert_eq!(
                        core.dra_state().unwrap().core().num_unresolved_claims(),
                        0,
                        "(committed={committed}) the unresolved reservation must settle"
                    );

                    let after = get_claim(&client, &ctx, "c-r9d").await;
                    assert!(after.metadata.labels.is_none(), "no external label write");
                    assert!(
                        after.metadata.annotations.as_ref().is_none_or(|a| {
                            !a.contains_key(rk_scheduler::CLAIM_WRITE_FENCE_ANNOTATION)
                        }),
                        "the probe's fence marker must be removed again"
                    );
                    assert!(
                        after
                            .metadata
                            .finalizers
                            .iter()
                            .any(|f| f == DELETE_PROTECTION_FINALIZER)
                    );
                    if committed {
                        assert_eq!(
                            devices_of(&after),
                            ["g0"],
                            "the committed allocation of the adopted pod must be preserved"
                        );
                        assert!(
                            after
                                .status
                                .reserved_for
                                .iter()
                                .any(|r| r.uid == p1.metadata.uid),
                            "the adopted pod's reservation must be preserved"
                        );
                        // ... and stays charged once settled.
                        let c2 = create_claim(&client, &ctx, "c2-r9d").await;
                        let p2 = Box::pin(api_pod(&client, &ctx, "p2-r9d", "c2-r9d")).await;
                        core.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(c2))));
                        core.on_pod_event(&added(PodObject(p2)));
                        assert!(
                            matches!(core.schedule_one(), Some(CycleOutcome::Unschedulable(_))),
                            "g0 stays allocated to the adopted pod's claim"
                        );
                    } else {
                        assert!(after.status.allocation.is_none(), "the write never landed");
                        assert!(after.status.reserved_for.is_empty());
                    }
                }
            }

            /// [Astra R8 P1-5] The forward `extendedResourceClaimStatus` patch
            /// `409`s because another writer just selected claim B; the retry
            /// must compare the live selection with the one this attempt
            /// observed and give up instead of replacing B with A. Rollback
            /// keeps B too.
            #[tokio::test]
            async fn r9_p1_5_forward_patch_retry_never_overwrites_newer_selection() {
                let (client, ctx, n1, dc, sl) = setup_ext_cluster(Vec::new()).await;
                let p1 = create_ext_pod(&client, &ctx, "p1-r9e").await;
                let mut core = SchedulerCore::new(&opts_preempt_dra(), FakeClock::new());
                core.on_node_event(&added(NodeObject(n1)));
                core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(dc))));
                core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(sl))));
                core.on_pod_event(&added(PodObject(p1.clone())));
                let Some(CycleOutcome::Bind(req1)) = core.schedule_one() else {
                    panic!("p1 must schedule onto n1");
                };
                let plan1 = req1.dra.as_deref().expect("extended DRA plan");

                let hook = R8HookApi::new(client.clone(), ctx.clone());
                let fired = Arc::new(AtomicBool::new(false));
                {
                    let fired = Arc::clone(&fired);
                    let uid = p1.metadata.uid.clone();
                    R8HookApi::set_hook(&hook.ext_patch_before, move |api, admin| async move {
                        let body = format!(
                            r#"{{"metadata":{{"uid":"{uid}"}},"status":{{"extendedResourceClaimStatus":{{"resourceClaimName":"claim-b-r9e","requestMappings":[]}}}}}}"#
                        );
                        let target = ObjectRef::namespaced(PodObject::gvr(), "ns", "p1-r9e");
                        api.patch_subresource(
                            &admin,
                            &target,
                            &Subresource::Status,
                            PatchBody::strategic_merge_patch(body.into_bytes()),
                            &PatchOptions::default(),
                        )
                        .await
                        .expect("another writer selects claim B");
                        fired.store(true, Ordering::SeqCst);
                    });
                }
                let err = bind_pod_dra(&hook, &ctx, plan1, DraOptions::default())
                    .await
                    .expect_err("the forward patch must not replace a newer selection");
                assert!(
                    fired.load(Ordering::SeqCst),
                    "B must be selected before the retry"
                );
                assert!(err.contains("extendedResourceClaimStatus"), "{err}");
                let selected = |p: &Pod| {
                    p.status
                        .extended_resource_claim_status
                        .as_deref()
                        .map(|st| st.resource_claim_name.clone())
                };
                assert_eq!(
                    selected(&r9_get_pod(&client, &ctx, "p1-r9e").await).as_deref(),
                    Some("claim-b-r9e"),
                    "the newer selection B must be preserved"
                );
                rollback_dra_claims(&client, &ctx, plan1, DraOptions::default()).await;
                assert_eq!(
                    selected(&r9_get_pod(&client, &ctx, "p1-r9e").await).as_deref(),
                    Some("claim-b-r9e"),
                    "rollback must keep the other writer's selection B"
                );
            }
        }

        /// Pushes a marker pod through the pod watch stream and waits for
        /// the scheduler to bind it: every watch event pushed before it has
        /// then been applied (lister and core), without sleeping.
        pub(super) async fn pod_watch_barrier(
            cluster: &Cluster,
            obs_rx: &mut mpsc::Receiver<SchedulerEvent>,
            name: &str,
        ) {
            let mut marker = pod("ns", name, "10m", "16Mi");
            marker.spec.priority = Some(1_000_000);
            cluster
                .router
                .pods
                .seed_object(
                    &ObjectRef::namespaced(PodObject::gvr(), "ns", name),
                    raw(&PodObject(marker.clone())),
                )
                .unwrap();
            assert!(
                cluster
                    .pod_watch
                    .push_event(ClientWatchEvent::Added(raw(&PodObject(marker))))
            );
            let ev = tokio::time::timeout(Duration::from_secs(5), obs_rx.recv())
                .await
                .expect("the marker pod must be scheduled")
                .unwrap();
            assert!(
                matches!(ev, SchedulerEvent::Bound { ref pod, .. } if *pod == format!("ns/{name}")),
                "unexpected event before the marker pod bound: {ev:?}"
            );
        }

        /// R5 P0-3. Invariant: until every victim write of a preemption is
        /// done, the only nomination the live preemptor may carry is the
        /// one its victims were selected with — a nomination onto the
        /// preemption's own **target** node is a different basis too (the
        /// run's own nomination is published only after its last victim
        /// write, so before that it can only come from somebody else).
        ///
        /// `n1` hosts a pod already terminating by preemption and an active
        /// lower-priority pod. Un-nominated, the preemptor selects the
        /// active pod as victim. While the victim's `DisruptionTarget`
        /// patch is held, the preemptor is nominated onto `n1` — with that
        /// nomination upstream's `PodEligibleToPreemptOthers` says "wait for
        /// the terminating pod", i.e. zero victims. The victim must not be
        /// deleted.
        #[tokio::test]
        async fn preemption_r5_p0_3_nomination_to_the_target_node_cancels_before_the_victim_delete()
        {
            let n1 = node("n1", "2", "4Gi");
            let mut dying = on_node(pod("ns", "t-nom", "800m", "1Gi"), "n1");
            dying.spec.priority = Some(10);
            dying.metadata.deletion_timestamp = Some(Time::from_unix_seconds(1_700_000_000));
            dying.status.conditions.push(PodCondition {
                type_: "DisruptionTarget".to_owned(),
                status: "True".to_owned(),
                reason: rk_scheduler::REASON_PREEMPTION_BY_SCHEDULER.to_owned(),
                ..PodCondition::default()
            });
            let mut victim = on_node(pod("ns", "v-tgt", "800m", "1Gi"), "n1");
            victim.spec.priority = Some(10);
            let mut pre = pod("ns", "pre-tgt", "1500m", "1Gi");
            pre.spec.priority = Some(100);
            let mut cluster = Cluster::new(&[n1], &[dying, victim, pre.clone()]);
            let (_pdb_h, pdb_s) = MockWatchStream::pair();
            let (_pc_h, pc_s) = MockWatchStream::pair();
            cluster.router.pdbs.enqueue_watch(pdb_s);
            cluster.router.pcs.enqueue_watch(pc_s);
            let entered = Arc::new(tokio::sync::Notify::new());
            let gate = Arc::new(Semaphore::new(0));
            cluster.router.patch_entered = Some(Arc::clone(&entered));
            cluster.router.patch_gate = Some(Arc::clone(&gate));
            let opts = SchedulerOptions {
                default_spread: false,
                preemption: Some(PreemptionOptions::default()),
                ..SchedulerOptions::default()
            };
            let (task, ctrl, mut obs_rx) = cluster.start_with(opts, None);
            // The victim's status patch is in flight (and held).
            tokio::time::timeout(Duration::from_secs(5), entered.notified())
                .await
                .unwrap();
            assert!(
                cluster
                    .router
                    .pods
                    .recorded_calls()
                    .iter()
                    .all(|c| c.verb != MockVerb::Delete)
            );

            // Somebody else nominates the preemptor onto the very node this
            // preemption targets.
            let mut nominated = pre;
            nominated.metadata.resource_version = next_rv();
            nominated.status.nominated_node_name = "n1".to_owned();
            cluster
                .router
                .pods
                .seed_object(
                    &ObjectRef::namespaced(PodObject::gvr(), "ns", "pre-tgt"),
                    raw(&PodObject(nominated.clone())),
                )
                .unwrap();
            assert!(
                cluster
                    .pod_watch
                    .push_event(ClientWatchEvent::Modified(raw(&PodObject(nominated))))
            );
            pod_watch_barrier(&cluster, &mut obs_rx, "marker-tgt").await;
            gate.add_permits(8);

            // Re-evaluated with the nomination, the pod waits for the
            // terminating pod (its report may come first).
            let waiting = |ev: &SchedulerEvent| matches!(ev, SchedulerEvent::Unschedulable { pod, .. } if pod == "ns/pre-tgt");
            let mut waited = false;
            loop {
                let ev = next(&mut obs_rx).await;
                if waiting(&ev) {
                    waited = true;
                    continue;
                }
                assert_eq!(
                    ev,
                    SchedulerEvent::PreemptionCancelled {
                        pod: "ns/pre-tgt".to_owned(),
                    },
                    "a nomination onto the target node must cancel the preemption"
                );
                break;
            }
            assert!(
                !cluster
                    .router
                    .pods
                    .recorded_calls()
                    .iter()
                    .any(|c| c.verb == MockVerb::Delete),
                "no victim DELETE may be issued after the nomination changed"
            );
            if !waited {
                let ev = next(&mut obs_rx).await;
                assert!(waiting(&ev), "the nominated pod must wait: {ev:?}");
            }
            ctrl.shutdown();
            let stats = task.await.unwrap();
            assert_eq!(stats.preemptions_cancelled, 1);
            assert_eq!(stats.victims_evicted, 0);
            assert_eq!(
                stats.preemptions, 1,
                "re-evaluated with the nomination, the pod waits instead of preempting again"
            );
            assert!(
                !cluster
                    .router
                    .pods
                    .recorded_calls()
                    .iter()
                    .any(|c| c.verb == MockVerb::Delete),
                "no victim DELETE may be issued after the nomination changed"
            );
        }

        /// P0-4. Invariant: no victim is written to unless the live
        /// preemptor still has the nomination (and effective requests) its
        /// victims were selected for — both live in `status`, which
        /// `scheduling_equal` ignores.
        ///
        /// The victim's `DisruptionTarget` patch is gated; meanwhile the
        /// preemptor's `status.nominatedNodeName` is moved to another node.
        /// The victim must not be deleted.
        #[tokio::test]
        async fn preemption_r4_p0_4_nomination_change_cancels_before_the_victim_delete() {
            let n1 = node("n1", "2", "4Gi");
            let mut victim = on_node(pod("ns", "v-nom", "1500m", "1Gi"), "n1");
            victim.spec.priority = Some(10);
            let mut pre = pod("ns", "pre-nom", "1500m", "1Gi");
            pre.spec.priority = Some(100);
            let mut cluster = Cluster::new(&[n1], &[victim, pre.clone()]);
            let (_pdb_h, pdb_s) = MockWatchStream::pair();
            let (_pc_h, pc_s) = MockWatchStream::pair();
            cluster.router.pdbs.enqueue_watch(pdb_s);
            cluster.router.pcs.enqueue_watch(pc_s);
            let entered = Arc::new(tokio::sync::Notify::new());
            let gate = Arc::new(Semaphore::new(0));
            cluster.router.patch_entered = Some(Arc::clone(&entered));
            cluster.router.patch_gate = Some(Arc::clone(&gate));
            let opts = SchedulerOptions {
                default_spread: false,
                preemption: Some(PreemptionOptions::default()),
                ..SchedulerOptions::default()
            };
            let (task, ctrl, mut obs_rx) = cluster.start_with(opts, None);
            tokio::time::timeout(Duration::from_secs(5), entered.notified())
                .await
                .unwrap();

            // Somebody else nominates the preemptor elsewhere while the
            // victim's status patch is still held.
            let mut moved = pre;
            moved.metadata.resource_version = next_rv();
            moved.status.nominated_node_name = "n-elsewhere".to_owned();
            assert!(
                cluster
                    .pod_watch
                    .push_event(ClientWatchEvent::Modified(raw(&PodObject(moved))))
            );
            pod_watch_barrier(&cluster, &mut obs_rx, "marker-nom").await;
            gate.add_permits(4);

            let ev = tokio::time::timeout(Duration::from_secs(5), obs_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                ev,
                SchedulerEvent::PreemptionCancelled {
                    pod: "ns/pre-nom".to_owned(),
                },
                "a nomination change must cancel the preemption"
            );
            ctrl.shutdown();
            let stats = task.await.unwrap();
            assert_eq!(stats.preemptions_cancelled, 1);
            assert_eq!(stats.victims_evicted, 0);
            assert!(
                !cluster
                    .router
                    .pods
                    .recorded_calls()
                    .iter()
                    .any(|c| c.verb == MockVerb::Delete),
                "no victim DELETE may be issued after the nomination changed"
            );
        }

        /// [Astra R9 P1-9] Invariant: a victim is only deleted while the
        /// preemptor is still pending **in the API**, not merely in the
        /// informer. The victim's `DisruptionTarget` patch is held; meanwhile
        /// a competing binder commits the preemptor onto another node, and
        /// that watch update is held back (never delivered): lister and
        /// cancellation token still show the preemptor live. Released, the
        /// victim worker must re-read the preemptor right before its DELETE
        /// and cancel — zero victims deleted.
        #[tokio::test]
        async fn preemption_r10_p1_9_competing_bind_in_api_cancels_before_the_victim_delete() {
            let n1 = node("n1", "2", "4Gi");
            let mut victim = on_node(pod("ns", "v-api", "1500m", "1Gi"), "n1");
            victim.spec.priority = Some(10);
            let mut pre = pod("ns", "pre-api", "1500m", "1Gi");
            pre.spec.priority = Some(100);
            let mut cluster = Cluster::new(&[n1], &[victim, pre.clone()]);
            let (_pdb_h, pdb_s) = MockWatchStream::pair();
            let (_pc_h, pc_s) = MockWatchStream::pair();
            cluster.router.pdbs.enqueue_watch(pdb_s);
            cluster.router.pcs.enqueue_watch(pc_s);
            let entered = Arc::new(tokio::sync::Notify::new());
            let gate = Arc::new(Semaphore::new(0));
            cluster.router.patch_entered = Some(Arc::clone(&entered));
            cluster.router.patch_gate = Some(Arc::clone(&gate));
            let opts = SchedulerOptions {
                default_spread: false,
                preemption: Some(PreemptionOptions::default()),
                ..SchedulerOptions::default()
            };
            let (task, ctrl, mut obs_rx) = cluster.start_with(opts, None);
            tokio::time::timeout(Duration::from_secs(5), entered.notified())
                .await
                .unwrap();

            // The competing bind commits in the API; its watch event is held.
            let mut bound = pre;
            bound.metadata.resource_version = next_rv();
            bound.spec.node_name = "n-other".to_owned();
            cluster
                .router
                .pods
                .seed_object(
                    &ObjectRef::namespaced(PodObject::gvr(), "ns", "pre-api"),
                    raw(&PodObject(bound)),
                )
                .unwrap();
            gate.add_permits(64);

            let ev = tokio::time::timeout(Duration::from_secs(5), obs_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                ev,
                SchedulerEvent::PreemptionCancelled {
                    pod: "ns/pre-api".to_owned(),
                },
                "a preemptor bound in the API must cancel the eviction"
            );
            ctrl.shutdown();
            let stats = task.await.unwrap();
            assert!(stats.preemptions_cancelled >= 1);
            assert_eq!(stats.victims_evicted, 0);
            assert!(
                !cluster
                    .router
                    .pods
                    .recorded_calls()
                    .iter()
                    .any(|c| c.verb == MockVerb::Delete),
                "no victim DELETE may be issued for a preemptor already bound in the API"
            );
        }

        /// [Astra R10 P1-4] Invariant: the live-API re-read right before a
        /// victim `DELETE` applies the same preemption basis as the informer
        /// check ([`rk_scheduler::PreemptBasis::still_holds`] and the
        /// scheduling inputs). The victim's `DisruptionTarget` patch is held;
        /// meanwhile another writer changes the still **pending** preemptor in
        /// the API — (a) its nomination moves to another node, (b) its
        /// scheduling inputs (labels) change — and that watch update is held
        /// back (never delivered): lister and cancellation token still show
        /// the old basis. Released, the victim worker must see the change in
        /// the live Pod and cancel — zero victims deleted.
        #[tokio::test]
        async fn preemption_r11_p1_4_changed_basis_in_api_cancels_before_the_victim_delete() {
            for nomination_moved in [true, false] {
                Box::pin(r11_changed_basis_in_api_cancels(nomination_moved)).await;
            }
        }

        async fn r11_changed_basis_in_api_cancels(nomination_moved: bool) {
            let n1 = node("n1", "2", "4Gi");
            let mut victim = on_node(pod("ns", "v-basis", "1500m", "1Gi"), "n1");
            victim.spec.priority = Some(10);
            let mut pre = pod("ns", "pre-basis", "1500m", "1Gi");
            pre.spec.priority = Some(100);
            let mut cluster = Cluster::new(&[n1], &[victim, pre.clone()]);
            let (_pdb_h, pdb_s) = MockWatchStream::pair();
            let (_pc_h, pc_s) = MockWatchStream::pair();
            cluster.router.pdbs.enqueue_watch(pdb_s);
            cluster.router.pcs.enqueue_watch(pc_s);
            let entered = Arc::new(tokio::sync::Notify::new());
            let gate = Arc::new(Semaphore::new(0));
            cluster.router.patch_entered = Some(Arc::clone(&entered));
            cluster.router.patch_gate = Some(Arc::clone(&gate));
            let opts = SchedulerOptions {
                default_spread: false,
                preemption: Some(PreemptionOptions::default()),
                ..SchedulerOptions::default()
            };
            let (task, ctrl, mut obs_rx) = cluster.start_with(opts, None);
            tokio::time::timeout(Duration::from_secs(5), entered.notified())
                .await
                .unwrap();

            // Another writer changes the pending preemptor in the API; its
            // watch event is held.
            let mut changed = pre;
            changed.metadata.resource_version = next_rv();
            if nomination_moved {
                changed.status.nominated_node_name = "n-elsewhere".to_owned();
            } else {
                changed
                    .metadata
                    .labels
                    .get_or_insert_with(BTreeMap::new)
                    .insert("changed".to_owned(), "true".to_owned());
            }
            assert!(changed.spec.node_name.is_empty(), "still pending");
            cluster
                .router
                .pods
                .seed_object(
                    &ObjectRef::namespaced(PodObject::gvr(), "ns", "pre-basis"),
                    raw(&PodObject(changed)),
                )
                .unwrap();
            gate.add_permits(64);

            let ev = tokio::time::timeout(Duration::from_secs(5), obs_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                ev,
                SchedulerEvent::PreemptionCancelled {
                    pod: "ns/pre-basis".to_owned(),
                },
                "(nomination_moved={nomination_moved}) a preemptor whose basis changed in \
                 the API must cancel the eviction"
            );
            ctrl.shutdown();
            let stats = task.await.unwrap();
            assert!(stats.preemptions_cancelled >= 1);
            assert_eq!(stats.victims_evicted, 0);
            assert!(
                !cluster
                    .router
                    .pods
                    .recorded_calls()
                    .iter()
                    .any(|c| c.verb == MockVerb::Delete),
                "(nomination_moved={nomination_moved}) no victim DELETE may be issued for a \
                 preemptor whose live nomination / scheduling inputs changed"
            );
        }
    }
}

// ============================================================================
// Allocation probes (crate-perf round 2)
// ============================================================================

/// Steady-state allocation probes for the scheduler's hottest synchronous
/// paths: informer status-only updates of assigned and pending pods, node
/// status heartbeats that leave the scheduling input unchanged, and the
/// scheduling cycle itself. Allocations are counted **per thread**
/// (`CountingAlloc`), so libtest's other threads never pollute a
/// measurement; every input object is built before the counter is armed.
mod alloc_probe {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    use super::*;

    thread_local! {
        static COUNTING: Cell<bool> = const { Cell::new(false) };
        static ALLOCS: Cell<usize> = const { Cell::new(0) };
    }

    struct CountingAlloc;

    #[inline]
    fn record() {
        if COUNTING.try_with(Cell::get).unwrap_or(false) {
            if let Ok(()) = ALLOCS.try_with(|c| c.set(c.get().saturating_add(1))) {}
        }
    }

    // SAFETY: every method forwards unchanged to `System`, which upholds the
    // `GlobalAlloc` contract; the only extra work is a per-thread counter.
    #[allow(unsafe_code)]
    unsafe impl GlobalAlloc for CountingAlloc {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            record();
            // SAFETY: same `layout` contract as the caller's.
            unsafe { System.alloc(l) }
        }

        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            // SAFETY: same `layout` contract as the caller's.
            unsafe { System.dealloc(p, l) }
        }

        unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
            record();
            // SAFETY: same `layout` contract as the caller's.
            unsafe { System.alloc_zeroed(l) }
        }

        unsafe fn realloc(&self, p: *mut u8, l: Layout, new_size: usize) -> *mut u8 {
            record();
            // SAFETY: same `layout` contract as the caller's.
            unsafe { System.realloc(p, l, new_size) }
        }
    }

    #[global_allocator]
    static A: CountingAlloc = CountingAlloc;

    /// Allocations (incl. reallocs) `f` makes on this thread.
    fn count_allocs(f: impl FnOnce()) -> usize {
        ALLOCS.with(|c| c.set(0));
        COUNTING.with(|on| on.set(true));
        f();
        COUNTING.with(|on| on.set(false));
        ALLOCS.with(Cell::get)
    }

    /// Events per probe.
    const N: usize = 64;

    /// `N` status-only `Modified` updates of `base` (fresh RV each, nothing
    /// a plugin reads changes), chained `old -> new`.
    fn pod_status_updates(base: &Pod) -> Vec<InformerEvent<PodObject>> {
        let mut prev = Arc::new(PodObject(base.clone()));
        (0..N)
            .map(|_| {
                let next = Arc::new(PodObject(bump(prev.0.clone())));
                let ev = InformerEvent::Modified {
                    old: Arc::clone(&prev),
                    new: Arc::clone(&next),
                };
                prev = next;
                ev
            })
            .collect()
    }

    /// Kubelet status updates of a pod already bound to `n1`: each event is
    /// admitted and re-accounted on its node.
    #[test]
    fn probe_assigned_pod_status_update_allocs() {
        let (mut c, _clock) = core();
        add_node(&mut c, node("n1", "8", "16Gi"));
        let base = on_node(pod("ns", "run", "100m", "64Mi"), "n1");
        add_pod(&mut c, base.clone());
        let events = pod_status_updates(&base);
        let n = count_allocs(|| {
            for e in &events {
                assert!(c.on_pod_event(e));
            }
        });
        assert_eq!(
            c.snapshot().pod_info("ns/run").map(|i| &*i.uid),
            Some("uid-ns-run")
        );
        assert!(c.queue().is_empty());
        const ASSIGNED_POD_UPDATE_BUDGET: usize = 1_089;
        assert!(
            n <= ASSIGNED_POD_UPDATE_BUDGET,
            "ASSIGNED_POD_UPDATE measured {n}"
        );
    }

    /// Status-only updates of a queued pending pod (e.g. the scheduler's own
    /// `PodScheduled=False` patch echoed back): admitted, never requeued.
    #[test]
    fn probe_pending_pod_status_update_allocs() {
        let (mut c, _clock) = core();
        let base = pod("ns", "pend", "100m", "64Mi");
        add_pod(&mut c, base.clone());
        assert_eq!(c.queue().location("ns/pend"), Some(QueueLocation::Active));
        let events = pod_status_updates(&base);
        let n = count_allocs(|| {
            for e in &events {
                assert!(c.on_pod_event(e));
            }
        });
        assert_eq!(c.queue().location("ns/pend"), Some(QueueLocation::Active));
        assert_eq!(c.pending_len(), 1);
        const PENDING_POD_UPDATE_BUDGET: usize = 0;
        assert_eq!(
            n, PENDING_POD_UPDATE_BUDGET,
            "PENDING_POD_UPDATE measured {n}"
        );
    }

    /// Node status heartbeats whose scheduling input (labels, taints,
    /// `unschedulable`, allocatable) is unchanged.
    #[test]
    fn probe_node_heartbeat_allocs() {
        let (mut c, _clock) = core();
        let base = taint_node(
            label_node(node("n1", "8", "16Gi"), "zone", "a"),
            "dedicated",
            "PreferNoSchedule",
        );
        add_node(&mut c, base.clone());
        let mut prev = Arc::new(NodeObject(base));
        let events: Vec<InformerEvent<NodeObject>> = (0..N)
            .map(|_| {
                let mut n = prev.0.clone();
                n.metadata.resource_version = next_rv();
                let next = Arc::new(NodeObject(n));
                let ev = InformerEvent::Modified {
                    old: Arc::clone(&prev),
                    new: Arc::clone(&next),
                };
                prev = next;
                ev
            })
            .collect();
        let n = count_allocs(|| {
            for e in &events {
                assert!(c.on_node_event(e));
            }
        });
        assert_eq!(c.snapshot().num_nodes(), 1);
        add_pod(&mut c, pod("ns", "after", "100m", "64Mi"));
        assert_eq!(cycle(&mut c).as_deref(), Some("n1"));
        const NODE_HEARTBEAT_BUDGET: usize = 832;
        assert!(n <= NODE_HEARTBEAT_BUDGET, "NODE_HEARTBEAT measured {n}");
    }

    /// `N` scheduling cycles (pop, compile, filter / score, assume, bind
    /// ticket) of plain pods onto one roomy node.
    #[test]
    fn probe_schedule_cycle_allocs() {
        let (mut c, _clock) = core();
        add_node(&mut c, node("n1", "64", "256Gi"));
        for i in 0..N {
            add_pod(&mut c, pod("ns", &format!("p{i:03}"), "10m", "1Mi"));
        }
        let mut outcomes: Vec<Option<CycleOutcome>> = Vec::with_capacity(N);
        let n = count_allocs(|| {
            for _ in 0..N {
                outcomes.push(c.schedule_one());
            }
        });
        for out in outcomes {
            match out {
                Some(CycleOutcome::Bind(req)) => assert_eq!(req.node, "n1"),
                other => panic!("expected a bind, got {other:?}"),
            }
        }
        const SCHEDULE_CYCLE_BUDGET: usize = 1_497;
        assert!(n <= SCHEDULE_CYCLE_BUDGET, "SCHEDULE_CYCLE measured {n}");
    }

    /// The bind task future spawned per scheduled pod stays small (house
    /// rule: hot futures `<= 512` B).
    #[test]
    fn run_bind_future_fits_512_bytes() {
        let (mut c, _clock) = core();
        add_node(&mut c, node("n1", "4", "8Gi"));
        add_pod(&mut c, pod("ns", "fut", "100m", "64Mi"));
        let Some(CycleOutcome::Bind(req)) = c.schedule_one() else {
            panic!("expected a bind")
        };
        let client = MockClient::new();
        let ctx = RequestContext::new(Identity::anonymous());
        let fut = rk_scheduler::run_bind(&client, &ctx, req, Duration::from_secs(5), None, None);
        let size = std::mem::size_of_val(&fut);
        drop(fut);
        assert!(size <= 512, "run_bind future is {size} B");
    }
}

/// A node update that leaves every scheduling input unchanged (a kubelet
/// status heartbeat) is a no-op: nothing is requeued and the node stays
/// schedulable. Any scheduling-relevant change (here a label) still applies
/// and wakes the pods that registered for it, also right after an earlier
/// change replaced the tracked input.
#[test]
fn core_unchanged_node_heartbeat_is_a_noop_and_changes_still_apply() {
    fn modified(old: &Node, new: &Node) -> InformerEvent<NodeObject> {
        InformerEvent::Modified {
            old: Arc::new(NodeObject(old.clone())),
            new: Arc::new(NodeObject(new.clone())),
        }
    }
    fn beat(n: &Node) -> Node {
        let mut b = n.clone();
        b.metadata.resource_version = next_rv();
        b
    }
    let (mut c, clock) = core();
    let base = node("n1", "2", "4Gi");
    add_node(&mut c, base.clone());
    add_pod(
        &mut c,
        required_node_expr(pod("ns", "zoned", "100m", "64Mi"), "zone", "In", &["a"]),
    );
    assert_eq!(cycle(&mut c), None, "no node has zone=a yet");
    assert_eq!(
        c.queue().location("ns/zoned"),
        Some(QueueLocation::Unschedulable)
    );

    let hb = beat(&base);
    assert!(c.on_node_event(&modified(&base, &hb)));
    assert_eq!(
        c.queue().location("ns/zoned"),
        Some(QueueLocation::Unschedulable),
        "an unchanged heartbeat must not requeue"
    );
    assert_eq!(c.snapshot().num_nodes(), 1);
    assert!(c.snapshot().node_id("n1").is_some());

    let zoned = label_node(beat(&hb), "zone", "a");
    assert!(c.on_node_event(&modified(&hb, &zoned)));
    assert_ne!(
        c.queue().location("ns/zoned"),
        Some(QueueLocation::Unschedulable),
        "a label change wakes the NodeAffinity waiter"
    );
    // A heartbeat of the relabelled node is again a no-op.
    let hb2 = beat(&zoned);
    assert!(c.on_node_event(&modified(&zoned, &hb2)));
    clock.advance(Duration::from_secs(1));
    assert_eq!(cycle(&mut c).as_deref(), Some("n1"));
    c.snapshot().verify_indexes().unwrap();
}

/// D40: the same foreign time remains ineligible even through a relist,
/// owner removal, metadata edit, or deletion and recreation. Only a new
/// eligible heartbeat may wake the pinned Pod.
fn d40_foreign_time(event: &str) {
    let name = "w-own";
    let now = 1_900_000_000;
    let own = node_lease(name, Some("uid-w-own"), Some(now));
    let (mut core, clock) = gated_worker(name, Some(&own));
    let foreign = node_lease(name, Some("uid-old"), Some(now + 10));
    assert!(!core.on_lease_event(&lease_modified(&own, &foreign)));
    let mut repaired = node_lease(name, Some("uid-w-own"), Some(now + 10));
    let change = match event {
        "remove" => {
            repaired.0.metadata.owner_references.clear();
            lease_modified(&foreign, &repaired)
        }
        "recreate" => {
            assert!(!core.on_lease_event(&InformerEvent::Deleted(Arc::new(foreign.clone()))));
            repaired.0.metadata.uid = "lease-replacement".into();
            InformerEvent::Added(Arc::new(repaired.clone()))
        }
        "relist" => InformerEvent::Resync(Arc::new(repaired.clone())),
        "replay" => {
            let later = lease_at(&foreign, Some(now + 30));
            assert!(!core.on_lease_event(&lease_modified(&foreign, &later)));
            let original = lease_at(&own, Some(now));
            assert!(!core.on_lease_event(&lease_modified(&later, &original)));
            repaired = lease_at(&original, Some(now + 10));
            lease_modified(&original, &repaired)
        }
        _ => lease_modified(&foreign, &repaired),
    };
    assert!(
        !core.on_lease_event(&change),
        "D40: {event} credited the foreign timestamp"
    );
    assert_still_held(&mut core, &clock, name, event);
    let edit = lease_at(&repaired, Some(now + 10));
    assert!(!core.on_lease_event(&lease_modified(&repaired, &edit)));
    let relisted = lease_at(&edit, Some(now + 10));
    assert!(!core.on_lease_event(&InformerEvent::Resync(Arc::new(relisted.clone()))));
    assert_still_held(&mut core, &clock, name, "same timestamp on relist");
    let next = lease_at(&relisted, Some(now + 20));
    assert!(core.on_lease_event(&lease_modified(&relisted, &next)));
    assert_released(&mut core, &clock, name);
}

#[test]
fn d40_owner_repair_is_not_a_renewal() {
    d40_foreign_time("repair");
}

#[test]
fn d40_owner_removal_is_not_a_renewal() {
    d40_foreign_time("remove");
}

#[test]
fn d40_recreation_is_not_a_renewal() {
    d40_foreign_time("recreate");
}

#[test]
fn d40_relist_is_not_a_renewal() {
    d40_foreign_time("relist");
}

#[test]
fn d40_replay_of_a_previous_foreign_time_is_not_a_renewal() {
    d40_foreign_time("replay");
}
