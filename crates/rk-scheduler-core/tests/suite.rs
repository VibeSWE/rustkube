//! `rk-scheduler-core` integration suite: every Filter/Score plugin (incl.
//! upstream edge cases), diagnosis message format, deterministic selection,
//! assume/forget accounting, phantom nodes, `percentageOfNodesToScore`, and
//! the incremental-vs-full-scan oracle proptest.

#![allow(clippy::unwrap_used, clippy::panic, clippy::too_many_lines)]

use std::collections::BTreeMap;

use proptest::prelude::*;
use rk_scheduler_core::{
    ClusterSnapshot, ContainerInput, FailReason, GenericScheduler, LabelSelectorInput, NodeInput,
    NodeSelectorTermInput, Plugin, PodAffinityTermInput, PodInput, ScheduleOutcome,
    ScheduleScratch, SchedulerConfig, ScorePlugin, TopologySpreadInput, units,
};

const GI: i64 = 1 << 30;
const MI: i64 = 1 << 20;

fn node(name: &str) -> NodeInput {
    NodeInput::new(name, 4000, 8 * GI, 110)
}

fn snap_with(nodes: &[NodeInput]) -> ClusterSnapshot {
    let mut s = ClusterSnapshot::new();
    for n in nodes {
        s.upsert_node(n).unwrap();
    }
    s
}

struct Run {
    outcome: ScheduleOutcome,
    scratch: ScheduleScratch,
}

fn run(snap: &mut ClusterSnapshot, pod: &PodInput) -> Run {
    let info = snap.compile_pod(pod).unwrap();
    let mut scratch = ScheduleScratch::new();
    let mut sched = GenericScheduler::new(SchedulerConfig::default());
    let outcome = sched.schedule_pod(snap, &info, &mut scratch);
    Run { outcome, scratch }
}

fn chosen(snap: &ClusterSnapshot, r: &Run) -> Option<String> {
    match r.outcome {
        ScheduleOutcome::Scheduled(res) => snap.node_name(res.node).map(str::to_owned),
        ScheduleOutcome::Unschedulable | ScheduleOutcome::Error(_) => None,
    }
}

fn feasible(snap: &ClusterSnapshot, r: &Run) -> Vec<String> {
    let mut v: Vec<String> = r
        .scratch
        .feasible_nodes()
        .filter_map(|n| snap.node_name(n).map(str::to_owned))
        .collect();
    v.sort();
    v
}

fn pick(snap: &mut ClusterSnapshot, pod: &PodInput) -> Option<String> {
    let r = run(snap, pod);
    chosen(snap, &r)
}

fn feas(snap: &mut ClusterSnapshot, pod: &PodInput) -> Vec<String> {
    let r = run(snap, pod);
    feasible(snap, &r)
}

fn message(snap: &ClusterSnapshot, r: &Run) -> String {
    r.scratch.diagnosis().message(snap.interner())
}

fn bind(snap: &mut ClusterSnapshot, pod: PodInput, node_name: &str) {
    snap.upsert_pod(&pod.on_node(node_name)).unwrap();
}

// ============================================================================
// NodeResourcesFit
// ============================================================================

#[test]
fn fit_filter_reports_every_insufficient_resource_in_upstream_format() {
    let mut s = snap_with(&[
        NodeInput::new("n1", 1000, 8 * GI, 110),
        NodeInput::new("n2", 4000, GI, 110),
        NodeInput::new("n3", 4000, 8 * GI, 0),
    ]);
    let r = run(&mut s, &PodInput::new("ns", "p").request(2000, 2 * GI));
    assert_eq!(r.outcome, ScheduleOutcome::Unschedulable);
    assert_eq!(
        message(&s, &r),
        "0/3 nodes are available: 1 Insufficient cpu, 1 Insufficient memory, 1 Too many pods."
    );
    let d = r.scratch.diagnosis();
    assert_eq!(d.count(FailReason::InsufficientCpu), 1);
    assert!(d.failed_plugins().contains(Plugin::NodeResourcesFit));
    assert!(!d.failed_plugins().contains(Plugin::NodeAffinity));
}

#[test]
fn fit_uses_init_container_max_and_sidecar_sum() {
    let mut s = snap_with(&[NodeInput::new("n1", 2000, 8 * GI, 110)]);
    let cpu = |m: i128, sidecar: bool| ContainerInput {
        requests: vec![("cpu".into(), m)],
        sidecar,
        ..ContainerInput::default()
    };
    // Regular init container needing 2500m: max(app=500, init=2500) > 2000.
    let mut p = PodInput::new("ns", "init");
    p.containers = vec![cpu(500, false)];
    p.init_containers = vec![cpu(2500, false)];
    assert_eq!(run(&mut s, &p).outcome, ScheduleOutcome::Unschedulable);
    // Sidecar 800m + app 1000m = 1800m fits; a later init 1100m + sidecar 800m = 1900m fits.
    let mut p = PodInput::new("ns", "sidecar");
    p.containers = vec![cpu(1000, false)];
    p.init_containers = vec![cpu(800, true), cpu(1100, false)];
    let info = s.compile_pod(&p).unwrap();
    assert_eq!(info.requests.milli_cpu, 1900);
    assert_eq!(pick(&mut s, &p).as_deref(), Some("n1"));
    // Sidecar 800m + app 1300m = 2100m does not fit.
    p.containers = vec![cpu(1300, false)];
    assert_eq!(run(&mut s, &p).outcome, ScheduleOutcome::Unschedulable);
}

#[test]
fn fit_honours_pod_level_resources_and_overhead() {
    let mut s = snap_with(&[NodeInput::new("n1", 2000, 8 * GI, 110)]);
    let mut p = PodInput::new("ns", "p").request(100, 100 * MI);
    p.pod_requests = vec![("cpu".into(), 1900)];
    p.overhead = vec![("cpu".into(), 200)];
    let r = run(&mut s, &p);
    assert_eq!(
        message(&s, &r),
        "0/1 nodes are available: 1 Insufficient cpu."
    );
    p.overhead = vec![("cpu".into(), 100)];
    assert!(matches!(
        run(&mut s, &p).outcome,
        ScheduleOutcome::Scheduled(_)
    ));
}

#[test]
fn fit_checks_extended_scalar_resources_and_accounts_assumed_pods() {
    let gpu_node = node("gpu").allocatable("example.com/gpu", units(2));
    let mut s = snap_with(&[node("cpu-only"), gpu_node]);
    let p = PodInput::new("ns", "a").request_res("example.com/gpu", units(2));
    let r = run(&mut s, &p);
    assert_eq!(chosen(&s, &r).as_deref(), Some("gpu"));
    let gpu = s.node_id("gpu").unwrap();
    let info = s.compile_pod(&p).unwrap();
    s.assume_pod(info, gpu).unwrap();
    let r = run(
        &mut s,
        &PodInput::new("ns", "b").request_res("example.com/gpu", units(1)),
    );
    assert_eq!(
        message(&s, &r),
        "0/2 nodes are available: 2 Insufficient example.com/gpu."
    );
    s.forget_pod("ns/a").unwrap();
    s.verify_indexes().unwrap();
    let r = run(
        &mut s,
        &PodInput::new("ns", "b").request_res("example.com/gpu", units(1)),
    );
    assert_eq!(chosen(&s, &r).as_deref(), Some("gpu"));
}

#[test]
fn least_allocated_prefers_emptier_node_with_upstream_scores() {
    let mut s = snap_with(&[node("busy"), node("idle")]);
    bind(
        &mut s,
        PodInput::new("ns", "x").request(2000, 4 * GI),
        "busy",
    );
    let r = run(&mut s, &PodInput::new("ns", "p"));
    assert_eq!(chosen(&s, &r).as_deref(), Some("idle"));
    let idle = s.node_id("idle").unwrap();
    let busy = s.node_id("busy").unwrap();
    // Non-zero defaults 100m / 200Mi: cpu (3900*100/4000)=97, mem (7992Mi*100/8192Mi)=97.
    assert_eq!(
        r.scratch.plugin_score(idle, ScorePlugin::NodeResourcesFit),
        Some(97)
    );
    // busy: cpu (1900*100/4000)=47, mem ((8192-4096-200)*100/8192)=47.
    assert_eq!(
        r.scratch.plugin_score(busy, ScorePlugin::NodeResourcesFit),
        Some(47)
    );
}

// ============================================================================
// NodeName / NodeUnschedulable / TaintToleration
// ============================================================================

#[test]
fn node_name_filter_matches_exactly() {
    let mut s = snap_with(&[node("a"), node("b")]);
    let r = run(&mut s, &PodInput::new("ns", "p").on_node("b"));
    assert_eq!(chosen(&s, &r).as_deref(), Some("b"));
    let r = run(&mut s, &PodInput::new("ns", "p").on_node("zzz"));
    assert_eq!(
        message(&s, &r),
        "0/2 nodes are available: 2 node(s) didn't match the requested node name."
    );
}

#[test]
fn node_unschedulable_respects_unschedulable_toleration() {
    let mut s = snap_with(&[node("cordoned").unschedulable(true)]);
    let r = run(&mut s, &PodInput::new("ns", "p"));
    assert_eq!(
        message(&s, &r),
        "0/1 nodes are available: 1 node(s) were unschedulable."
    );
    let p = PodInput::new("ns", "p").toleration(
        "node.kubernetes.io/unschedulable",
        "Exists",
        "",
        "NoSchedule",
    );
    assert_eq!(pick(&mut s, &p).as_deref(), Some("cordoned"));
    // Empty key + Exists tolerates everything (incl. the unschedulable taint).
    let p = PodInput::new("ns", "p").toleration("", "Exists", "", "");
    assert_eq!(pick(&mut s, &p).as_deref(), Some("cordoned"));
    // Wrong effect does not tolerate.
    let p = PodInput::new("ns", "p").toleration(
        "node.kubernetes.io/unschedulable",
        "Exists",
        "",
        "NoExecute",
    );
    assert_eq!(run(&mut s, &p).outcome, ScheduleOutcome::Unschedulable);
}

#[test]
fn taint_toleration_filter_equal_exists_and_wildcards() {
    let mut s = snap_with(&[
        node("ns-taint").taint("dedicated", "gpu", "NoSchedule"),
        node("ne-taint").taint("evict", "", "NoExecute"),
    ]);
    let r = run(&mut s, &PodInput::new("ns", "p"));
    assert_eq!(
        message(&s, &r),
        "0/2 nodes are available: 2 node(s) had untolerated taint(s)."
    );
    // Equal with matching value; empty effect wildcard.
    let p = PodInput::new("ns", "p").toleration("dedicated", "Equal", "gpu", "");
    assert_eq!(feas(&mut s, &p), vec!["ns-taint"]);
    // Empty operator defaults to Equal; wrong value fails.
    let p = PodInput::new("ns", "p").toleration("dedicated", "", "cpu", "NoSchedule");
    assert_eq!(run(&mut s, &p).outcome, ScheduleOutcome::Unschedulable);
    // Exists on NoExecute.
    let p = PodInput::new("ns", "p").toleration("evict", "Exists", "", "NoExecute");
    assert_eq!(feas(&mut s, &p), vec!["ne-taint"]);
    // Unknown operator tolerates nothing.
    let p = PodInput::new("ns", "p").toleration("evict", "Gt", "", "");
    assert_eq!(run(&mut s, &p).outcome, ScheduleOutcome::Unschedulable);
}

#[test]
fn taint_toleration_score_penalizes_prefer_no_schedule() {
    let mut s = snap_with(&[node("a").taint("soft", "", "PreferNoSchedule"), node("b")]);
    let r = run(&mut s, &PodInput::new("ns", "p"));
    assert_eq!(chosen(&s, &r).as_deref(), Some("b"));
    let a = s.node_id("a").unwrap();
    let b = s.node_id("b").unwrap();
    assert_eq!(
        r.scratch.plugin_score(a, ScorePlugin::TaintToleration),
        Some(0)
    );
    assert_eq!(
        r.scratch.plugin_score(b, ScorePlugin::TaintToleration),
        Some(100)
    );
    // A NoSchedule-only toleration does not count for PreferNoSchedule scoring.
    let p = PodInput::new("ns", "p").toleration("soft", "Exists", "", "NoSchedule");
    let r = run(&mut s, &p);
    assert_eq!(
        r.scratch.plugin_score(a, ScorePlugin::TaintToleration),
        Some(0)
    );
    let p = PodInput::new("ns", "p").toleration("soft", "Exists", "", "PreferNoSchedule");
    let r = run(&mut s, &p);
    assert_eq!(
        r.scratch.plugin_score(a, ScorePlugin::TaintToleration),
        Some(100)
    );
}

// ============================================================================
// NodePorts
// ============================================================================

#[test]
fn node_ports_ip_and_protocol_semantics() {
    let mut s = snap_with(&[node("n")]);
    bind(
        &mut s,
        PodInput::new("ns", "a").host_port("10.0.0.1", "TCP", 80),
        "n",
    );
    let ok = |s: &mut ClusterSnapshot, ip: &str, proto: &str, port: i32| {
        matches!(
            run(s, &PodInput::new("ns", "p").host_port(ip, proto, port)).outcome,
            ScheduleOutcome::Scheduled(_)
        )
    };
    assert!(
        !ok(&mut s, "10.0.0.1", "TCP", 80),
        "same ip/proto/port conflicts"
    );
    assert!(
        !ok(&mut s, "", "", 80),
        "0.0.0.0 conflicts with any ip; empty proto = TCP"
    );
    assert!(ok(&mut s, "10.0.0.2", "TCP", 80), "different specific ip");
    assert!(ok(&mut s, "10.0.0.1", "UDP", 80), "different protocol");
    assert!(ok(&mut s, "10.0.0.1", "TCP", 81), "different port");
    bind(
        &mut s,
        PodInput::new("ns", "b").host_port("", "UDP", 53),
        "n",
    );
    assert!(
        !ok(&mut s, "10.9.9.9", "UDP", 53),
        "specific ip conflicts with 0.0.0.0"
    );
    let r = run(&mut s, &PodInput::new("ns", "p").host_port("", "UDP", 53));
    assert_eq!(
        message(&s, &r),
        "0/1 nodes are available: 1 node(s) didn't have free ports for the requested pod ports."
    );
    // Sidecar init container ports count; regular init container ports do not.
    let mut p = PodInput::new("ns", "side");
    p.init_containers = vec![ContainerInput {
        requests: Vec::new(),
        host_ports: vec![rk_scheduler_core::HostPortInput {
            host_ip: String::new(),
            protocol: "UDP".into(),
            host_port: 53,
        }],
        sidecar: true,
        ..ContainerInput::default()
    }];
    assert_eq!(run(&mut s, &p).outcome, ScheduleOutcome::Unschedulable);
    if let Some(c) = p.init_containers.first_mut() {
        c.sidecar = false;
    }
    assert!(matches!(
        run(&mut s, &p).outcome,
        ScheduleOutcome::Scheduled(_)
    ));
    // Removing the holder frees the port.
    assert!(s.remove_pod("ns", "b"));
    assert!(ok(&mut s, "10.9.9.9", "UDP", 53));
    s.verify_indexes().unwrap();
}

// ============================================================================
// NodeAffinity
// ============================================================================

fn affinity_pod(terms: Vec<NodeSelectorTermInput>) -> PodInput {
    let mut p = PodInput::new("ns", "p");
    p.required_node_affinity = Some(terms);
    p
}

#[test]
fn node_affinity_operators_and_node_selector() {
    let mut s = snap_with(&[
        node("a").label("zone", "z1").label("gen", "5"),
        node("b").label("zone", "z2").label("gen", "3"),
        node("c").label("gen", "abc"),
    ]);
    let t = NodeSelectorTermInput::expr;
    let f = |s: &mut ClusterSnapshot, p: PodInput| feas(s, &p);
    assert_eq!(
        f(&mut s, affinity_pod(vec![t("zone", "In", &["z1"])])),
        vec!["a"]
    );
    assert_eq!(
        f(&mut s, affinity_pod(vec![t("zone", "NotIn", &["z1"])])),
        vec!["b", "c"]
    );
    assert_eq!(
        f(&mut s, affinity_pod(vec![t("zone", "Exists", &[])])),
        vec!["a", "b"]
    );
    assert_eq!(
        f(&mut s, affinity_pod(vec![t("zone", "DoesNotExist", &[])])),
        vec!["c"]
    );
    assert_eq!(
        f(&mut s, affinity_pod(vec![t("gen", "Gt", &["4"])])),
        vec!["a"]
    );
    assert_eq!(
        f(&mut s, affinity_pod(vec![t("gen", "Lt", &["4"])])),
        vec!["b"]
    );
    // Terms are ORed.
    assert_eq!(
        f(
            &mut s,
            affinity_pod(vec![t("zone", "In", &["z1"]), t("gen", "Lt", &["4"])])
        ),
        vec!["a", "b"]
    );
    // Invalid Gt operand / empty term select nothing.
    let r = run(&mut s, &affinity_pod(vec![t("gen", "Gt", &["x"])]));
    assert_eq!(
        message(&s, &r),
        "0/3 nodes are available: 3 node(s) didn't match Pod's node affinity/selector."
    );
    assert!(f(&mut s, affinity_pod(vec![NodeSelectorTermInput::default()])).is_empty());
    assert!(f(&mut s, affinity_pod(Vec::new())).is_empty());
    // matchFields metadata.name.
    let mut term = NodeSelectorTermInput::default();
    term.match_fields
        .push(rk_scheduler_core::RequirementInput::new(
            "metadata.name",
            "In",
            &["c"],
        ));
    assert_eq!(f(&mut s, affinity_pod(vec![term])), vec!["c"]);
    // nodeSelector ANDs with affinity.
    let p = affinity_pod(vec![t("gen", "Exists", &[])]).node_selector("zone", "z2");
    assert_eq!(f(&mut s, p), vec!["b"]);
}

#[test]
fn node_affinity_preferred_scoring_normalizes_to_100() {
    let mut s = snap_with(&[
        node("a").label("disk", "ssd"),
        node("b").label("disk", "hdd"),
    ]);
    let mut p = PodInput::new("ns", "p");
    p.preferred_node_affinity = vec![
        (80, NodeSelectorTermInput::expr("disk", "In", &["ssd"])),
        (20, NodeSelectorTermInput::expr("disk", "Exists", &[])),
    ];
    let r = run(&mut s, &p);
    assert_eq!(chosen(&s, &r).as_deref(), Some("a"));
    let a = s.node_id("a").unwrap();
    let b = s.node_id("b").unwrap();
    assert_eq!(
        r.scratch.plugin_score(a, ScorePlugin::NodeAffinity),
        Some(100)
    );
    assert_eq!(
        r.scratch.plugin_score(b, ScorePlugin::NodeAffinity),
        Some(20)
    );
}

// ============================================================================
// InterPodAffinity
// ============================================================================

fn zoned(name: &str, zone: &str) -> NodeInput {
    node(name).label("topology.kubernetes.io/zone", zone)
}

const ZONE: &str = "topology.kubernetes.io/zone";
const HOST: &str = "kubernetes.io/hostname";

#[test]
fn pod_affinity_requires_matching_pod_in_topology_domain() {
    let mut s = snap_with(&[
        zoned("a1", "a"),
        zoned("a2", "a"),
        zoned("b1", "b"),
        node("nozone"),
    ]);
    bind(&mut s, PodInput::new("ns", "db").label("app", "db"), "a1");
    let mut p = PodInput::new("ns", "web").label("app", "web");
    p.pod_affinity.required.push(PodAffinityTermInput::new(
        ZONE,
        LabelSelectorInput::labels(&[("app", "db")]),
    ));
    let r = run(&mut s, &p);
    assert_eq!(feasible(&s, &r), vec!["a1", "a2"]);
    // Pods in another namespace do not count.
    let mut other = p.clone();
    other.namespace = "other".into();
    let r = run(&mut s, &other);
    assert_eq!(
        message(&s, &r),
        "0/4 nodes are available: 4 node(s) didn't match pod affinity rules."
    );
}

#[test]
fn pod_affinity_self_match_allows_first_pod_of_a_group() {
    let mut s = snap_with(&[zoned("a1", "a"), node("nozone")]);
    let mut p = PodInput::new("ns", "first").label("app", "cache");
    p.pod_affinity.required.push(PodAffinityTermInput::new(
        ZONE,
        LabelSelectorInput::labels(&[("app", "cache")]),
    ));
    // No matching pod anywhere + pod matches its own term: any node with the key.
    assert_eq!(feas(&mut s, &p), vec!["a1"]);
    // Without self-match the pod is unschedulable.
    let p2 = PodInput {
        labels: Vec::new(),
        ..p
    };
    assert_eq!(run(&mut s, &p2).outcome, ScheduleOutcome::Unschedulable);
}

#[test]
fn pod_anti_affinity_hostname_self_exclusion() {
    let mut s = snap_with(&[node("n1"), node("n2"), node("n3")]);
    let replica = |i: u32| {
        let mut p = PodInput::new("ns", &format!("web-{i}")).label("app", "web");
        p.pod_anti_affinity.required.push(PodAffinityTermInput::new(
            HOST,
            LabelSelectorInput::labels(&[("app", "web")]),
        ));
        p
    };
    let mut gs = GenericScheduler::new(SchedulerConfig::default());
    let mut scratch = ScheduleScratch::new();
    let mut placed = Vec::new();
    for i in 0..3 {
        let info = s.compile_pod(&replica(i)).unwrap();
        let ScheduleOutcome::Scheduled(res) = gs.schedule_pod(&s, &info, &mut scratch) else {
            panic!("replica {i} must schedule");
        };
        placed.push(s.node_name(res.node).unwrap().to_owned());
        s.assume_pod(info, res.node).unwrap();
    }
    placed.sort();
    assert_eq!(placed, vec!["n1", "n2", "n3"]);
    let info = s.compile_pod(&replica(3)).unwrap();
    assert_eq!(
        gs.schedule_pod(&s, &info, &mut scratch),
        ScheduleOutcome::Unschedulable
    );
    assert_eq!(
        scratch.diagnosis().message(s.interner()),
        "0/3 nodes are available: 3 node(s) didn't match pod anti-affinity rules."
    );
    s.verify_indexes().unwrap();
}

#[test]
fn existing_pods_anti_affinity_blocks_incoming_pod() {
    let mut s = snap_with(&[zoned("a1", "a"), zoned("b1", "b")]);
    let mut guard = PodInput::new("ns", "guard");
    guard
        .pod_anti_affinity
        .required
        .push(PodAffinityTermInput::new(
            ZONE,
            LabelSelectorInput::labels(&[("app", "noisy")]),
        ));
    bind(&mut s, guard, "a1");
    let r = run(&mut s, &PodInput::new("ns", "n").label("app", "noisy"));
    assert_eq!(feasible(&s, &r), vec!["b1"]);
    let mut only_a = PodInput::new("ns", "n").label("app", "noisy");
    only_a.required_node_affinity = Some(vec![NodeSelectorTermInput::expr(ZONE, "In", &["a"])]);
    let r = run(&mut s, &only_a);
    assert_eq!(
        message(&s, &r),
        "0/2 nodes are available: 1 node(s) didn't match Pod's node affinity/selector, \
         1 node(s) didn't satisfy existing pods anti-affinity rules."
    );
    assert!(
        r.scratch
            .diagnosis()
            .failed_plugins()
            .contains(Plugin::InterPodAffinity)
    );
}

#[test]
fn affinity_namespace_selector_and_match_label_keys() {
    let mut s = snap_with(&[zoned("a1", "a"), zoned("b1", "b")]);
    s.upsert_namespace("team-a", &[("team".into(), "a".into())]);
    s.upsert_namespace("team-b", &[("team".into(), "b".into())]);
    bind(
        &mut s,
        PodInput::new("team-a", "db").label("app", "db"),
        "a1",
    );
    bind(
        &mut s,
        PodInput::new("team-b", "db").label("app", "db"),
        "b1",
    );
    let mut p = PodInput::new("ns", "web");
    let mut term = PodAffinityTermInput::new(ZONE, LabelSelectorInput::labels(&[("app", "db")]));
    term.namespace_selector = Some(LabelSelectorInput::labels(&[("team", "b")]));
    p.pod_affinity.required.push(term);
    assert_eq!(feas(&mut s, &p), vec!["b1"]);
    // Empty namespaceSelector selects every namespace.
    if let Some(t) = p.pod_affinity.required.first_mut() {
        t.namespace_selector = Some(LabelSelectorInput::default());
    }
    assert_eq!(feas(&mut s, &p), vec!["a1", "b1"]);

    // matchLabelKeys: anti-affinity only against the same `version`.
    let mut s = snap_with(&[node("n1"), node("n2")]);
    bind(
        &mut s,
        PodInput::new("ns", "old")
            .label("app", "x")
            .label("version", "v1"),
        "n1",
    );
    let mut p = PodInput::new("ns", "new")
        .label("app", "x")
        .label("version", "v2");
    let mut term = PodAffinityTermInput::new(HOST, LabelSelectorInput::labels(&[("app", "x")]));
    term.match_label_keys = vec!["version".into()];
    p.pod_anti_affinity.required.push(term.clone());
    // Without admission the keys are ignored (never merged from live labels).
    assert_eq!(feas(&mut s, &p), vec!["n2"]);
    let mut admitted = p.clone();
    admitted.admit_match_label_keys();
    assert_eq!(feas(&mut s, &admitted), vec!["n1", "n2"]);
    // mismatchLabelKeys: repel pods of a *different* version.
    term.match_label_keys.clear();
    term.mismatch_label_keys = vec!["version".into()];
    p.pod_anti_affinity.required = vec![term];
    p.admit_match_label_keys();
    assert_eq!(feas(&mut s, &p), vec!["n2"]);
}

/// P1-8 regression: `matchLabelKeys` are merged once at admission; a later
/// label update on the running pod must not weaken its admitted required
/// anti-affinity (the kernel never re-merges from mutable live labels).
#[test]
fn match_label_keys_are_not_remerged_from_updated_labels() {
    let mut s = snap_with(&[node("n1"), node("n2")]);
    let mut guard = PodInput::new("ns", "guard")
        .label("app", "x")
        .label("revision", "v1");
    let mut term = PodAffinityTermInput::new(HOST, LabelSelectorInput::labels(&[("app", "x")]));
    term.match_label_keys = vec!["revision".into()];
    guard.pod_anti_affinity.required.push(term);
    guard.admit_match_label_keys();
    bind(&mut s, guard.clone(), "n1");
    let incoming = PodInput::new("ns", "web")
        .label("app", "x")
        .label("revision", "v1");
    assert_eq!(feas(&mut s, &incoming), vec!["n2"]);
    // The running guard is relabelled v1 -> v2 (its admitted selector is
    // unchanged): it must still repel revision=v1 pods.
    let relabelled = guard.label("revision", "v2");
    bind(&mut s, relabelled, "n1");
    assert_eq!(feas(&mut s, &incoming), vec!["n2"]);
    s.verify_indexes().unwrap();
}

#[test]
fn interpod_preferred_scoring_and_existing_hard_affinity_weight() {
    let mut s = snap_with(&[zoned("a1", "a"), zoned("b1", "b")]);
    bind(&mut s, PodInput::new("ns", "db").label("app", "db"), "b1");
    let mut p = PodInput::new("ns", "web").label("app", "web");
    p.pod_affinity.preferred.push((
        50,
        PodAffinityTermInput::new(ZONE, LabelSelectorInput::labels(&[("app", "db")])),
    ));
    let r = run(&mut s, &p);
    assert_eq!(chosen(&s, &r).as_deref(), Some("b1"));
    let a1 = s.node_id("a1").unwrap();
    let b1 = s.node_id("b1").unwrap();
    assert_eq!(
        r.scratch.plugin_score(b1, ScorePlugin::InterPodAffinity),
        Some(100)
    );
    assert_eq!(
        r.scratch.plugin_score(a1, ScorePlugin::InterPodAffinity),
        Some(0)
    );
    // Existing pod's *required* affinity towards the incoming pod adds
    // HardPodAffinityWeight even without incoming preferences.
    let mut s = snap_with(&[zoned("a1", "a"), zoned("b1", "b")]);
    let mut sticky = PodInput::new("ns", "sticky");
    sticky.pod_affinity.required.push(PodAffinityTermInput::new(
        ZONE,
        LabelSelectorInput::labels(&[("app", "web")]),
    ));
    bind(&mut s, sticky, "a1");
    let r = run(&mut s, &PodInput::new("ns", "web").label("app", "web"));
    assert_eq!(chosen(&s, &r).as_deref(), Some("a1"));
}

// ============================================================================
// PodTopologySpread
// ============================================================================

fn spread_world() -> ClusterSnapshot {
    let mut s = snap_with(&[
        zoned("a1", "a"),
        zoned("a2", "a"),
        zoned("b1", "b"),
        node("nolabel"),
    ]);
    bind(&mut s, PodInput::new("ns", "w1").label("app", "web"), "a1");
    bind(&mut s, PodInput::new("ns", "w2").label("app", "web"), "a2");
    s
}

fn spread_pod(max_skew: i32, when: &str) -> PodInput {
    PodInput::new("ns", "new").label("app", "web").spread(
        max_skew,
        ZONE,
        when,
        LabelSelectorInput::labels(&[("app", "web")]),
    )
}

#[test]
fn topology_spread_hard_max_skew_and_missing_label() {
    let mut s = spread_world();
    let r = run(&mut s, &spread_pod(1, "DoNotSchedule"));
    assert_eq!(feasible(&s, &r), vec!["b1"]);
    assert_eq!(
        message(&s, &r),
        "0/4 nodes are available: 1 node(s) didn't match pod topology spread constraints \
         (missing required label), 2 node(s) didn't match pod topology spread constraints."
    );
    // maxSkew 3 tolerates zone a (2 + 1 - 0 = 3).
    assert_eq!(
        feas(&mut s, &spread_pod(3, "DoNotSchedule")),
        vec!["a1", "a2", "b1"]
    );
    // Terminating pods and other namespaces don't count.
    let mut s = spread_world();
    let mut t = PodInput::new("ns", "w1").label("app", "web").on_node("a1");
    t.terminating = true;
    s.upsert_pod(&t).unwrap();
    bind(
        &mut s,
        PodInput::new("other", "w9").label("app", "web"),
        "b1",
    );
    // zone a = 1, zone b = 0 -> a: 1 + 1 - 0 = 2 > 1 still rejected; b ok.
    assert_eq!(feas(&mut s, &spread_pod(1, "DoNotSchedule")), vec!["b1"]);
}

#[test]
fn topology_spread_min_domains_and_inclusion_policies() {
    let mut s = spread_world();
    // minDomains 3 > 2 eligible domains -> global minimum treated as 0.
    let mut p = spread_pod(2, "DoNotSchedule");
    if let Some(c) = p.topology_spread.first_mut() {
        c.min_domains = Some(3);
    }
    // a: 2 + 1 - 0 = 3 > 2 rejected; b: 0 + 1 - 0 ok.
    assert_eq!(feas(&mut s, &p), vec!["b1"]);
    // nodeAffinityPolicy Honor (default): nodes excluded by the pod's node
    // affinity don't form domains; with only zone a eligible min = 2.
    let mut p = spread_pod(1, "DoNotSchedule");
    p.required_node_affinity = Some(vec![NodeSelectorTermInput::expr(ZONE, "In", &["a"])]);
    assert_eq!(feas(&mut s, &p), vec!["a1", "a2"]);
    // nodeAffinityPolicy Ignore: zone b counts as a 0 domain again.
    if let Some(c) = p.topology_spread.first_mut() {
        c.node_affinity_policy = Some("Ignore".into());
    }
    assert_eq!(run(&mut s, &p).outcome, ScheduleOutcome::Unschedulable);
    // nodeTaintsPolicy Honor: tainted zone-b node is excluded from domains.
    s.upsert_node(&zoned("b1", "b").taint("k", "v", "NoSchedule"))
        .unwrap();
    let mut p = spread_pod(1, "DoNotSchedule").toleration("", "Exists", "", "");
    assert_eq!(feas(&mut s, &p), vec!["b1"]);
    if let Some(c) = p.topology_spread.first_mut() {
        c.node_taints_policy = Some("Honor".into());
    }
    let p2 = PodInput {
        tolerations: Vec::new(),
        ..p
    };
    // b1 is now filtered by TaintToleration and excluded from spread domains, so
    // zone a alone is the minimum domain (2): a: 2+1-2 = 1 <= 1.
    assert_eq!(feas(&mut s, &p2), vec!["a1", "a2"]);
    s.verify_indexes().unwrap();
}

#[test]
fn topology_spread_soft_scoring_prefers_smaller_domain() {
    let mut s = spread_world();
    let r = run(&mut s, &spread_pod(1, "ScheduleAnyway"));
    assert_eq!(chosen(&s, &r).as_deref(), Some("b1"));
    let b1 = s.node_id("b1").unwrap();
    let a1 = s.node_id("a1").unwrap();
    let nolabel = s.node_id("nolabel").unwrap();
    assert_eq!(
        r.scratch.plugin_score(b1, ScorePlugin::PodTopologySpread),
        Some(100)
    );
    // weight = ln(2 + 2); a: 2*ln4 = 2.77 -> 3; b: 0. normalize: 100*(3+0-3)/3 = 0.
    assert_eq!(
        r.scratch.plugin_score(a1, ScorePlugin::PodTopologySpread),
        Some(0)
    );
    // Nodes without the key are ignored (score 0).
    assert_eq!(
        r.scratch
            .plugin_score(nolabel, ScorePlugin::PodTopologySpread),
        Some(0)
    );
    // Hostname soft constraint counts per node.
    let mut p = PodInput::new("ns", "h").label("app", "web");
    p.topology_spread.push(TopologySpreadInput {
        max_skew: 1,
        topology_key: HOST.into(),
        when_unsatisfiable: "ScheduleAnyway".into(),
        label_selector: Some(LabelSelectorInput::labels(&[("app", "web")])),
        ..TopologySpreadInput::default()
    });
    let r = run(&mut s, &p);
    let picked = chosen(&s, &r).unwrap();
    assert!(picked == "b1" || picked == "nolabel", "picked {picked}");
}

// ============================================================================
// Review regressions (precision, nominations, scoring profiles, PreFilter /
// PreScore statuses)
// ============================================================================

/// P1-6: `9Pi` vs `10Pi` stay distinct; negative requests / capacities are
/// rejected; score arithmetic never overflows at `i64::MAX` capacities.
#[test]
fn quantity_precision_negative_rejection_and_wide_score_math() {
    let pi: i128 = 1 << 50;
    let mut s = ClusterSnapshot::new();
    s.upsert_node(&node("big").allocatable("memory", 9 * pi * 1000))
        .unwrap();
    let fits = PodInput::new("ns", "nine").request_res("memory", 9 * pi * 1000);
    let too_big = PodInput::new("ns", "ten").request_res("memory", 10 * pi * 1000);
    assert_eq!(pick(&mut s, &fits).as_deref(), Some("big"));
    let r = run(&mut s, &too_big);
    assert_eq!(r.outcome, ScheduleOutcome::Unschedulable);
    assert_eq!(
        message(&s, &r),
        "0/1 nodes are available: 1 Insufficient memory."
    );
    // Negative requests never subtract from node usage: rejected at the boundary.
    let neg = PodInput::new("ns", "neg").request_res("cpu", -4000);
    assert_eq!(
        s.compile_pod(&neg).unwrap_err().kind(),
        rk_scheduler_core::ErrorKind::InvalidInput
    );
    assert!(s.upsert_pod(&neg.clone().on_node("big")).is_err());
    assert!(
        s.upsert_node(&node("neg").allocatable("cpu", -1)).is_err(),
        "negative capacity rejected"
    );
    assert!(s.node_id("neg").is_none());
    // `(capacity - requested) * 100` with capacities at int64 max.
    let huge = |name: &str| {
        NodeInput::new(name, i64::MAX, i64::MAX, 110).allocatable("memory", units(i64::MAX))
    };
    let mut s = snap_with(&[huge("h1"), huge("h2")]);
    bind(
        &mut s,
        PodInput::new("ns", "x").request(i64::MAX / 2, i64::MAX / 2),
        "h1",
    );
    let r = run(&mut s, &PodInput::new("ns", "p").request(1000, GI));
    assert_eq!(chosen(&s, &r).as_deref(), Some("h2"));
    let h1 = s.node_id("h1").unwrap();
    let h2 = s.node_id("h2").unwrap();
    assert_eq!(
        r.scratch.plugin_score(h2, ScorePlugin::NodeResourcesFit),
        Some(99)
    );
    assert_eq!(
        r.scratch.plugin_score(h1, ScorePlugin::NodeResourcesFit),
        Some(49)
    );
    // Exact i128 aggregates: many near-max pods add and remove without drift.
    for i in 0..4 {
        bind(
            &mut s,
            PodInput::new("ns", &format!("m{i}")).request(i64::MAX, i64::MAX),
            "h2",
        );
    }
    for i in 0..4 {
        assert!(s.remove_pod("ns", &format!("m{i}")));
    }
    assert_eq!(s.node_requested(h2).unwrap().0.milli_cpu, 0);
    s.verify_indexes().unwrap();
}

fn nominated(name: &str, node_name: &str, prio: i32, cpu: i64) -> PodInput {
    let mut p = PodInput::new("ns", name).request(cpu, 0).priority(prio);
    p.nominated_node_name = node_name.to_owned();
    p
}

/// P1-7: upstream `RunFilterPluginsWithNominatedPods`: a pod must pass with
/// higher-or-equal-priority nominees added AND without them.
#[test]
fn nominated_pods_reserve_capacity_for_higher_or_equal_priority() {
    let mut s = snap_with(&[NodeInput::new("n1", 1000, 8 * GI, 110)]);
    let nominee = s.compile_pod(&nominated("pre", "n1", 100, 800)).unwrap();
    s.upsert_nominated(nominee);
    assert_eq!(s.num_nominated(), 1);
    assert_eq!(s.nominated_node("uid-ns-pre"), Some("n1"));
    // Lower and equal priority cannot steal the nominated capacity.
    for prio in [0, 100] {
        let r = run(
            &mut s,
            &PodInput::new("ns", "low").request(500, 0).priority(prio),
        );
        assert_eq!(r.outcome, ScheduleOutcome::Unschedulable, "prio {prio}");
        assert_eq!(
            message(&s, &r),
            "0/1 nodes are available: 1 Insufficient cpu."
        );
    }
    // Higher priority ignores the lower-priority nomination.
    assert_eq!(
        pick(
            &mut s,
            &PodInput::new("ns", "high").request(500, 0).priority(200)
        )
        .as_deref(),
        Some("n1")
    );
    // The nominee itself is never counted against itself (same UID).
    assert_eq!(
        pick(&mut s, &nominated("pre", "n1", 100, 800)).as_deref(),
        Some("n1")
    );
    // Small pods that fit alongside the nominee still schedule.
    assert_eq!(
        pick(&mut s, &PodInput::new("ns", "tiny").request(200, 0)).as_deref(),
        Some("n1")
    );
    // Assuming the nominee drops its nomination (`DeleteNominatedPodIfExists`).
    let info = s.compile_pod(&nominated("pre", "n1", 100, 800)).unwrap();
    let n1 = s.node_id("n1").unwrap();
    s.assume_pod(info, n1).unwrap();
    assert_eq!(s.num_nominated(), 0);
    s.verify_indexes().unwrap();
    s.forget_pod("ns/pre").unwrap();

    // Anti-affinity of a nominee blocks lower-priority pods it repels (pass 1),
    // and affinity satisfied only by a nominee does not count (pass 2).
    let mut s = snap_with(&[node("n1"), node("n2")]);
    let mut guard = nominated("guard", "n1", 10, 1).label("app", "db");
    guard
        .pod_anti_affinity
        .required
        .push(PodAffinityTermInput::new(
            HOST,
            LabelSelectorInput::labels(&[("app", "web")]),
        ));
    let guard = s.compile_pod(&guard).unwrap();
    s.upsert_nominated(guard);
    // Upstream: InterPodAffinity PreFilter returns Skip for a pod with no
    // required terms and no matching existing anti-affinity, so AddPod (and
    // the nominee's anti-affinity) does not run for it.
    let web = PodInput::new("ns", "web").label("app", "web");
    assert_eq!(feas(&mut s, &web), vec!["n1", "n2"]);
    let mut web = web;
    web.pod_anti_affinity
        .required
        .push(PodAffinityTermInput::new(
            HOST,
            LabelSelectorInput::labels(&[("app", "nobody")]),
        ));
    assert_eq!(feas(&mut s, &web), vec!["n2"]);
    let r = run(
        &mut s,
        &web.clone().node_selector("kubernetes.io/hostname", "n1"),
    );
    assert_eq!(
        r.scratch
            .diagnosis()
            .count(FailReason::ExistingAntiAffinityRulesNotMatch),
        1
    );
    let mut follower = PodInput::new("ns", "f");
    follower
        .pod_affinity
        .required
        .push(PodAffinityTermInput::new(
            HOST,
            LabelSelectorInput::labels(&[("app", "db")]),
        ));
    let r = run(&mut s, &follower);
    assert_eq!(r.outcome, ScheduleOutcome::Unschedulable);
    // Spread: a matching nominee counts toward its domain in pass 1.
    let mut s = snap_with(&[zoned("a1", "a"), zoned("b1", "b")]);
    let spread_nominee = nominated("sn", "a1", 5, 1).label("app", "web");
    let spread_nominee = s.compile_pod(&spread_nominee).unwrap();
    s.upsert_nominated(spread_nominee);
    let p = PodInput::new("ns", "s").label("app", "web").spread(
        1,
        ZONE,
        "DoNotSchedule",
        LabelSelectorInput::labels(&[("app", "web")]),
    );
    assert_eq!(feas(&mut s, &p), vec!["b1"]);
    // Clearing the nomination (empty nominatedNodeName) releases it.
    let cleared = s.compile_pod(&PodInput::new("ns", "sn")).unwrap();
    s.upsert_nominated(cleared);
    assert_eq!(s.num_nominated(), 0);
    assert_eq!(feas(&mut s, &p), vec!["a1", "b1"]);
    assert!(!s.remove_nominated("uid-ns-sn"));
    s.verify_indexes().unwrap();
}

/// P2-1: `MostAllocated` bin-packs, `NodeResourcesBalancedAllocation` scores
/// the cpu/memory fraction spread, and system-default spread applies when a
/// Service/controller selector exists and the pod sets no constraints.
#[test]
fn scoring_strategies_balanced_allocation_and_default_spread() {
    let mut s = snap_with(&[node("busy"), node("idle")]);
    bind(
        &mut s,
        PodInput::new("ns", "x").request(2000, 4 * GI),
        "busy",
    );
    let info = s
        .compile_pod(&PodInput::new("ns", "p").request(1000, GI))
        .unwrap();
    let cfg = SchedulerConfig {
        scoring_strategy: rk_scheduler_core::ResourceScoringStrategy::MostAllocated,
        ..SchedulerConfig::default()
    };
    let mut gs = GenericScheduler::new(cfg);
    let mut scratch = ScheduleScratch::new();
    let ScheduleOutcome::Scheduled(r) = gs.schedule_pod(&s, &info, &mut scratch) else {
        panic!("schedulable")
    };
    assert_eq!(s.node_name(r.node), Some("busy"));
    let busy = s.node_id("busy").unwrap();
    let idle = s.node_id("idle").unwrap();
    // MostAllocated: cpu 3000*100/4000=75, mem 5Gi*100/8Gi=62 -> 68.
    assert_eq!(
        scratch.plugin_score(busy, ScorePlugin::NodeResourcesFit),
        Some(68)
    );
    // Balanced (change in balance): busy with-pod (0.75, 0.625) -> 93,
    // without (0.5, 0.5) -> 100 => 50 + (50 + 93 - 100) / 2 = 71;
    // idle with (0.25, 0.125) -> 93, without (0, 0) -> 100 => 71.
    assert_eq!(
        scratch.plugin_score(busy, ScorePlugin::NodeResourcesBalancedAllocation),
        Some(71)
    );
    assert_eq!(
        scratch.plugin_score(idle, ScorePlugin::NodeResourcesBalancedAllocation),
        Some(71)
    );
    // Default LeastAllocated picks the idle node.
    assert_eq!(
        pick(&mut s, &PodInput::new("ns", "p").request(1000, GI)).as_deref(),
        Some("idle")
    );
    // Balanced allocation prefers the node whose balance the pod improves
    // (upstream v1.37.3 change-in-balance score).
    let mut s = snap_with(&[node("cpuheavy"), node("even")]);
    bind(
        &mut s,
        PodInput::new("ns", "c").request(3000, 0),
        "cpuheavy",
    );
    bind(
        &mut s,
        PodInput::new("ns", "e").request(1000, 2 * GI),
        "even",
    );
    // Memory-only pod (+25% memory): cpuheavy (0.75, 0) -> (0.75, 0.25):
    // 62 -> 75 => 50 + (50 + 13) / 2 = 81; even (0.25, 0.25) -> (0.25, 0.5):
    // 100 -> 87 => 50 + (50 - 13) / 2 = 68.
    let r = run(&mut s, &PodInput::new("ns", "p").request(0, 2 * GI));
    let ch = s.node_id("cpuheavy").unwrap();
    let ev = s.node_id("even").unwrap();
    let bal = |n| {
        r.scratch
            .plugin_score(n, ScorePlugin::NodeResourcesBalancedAllocation)
    };
    assert_eq!((bal(ch), bal(ev)), (Some(81), Some(68)));
    // BestEffort pods skip BalancedAllocation (PreScore Skip -> 0 everywhere).
    let r = run(&mut s, &PodInput::new("ns", "be"));
    assert_eq!(
        r.scratch
            .plugin_score(ev, ScorePlugin::NodeResourcesBalancedAllocation),
        Some(0)
    );

    // System-default spread: 2 replicas on z-a nodes already; a third replica
    // (selected by its Service) prefers the empty zone.
    let mut s = snap_with(&[zoned("a1", "a"), zoned("a2", "a"), zoned("b1", "b")]);
    bind(&mut s, PodInput::new("ns", "r0").label("app", "web"), "a1");
    bind(&mut s, PodInput::new("ns", "r1").label("app", "web"), "a2");
    let mut replica = PodInput::new("ns", "r2").label("app", "web");
    assert_eq!(
        run(&mut s, &replica)
            .scratch
            .plugin_score(s.node_id("b1").unwrap(), ScorePlugin::PodTopologySpread),
        Some(0),
        "no selector -> no default constraints"
    );
    replica.default_spread_selector = Some(LabelSelectorInput::labels(&[("app", "web")]));
    let r = run(&mut s, &replica);
    assert_eq!(chosen(&s, &r).as_deref(), Some("b1"));
    assert_eq!(
        r.scratch
            .plugin_score(s.node_id("b1").unwrap(), ScorePlugin::PodTopologySpread),
        Some(100)
    );
    // Explicit constraints suppress the defaults.
    let explicit = replica.clone().spread(
        1,
        HOST,
        "ScheduleAnyway",
        LabelSelectorInput::labels(&[("other", "x")]),
    );
    let info = s.compile_pod(&explicit).unwrap();
    assert_eq!(info.spread.len(), 1);
    assert!(!info.spread_system_defaulted);
    let info = s.compile_pod(&replica).unwrap();
    assert_eq!(info.spread.len(), 2);
    assert!(info.spread_system_defaulted);
}

/// P2-5: contradictory `metadata.name In` fields are rejected once in
/// PreFilter; malformed preferred `Gt`/`Lt` operands fail PreScore.
#[test]
fn node_affinity_prefilter_conflict_and_prescore_error() {
    let mut s = snap_with(&[node("a"), node("b"), node("c")]);
    let mut p = PodInput::new("ns", "p");
    p.required_node_affinity = Some(vec![NodeSelectorTermInput {
        match_expressions: Vec::new(),
        match_fields: vec![
            rk_scheduler_core::RequirementInput::new("metadata.name", "In", &["a"]),
            rk_scheduler_core::RequirementInput::new("metadata.name", "In", &["b"]),
        ],
    }]);
    let r = run(&mut s, &p);
    assert_eq!(r.outcome, ScheduleOutcome::Unschedulable);
    assert_eq!(
        message(&s, &r),
        "0/3 nodes are available: pod affinity terms conflict."
    );
    let d = r.scratch.diagnosis();
    assert_eq!(d.count(FailReason::NodeAffinityMismatch), 0, "not per-node");
    assert!(d.failed_plugins().contains(Plugin::NodeAffinity));
    assert_eq!(
        d.prefilter_message(),
        Some(rk_scheduler_core::ERR_REASON_NODE_AFFINITY_CONFLICT)
    );

    let mut p = PodInput::new("ns", "q");
    p.preferred_node_affinity = vec![(10, NodeSelectorTermInput::expr("gen", "Gt", &["x1"]))];
    let r = run(&mut s, &p);
    assert_eq!(
        r.outcome,
        ScheduleOutcome::Error(rk_scheduler_core::ScheduleError::InvalidPreferredNodeAffinity)
    );
    // Only one feasible node: scoring (and PreScore) is skipped like upstream.
    p.node_name = "a".into();
    assert_eq!(pick(&mut s, &p).as_deref(), Some("a"));
    // Zero-weight / empty preferred terms are skipped, not errors.
    let mut p = PodInput::new("ns", "r");
    p.preferred_node_affinity = vec![
        (0, NodeSelectorTermInput::expr("gen", "Gt", &["x1"])),
        (5, NodeSelectorTermInput::default()),
    ];
    assert!(pick(&mut s, &p).is_some());
}

/// P2-7: the existing-anti-affinity check consults only the candidate's own
/// labels (many unrelated blocked pairs do not affect other nodes).
#[test]
fn existing_anti_affinity_lookup_by_node_labels() {
    let mut nodes: Vec<NodeInput> = (0..40)
        .map(|i| zoned(&format!("n{i:02}"), &format!("z{i:02}")))
        .collect();
    nodes.push(zoned("free", "zfree"));
    let mut s = snap_with(&nodes);
    for i in 0..40 {
        let mut g = PodInput::new("ns", &format!("g{i}"));
        g.pod_anti_affinity.required.push(PodAffinityTermInput::new(
            ZONE,
            LabelSelectorInput::labels(&[("app", "web")]),
        ));
        bind(&mut s, g, &format!("n{i:02}"));
    }
    let r = run(&mut s, &PodInput::new("ns", "web").label("app", "web"));
    assert_eq!(chosen(&s, &r).as_deref(), Some("free"));
    assert_eq!(
        r.scratch
            .diagnosis()
            .count(FailReason::ExistingAntiAffinityRulesNotMatch),
        40
    );
}

// ============================================================================
// Selection, determinism, percentageOfNodesToScore, snapshot accounting
// ============================================================================

#[test]
fn equal_score_ties_rotate_across_nodes_deterministically() {
    let mut s = snap_with(&[node("charlie"), node("alpha"), node("bravo")]);
    let info = s.compile_pod(&PodInput::new("ns", "p")).unwrap();
    let pick_seq = |s: &ClusterSnapshot| {
        let mut gs = GenericScheduler::new(SchedulerConfig::default());
        let mut scratch = ScheduleScratch::new();
        (0..6)
            .map(|_| {
                let ScheduleOutcome::Scheduled(r) = gs.schedule_pod(s, &info, &mut scratch) else {
                    panic!("schedulable")
                };
                let totals: Vec<i64> = scratch.node_scores().map(|(_, t)| t).collect();
                assert_eq!(totals.len(), 3);
                assert!(totals.iter().all(|&t| t == totals[0]), "all tied");
                s.node_name(r.node).unwrap().to_owned()
            })
            .collect::<Vec<_>>()
    };
    let seq = pick_seq(&s);
    let mut distinct = seq.clone();
    distinct.sort();
    distinct.dedup();
    assert_eq!(
        distinct,
        vec!["alpha", "bravo", "charlie"],
        "no permanent bias: {seq:?}"
    );
    assert_eq!(seq, pick_seq(&s), "deterministic across drivers");
}

#[test]
fn no_nodes_message_matches_upstream() {
    let mut s = ClusterSnapshot::new();
    let r = run(&mut s, &PodInput::new("ns", "p"));
    assert_eq!(r.outcome, ScheduleOutcome::Unschedulable);
    assert_eq!(message(&s, &r), "no nodes available to schedule pods");
}

#[test]
fn percentage_of_nodes_to_score_adaptive_round_robin() {
    assert_eq!(rk_scheduler_core::num_feasible_nodes_to_find(0, 50), 50);
    assert_eq!(rk_scheduler_core::num_feasible_nodes_to_find(0, 500), 230);
    assert_eq!(rk_scheduler_core::num_feasible_nodes_to_find(0, 5000), 500);
    assert_eq!(
        rk_scheduler_core::num_feasible_nodes_to_find(0, 100_000),
        5000
    );
    assert_eq!(rk_scheduler_core::num_feasible_nodes_to_find(10, 200), 100);
    let nodes: Vec<NodeInput> = (0..500).map(|i| node(&format!("n{i:03}"))).collect();
    let s = snap_with(&nodes);
    let mut s2 = s;
    let info = s2.compile_pod(&PodInput::new("ns", "p")).unwrap();
    let mut gs = GenericScheduler::new(SchedulerConfig::default());
    let mut scratch = ScheduleScratch::new();
    let ScheduleOutcome::Scheduled(r1) = gs.schedule_pod(&s2, &info, &mut scratch) else {
        panic!("schedulable")
    };
    assert_eq!(r1.evaluated_nodes, 230);
    assert_eq!(r1.feasible_nodes, 230);
    let first_window: Vec<_> = scratch.feasible_nodes().collect();
    let ScheduleOutcome::Scheduled(_) = gs.schedule_pod(&s2, &info, &mut scratch) else {
        panic!("schedulable")
    };
    let second_window: Vec<_> = scratch.feasible_nodes().collect();
    assert_ne!(
        first_window.first(),
        second_window.first(),
        "round-robin start advances"
    );
}

#[test]
fn assume_forget_confirm_and_phantom_nodes_keep_indexes_exact() {
    let mut s = snap_with(&[node("n1")]);
    let n1 = s.node_id("n1").unwrap();
    let p = PodInput::new("ns", "p")
        .request(500, GI)
        .host_port("", "TCP", 8080);
    let info = s.compile_pod(&p).unwrap();
    s.assume_pod(info.clone(), n1).unwrap();
    assert!(s.is_assumed("ns/p"));
    assert_eq!(s.node_requested(n1).unwrap().0.milli_cpu, 500);
    assert!(s.assume_pod(info, n1).is_err(), "double assume refused");
    // Informer confirms the binding: assumed flag cleared, accounting unchanged.
    s.upsert_pod(&p.clone().on_node("n1")).unwrap();
    assert!(!s.is_assumed("ns/p"));
    assert_eq!(s.node_requested(n1).unwrap().0.milli_cpu, 500);
    assert!(
        s.forget_pod("ns/p").is_err(),
        "confirmed pods cannot be forgotten"
    );
    s.verify_indexes().unwrap();
    // Pod bound to an unknown node creates a phantom slot.
    s.upsert_pod(
        &PodInput::new("ns", "ghost")
            .request(100, MI)
            .on_node("late"),
    )
    .unwrap();
    assert_eq!(s.num_nodes(), 1);
    s.verify_indexes().unwrap();
    let late = s.upsert_node(&node("late")).unwrap();
    assert_eq!(s.num_nodes(), 2);
    assert_eq!(s.node_requested(late).unwrap().0.milli_cpu, 100);
    // Removing a node with pods keeps a phantom until the pods leave.
    assert!(s.remove_node("late"));
    assert_eq!(s.num_nodes(), 1);
    assert!(s.node_id("late").is_some());
    assert!(s.remove_pod("ns", "ghost"));
    assert!(s.node_id("late").is_none());
    s.verify_indexes().unwrap();
    assert_eq!(s.digest(), s.full_scan_digest());
}

// ============================================================================
// Incremental index vs full-scan oracle (proptest)
// ============================================================================

#[derive(Clone, Debug)]
enum Op {
    UpsertNode {
        n: u8,
        zone: u8,
        taint: bool,
        cpu: u8,
    },
    RemoveNode {
        n: u8,
    },
    UpsertPod {
        p: u8,
        n: u8,
        app: u8,
        anti: bool,
        aff: bool,
        port: u8,
        cpu: u8,
    },
    RemovePod {
        p: u8,
    },
    Assume {
        p: u8,
        n: u8,
        app: u8,
        anti: bool,
    },
    Forget {
        p: u8,
    },
    Namespace {
        ns: u8,
        team: u8,
        remove: bool,
    },
    Probe {
        app: u8,
        mode: u8,
    },
}

fn op_strategy() -> impl Strategy<Value = Op> {
    prop_oneof![
        (0u8..8, 0u8..3, any::<bool>(), 1u8..8).prop_map(|(n, zone, taint, cpu)| Op::UpsertNode {
            n,
            zone,
            taint,
            cpu
        }),
        (0u8..8).prop_map(|n| Op::RemoveNode { n }),
        (
            0u8..24,
            0u8..8,
            0u8..3,
            any::<bool>(),
            any::<bool>(),
            0u8..3,
            0u8..4
        )
            .prop_map(|(p, n, app, anti, aff, port, cpu)| Op::UpsertPod {
                p,
                n,
                app,
                anti,
                aff,
                port,
                cpu
            }),
        (0u8..24).prop_map(|p| Op::RemovePod { p }),
        (0u8..24, 0u8..8, 0u8..3, any::<bool>()).prop_map(|(p, n, app, anti)| Op::Assume {
            p,
            n,
            app,
            anti
        }),
        (0u8..24).prop_map(|p| Op::Forget { p }),
        (0u8..3, 0u8..2, any::<bool>()).prop_map(|(ns, team, remove)| Op::Namespace {
            ns,
            team,
            remove
        }),
        (0u8..3, 0u8..4).prop_map(|(app, mode)| Op::Probe { app, mode }),
    ]
}

fn mk_node(n: u8, zone: u8, taint: bool, cpu: u8) -> NodeInput {
    let mut node = NodeInput::new(&format!("node-{n}"), i64::from(cpu) * 1000, 8 * GI, 16)
        .label(ZONE, &format!("z{zone}"))
        .allocatable("example.com/dev", units(4));
    if taint {
        node = node.taint("t", "", "PreferNoSchedule");
    }
    node
}

fn mk_pod(p: u8, app: u8, anti: bool, aff: bool, port: u8, cpu: u8) -> PodInput {
    let ns = format!("ns{}", p % 3);
    let mut pod = PodInput::new(&ns, &format!("pod-{p}"))
        .label("app", &format!("a{app}"))
        .request(i64::from(cpu) * 250, 256 * MI)
        .request_res("example.com/dev", units(i64::from(p % 2)));
    if port > 0 {
        pod = pod.host_port("", if port == 1 { "TCP" } else { "UDP" }, 9000);
    }
    if anti {
        pod.pod_anti_affinity
            .required
            .push(PodAffinityTermInput::new(
                HOST,
                LabelSelectorInput::labels(&[("app", "a0")]),
            ));
    }
    if aff {
        let mut term =
            PodAffinityTermInput::new(ZONE, LabelSelectorInput::labels(&[("app", "a1")]));
        term.namespace_selector = Some(LabelSelectorInput::labels(&[("team", "t1")]));
        pod.pod_affinity.preferred.push((10, term));
    }
    pod
}

fn probe(app: u8, mode: u8) -> PodInput {
    let mut p = PodInput::new("ns0", "probe")
        .label("app", &format!("a{app}"))
        .request(500, GI);
    match mode {
        0 => {
            p = p.spread(
                1,
                ZONE,
                "DoNotSchedule",
                LabelSelectorInput::labels(&[("app", "a0")]),
            );
        }
        1 => p.pod_anti_affinity.required.push(PodAffinityTermInput::new(
            HOST,
            LabelSelectorInput::labels(&[("app", "a1")]),
        )),
        2 => p.pod_affinity.preferred.push((
            40,
            PodAffinityTermInput::new(ZONE, LabelSelectorInput::labels(&[("app", "a2")])),
        )),
        _ => {
            p = p.spread(
                1,
                ZONE,
                "ScheduleAnyway",
                LabelSelectorInput::labels(&[("app", "a1")]),
            );
        }
    }
    p
}

#[derive(Default)]
struct Model {
    nodes: BTreeMap<String, NodeInput>,
    pods: BTreeMap<String, (PodInput, bool)>,
    namespaces: BTreeMap<String, Vec<(String, String)>>,
}

impl Model {
    fn rebuild(&self) -> ClusterSnapshot {
        let mut s = ClusterSnapshot::new();
        for (ns, labels) in &self.namespaces {
            s.upsert_namespace(ns, labels);
        }
        for n in self.nodes.values() {
            s.upsert_node(n).unwrap();
        }
        for (p, _) in self.pods.values() {
            s.upsert_pod(p).unwrap();
        }
        s
    }
}

fn outcome_signature(s: &mut ClusterSnapshot, pod: &PodInput) -> String {
    let r = run(s, pod);
    match r.outcome {
        ScheduleOutcome::Scheduled(res) => {
            format!("{}@{}", s.node_name(res.node).unwrap_or("?"), res.score)
        }
        ScheduleOutcome::Unschedulable => message(s, &r),
        ScheduleOutcome::Error(e) => e.message().to_owned(),
    }
}

fn apply(s: &mut ClusterSnapshot, m: &mut Model, op: &Op) {
    match *op {
        Op::UpsertNode {
            n,
            zone,
            taint,
            cpu,
        } => {
            let node = mk_node(n, zone, taint, cpu);
            s.upsert_node(&node).unwrap();
            m.nodes.insert(node.name.clone(), node);
        }
        Op::RemoveNode { n } => {
            let name = format!("node-{n}");
            assert_eq!(s.remove_node(&name), m.nodes.remove(&name).is_some());
        }
        Op::UpsertPod {
            p,
            n,
            app,
            anti,
            aff,
            port,
            cpu,
        } => {
            let pod = mk_pod(p, app, anti, aff, port, cpu).on_node(&format!("node-{n}"));
            s.upsert_pod(&pod).unwrap();
            m.pods.insert(pod.key(), (pod, false));
        }
        Op::RemovePod { p } => {
            let key = format!("ns{}/pod-{p}", p % 3);
            assert_eq!(
                s.remove_pod_key(&key).is_some(),
                m.pods.remove(&key).is_some()
            );
        }
        Op::Assume { p, n, app, anti } => {
            let name = format!("node-{n}");
            let pod = mk_pod(p, app, anti, false, 0, 1);
            let key = pod.key();
            let id = s.node_id(&name).filter(|_| m.nodes.contains_key(&name));
            let res = id.map(|id| {
                let info = s.compile_pod(&pod).unwrap();
                s.assume_pod(info, id)
            });
            let expect_ok = id.is_some() && !m.pods.contains_key(&key);
            assert_eq!(res.as_ref().is_some_and(Result::is_ok), expect_ok);
            if expect_ok {
                m.pods.insert(key, (pod.on_node(&name), true));
            }
        }
        Op::Forget { p } => {
            let key = format!("ns{}/pod-{p}", p % 3);
            let assumed = m.pods.get(&key).is_some_and(|(_, a)| *a);
            assert_eq!(s.forget_pod(&key).is_ok(), assumed);
            if assumed {
                m.pods.remove(&key);
            }
        }
        Op::Namespace { ns, team, remove } => {
            let name = format!("ns{ns}");
            if remove {
                assert_eq!(
                    s.remove_namespace(&name),
                    m.namespaces.remove(&name).is_some()
                );
            } else {
                let labels = vec![("team".to_owned(), format!("t{team}"))];
                s.upsert_namespace(&name, &labels);
                m.namespaces.insert(name, labels);
            }
        }
        Op::Probe { app, mode } => {
            let pod = probe(app, mode);
            let mut rebuilt = m.rebuild();
            assert_eq!(
                outcome_signature(s, &pod),
                outcome_signature(&mut rebuilt, &pod)
            );
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

    /// 64 cases x 24..48 ops (>= 1,500 random cluster ops): after every op the
    /// incremental indexes equal (a) the in-place full-scan oracle and (b) a
    /// snapshot rebuilt from scratch from the reference model; probe pods
    /// schedule identically on both.
    #[test]
    fn incremental_indexes_match_full_scan_oracle(ops in prop::collection::vec(op_strategy(), 24..48)) {
        let mut s = ClusterSnapshot::new();
        let mut m = Model::default();
        for op in &ops {
            apply(&mut s, &mut m, op);
            s.verify_indexes().map_err(|e| TestCaseError::fail(e.to_string()))?;
            let rebuilt = m.rebuild();
            let mut inc = s.digest();
            let mut full = rebuilt.digest();
            let mut expected_assumed: Vec<String> =
                m.pods.iter().filter(|(_, (_, a))| *a).map(|(k, _)| k.clone()).collect();
            expected_assumed.sort();
            prop_assert_eq!(&inc.assumed, &expected_assumed);
            inc.assumed.clear();
            full.assumed.clear();
            prop_assert_eq!(inc, full);
        }
    }
}

// ============================================================================
// R3 review regressions
// ============================================================================

/// R3 P1.6: CPU milli-units are never narrowed into `i64`: a `10Pi` CPU
/// request does not pass Filter on a `9Pi` CPU node (both used to clamp to
/// `i64::MAX`), and out-of-range magnitudes are a typed error.
#[test]
fn r3_ten_pi_cpu_never_fits_nine_pi_cpu_node() {
    let pi: i128 = 1 << 50;
    let mut s = ClusterSnapshot::new();
    s.upsert_node(&node("big").allocatable("cpu", 9 * pi * 1000))
        .unwrap();
    let nine = PodInput::new("ns", "nine").request_res("cpu", 9 * pi * 1000);
    let ten = PodInput::new("ns", "ten").request_res("cpu", 10 * pi * 1000);
    assert_eq!(pick(&mut s, &nine).as_deref(), Some("big"));
    let r = run(&mut s, &ten);
    assert_eq!(r.outcome, ScheduleOutcome::Unschedulable);
    assert_eq!(
        message(&s, &r),
        "0/1 nodes are available: 1 Insufficient cpu."
    );
    // Accounting stays exact past i64::MAX: once 9Pi is bound, 1m no longer fits.
    bind(&mut s, nine, "big");
    let one = PodInput::new("ns", "one").request_res("cpu", 1);
    assert_eq!(run(&mut s, &one).outcome, ScheduleOutcome::Unschedulable);
    s.verify_indexes().unwrap();
    let beyond = PodInput::new("ns", "x").request_res("cpu", rk_scheduler_core::MAX_AMOUNT + 1);
    assert_eq!(
        s.compile_pod(&beyond).unwrap_err().kind(),
        rk_scheduler_core::ErrorKind::InvalidInput
    );
}

/// R3 P2.1: upstream v1.37.3 `balancedResourceScorer` scores the change in
/// balance: for a `+20% cpu / 0% memory` pod an empty node scores 70 and a
/// node at `0% cpu / 80% memory` scores 80.
#[test]
fn r3_balanced_allocation_scores_change_in_balance() {
    let mut s = snap_with(&[node("empty"), node("memheavy")]);
    // 80% of 8Gi memory, 0 cpu.
    bind(
        &mut s,
        PodInput::new("ns", "m").request(0, 8 * GI * 4 / 5),
        "memheavy",
    );
    // +20% of 4000m cpu, 0 memory.
    let r = run(&mut s, &PodInput::new("ns", "p").request(800, 0));
    let bal = |n: &str| {
        r.scratch.plugin_score(
            s.node_id(n).unwrap(),
            ScorePlugin::NodeResourcesBalancedAllocation,
        )
    };
    assert_eq!(bal("empty"), Some(70));
    assert_eq!(bal("memheavy"), Some(80));
}

/// R4 P1.6a: `allocatable.pods` stays exact `i128` through `NodeInfo` and the
/// `NodeResourcesFit` pod-count comparison — `2^63` and `2^63 + 1` never
/// alias (no clamp to `i64::MAX`), and a huge node still admits pods.
#[test]
fn r4_allocatable_pods_is_exact_i128_through_filter() {
    let two_63: i128 = 1 << 63;
    let pods = |n: i128| NodeInput::new("x", 4000, 8 * GI, 0).allocatable("pods", n * 1000);
    let mut s = ClusterSnapshot::new();
    let mut a = pods(two_63);
    a.name = "a".into();
    let mut b = pods(two_63 + 1);
    b.name = "b".into();
    let (ia, ib) = (s.upsert_node(&a).unwrap(), s.upsert_node(&b).unwrap());
    let allowed = |id| s.node_info(id).unwrap().allowed_pods;
    assert_eq!(allowed(ia), two_63);
    assert_eq!(allowed(ib), two_63 + 1);
    assert_ne!(allowed(ia), allowed(ib), "2^63 and 2^63+1 alias");
    assert!(allowed(ia) > i128::from(i64::MAX));
    let p = PodInput::new("ns", "p").request(100, MI);
    assert_eq!(feas(&mut s, &p), vec!["a".to_owned(), "b".to_owned()]);
    // The comparison itself is exact at the small end too.
    let mut s = snap_with(&[NodeInput::new("one", 4000, 8 * GI, 1)]);
    assert_eq!(pick(&mut s, &p).as_deref(), Some("one"));
    bind(&mut s, PodInput::new("ns", "q").request(100, MI), "one");
    let r = run(&mut s, &p);
    assert_eq!(chosen(&s, &r), None);
    assert!(message(&s, &r).contains("Too many pods"));
}

// ============================================================================
// Out-of-kernel NodeExtension (Track 09 VolumeBinding / NodeVolumeLimits)
// ============================================================================

mod extension {
    use super::*;
    use rk_scheduler_core::{ExtVerdict, NodeExtension, NodeId, PluginSet};

    /// Rejects `deny` (with `reason`) and scores `bonus` by name.
    struct Ext {
        deny: &'static str,
        reason: FailReason,
        bonus: &'static str,
        filtered: Vec<String>,
    }

    impl NodeExtension for Ext {
        fn active(&self) -> bool {
            true
        }

        fn filter(&mut self, _node: NodeId, name: &str) -> ExtVerdict {
            self.filtered.push(name.to_owned());
            if name == self.deny {
                ExtVerdict::fail(self.reason)
            } else {
                ExtVerdict::PASS
            }
        }

        fn score(&mut self, _node: NodeId, name: &str) -> i64 {
            if name == self.bonus { 1_000 } else { 0 }
        }
    }

    fn with_ext(snap: &mut ClusterSnapshot, pod: &PodInput, ext: &mut Ext) -> Run {
        let info = snap.compile_pod(pod).unwrap();
        let mut scratch = ScheduleScratch::new();
        let mut sched = GenericScheduler::new(SchedulerConfig::default());
        let outcome = sched.schedule_pod_with(snap, &info, &mut scratch, ext);
        Run { outcome, scratch }
    }

    fn pod() -> PodInput {
        PodInput::new("ns", "p").request(100, 64 * MI)
    }

    #[test]
    fn extension_filters_after_fit_scores_and_diagnoses() {
        let mut snap = snap_with(&[node("a"), node("b"), NodeInput::new("tiny", 10, MI, 110)]);
        let mut ext = Ext {
            deny: "a",
            reason: FailReason::VolumeNodeConflict,
            bonus: "b",
            filtered: Vec::new(),
        };
        let r = with_ext(&mut snap, &pod(), &mut ext);
        assert_eq!(chosen(&snap, &r).as_deref(), Some("b"));
        assert!(
            !ext.filtered.iter().any(|n| n == "tiny"),
            "runs only after NodeResourcesFit"
        );

        // Deny every feasible node: upstream-format diagnosis + plugin set.
        let mut ext = Ext {
            deny: "b",
            reason: FailReason::MaxVolumeCountExceeded,
            bonus: "",
            filtered: Vec::new(),
        };
        let mut snap = snap_with(&[node("b")]);
        let r = with_ext(&mut snap, &pod(), &mut ext);
        assert!(matches!(r.outcome, ScheduleOutcome::Unschedulable));
        let msg = message(&snap, &r);
        assert_eq!(
            msg,
            "0/1 nodes are available: 1 node(s) exceed max volume count."
        );
        assert_eq!(
            r.scratch.diagnosis().failed_plugins(),
            PluginSet::of(&[Plugin::NodeVolumeLimits])
        );
        let v =
            ExtVerdict::fail(FailReason::VolumeBindConflict).with(FailReason::VolumeNodeConflict);
        assert_eq!(
            v.reasons().collect::<Vec<_>>(),
            vec![
                FailReason::VolumeNodeConflict,
                FailReason::VolumeBindConflict
            ]
        );
        assert!(!v.is_pass() && ExtVerdict::PASS.is_pass());
    }
}

// ============================================================================
// PDB-Aware DefaultPreemption
// ============================================================================

mod preemption_tests {
    use super::*;
    use rk_scheduler_core::{
        PdbInput, PreemptionOutcome, PreemptionPolicy, select_preemption_candidate,
    };

    #[test]
    fn preemption_policy_never_never_preempts_and_clears_stale_nomination() {
        let mut s = snap_with(&[NodeInput::new("n1", 2000, 4 * GI, 110)]);
        bind(
            &mut s,
            PodInput::new("ns", "low").request(1500, GI).priority(10),
            "n1",
        );

        let never_pod = s
            .compile_pod(
                &PodInput::new("ns", "hi")
                    .request(1500, GI)
                    .priority(100)
                    .preemption_policy(PreemptionPolicy::Never)
                    .nominated_on("n1"),
            )
            .unwrap();
        assert_eq!(
            select_preemption_candidate(&s, &never_pod),
            PreemptionOutcome::NoCandidate {
                clear_nomination: true
            }
        );

        let never_unnom = s
            .compile_pod(
                &PodInput::new("ns", "hi2")
                    .request(1500, GI)
                    .priority(100)
                    .preemption_policy(PreemptionPolicy::Never),
            )
            .unwrap();
        assert_eq!(
            select_preemption_candidate(&s, &never_unnom),
            PreemptionOutcome::NoCandidate {
                clear_nomination: false
            }
        );
    }

    #[test]
    fn preemption_only_evicts_strictly_lower_priority_pods() {
        let mut s = snap_with(&[NodeInput::new("n1", 2000, 4 * GI, 110)]);
        bind(
            &mut s,
            PodInput::new("ns", "eq").request(1500, GI).priority(100),
            "n1",
        );

        let p = s
            .compile_pod(&PodInput::new("ns", "hi").request(1500, GI).priority(100))
            .unwrap();
        assert_eq!(
            select_preemption_candidate(&s, &p),
            PreemptionOutcome::NoCandidate {
                clear_nomination: false
            }
        );
    }

    #[test]
    fn preemption_prefers_zero_pdb_violations_over_lower_priority_victims() {
        let mut s = snap_with(&[
            NodeInput::new("n-pdb", 2000, 4 * GI, 110),
            NodeInput::new("n-free", 2000, 4 * GI, 110),
        ]);
        // n-pdb has a very low priority pod (prio 1), protected by a strict PDB (0 allowed).
        bind(
            &mut s,
            PodInput::new("ns", "protected")
                .label("app", "db")
                .request(1500, GI)
                .priority(1),
            "n-pdb",
        );
        // n-free has a higher priority pod (prio 50) with no PDB.
        bind(
            &mut s,
            PodInput::new("ns", "unprotected")
                .label("app", "web")
                .request(1500, GI)
                .priority(50),
            "n-free",
        );
        s.upsert_pdb(&PdbInput::new(
            "ns",
            "db-pdb",
            LabelSelectorInput::labels(&[("app", "db")]),
            0,
        ));

        let hi = s
            .compile_pod(&PodInput::new("ns", "hi").request(1500, GI).priority(100))
            .unwrap();
        let PreemptionOutcome::Preempt(cand) = select_preemption_candidate(&s, &hi) else {
            panic!("expected preemption candidate");
        };
        assert_eq!(cand.node_name, "n-free");
        assert_eq!(cand.num_pdb_violations, 0);
        assert_eq!(cand.victims.len(), 1);
        assert_eq!(cand.victims[0].name, "unprotected");
    }

    #[test]
    fn preemption_decrements_all_matching_pdbs_simultaneously() {
        // Node n1 has 2 pods (v1, v2): v1 matches BOTH pdb-a (allowed=1) and pdb-b (allowed=1).
        // v2 matches pdb-b (allowed=1). Preemptor needs BOTH v1 and v2 evicted ->
        // evicting v1 decrements BOTH pdb-a (1->0) and pdb-b (1->0), so evicting v2
        // MUST record 1 PDB violation on pdb-b!
        // Node n2 has 1 pod (v3) with higher priority (prio 40) and 0 PDBs -> 0 violations -> wins!
        let mut s = snap_with(&[
            NodeInput::new("n1", 2000, 4 * GI, 110),
            NodeInput::new("n2", 2000, 4 * GI, 110),
        ]);
        bind(
            &mut s,
            PodInput::new("ns", "v1")
                .label("a", "1")
                .label("b", "1")
                .request(1000, GI)
                .priority(10),
            "n1",
        );
        bind(
            &mut s,
            PodInput::new("ns", "v2")
                .label("b", "1")
                .request(1000, GI)
                .priority(5),
            "n1",
        );
        bind(
            &mut s,
            PodInput::new("ns", "v3").request(2000, GI).priority(40),
            "n2",
        );
        s.upsert_pdb(&PdbInput::new(
            "ns",
            "pdb-a",
            LabelSelectorInput::labels(&[("a", "1")]),
            1,
        ));
        s.upsert_pdb(&PdbInput::new(
            "ns",
            "pdb-b",
            LabelSelectorInput::labels(&[("b", "1")]),
            1,
        ));

        let hi = s
            .compile_pod(&PodInput::new("ns", "hi").request(2000, GI).priority(100))
            .unwrap();
        let PreemptionOutcome::Preempt(cand) = select_preemption_candidate(&s, &hi) else {
            panic!("expected preemption candidate");
        };
        assert_eq!(cand.node_name, "n2");
        assert_eq!(cand.num_pdb_violations, 0);

        // Remove n2 so n1 must be picked, and verify n1 reports exactly 1 PDB violation.
        s.remove_node("n2");
        let PreemptionOutcome::Preempt(cand_n1) = select_preemption_candidate(&s, &hi) else {
            panic!("expected n1 candidate");
        };
        assert_eq!(cand_n1.node_name, "n1");
        assert_eq!(cand_n1.victims.len(), 2);
        assert_eq!(cand_n1.num_pdb_violations, 1);
    }

    #[test]
    fn preemption_upstream_pdb_preclassified_reprieve_order() {
        // Single node (3000m CPU) with 3 pods of 1000m each; preemptor needs 2000m (2 pods).
        // v_high (prio 50, no PDB), v_mid (prio 30, pdb-a), v_low (prio 10, pdb-a);
        // pdb-a allows 1 disruption. Upstream `filterPodsWithPDBViolation`
        // walks pods in importance order: v_mid consumes the budget, so only
        // v_low is "violating" and is reprieved first; v_high and v_mid are
        // the victims with 0 counted violations.
        let mut s = snap_with(&[NodeInput::new("n1", 3000, 8 * GI, 110)]);
        bind(
            &mut s,
            PodInput::new("ns", "v-high").request(1000, GI).priority(50),
            "n1",
        );
        bind(
            &mut s,
            PodInput::new("ns", "v-mid")
                .label("g", "a")
                .request(1000, GI)
                .priority(30),
            "n1",
        );
        bind(
            &mut s,
            PodInput::new("ns", "v-low")
                .label("g", "a")
                .request(1000, GI)
                .priority(10),
            "n1",
        );
        s.upsert_pdb(&PdbInput::new(
            "ns",
            "pdb-a",
            LabelSelectorInput::labels(&[("g", "a")]),
            1,
        ));

        let hi = s
            .compile_pod(&PodInput::new("ns", "hi").request(2000, GI).priority(100))
            .unwrap();
        let PreemptionOutcome::Preempt(cand) = select_preemption_candidate(&s, &hi) else {
            panic!("expected preemption candidate");
        };
        assert_eq!(cand.num_pdb_violations, 0);
        let names: Vec<&str> = cand.victims.iter().map(|v| v.name.as_str()).collect();
        assert_eq!(names, vec!["v-high", "v-mid"]);
        assert_eq!(cand.sum_victim_priorities, 80 + 2 * (1i64 << 31));
        assert_eq!(cand.max_victim_priority, 50);

        // A pod already in `status.disruptedPods` is not decremented again:
        // with v-mid listed, v-low no longer violates and the plain
        // importance order applies (lowest-priority pods are victims).
        let mut pdb = PdbInput::new("ns", "pdb-a", LabelSelectorInput::labels(&[("g", "a")]), 0);
        pdb.disrupted_pods = vec!["v-mid".to_owned(), "v-low".to_owned()];
        s.upsert_pdb(&pdb);
        let PreemptionOutcome::Preempt(cand) = select_preemption_candidate(&s, &hi) else {
            panic!("expected preemption candidate");
        };
        assert_eq!(cand.num_pdb_violations, 0);
        let names: Vec<&str> = cand.victims.iter().map(|v| v.name.as_str()).collect();
        assert_eq!(names, vec!["v-mid", "v-low"]);
    }

    #[test]
    fn preemption_pick_one_node_exact_tiebreak_hierarchy() {
        // 1. Lowest max victim priority wins.
        {
            let mut s = snap_with(&[
                NodeInput::new("n1", 2000, 4 * GI, 110),
                NodeInput::new("n2", 2000, 4 * GI, 110),
            ]);
            bind(
                &mut s,
                PodInput::new("ns", "p1").request(2000, GI).priority(30),
                "n1",
            );
            bind(
                &mut s,
                PodInput::new("ns", "p2").request(1000, GI).priority(20),
                "n2",
            );
            bind(
                &mut s,
                PodInput::new("ns", "p3").request(1000, GI).priority(20),
                "n2",
            );
            let hi = s
                .compile_pod(&PodInput::new("ns", "hi").request(2000, GI).priority(100))
                .unwrap();
            let PreemptionOutcome::Preempt(c) = select_preemption_candidate(&s, &hi) else {
                panic!("expected candidate");
            };
            assert_eq!(
                c.node_name, "n2",
                "max priority 20 beats 30 even with 2 victims"
            );
        }
        // 2. Equal max priority -> lowest sum of priorities wins.
        {
            let mut s = snap_with(&[
                NodeInput::new("n1", 2000, 4 * GI, 110),
                NodeInput::new("n2", 2000, 4 * GI, 110),
            ]);
            bind(
                &mut s,
                PodInput::new("ns", "a1").request(1000, GI).priority(20),
                "n1",
            );
            bind(
                &mut s,
                PodInput::new("ns", "a2").request(1000, GI).priority(15),
                "n1",
            );
            bind(
                &mut s,
                PodInput::new("ns", "b1").request(1000, GI).priority(20),
                "n2",
            );
            bind(
                &mut s,
                PodInput::new("ns", "b2").request(1000, GI).priority(5),
                "n2",
            );
            let hi = s
                .compile_pod(&PodInput::new("ns", "hi").request(2000, GI).priority(100))
                .unwrap();
            let PreemptionOutcome::Preempt(c) = select_preemption_candidate(&s, &hi) else {
                panic!("expected candidate");
            };
            assert_eq!(c.node_name, "n2", "sum 25 beats sum 35");
        }
        // 3. Equal max & sum -> fewest victims wins.
        {
            let mut s = snap_with(&[
                NodeInput::new("n1", 2000, 4 * GI, 110),
                NodeInput::new("n2", 2000, 4 * GI, 110),
            ]);
            bind(
                &mut s,
                PodInput::new("ns", "a1").request(1000, GI).priority(20),
                "n1",
            );
            bind(
                &mut s,
                PodInput::new("ns", "a2").request(1000, GI).priority(0),
                "n1",
            );
            bind(
                &mut s,
                PodInput::new("ns", "b1").request(2000, GI).priority(20),
                "n2",
            );
            let hi = s
                .compile_pod(&PodInput::new("ns", "hi").request(2000, GI).priority(100))
                .unwrap();
            let PreemptionOutcome::Preempt(c) = select_preemption_candidate(&s, &hi) else {
                panic!("expected candidate");
            };
            assert_eq!(c.node_name, "n2", "1 victim beats 2 victims");
        }
        // 4. Equal max, sum, count -> latest startTime (younger pod) wins.
        {
            let mut s = snap_with(&[
                NodeInput::new("n1", 2000, 4 * GI, 110),
                NodeInput::new("n2", 2000, 4 * GI, 110),
            ]);
            bind(
                &mut s,
                PodInput::new("ns", "older")
                    .request(2000, GI)
                    .priority(10)
                    .start_time(1_700_000_000),
                "n1",
            );
            bind(
                &mut s,
                PodInput::new("ns", "younger")
                    .request(2000, GI)
                    .priority(10)
                    .start_time(1_700_005_000),
                "n2",
            );
            let hi = s
                .compile_pod(&PodInput::new("ns", "hi").request(2000, GI).priority(100))
                .unwrap();
            let PreemptionOutcome::Preempt(c) = select_preemption_candidate(&s, &hi) else {
                panic!("expected candidate");
            };
            assert_eq!(c.node_name, "n2", "younger victim preferred");
        }
    }

    #[test]
    fn preemption_handles_terminating_pods_and_existing_nomination() {
        let mut s = snap_with(&[
            NodeInput::new("n1", 2000, 4 * GI, 110),
            NodeInput::new("n2", 2000, 4 * GI, 110),
        ]);
        // Terminating, but NOT because of scheduler preemption (no
        // DisruptionTarget=True/PreemptionByScheduler): never keeps a nomination.
        let mut term = PodInput::new("ns", "dying").request(2000, GI).priority(10);
        term.terminating = true;
        bind(&mut s, term.clone(), "n1");
        bind(
            &mut s,
            PodInput::new("ns", "live").request(2000, GI).priority(10),
            "n2",
        );

        // Fresh preemptor: picks n1 with ZERO new victims (waiting on dying pod).
        let hi = s
            .compile_pod(&PodInput::new("ns", "hi").request(2000, GI).priority(100))
            .unwrap();
        let PreemptionOutcome::Preempt(c) = select_preemption_candidate(&s, &hi) else {
            panic!("expected 0-victim nomination on n1");
        };
        assert_eq!(c.node_name, "n1");
        assert!(c.victims.is_empty());

        let hi_nom = s
            .compile_pod(
                &PodInput::new("ns", "hi")
                    .request(2000, GI)
                    .priority(100)
                    .nominated_on("n1"),
            )
            .unwrap();
        assert!(matches!(
            select_preemption_candidate(&s, &hi_nom),
            PreemptionOutcome::Preempt(_)
        ));

        // Already nominated on n1 while the pod we preempted is still
        // terminating -> KeepNomination.
        s.remove_pod("ns", "dying");
        bind(&mut s, term.terminating_by_preemption(), "n1");
        let hi_nom = s
            .compile_pod(
                &PodInput::new("ns", "hi")
                    .request(2000, GI)
                    .priority(100)
                    .nominated_on("n1"),
            )
            .unwrap();
        assert_eq!(
            select_preemption_candidate(&s, &hi_nom),
            PreemptionOutcome::KeepNomination {
                node_name: "n1".to_owned()
            }
        );

        // Once n1 becomes unschedulable and n2 has no lower-priority pods, stale nomination clears.
        s.upsert_node(&NodeInput::new("n1", 2000, 4 * GI, 110).unschedulable(true))
            .unwrap();
        s.remove_pod("ns", "live");
        bind(
            &mut s,
            PodInput::new("ns", "equal").request(2000, GI).priority(100),
            "n2",
        );
        assert_eq!(
            select_preemption_candidate(&s, &hi_nom),
            PreemptionOutcome::NoCandidate {
                clear_nomination: true
            }
        );
    }

    #[test]
    fn preemption_full_filter_host_port_anti_affinity_and_nominated_reservation() {
        // HostPort preemption + higher-priority nominee blocking lower-priority preemption.
        let mut s = snap_with(&[NodeInput::new("n1", 4000, 8 * GI, 110)]);
        bind(
            &mut s,
            PodInput::new("ns", "port-holder")
                .request(500, GI)
                .host_port("", "TCP", 80)
                .priority(10),
            "n1",
        );
        let p = s
            .compile_pod(
                &PodInput::new("ns", "web")
                    .request(500, GI)
                    .host_port("", "TCP", 80)
                    .priority(50),
            )
            .unwrap();
        let PreemptionOutcome::Preempt(c) = select_preemption_candidate(&s, &p) else {
            panic!("expected hostPort preemption");
        };
        assert_eq!(c.victims.len(), 1);
        assert_eq!(c.victims[0].name, "port-holder");

        // Nominate a higher-priority pod (prio 200) consuming 3800m CPU on n1:
        // a medium-priority pod (prio 50) requesting 500m CANNOT preempt port-holder to fit on n1!
        let big_nom = s
            .compile_pod(
                &PodInput::new("ns", "big-nom")
                    .request(3800, GI)
                    .priority(200)
                    .nominated_on("n1"),
            )
            .unwrap();
        s.upsert_nominated(big_nom);
        assert_eq!(
            select_preemption_candidate(&s, &p),
            PreemptionOutcome::NoCandidate {
                clear_nomination: false
            }
        );

        // InterPodAntiAffinity preemption.
        let mut s2 = snap_with(&[NodeInput::new("n1", 4000, 8 * GI, 110)]);
        bind(
            &mut s2,
            PodInput::new("ns", "blocker")
                .label("app", "cache")
                .request(500, GI)
                .priority(10),
            "n1",
        );
        let mut p_anti = PodInput::new("ns", "hi-cache")
            .label("app", "cache")
            .request(500, GI)
            .priority(100);
        p_anti
            .pod_anti_affinity
            .required
            .push(PodAffinityTermInput::new(
                "kubernetes.io/hostname",
                LabelSelectorInput::labels(&[("app", "cache")]),
            ));
        let p_anti_info = s2.compile_pod(&p_anti).unwrap();
        let PreemptionOutcome::Preempt(c2) = select_preemption_candidate(&s2, &p_anti_info) else {
            panic!("expected anti-affinity preemption");
        };
        assert_eq!(c2.victims.len(), 1);
        assert_eq!(c2.victims[0].name, "blocker");
    }
}

// ============================================================================
// DRA Structured Parameters Core Allocator
// ============================================================================

mod dra_tests {
    use super::*;
    use rk_scheduler_core::{
        AcceptAllSelectors, DeviceClassInput, DraAllocationMode, DraAttributeValue,
        DraConstraintInput, DraConsumerRef, DraDeviceInput, DraDeviceTaint, DraDeviceToleration,
        DraNodeSelection, DraRequestInput, DraRequestMode, DraState, DraSubRequestInput,
        ExtVerdict, NodeExtension, NodeId, PodDraClaimRef, PreemptionOutcome,
        RESOURCE_CLAIM_MAX_RESERVED_FOR, ResourceClaimInput, ResourceSliceInput,
        select_preemption_candidate_with,
    };
    use rk_scheduler_core::{DraCapacity, DraPodAllocationPlan, DraPodPreFilter, NANO};

    fn alloc(
        dra: &DraState,
        snap: &ClusterSnapshot,
        node: NodeId,
        pf: &DraPodPreFilter,
    ) -> Result<DraPodAllocationPlan, FailReason> {
        dra.allocate_for_node(snap, node, pf, &[], &mut AcceptAllSelectors)
            .map_err(|e| e.fail_reason())
    }

    fn gpu_dev(name: &str, model: &str, mem_gi: i64, nvlink_domain: &str) -> DraDeviceInput {
        DraDeviceInput {
            name: name.to_owned(),
            attributes: vec![
                (
                    "model".to_owned(),
                    DraAttributeValue::String(model.to_owned()),
                ),
                (
                    "nvlink".to_owned(),
                    DraAttributeValue::String(nvlink_domain.to_owned()),
                ),
            ],
            capacity: vec![DraCapacity::new(
                "memory",
                i128::from(mem_gi * GI) * NANO,
                &format!("{mem_gi}Gi"),
            )],
            ..DraDeviceInput::default()
        }
    }

    fn exact_req(name: &str, class: &str, mode: DraAllocationMode) -> DraRequestInput {
        DraRequestInput {
            name: name.to_owned(),
            mode: DraRequestMode::Exactly(DraSubRequestInput {
                device_class_name: class.to_owned(),
                allocation_mode: mode,
                ..DraSubRequestInput::default()
            }),
        }
    }

    #[test]
    fn dra_pool_generation_ignores_stale_generations() {
        let snap = snap_with(&[node("n1")]);
        let n1 = snap.node_id("n1").unwrap();
        let mut dra = DraState::new();
        dra.upsert_device_class(DeviceClassInput {
            name: "gpu".to_owned(),
            cel_selectors: Vec::new(),
        });
        dra.upsert_resource_slice(ResourceSliceInput {
            name: "slice-old".to_owned(),
            driver: "gpu.example.com".to_owned(),
            pool_name: "n1".to_owned(),
            pool_generation: 1,
            resource_slice_count: 1,
            node_selection: DraNodeSelection::NodeName("n1".to_owned()),
            devices: vec![gpu_dev("old-gpu", "V100", 16, "d0")],
        });
        dra.upsert_resource_slice(ResourceSliceInput {
            name: "slice-new".to_owned(),
            driver: "gpu.example.com".to_owned(),
            pool_name: "n1".to_owned(),
            pool_generation: 2,
            resource_slice_count: 1,
            node_selection: DraNodeSelection::NodeName("n1".to_owned()),
            devices: vec![gpu_dev("new-gpu", "H100", 80, "d1")],
        });
        dra.upsert_resource_claim(ResourceClaimInput {
            namespace: "ns".to_owned(),
            name: "c1".to_owned(),
            uid: "uid-c1".to_owned(),
            requests: vec![exact_req("r1", "gpu", DraAllocationMode::ExactCount(1))],
            ..ResourceClaimInput::default()
        });

        let pf = dra
            .prefilter_pod(
                "pod-1",
                &[PodDraClaimRef {
                    pod_claim_name: "g".to_owned(),
                    claim_key: "ns/c1".to_owned(),
                    from_template: false,
                }],
            )
            .unwrap();
        let plan = alloc(&dra, &snap, n1, &pf).unwrap();
        assert_eq!(plan.new_allocations.len(), 1);
        assert_eq!(plan.new_allocations[0].1.results.len(), 1);
        assert_eq!(plan.new_allocations[0].1.results[0].device, "new-gpu");
    }

    #[test]
    fn dra_node_visibility_and_match_distinct_constraints_and_all_mode() {
        let snap = snap_with(&[
            node("n1").label("rack", "r1"),
            node("n2").label("rack", "r2"),
        ]);
        let n1 = snap.node_id("n1").unwrap();
        let n2 = snap.node_id("n2").unwrap();
        let mut dra = DraState::new();
        dra.upsert_device_class(DeviceClassInput {
            name: "gpu".to_owned(),
            cel_selectors: Vec::new(),
        });
        // Rack-r1 selector pool with 3 GPUs: g0 (nvlink=d0), g1 (nvlink=d1), g2 (nvlink=d1).
        dra.upsert_resource_slice(ResourceSliceInput {
            name: "rack-r1-slice".to_owned(),
            driver: "gpu.example.com".to_owned(),
            pool_name: "rack-r1".to_owned(),
            pool_generation: 1,
            resource_slice_count: 1,
            node_selection: DraNodeSelection::NodeSelector(vec![NodeSelectorTermInput::expr(
                "rack",
                "In",
                &["r1"],
            )]),
            devices: vec![
                gpu_dev("g0", "A100", 40, "d0"),
                gpu_dev("g1", "A100", 40, "d1"),
                gpu_dev("g2", "H100", 80, "d1"),
            ],
        });

        // Claim requesting 2 GPUs with matchAttribute gpu.example.com/nvlink AND
        // distinctAttribute gpu.example.com/model -> ONLY (g1, g2) satisfies both!
        dra.upsert_resource_claim(ResourceClaimInput {
            namespace: "ns".to_owned(),
            name: "pair".to_owned(),
            uid: "uid-pair".to_owned(),
            requests: vec![exact_req("r", "gpu", DraAllocationMode::ExactCount(2))],
            constraints: vec![
                DraConstraintInput {
                    requests: vec!["r".to_owned()],
                    match_attribute: Some("gpu.example.com/nvlink".to_owned()),
                    distinct_attribute: None,
                },
                DraConstraintInput {
                    requests: vec!["r".to_owned()],
                    match_attribute: None,
                    distinct_attribute: Some("gpu.example.com/model".to_owned()),
                },
            ],
            ..ResourceClaimInput::default()
        });

        let pf = dra
            .prefilter_pod(
                "pod-1",
                &[PodDraClaimRef {
                    pod_claim_name: "g".to_owned(),
                    claim_key: "ns/pair".to_owned(),
                    from_template: false,
                }],
            )
            .unwrap();
        // Not visible on n2 (rack=r2).
        assert_eq!(
            alloc(&dra, &snap, n2, &pf),
            Err(FailReason::DraCannotAllocate)
        );
        let plan = alloc(&dra, &snap, n1, &pf).unwrap();
        let devs: Vec<&str> = plan.new_allocations[0]
            .1
            .results
            .iter()
            .map(|r| r.device.as_str())
            .collect();
        assert_eq!(devs, vec!["g1", "g2"]);
        // Pool had NodeSelector(rack In [r1]): preserved on allocation nodeSelector.
        assert_eq!(
            plan.new_allocations[0].1.node_selector,
            Some(vec![NodeSelectorTermInput::expr("rack", "In", &["r1"])])
        );

        // AllocationMode::All grabs all 3 GPUs on n1.
        dra.upsert_resource_claim(ResourceClaimInput {
            namespace: "ns".to_owned(),
            name: "all-gpus".to_owned(),
            uid: "uid-all".to_owned(),
            requests: vec![exact_req("all", "gpu", DraAllocationMode::All)],
            ..ResourceClaimInput::default()
        });
        let pf_all = dra
            .prefilter_pod(
                "pod-2",
                &[PodDraClaimRef {
                    pod_claim_name: "g".to_owned(),
                    claim_key: "ns/all-gpus".to_owned(),
                    from_template: false,
                }],
            )
            .unwrap();
        let plan_all = alloc(&dra, &snap, n1, &pf_all).unwrap();
        assert_eq!(plan_all.new_allocations[0].1.results.len(), 3);
    }

    #[test]
    fn dra_exclusive_reserve_unreserve_admin_access_multi_alloc_and_first_available() {
        let snap = snap_with(&[node("n1")]);
        let n1 = snap.node_id("n1").unwrap();
        let mut dra = DraState::new();
        dra.upsert_device_class(DeviceClassInput {
            name: "gpu".to_owned(),
            cel_selectors: Vec::new(),
        });
        let mut shared = gpu_dev("g-shared", "T4", 16, "d0");
        shared.allow_multiple_allocations = true;
        let mut tainted = gpu_dev("g-tainted", "A100", 80, "d1");
        tainted.taints.push(DraDeviceTaint {
            key: "maintenance".to_owned(),
            value: "true".to_owned(),
            effect: "NoSchedule".to_owned(),
        });
        dra.upsert_resource_slice(ResourceSliceInput {
            name: "s1".to_owned(),
            driver: "gpu.example.com".to_owned(),
            pool_name: "n1".to_owned(),
            pool_generation: 1,
            resource_slice_count: 1,
            node_selection: DraNodeSelection::NodeName("n1".to_owned()),
            devices: vec![gpu_dev("g-excl", "A100", 40, "d0"), shared, tainted],
        });

        // Claim 1: requests 40Gi (only g-excl fits; g-tainted has untolerated taint, g-shared has 16Gi).
        let mk_40g_claim = |name: &str, admin: bool| ResourceClaimInput {
            namespace: "ns".to_owned(),
            name: name.to_owned(),
            uid: format!("uid-{name}"),
            requests: vec![DraRequestInput {
                name: "r".to_owned(),
                mode: DraRequestMode::Exactly(DraSubRequestInput {
                    device_class_name: "gpu".to_owned(),
                    allocation_mode: DraAllocationMode::ExactCount(1),
                    admin_access: admin,
                    capacity_requests: vec![("memory".to_owned(), i128::from(40 * GI) * NANO)],
                    ..DraSubRequestInput::default()
                }),
            }],
            ..ResourceClaimInput::default()
        };
        dra.upsert_resource_claim(mk_40g_claim("c1", false));
        dra.upsert_resource_claim(mk_40g_claim("c2", false));
        dra.upsert_resource_claim(mk_40g_claim("c-admin", true));

        let pf1 = dra
            .prefilter_pod(
                "pod-1",
                &[PodDraClaimRef {
                    pod_claim_name: "g".to_owned(),
                    claim_key: "ns/c1".to_owned(),
                    from_template: false,
                }],
            )
            .unwrap();
        let plan1 = alloc(&dra, &snap, n1, &pf1).unwrap();
        assert_eq!(plan1.new_allocations[0].1.results[0].device, "g-excl");

        // Reserve c1 in memory: c2 must now be blocked (no double-booking!).
        let consumer1 = DraConsumerRef {
            api_group: String::new(),
            resource: "pods".to_owned(),
            name: "p1".to_owned(),
            uid: "pod-1".to_owned(),
        };
        dra.reserve("pod-1", 1, &consumer1, &plan1).unwrap();

        let pf2 = dra
            .prefilter_pod(
                "pod-2",
                &[PodDraClaimRef {
                    pod_claim_name: "g".to_owned(),
                    claim_key: "ns/c2".to_owned(),
                    from_template: false,
                }],
            )
            .unwrap();
        assert_eq!(
            alloc(&dra, &snap, n1, &pf2),
            Err(FailReason::DraCannotAllocate)
        );

        // adminAccess claim CAN still allocate g-excl even while exclusively reserved!
        let pf_admin = dra
            .prefilter_pod(
                "pod-admin",
                &[PodDraClaimRef {
                    pod_claim_name: "g".to_owned(),
                    claim_key: "ns/c-admin".to_owned(),
                    from_template: false,
                }],
            )
            .unwrap();
        let plan_admin = alloc(&dra, &snap, n1, &pf_admin).unwrap();
        assert_eq!(plan_admin.new_allocations[0].1.results[0].device, "g-excl");
        assert!(plan_admin.new_allocations[0].1.results[0].admin_access);

        // FirstAvailable: sub1 asks for 80Gi without taint toleration (fails), sub2 tolerates taint -> wins!
        dra.upsert_resource_claim(ResourceClaimInput {
            namespace: "ns".to_owned(),
            name: "c-fa".to_owned(),
            uid: "uid-fa".to_owned(),
            requests: vec![DraRequestInput {
                name: "pick".to_owned(),
                mode: DraRequestMode::FirstAvailable(vec![
                    DraSubRequestInput {
                        name: "clean-80g".to_owned(),
                        device_class_name: "gpu".to_owned(),
                        allocation_mode: DraAllocationMode::ExactCount(1),
                        capacity_requests: vec![("memory".to_owned(), i128::from(80 * GI) * NANO)],
                        ..DraSubRequestInput::default()
                    },
                    DraSubRequestInput {
                        name: "tainted-80g".to_owned(),
                        device_class_name: "gpu".to_owned(),
                        allocation_mode: DraAllocationMode::ExactCount(1),
                        capacity_requests: vec![("memory".to_owned(), i128::from(80 * GI) * NANO)],
                        tolerations: vec![DraDeviceToleration {
                            key: "maintenance".to_owned(),
                            operator: "Exists".to_owned(),
                            value: String::new(),
                            effect: "NoSchedule".to_owned(),
                            toleration_seconds: None,
                        }],
                        ..DraSubRequestInput::default()
                    },
                ]),
            }],
            ..ResourceClaimInput::default()
        });
        let pf_fa = dra
            .prefilter_pod(
                "pod-fa",
                &[PodDraClaimRef {
                    pod_claim_name: "g".to_owned(),
                    claim_key: "ns/c-fa".to_owned(),
                    from_template: false,
                }],
            )
            .unwrap();
        let plan_fa = alloc(&dra, &snap, n1, &pf_fa).unwrap();
        assert_eq!(
            plan_fa.new_allocations[0].1.results[0].request,
            "pick/tainted-80g"
        );
        assert_eq!(plan_fa.new_allocations[0].1.results[0].device, "g-tainted");

        // Unreserve pod-1 -> c2 can now allocate g-excl!
        assert!(dra.unreserve("pod-1", 1));
        let plan2 = alloc(&dra, &snap, n1, &pf2).unwrap();
        assert_eq!(plan2.new_allocations[0].1.results[0].device, "g-excl");
    }

    #[test]
    fn dra_reserved_for_limit_and_preemption_device_reclamation() {
        let mut snap = snap_with(&[node("n1")]);
        let n1 = snap.node_id("n1").unwrap();
        let mut dra = DraState::new();
        dra.upsert_device_class(DeviceClassInput {
            name: "gpu".to_owned(),
            cel_selectors: Vec::new(),
        });
        dra.upsert_resource_slice(ResourceSliceInput {
            name: "s1".to_owned(),
            driver: "gpu.example.com".to_owned(),
            pool_name: "n1".to_owned(),
            pool_generation: 1,
            resource_slice_count: 1,
            node_selection: DraNodeSelection::NodeName("n1".to_owned()),
            devices: vec![gpu_dev("g0", "A100", 40, "d0")],
        });

        // Claim with 256 consumers rejects a 257th consumer.
        let full_consumers: Vec<DraConsumerRef> = (0..RESOURCE_CLAIM_MAX_RESERVED_FOR)
            .map(|i| DraConsumerRef {
                api_group: String::new(),
                resource: "pods".to_owned(),
                name: format!("p-{i}"),
                uid: format!("u-{i}"),
            })
            .collect();
        dra.upsert_resource_claim(ResourceClaimInput {
            namespace: "ns".to_owned(),
            name: "full".to_owned(),
            uid: "uid-full".to_owned(),
            allocation: Some(rk_scheduler_core::DraClaimAllocation {
                results: Vec::new(),
                node_selector: None,
            }),
            reserved_for: full_consumers,
            ..ResourceClaimInput::default()
        });
        assert_eq!(
            dra.prefilter_pod(
                "u-new",
                &[PodDraClaimRef {
                    pod_claim_name: "g".to_owned(),
                    claim_key: "ns/full".to_owned(),
                    from_template: false,
                }],
            ),
            Err(FailReason::DraReservedForFull)
        );

        // Low-priority pod holds exclusive GPU g0 via claim `low-claim`.
        let low = PodInput::new("ns", "low").request(500, GI).priority(10);
        let low_uid = low.uid.clone();
        bind(&mut snap, low, "n1");
        dra.upsert_resource_claim(ResourceClaimInput {
            namespace: "ns".to_owned(),
            name: "low-claim".to_owned(),
            uid: "uid-low".to_owned(),
            allocation: Some(rk_scheduler_core::DraClaimAllocation {
                results: vec![rk_scheduler_core::DraAllocatedDevice {
                    request: "r".to_owned(),
                    driver: "gpu.example.com".to_owned(),
                    pool: "n1".to_owned(),
                    device: "g0".to_owned(),
                    admin_access: false,
                    share_id: None,
                    ..rk_scheduler_core::DraAllocatedDevice::default()
                }],
                node_selector: None,
            }),
            reserved_for: vec![DraConsumerRef {
                api_group: String::new(),
                resource: "pods".to_owned(),
                name: "low".to_owned(),
                uid: low_uid,
            }],
            ..ResourceClaimInput::default()
        });
        dra.upsert_resource_claim(ResourceClaimInput {
            namespace: "ns".to_owned(),
            name: "hi-claim".to_owned(),
            uid: "uid-hi".to_owned(),
            requests: vec![exact_req("r", "gpu", DraAllocationMode::ExactCount(1))],
            ..ResourceClaimInput::default()
        });

        let hi = snap
            .compile_pod(&PodInput::new("ns", "hi").request(500, GI).priority(100))
            .unwrap();
        let pf = dra
            .prefilter_pod(
                &hi.uid,
                &[PodDraClaimRef {
                    pod_claim_name: "g".to_owned(),
                    claim_key: "ns/hi-claim".to_owned(),
                    from_template: false,
                }],
            )
            .unwrap();
        // Currently g0 is held by low -> cannot allocate on n1.
        assert_eq!(
            alloc(&dra, &snap, n1, &pf),
            Err(FailReason::DraCannotAllocate)
        );

        // Preemption simulation with DRA extension frees g0 when `low` is removed!
        struct TestDraExt<'a> {
            snap: &'a ClusterSnapshot,
            dra: &'a DraState,
            pf: &'a rk_scheduler_core::DraPodPreFilter,
        }
        impl NodeExtension for TestDraExt<'_> {
            fn active(&self) -> bool {
                true
            }
            fn filter(&mut self, node: NodeId, name: &str) -> ExtVerdict {
                self.filter_without_pods(node, name, &[])
            }
            fn filter_without_pods(
                &mut self,
                node: NodeId,
                _name: &str,
                removed: &[&str],
            ) -> ExtVerdict {
                match self.dra.allocate_for_node(
                    self.snap,
                    node,
                    self.pf,
                    removed,
                    &mut AcceptAllSelectors,
                ) {
                    Ok(_) => ExtVerdict::PASS,
                    Err(r) => ExtVerdict::fail(r.fail_reason()),
                }
            }
        }
        let mut ext = TestDraExt {
            snap: &snap,
            dra: &dra,
            pf: &pf,
        };
        let PreemptionOutcome::Preempt(cand) =
            select_preemption_candidate_with(&snap, &hi, &mut ext)
        else {
            panic!("expected preemption of low-priority GPU holder");
        };
        assert_eq!(cand.node_name, "n1");
        assert_eq!(cand.victims.len(), 1);
        assert_eq!(cand.victims[0].name, "low");
    }
}

// ============================================================================
// R2 DRA allocator regressions (pools, `All`, limits, backtracking,
// constraints, shared capacity, results, node selectors, persistence)
// ============================================================================

mod dra_r2_tests {
    use super::*;
    use rk_scheduler_core::{
        AcceptAllSelectors, DeviceClassInput, DeviceKey, DeviceSelectorEval, DraAllocError,
        DraAllocatedDevice, DraAllocationMode, DraAttributeValue, DraCapacity, DraClaimAllocation,
        DraConstraintInput, DraConsumerRef, DraDeviceInput, DraDeviceTaint, DraDeviceToleration,
        DraDeviceView, DraNodeSelection, DraPodAllocationPlan, DraPodPreFilter, DraRequestInput,
        DraRequestMode, DraRequestPolicy, DraState, DraSubRequestInput, DraValidRange, Error,
        ErrorKind, MAX_ALLOCATION_RESULTS, NANO, NodeId, PodDraClaimRef, ResourceClaimInput,
        ResourceSliceInput, is_lowercase_uuid, share_uuid,
    };

    const DRIVER: &str = "gpu.example.com";

    /// Test selector language: `name=<device>` matches one device name,
    /// `error` fails evaluation, anything else matches.
    struct NameEval;

    impl DeviceSelectorEval for NameEval {
        fn eval_selector(&mut self, expr: &str, device: DraDeviceView<'_>) -> Result<bool, Error> {
            if expr == "error" {
                return Err(Error::new(ErrorKind::InvalidInput, "no such key: model"));
            }
            Ok(expr
                .strip_prefix("name=")
                .is_none_or(|n| n == device.device.name))
        }
    }

    fn dev(name: &str) -> DraDeviceInput {
        DraDeviceInput {
            name: name.to_owned(),
            ..DraDeviceInput::default()
        }
    }

    fn slice(
        name: &str,
        pool: &str,
        count: i64,
        sel: DraNodeSelection,
        devices: Vec<DraDeviceInput>,
    ) -> ResourceSliceInput {
        ResourceSliceInput {
            name: name.to_owned(),
            driver: DRIVER.to_owned(),
            pool_name: pool.to_owned(),
            pool_generation: 1,
            resource_slice_count: count,
            node_selection: sel,
            devices,
        }
    }

    fn local(name: &str, devices: Vec<DraDeviceInput>) -> ResourceSliceInput {
        slice(
            name,
            name,
            1,
            DraNodeSelection::NodeName("n1".to_owned()),
            devices,
        )
    }

    fn sub(class: &str, mode: DraAllocationMode) -> DraSubRequestInput {
        DraSubRequestInput {
            device_class_name: class.to_owned(),
            allocation_mode: mode,
            ..DraSubRequestInput::default()
        }
    }

    fn claim(name: &str, requests: Vec<DraRequestInput>) -> ResourceClaimInput {
        ResourceClaimInput {
            namespace: "ns".to_owned(),
            name: name.to_owned(),
            uid: format!("uid-{name}"),
            resource_version: "1".to_owned(),
            requests,
            ..ResourceClaimInput::default()
        }
    }

    fn exactly(name: &str, s: DraSubRequestInput) -> DraRequestInput {
        DraRequestInput {
            name: name.to_owned(),
            mode: DraRequestMode::Exactly(s),
        }
    }

    fn one(name: &str) -> ResourceClaimInput {
        claim(
            name,
            vec![exactly("r", sub("gpu", DraAllocationMode::ExactCount(1)))],
        )
    }

    fn state(slices: Vec<ResourceSliceInput>) -> DraState {
        let mut dra = DraState::new();
        dra.upsert_device_class(DeviceClassInput {
            name: "gpu".to_owned(),
            cel_selectors: Vec::new(),
        });
        for s in slices {
            dra.upsert_resource_slice(s);
        }
        dra
    }

    fn pf(dra: &DraState, pod: &str, claims: &[&str]) -> DraPodPreFilter {
        let refs: Vec<PodDraClaimRef> = claims
            .iter()
            .map(|c| PodDraClaimRef {
                pod_claim_name: (*c).to_owned(),
                claim_key: format!("ns/{c}"),
                from_template: false,
            })
            .collect();
        dra.prefilter_pod(pod, &refs).unwrap()
    }

    fn try_alloc(
        dra: &DraState,
        snap: &ClusterSnapshot,
        pod: &str,
        claims: &[&str],
    ) -> Result<DraPodAllocationPlan, DraAllocError> {
        let n1: NodeId = snap.node_id("n1").unwrap();
        let p = pf(dra, pod, claims);
        dra.allocate_for_node(snap, n1, &p, &[], &mut NameEval)
    }

    fn devices_of(plan: &DraPodAllocationPlan, claim: &str) -> Vec<String> {
        let key = format!("ns/{claim}");
        plan.new_allocations
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, a)| a.results.iter().map(|r| r.device.clone()).collect())
            .unwrap_or_default()
    }

    fn unschedulable(r: &Result<DraPodAllocationPlan, DraAllocError>) -> bool {
        matches!(r, Err(DraAllocError::Unschedulable(_)))
    }

    fn exclusive(device: &str) -> DraClaimAllocation {
        DraClaimAllocation {
            results: vec![DraAllocatedDevice {
                request: "r".to_owned(),
                driver: DRIVER.to_owned(),
                pool: "p".to_owned(),
                device: device.to_owned(),
                ..DraAllocatedDevice::default()
            }],
            node_selector: None,
        }
    }

    fn consumer(uid: &str) -> DraConsumerRef {
        DraConsumerRef {
            api_group: String::new(),
            resource: "pods".to_owned(),
            name: uid.to_owned(),
            uid: uid.to_owned(),
        }
    }

    /// B9: an incomplete pool is never allocated from: `ExactCount` skips
    /// it and `All` is deferred while any matching device lives in it.
    #[test]
    fn dra_r2_incomplete_pool_skipped_for_exact_and_defers_all() {
        let snap = snap_with(&[node("n1")]);
        let at_n1 = || DraNodeSelection::NodeName("n1".to_owned());
        let mut dra = state(vec![
            slice("p-1", "p", 2, at_n1(), vec![dev("a0")]),
            slice("q-1", "q", 1, at_n1(), vec![dev("q0")]),
        ]);
        assert!(!dra.pool_complete(DRIVER, "p"));
        assert!(dra.pool_complete(DRIVER, "q"));
        dra.upsert_resource_claim(one("exact"));
        dra.upsert_resource_claim(claim(
            "all",
            vec![exactly("r", sub("gpu", DraAllocationMode::All))],
        ));
        let plan = try_alloc(&dra, &snap, "pod-1", &["exact"]).unwrap();
        assert_eq!(devices_of(&plan, "exact"), vec!["q0"]);
        assert!(
            unschedulable(&try_alloc(&dra, &snap, "pod-2", &["all"])),
            "`All` must wait for the incomplete pool"
        );

        dra.upsert_resource_slice(slice("p-2", "p", 2, at_n1(), vec![dev("a1")]));
        assert!(dra.pool_complete(DRIVER, "p"));
        let plan = try_alloc(&dra, &snap, "pod-2", &["all"]).unwrap();
        let mut got = devices_of(&plan, "all");
        got.sort();
        assert_eq!(got, vec!["a0", "a1", "q0"]);

        // A duplicated device name makes the pool incomplete again.
        dra.upsert_resource_slice(slice("p-2", "p", 2, at_n1(), vec![dev("a0")]));
        assert!(!dra.pool_complete(DRIVER, "p"));
    }

    /// B9: `All` needs the FULL matching set; one occupied device fails it.
    #[test]
    fn dra_r2_all_mode_fails_when_any_matching_device_is_occupied() {
        let snap = snap_with(&[node("n1")]);
        let mut dra = state(vec![local("p", vec![dev("g0"), dev("g1")])]);
        let mut held = one("held");
        held.allocation = Some(exclusive("g0"));
        held.reserved_for = vec![consumer("other-pod")];
        dra.upsert_resource_claim(held);
        dra.upsert_resource_claim(claim(
            "all",
            vec![exactly("r", sub("gpu", DraAllocationMode::All))],
        ));
        assert!(unschedulable(&try_alloc(&dra, &snap, "pod-1", &["all"])));
        assert!(dra.remove_resource_claim("ns/held"));
        let plan = try_alloc(&dra, &snap, "pod-1", &["all"]).unwrap();
        assert_eq!(devices_of(&plan, "all"), vec!["g0", "g1"]);
    }

    /// B11: at most 32 results per claim, enforced during the search, so a
    /// `firstAvailable` alternative is chosen instead.
    #[test]
    fn dra_r2_result_limit_32_falls_back_to_first_available_alternative() {
        let snap = snap_with(&[node("n1")]);
        let devices = (0..40).map(|i| dev(&format!("g{i:02}"))).collect();
        let mut dra = state(vec![local("p", devices)]);
        let mut all = sub("gpu", DraAllocationMode::All);
        all.name = "all".to_owned();
        let mut few = sub("gpu", DraAllocationMode::ExactCount(2));
        few.name = "few".to_owned();
        dra.upsert_resource_claim(claim(
            "c",
            vec![DraRequestInput {
                name: "r".to_owned(),
                mode: DraRequestMode::FirstAvailable(vec![all, few]),
            }],
        ));
        let plan = try_alloc(&dra, &snap, "pod-1", &["c"]).unwrap();
        let results = &plan.new_allocations[0].1.results;
        assert_eq!(results.len(), 2);
        assert!(results.iter().all(|r| r.request == "r/few"));
        assert!(results.len() <= MAX_ALLOCATION_RESULTS);

        // A single `exactly` request above the limit is unschedulable.
        dra.upsert_resource_claim(claim(
            "big",
            vec![exactly("r", sub("gpu", DraAllocationMode::ExactCount(33)))],
        ));
        assert!(unschedulable(&try_alloc(&dra, &snap, "pod-2", &["big"])));
    }

    /// B10: one backtracking search over every claim of the pod: a greedy
    /// first choice for claim `a` is revised so claim `b` can be satisfied.
    #[test]
    fn dra_r2_multi_claim_backtracking() {
        let snap = snap_with(&[node("n1")]);
        let mut dra = state(vec![local("p", vec![dev("g0"), dev("g1")])]);
        dra.upsert_resource_claim(one("a"));
        let mut only_g0 = sub("gpu", DraAllocationMode::ExactCount(1));
        only_g0.cel_selectors = vec!["name=g0".to_owned()];
        dra.upsert_resource_claim(claim("b", vec![exactly("r", only_g0)]));
        let plan = try_alloc(&dra, &snap, "pod-1", &["a", "b"]).unwrap();
        assert_eq!(devices_of(&plan, "a"), vec!["g1"]);
        assert_eq!(devices_of(&plan, "b"), vec!["g0"]);
    }

    /// B14: list-valued attributes use set semantics for `matchAttribute`
    /// (non-empty common intersection) and `distinctAttribute` (pairwise
    /// disjoint).
    #[test]
    fn dra_r2_list_valued_match_and_distinct_attributes() {
        let snap = snap_with(&[node("n1")]);
        let numa = |name: &str, v: &[&str]| DraDeviceInput {
            attributes: vec![(
                "numa".to_owned(),
                DraAttributeValue::Strings(v.iter().map(|s| (*s).to_owned()).collect()),
            )],
            ..dev(name)
        };
        let mut dra = state(vec![local(
            "p",
            vec![
                numa("g0", &["0", "1"]),
                numa("g1", &["1", "2"]),
                numa("g2", &["3"]),
            ],
        )]);
        let two = || vec![exactly("r", sub("gpu", DraAllocationMode::ExactCount(2)))];
        let mut matched = claim("match", two());
        matched.constraints = vec![DraConstraintInput {
            requests: Vec::new(),
            match_attribute: Some(format!("{DRIVER}/numa")),
            distinct_attribute: None,
        }];
        let mut distinct = claim("distinct", two());
        distinct.constraints = vec![DraConstraintInput {
            requests: Vec::new(),
            match_attribute: None,
            distinct_attribute: Some(format!("{DRIVER}/numa")),
        }];
        dra.upsert_resource_claim(matched);
        dra.upsert_resource_claim(distinct);
        let plan = try_alloc(&dra, &snap, "pod-1", &["match"]).unwrap();
        assert_eq!(devices_of(&plan, "match"), vec!["g0", "g1"]);
        let plan = try_alloc(&dra, &snap, "pod-2", &["distinct"]).unwrap();
        assert_eq!(devices_of(&plan, "distinct"), vec!["g0", "g2"]);
    }

    /// B7 + B8: shared devices get a canonical UUID `shareID`, consume
    /// capacity after the `requestPolicy`, and the remaining capacity is
    /// tracked across assumed reservations.
    #[test]
    fn dra_r2_shared_capacity_request_policy_and_uuid_share_id() {
        let snap = snap_with(&[node("n1")]);
        let mut mem = DraCapacity::new("memory", 16 * i128::from(GI) * NANO, "16Gi");
        mem.request_policy = Some(DraRequestPolicy {
            default: Some(i128::from(GI) * NANO),
            valid_values: Vec::new(),
            valid_range: Some(DraValidRange {
                min: 4 * i128::from(GI) * NANO,
                max: Some(16 * i128::from(GI) * NANO),
                step: Some(4 * i128::from(GI) * NANO),
            }),
        });
        let shared = DraDeviceInput {
            allow_multiple_allocations: true,
            capacity: vec![mem],
            ..dev("g-shared")
        };
        let mut dra = state(vec![local("p", vec![shared])]);
        let wants = |name: &str, gi: i64| {
            let mut s = sub("gpu", DraAllocationMode::ExactCount(1));
            s.capacity_requests = vec![("memory".to_owned(), i128::from(gi * GI) * NANO)];
            claim(name, vec![exactly("r", s)])
        };
        dra.upsert_resource_claim(wants("c5", 5));
        dra.upsert_resource_claim(wants("c9", 9));
        dra.upsert_resource_claim(wants("c4", 4));

        let plan = try_alloc(&dra, &snap, "pod-1", &["c5"]).unwrap();
        let r = &plan.new_allocations[0].1.results[0];
        // 5Gi rounds up to min + k*step = 8Gi.
        assert_eq!(
            r.consumed_capacity,
            vec![("memory".to_owned(), 8 * i128::from(GI) * NANO)]
        );
        let share = r.share_id.clone().expect("shared allocation has a shareID");
        assert!(is_lowercase_uuid(&share), "{share}");
        dra.reserve("pod-1", 1, &consumer("pod-1"), &plan).unwrap();

        // 9Gi -> 12Gi does not fit the remaining 8Gi; 4Gi does.
        assert!(unschedulable(&try_alloc(&dra, &snap, "pod-2", &["c9"])));
        let plan4 = try_alloc(&dra, &snap, "pod-3", &["c4"]).unwrap();
        let share4 = plan4.new_allocations[0].1.results[0]
            .share_id
            .clone()
            .unwrap();
        assert_ne!(share, share4, "each allocation gets its own shareID");
        assert!(dra.unreserve("pod-1", 1));
        assert!(try_alloc(&dra, &snap, "pod-2", &["c9"]).is_ok());

        // shareID derivation is deterministic and ordinal-sensitive.
        let key = DeviceKey {
            driver: DRIVER.to_owned(),
            pool: "p".to_owned(),
            device: "g-shared".to_owned(),
        };
        assert_eq!(share_uuid("u", "r", &key, 0), share_uuid("u", "r", &key, 0));
        assert_ne!(share_uuid("u", "r", &key, 0), share_uuid("u", "r", &key, 1));
        assert!(!is_lowercase_uuid("ABCDEF00-0000-4000-8000-000000000000"));

        // `validValues` round up; above the largest value is ineligible;
        // `default` applies only through the solver (unnamed capacity).
        let vv = DraRequestPolicy {
            default: None,
            valid_values: vec![2, 6],
            valid_range: None,
        };
        assert_eq!(vv.apply(3), Some(6));
        assert_eq!(vv.apply(7), None);
        let range = DraRequestPolicy {
            valid_range: Some(DraValidRange {
                min: 4,
                max: Some(10),
                step: Some(4),
            }),
            ..DraRequestPolicy::default()
        };
        assert_eq!(range.apply(1), Some(4));
        assert_eq!(range.apply(9), None, "12 exceeds max 10");
    }

    /// B8: an existing result without a `shareID` keeps its device exclusive
    /// even after the slice starts advertising `allowMultipleAllocations`.
    #[test]
    fn dra_r2_existing_exclusive_result_stays_exclusive() {
        let snap = snap_with(&[node("n1")]);
        let shared = DraDeviceInput {
            allow_multiple_allocations: true,
            ..dev("g0")
        };
        let mut dra = state(vec![slice(
            "p",
            "p",
            1,
            DraNodeSelection::NodeName("n1".to_owned()),
            vec![shared],
        )]);
        let mut old = one("old");
        old.allocation = Some(exclusive("g0"));
        old.reserved_for = vec![consumer("old-pod")];
        dra.upsert_resource_claim(old);
        dra.upsert_resource_claim(one("new"));
        assert!(unschedulable(&try_alloc(&dra, &snap, "pod-1", &["new"])));
    }

    /// B12: tolerations land in the result; devices that require
    /// (unsupported) binding conditions are never allocated.
    #[test]
    fn dra_r2_tolerations_in_results_and_binding_conditions_never_allocated() {
        let snap = snap_with(&[node("n1")]);
        let tainted = DraDeviceInput {
            taints: vec![DraDeviceTaint {
                key: "maint".to_owned(),
                value: "true".to_owned(),
                effect: "NoExecute".to_owned(),
            }],
            ..dev("g-taint")
        };
        let gated = DraDeviceInput {
            binding_conditions: vec!["attached".to_owned()],
            binding_failure_conditions: vec!["failed".to_owned()],
            ..dev("g-gated")
        };
        let mut dra = state(vec![local("p", vec![gated, tainted])]);
        let tol = DraDeviceToleration {
            key: "maint".to_owned(),
            operator: "Exists".to_owned(),
            value: String::new(),
            effect: "NoExecute".to_owned(),
            toleration_seconds: Some(30),
        };
        let mut s = sub("gpu", DraAllocationMode::ExactCount(1));
        s.tolerations = vec![tol.clone()];
        dra.upsert_resource_claim(claim("tol", vec![exactly("r", s)]));
        let plan = try_alloc(&dra, &snap, "pod-1", &["tol"]).unwrap();
        let r = &plan.new_allocations[0].1.results[0];
        assert_eq!(r.device, "g-taint");
        assert_eq!(r.tolerations, vec![tol]);
        assert!(r.binding_conditions.is_empty());

        // Without the toleration only the binding-gated device is left.
        dra.upsert_resource_claim(one("plain"));
        assert!(unschedulable(&try_alloc(&dra, &snap, "pod-2", &["plain"])));
    }

    /// P2: the allocation's node selector is the conjunction of every
    /// device's selection, and only pins when needed.
    #[test]
    fn dra_r2_allocation_node_selector_conjunction() {
        let snap = snap_with(&[node("n1").label("rack", "r1").label("zone", "z1")]);
        let terms = |k: &str, v: &str| {
            DraNodeSelection::NodeSelector(vec![NodeSelectorTermInput::expr(k, "In", &[v])])
        };
        let mut dra = state(vec![
            slice("rack", "rack", 1, terms("rack", "r1"), vec![dev("r0")]),
            slice("zone", "zone", 1, terms("zone", "z1"), vec![dev("z0")]),
            slice("net", "net", 1, DraNodeSelection::AllNodes, vec![dev("a0")]),
        ]);
        let pick = |name: &str, device: &str| {
            let mut s = sub("gpu", DraAllocationMode::ExactCount(1));
            s.cel_selectors = vec![format!("name={device}")];
            exactly(name, s)
        };
        dra.upsert_resource_claim(claim("anywhere", vec![pick("r", "a0")]));
        dra.upsert_resource_claim(claim("both", vec![pick("x", "r0"), pick("y", "z0")]));
        let plan = try_alloc(&dra, &snap, "pod-1", &["anywhere"]).unwrap();
        assert_eq!(plan.new_allocations[0].1.node_selector, None);
        let plan = try_alloc(&dra, &snap, "pod-2", &["both"]).unwrap();
        let sel = plan.new_allocations[0].1.node_selector.clone().unwrap();
        assert_eq!(sel.len(), 1);
        let keys: Vec<&str> = sel[0]
            .match_expressions
            .iter()
            .map(|e| e.key.as_str())
            .collect();
        assert_eq!(keys, vec!["rack", "zone"]);
    }

    /// A2: a terminating (deleting) allocated claim keeps its devices until
    /// it is deallocated or gone from the cache.
    #[test]
    fn dra_r2_deleting_claims_keep_counting() {
        let snap = snap_with(&[node("n1")]);
        let mut dra = state(vec![local("p", vec![dev("g0")])]);
        let mut dying = one("dying");
        dying.deleting = true;
        dying.allocation = Some(exclusive("g0"));
        dra.upsert_resource_claim(dying);
        dra.upsert_resource_claim(one("next"));
        assert!(unschedulable(&try_alloc(&dra, &snap, "pod-1", &["next"])));
        dra.remove_resource_claim("ns/dying");
        assert!(try_alloc(&dra, &snap, "pod-1", &["next"]).is_ok());
    }

    /// A1: a persisted write overrides the informer's (older) view of the
    /// same claim UID until the informer observes its resourceVersion, so an
    /// early bind completion never double-books; a replacement UID drops it.
    #[test]
    fn dra_r2_record_persisted_overrides_informer_until_rv() {
        let snap = snap_with(&[node("n1")]);
        let mut dra = state(vec![local("p", vec![dev("g0")])]);
        let mut c1 = one("c1");
        c1.resource_version = "5".to_owned();
        dra.upsert_resource_claim(c1.clone());
        dra.upsert_resource_claim(one("c2"));
        dra.record_persisted(
            "ns/c1",
            "uid-c1",
            7,
            Some(exclusive("g0")),
            vec!["pod-1".to_owned()],
        );
        assert_eq!(dra.num_persisted_pending(), 1);
        assert!(unschedulable(&try_alloc(&dra, &snap, "pod-2", &["c2"])));

        // A stale informer update (rv 6, still unallocated) is ignored.
        c1.resource_version = "6".to_owned();
        dra.upsert_resource_claim(c1.clone());
        assert_eq!(dra.num_persisted_pending(), 1);
        assert!(unschedulable(&try_alloc(&dra, &snap, "pod-2", &["c2"])));

        // The informer catches up (rv 7, allocated): the informer view wins.
        c1.resource_version = "7".to_owned();
        c1.allocation = Some(exclusive("g0"));
        dra.upsert_resource_claim(c1.clone());
        assert_eq!(dra.num_persisted_pending(), 0);
        assert!(unschedulable(&try_alloc(&dra, &snap, "pod-2", &["c2"])));

        // An older record never replaces a newer observation.
        dra.record_persisted("ns/c1", "uid-c1", 6, None, Vec::new());
        assert_eq!(dra.num_persisted_pending(), 0);

        // A record for a claim that was since replaced (new UID) is dropped.
        dra.record_persisted("ns/c1", "uid-c1", 9, None, Vec::new());
        let mut replaced = one("c1");
        replaced.uid = "uid-c1-new".to_owned();
        replaced.resource_version = "8".to_owned();
        dra.upsert_resource_claim(replaced);
        assert_eq!(dra.num_persisted_pending(), 0);
        assert!(try_alloc(&dra, &snap, "pod-2", &["c2"]).is_ok());
    }

    /// B13: a selector evaluation error is a scheduling error, never a
    /// silent non-match (so `All` cannot skip an errored device).
    #[test]
    fn dra_r2_selector_errors_propagate() {
        let snap = snap_with(&[node("n1")]);
        let mut dra = state(vec![local("p", vec![dev("g0")])]);
        let mut s = sub("gpu", DraAllocationMode::All);
        s.cel_selectors = vec!["error".to_owned()];
        dra.upsert_resource_claim(claim("c", vec![exactly("r", s)]));
        let err = try_alloc(&dra, &snap, "pod-1", &["c"]).unwrap_err();
        assert!(matches!(err, DraAllocError::Eval(_)), "{err:?}");
        // The accept-all evaluator allocates the same claim.
        let n1 = snap.node_id("n1").unwrap();
        let p = pf(&dra, "pod-1", &["c"]);
        assert!(
            dra.allocate_for_node(&snap, n1, &p, &[], &mut AcceptAllSelectors)
                .is_ok()
        );
    }

    /// P2: capacities are exact nano-units: sub-milli amounts keep their
    /// order.
    #[test]
    fn dra_r2_sub_milli_capacity_precision() {
        let snap = snap_with(&[node("n1")]);
        let tiny = DraDeviceInput {
            capacity: vec![DraCapacity::new("bw", 1_500, "1500n")],
            ..dev("g0")
        };
        let mut dra = state(vec![local("p", vec![tiny])]);
        let wants = |name: &str, nano: i128| {
            let mut s = sub("gpu", DraAllocationMode::ExactCount(1));
            s.capacity_requests = vec![("bw".to_owned(), nano)];
            claim(name, vec![exactly("r", s)])
        };
        dra.upsert_resource_claim(wants("fits", 1_000));
        dra.upsert_resource_claim(wants("over", 1_501));
        assert!(try_alloc(&dra, &snap, "pod-1", &["fits"]).is_ok());
        assert!(unschedulable(&try_alloc(&dra, &snap, "pod-2", &["over"])));
    }
}

// ============================================================================
// R2 preemption regressions (mirror pods, age tie-break, anti-affinity)
// ============================================================================

mod preemption_r2_tests {
    use super::*;
    use rk_scheduler_core::{PreemptionOutcome, select_preemption_candidate};

    /// Mirror (static) pods are never preemption victims.
    #[test]
    fn preemption_never_selects_mirror_pods() {
        let mut s = snap_with(&[NodeInput::new("n1", 2000, 4 * GI, 110)]);
        bind(
            &mut s,
            PodInput::new("kube-system", "static")
                .request(2000, GI)
                .priority(0)
                .mirror(),
            "n1",
        );
        let hi = s
            .compile_pod(&PodInput::new("ns", "hi").request(2000, GI).priority(100))
            .unwrap();
        assert!(matches!(
            select_preemption_candidate(&s, &hi),
            PreemptionOutcome::NoCandidate { .. }
        ));
        s.upsert_node(&NodeInput::new("n2", 2000, 4 * GI, 110))
            .unwrap();
        bind(
            &mut s,
            PodInput::new("ns", "plain").request(2000, GI).priority(0),
            "n2",
        );
        let PreemptionOutcome::Preempt(c) = select_preemption_candidate(&s, &hi) else {
            panic!("expected a candidate on n2");
        };
        assert_eq!(c.node_name, "n2");
        assert_eq!(c.victims.len(), 1);
        assert_eq!(c.victims[0].name, "plain");
    }

    /// P2 (upstream `pickOneNodeForPreemption` step 5): among otherwise equal
    /// candidates, prefer the one whose EARLIEST start time among its
    /// highest-priority victims is the latest — not the latest start of any
    /// victim.
    #[test]
    fn preemption_age_tie_break_uses_earliest_start_of_top_priority_victims() {
        let mut s = snap_with(&[
            NodeInput::new("n1", 2000, 4 * GI, 110),
            NodeInput::new("n2", 2000, 4 * GI, 110),
        ]);
        let p = |name: &str, prio: i32, start: i64| {
            PodInput::new("ns", name)
                .request(1000, GI)
                .priority(prio)
                .start_time(start)
        };
        bind(&mut s, p("n1-top", 50, 1_000), "n1");
        bind(&mut s, p("n1-low", 10, 9_000), "n1");
        bind(&mut s, p("n2-top", 50, 2_000), "n2");
        bind(&mut s, p("n2-low", 10, 100), "n2");
        let hi = s
            .compile_pod(&PodInput::new("ns", "hi").request(2000, GI).priority(100))
            .unwrap();
        let PreemptionOutcome::Preempt(c) = select_preemption_candidate(&s, &hi) else {
            panic!("expected candidate");
        };
        assert_eq!(c.node_name, "n2");
        assert_eq!(c.earliest_top_priority_start, 2_000);
    }

    /// C19: removing a victim matched by TWO required anti-affinity terms
    /// that share a topology key clears both terms.
    #[test]
    fn preemption_anti_affinity_victim_matching_two_terms_sharing_a_key() {
        let mut s = snap_with(&[node("n1")]);
        bind(
            &mut s,
            PodInput::new("ns", "victim")
                .label("app", "a")
                .label("tier", "x")
                .request(100, MI)
                .priority(1),
            "n1",
        );
        let mut hi = PodInput::new("ns", "hi").request(100, MI).priority(100);
        hi.pod_anti_affinity.required = vec![
            PodAffinityTermInput::new(HOST, LabelSelectorInput::labels(&[("app", "a")])),
            PodAffinityTermInput::new(HOST, LabelSelectorInput::labels(&[("tier", "x")])),
        ];
        let hi = s.compile_pod(&hi).unwrap();
        let PreemptionOutcome::Preempt(c) = select_preemption_candidate(&s, &hi) else {
            panic!("removing the victim must satisfy both anti-affinity terms");
        };
        assert_eq!(c.node_name, "n1");
        assert_eq!(c.victims.len(), 1);
        assert_eq!(c.victims[0].name, "victim");
    }
}
