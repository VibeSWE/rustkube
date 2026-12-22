//! `rk-scheduler-core` integration suite: every Filter/Score plugin (incl.
//! upstream edge cases), diagnosis message format, deterministic selection,
//! assume/forget accounting, phantom nodes, `percentageOfNodesToScore`, and
//! the incremental-vs-full-scan oracle proptest.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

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
    node_name.clone_into(&mut p.nominated_node_name);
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
        detail: Option<String>,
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

        fn take_failure_detail(&mut self, _node: NodeId, _name: &str) -> Option<String> {
            self.detail.take()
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
            detail: None,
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
            detail: None,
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

        // Failure-only dynamic reason (e.g. CSI driver missing from node):
        // the diagnosis message carries the driver-prefixed text and does
        // not duplicate the static fallback.
        let detail = "csi.example.com CSI driver is not installed on the node";
        let mut ext = Ext {
            deny: "b",
            reason: FailReason::CsiDriverNotInstalled,
            bonus: "",
            filtered: Vec::new(),
            detail: Some(detail.to_owned()),
        };
        let mut snap = snap_with(&[node("b")]);
        let r = with_ext(&mut snap, &pod(), &mut ext);
        assert_eq!(
            message(&snap, &r),
            format!("0/1 nodes are available: 1 {detail}.")
        );
        assert_eq!(
            r.scratch
                .diagnosis()
                .count(FailReason::CsiDriverNotInstalled),
            1
        );
        assert_eq!(
            r.scratch.diagnosis().failed_plugins(),
            PluginSet::of(&[Plugin::NodeVolumeLimits])
        );
    }
}

// ============================================================================
// PDB-Aware DefaultPreemption
// ============================================================================

#[path = "suite/prop_invariants.rs"]
mod prop_invariants;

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

    /// R6 Finding 9 (P1): With overlapping PDBs X (disruptionsAllowed=0) and
    /// Y (disruptionsAllowed=1), a pod matching both violates X and must break
    /// out of the inner PDB loop immediately (upstream `util.go:226`) without
    /// decrementing Y's allowance, so a later pod matching only Y remains
    /// non-violating and is selected with 0 PDB violations.
    #[test]
    fn preemption_r6_f9_overlapping_pdb_breaks_on_first_negative_allowance() {
        let mut s = snap_with(&[NodeInput::new("n1", 3000, 8 * GI, 110)]);
        // More important pod matches BOTH pdb-x (0) and pdb-y (1).
        bind(
            &mut s,
            PodInput::new("ns", "v-both")
                .label("x", "1")
                .label("y", "1")
                .request(1000, GI)
                .priority(50),
            "n1",
        );
        // Less important pod matches ONLY pdb-y (1).
        bind(
            &mut s,
            PodInput::new("ns", "v-only-y")
                .label("y", "1")
                .request(1000, GI)
                .priority(20),
            "n1",
        );
        // Pod matching no PDB, highest priority among victims (to fill node).
        bind(
            &mut s,
            PodInput::new("ns", "v-keep").request(1000, GI).priority(80),
            "n1",
        );
        // pdb-x (0) sorts before pdb-y (1) in BTreeMap by key "ns/pdb-x" < "ns/pdb-y".
        s.upsert_pdb(&PdbInput::new(
            "ns",
            "pdb-x",
            LabelSelectorInput::labels(&[("x", "1")]),
            0,
        ));
        s.upsert_pdb(&PdbInput::new(
            "ns",
            "pdb-y",
            LabelSelectorInput::labels(&[("y", "1")]),
            1,
        ));

        let hi = s
            .compile_pod(&PodInput::new("ns", "hi").request(1000, GI).priority(100))
            .unwrap();
        let PreemptionOutcome::Preempt(cand) = select_preemption_candidate(&s, &hi) else {
            panic!("expected preemption candidate");
        };
        assert_eq!(
            cand.num_pdb_violations, 0,
            "v-both violated pdb-x and must not consume pdb-y's allowance; v-only-y is non-violating"
        );
        let names: Vec<&str> = cand.victims.iter().map(|v| v.name.as_str()).collect();
        assert_eq!(names, vec!["v-only-y"]);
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

    /// R5 P0-4. Invariant: with an existing nomination, eligibility to
    /// preempt again is decided by the nominated node's Filter status class
    /// (`UnschedulableAndUnresolvable` or not), never by a feasibility
    /// simulation.
    ///
    /// Node `a` (nominated) hosts a higher-priority resident and a
    /// lower-priority pod terminating by preemption; the request fits a's
    /// allocatable, so a's status is plain `Unschedulable`. Node `b` has an
    /// evictable victim. Upstream waits (`not eligible due to a terminating
    /// pod on the nominated node`); evicting b's pod would be a second,
    /// unnecessary disruption.
    #[test]
    fn preemption_r5_p0_4_nominated_node_filter_status_class_decides_eligibility() {
        let mut s = snap_with(&[
            NodeInput::new("a", 2000, 8 * GI, 110),
            NodeInput::new("b", 4000, 8 * GI, 110),
        ]);
        bind(
            &mut s,
            PodInput::new("ns", "resident")
                .request(1500, GI)
                .priority(1000),
            "a",
        );
        bind(
            &mut s,
            PodInput::new("ns", "dying")
                .request(500, GI)
                .priority(1)
                .terminating_by_preemption(),
            "a",
        );
        bind(
            &mut s,
            PodInput::new("ns", "victim").request(4000, GI).priority(1),
            "b",
        );
        let hi = s
            .compile_pod(
                &PodInput::new("ns", "hi")
                    .request(1000, GI)
                    .priority(100)
                    .nominated_on("a"),
            )
            .unwrap();
        assert_eq!(
            select_preemption_candidate(&s, &hi),
            PreemptionOutcome::KeepNomination {
                node_name: "a".to_owned()
            },
            "a is Unschedulable (resolvable) and hosts a pod terminating by preemption"
        );

        // The same pod asking for more CPU than a's allocatable: a's status
        // is `UnschedulableAndUnresolvable` (`Insufficient cpu`, unresolvable),
        // so the pod is eligible again and preempts on b.
        let big = s
            .compile_pod(
                &PodInput::new("ns", "hi")
                    .request(3000, GI)
                    .priority(100)
                    .nominated_on("a"),
            )
            .unwrap();
        let PreemptionOutcome::Preempt(c) = select_preemption_candidate(&s, &big) else {
            panic!("an unresolvable nominated node makes the pod eligible again");
        };
        assert_eq!(c.node_name, "b");
        assert_eq!(c.victims.len(), 1);

        // A nominated node that no longer exists has upstream's absent-node
        // status (`UnschedulableAndUnresolvable`): eligible again.
        let gone = s
            .compile_pod(
                &PodInput::new("ns", "hi")
                    .request(1000, GI)
                    .priority(100)
                    .nominated_on("gone"),
            )
            .unwrap();
        assert!(matches!(
            select_preemption_candidate(&s, &gone),
            PreemptionOutcome::Preempt(ref c) if c.node_name == "b"
        ));

        // Without a pod terminating **by preemption** on a, nothing is being
        // waited for: the pod preempts again even though a is resolvable.
        s.remove_pod("ns", "dying");
        let mut plain = PodInput::new("ns", "dying").request(500, GI).priority(1);
        plain.terminating = true;
        bind(&mut s, plain, "a");
        assert!(matches!(
            select_preemption_candidate(&s, &hi),
            PreemptionOutcome::Preempt(ref c) if c.node_name == "b"
        ));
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
        DraConstraintInput, DraConsumerRef, DraCounterConsumption, DraCounterSet, DraDeviceInput,
        DraDeviceTaint, DraDeviceToleration, DraNodeSelection, DraRequestInput, DraRequestMode,
        DraState, DraSubRequestInput, ExtVerdict, NodeExtension, NodeId, PodDraClaimRef,
        PreemptionOutcome, RESOURCE_CLAIM_MAX_RESERVED_FOR, ResourceClaimInput, ResourceSliceInput,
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
            ..DeviceClassInput::default()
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
            ..DeviceClassInput::default()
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
            ..DeviceClassInput::default()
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
            ..DeviceClassInput::default()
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

        // R5 P0-2: evicting `low` deletes the pod, not its claim's
        // allocation — g0 stays allocated to `low-claim` (upstream snapshots
        // the allocated devices once in PreFilter and never frees them in
        // the victim simulation). The removal list must therefore not make
        // the node feasible, and no victim may be selected.
        let low_uid = snap.pod_info("ns/low").unwrap().uid.to_string();
        assert_eq!(
            dra.allocate_for_node(&snap, n1, &pf, &[&low_uid], &mut AcceptAllSelectors)
                .map(|_| ())
                .map_err(|e| e.fail_reason()),
            Err(FailReason::DraCannotAllocate),
            "removing the consumer pod must not release its claim's device"
        );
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
        assert_eq!(
            select_preemption_candidate_with(&snap, &hi, &mut ext),
            PreemptionOutcome::NoCandidate {
                clear_nomination: false
            },
            "a device held by the victim's claim is not freed by evicting the victim"
        );
    }

    #[test]
    fn preemption_r2_tiebreak_bias_top_start_mirror_keep_nomination_and_anti_affinity() {
        use rk_scheduler_core::{
            LabelSelectorInput, PodAffinityTermInput, PodInput, PreemptionOutcome,
            select_preemption_candidate, select_preemption_candidate_with,
        };

        // 1. Tie-breaking `+ 2^31`: 1 victim at prio -10 (sum = 2^31 - 10)
        //    has a LOWER shifted sum than 2 victims at prio -100 each
        //    (sum = 2*2^31 - 200), even though both have max_victim_priority -10
        //    vs -100? Wait: check equal max_victim_priority!
        //    n1: 1 victim at prio -50 (sum = 2^31 - 50)
        //    n2: 2 victims at prio -50 and -100 (max = -50, sum = 2*2^31 - 150)
        //    Without +2^31, n2's raw sum (-150) < n1's raw sum (-50), wrongly picking n2!
        //    With +2^31, n1's sum < n2's sum, so n1 wins!
        let mut s = ClusterSnapshot::new();
        s.upsert_node(&NodeInput::new("n1", 2000, 4 * GI, 110))
            .unwrap();
        s.upsert_node(&NodeInput::new("n2", 2000, 4 * GI, 110))
            .unwrap();
        let bind = |s: &mut ClusterSnapshot, mut p: PodInput, node: &str| {
            p.node_name = node.to_owned();
            s.upsert_pod(&p).unwrap();
        };
        bind(
            &mut s,
            PodInput::new("ns", "v1").request(2000, GI).priority(-50),
            "n1",
        );
        bind(
            &mut s,
            PodInput::new("ns", "v2a").request(1000, GI).priority(-50),
            "n2",
        );
        bind(
            &mut s,
            PodInput::new("ns", "v2b").request(1000, GI).priority(-100),
            "n2",
        );
        let hi = s
            .compile_pod(&PodInput::new("ns", "hi").request(2000, GI).priority(10))
            .unwrap();
        let PreemptionOutcome::Preempt(cand) = select_preemption_candidate(&s, &hi) else {
            panic!("expected preemption candidate");
        };
        assert_eq!(
            cand.node_name, "n1",
            "+2^31 bias must prefer 1 victim at -50 over 2 at -50,-100"
        );

        // 2. Earliest start time ONLY among highest-priority victims:
        //    n1: top victim prio 50 started at t=200 + lower victim prio 10 started at t=10
        //    n2: top victim prio 50 started at t=100 + lower victim prio 10 started at t=300
        //    Both have max=50, sum=60+2*2^31, count=2.
        //    Earliest among highest-priority (50): n1=200 > n2=100 -> n1 wins!
        let mut s2 = ClusterSnapshot::new();
        s2.upsert_node(&NodeInput::new("n1", 2000, 4 * GI, 110))
            .unwrap();
        s2.upsert_node(&NodeInput::new("n2", 2000, 4 * GI, 110))
            .unwrap();
        bind(
            &mut s2,
            PodInput::new("ns", "a-hi")
                .request(1000, GI)
                .priority(50)
                .start_time(200),
            "n1",
        );
        bind(
            &mut s2,
            PodInput::new("ns", "a-lo")
                .request(1000, GI)
                .priority(10)
                .start_time(10),
            "n1",
        );
        bind(
            &mut s2,
            PodInput::new("ns", "b-hi")
                .request(1000, GI)
                .priority(50)
                .start_time(100),
            "n2",
        );
        bind(
            &mut s2,
            PodInput::new("ns", "b-lo")
                .request(1000, GI)
                .priority(10)
                .start_time(300),
            "n2",
        );
        let hi2 = s2
            .compile_pod(&PodInput::new("ns", "hi").request(2000, GI).priority(100))
            .unwrap();
        let PreemptionOutcome::Preempt(cand2) = select_preemption_candidate(&s2, &hi2) else {
            panic!("expected preemption candidate");
        };
        assert_eq!(cand2.node_name, "n1");
        assert_eq!(cand2.earliest_top_priority_start, 200);

        // 3. Mirror pods are NEVER preempted, AND cannot be assumed removable in KeepNomination.
        let mut s3 = ClusterSnapshot::new();
        s3.upsert_node(&NodeInput::new("n1", 2000, 4 * GI, 110))
            .unwrap();
        let mut mirror = PodInput::new("ns", "static-kube")
            .request(1500, GI)
            .priority(1);
        mirror.mirror = true;
        bind(&mut s3, mirror, "n1");
        let dying = PodInput::new("ns", "dying")
            .request(500, GI)
            .priority(1)
            .terminating_by_preemption();
        bind(&mut s3, dying, "n1");
        let hi3 = s3
            .compile_pod(
                &PodInput::new("ns", "hi")
                    .request(1000, GI)
                    .priority(100)
                    .nominated_on("n1"),
            )
            .unwrap();
        // Only 500m can be freed because the mirror pod holds 1500m, but
        // upstream `PodEligibleToPreemptOthers` does not simulate that: n1's
        // Filter status is plain `Unschedulable` ("Insufficient cpu" with
        // the request within allocatable) and a lower-priority pod is
        // terminating by preemption there, so the pod is not eligible to
        // preempt again and keeps its nomination (R5 P0-4).
        assert_eq!(
            select_preemption_candidate(&s3, &hi3),
            PreemptionOutcome::KeepNomination {
                node_name: "n1".to_owned()
            }
        );

        // 4. A nominated node the extension rejects as
        //    `UnschedulableAndUnresolvable` (every DRA Filter rejection is)
        //    makes the pod eligible again; with no candidate the stale
        //    nomination is cleared. `NodeResourcesFit` passes here, so the
        //    extension's status is the node's Filter status.
        let mut s4 = ClusterSnapshot::new();
        s4.upsert_node(&NodeInput::new("n1", 2000, 4 * GI, 110))
            .unwrap();
        bind(
            &mut s4,
            PodInput::new("ns", "dying")
                .request(500, GI)
                .priority(1)
                .terminating_by_preemption(),
            "n1",
        );
        let hi4 = s4
            .compile_pod(
                &PodInput::new("ns", "hi")
                    .request(1000, GI)
                    .priority(100)
                    .nominated_on("n1"),
            )
            .unwrap();
        struct RejectExt;
        impl NodeExtension for RejectExt {
            fn active(&self) -> bool {
                true
            }
            fn filter(&mut self, _node: NodeId, _name: &str) -> ExtVerdict {
                ExtVerdict::fail(FailReason::DraCannotAllocate)
            }
        }
        assert_eq!(
            select_preemption_candidate_with(&s4, &hi4, &mut RejectExt),
            PreemptionOutcome::NoCandidate {
                clear_nomination: true
            }
        );

        // 5. Multi-term incoming anti-affinity sharing the same topology_key:
        //    victim matches BOTH terms on the same node -> removing victim must
        //    subtract 2 (one per matching term), making the node feasible!
        let mut s5 = ClusterSnapshot::new();
        s5.upsert_node(
            &NodeInput::new("n1", 4000, 8 * GI, 110).label("kubernetes.io/hostname", "n1"),
        )
        .unwrap();
        bind(
            &mut s5,
            PodInput::new("ns", "v-dual")
                .request(500, GI)
                .priority(10)
                .label("app", "web")
                .label("tier", "fe"),
            "n1",
        );
        let mut hi5_in = PodInput::new("ns", "hi").request(500, GI).priority(100);
        hi5_in.pod_anti_affinity.required = vec![
            PodAffinityTermInput::new(
                "kubernetes.io/hostname",
                LabelSelectorInput::labels(&[("app", "web")]),
            ),
            PodAffinityTermInput::new(
                "kubernetes.io/hostname",
                LabelSelectorInput::labels(&[("tier", "fe")]),
            ),
        ];
        let hi5 = s5.compile_pod(&hi5_in).unwrap();
        let PreemptionOutcome::Preempt(cand5) = select_preemption_candidate(&s5, &hi5) else {
            panic!("removing v-dual must clear both anti-affinity terms on the same topology pair");
        };
        assert_eq!(cand5.node_name, "n1");
        assert_eq!(cand5.victims.len(), 1);
        assert_eq!(cand5.victims[0].name, "v-dual");
    }

    #[test]
    fn dra_r2_shared_capacity_policy_uuid_exclusive_and_deleting_claims() {
        use rk_scheduler_core::{
            DraAllocatedDevice, DraClaimAllocation, DraConsumerRef, DraRequestPolicy,
            DraValidRange, is_lowercase_uuid, share_uuid,
        };

        let mut snap = ClusterSnapshot::new();
        let n1 = snap
            .upsert_node(&NodeInput::new("n1", 8_000, 16 * GI, 110))
            .unwrap();
        let mut dra = DraState::new();
        dra.upsert_device_class(DeviceClassInput {
            name: "gpu".to_owned(),
            cel_selectors: Vec::new(),
            ..DeviceClassInput::default()
        });

        // Shareable device with:
        // - memory: 10 units, validRange { min: 2, max: 6, step: 2 }, default: 4
        // - bw: 500u (500_000 nano-units), exact sub-milli precision!
        let mut mem_cap = DraCapacity::new("memory", 10 * NANO, "10");
        mem_cap.request_policy = Some(DraRequestPolicy {
            default: Some(4 * NANO),
            valid_values: Vec::new(),
            valid_range: Some(DraValidRange {
                min: 2 * NANO,
                max: Some(6 * NANO),
                step: Some(2 * NANO),
            }),
        });
        let mut bw_cap = DraCapacity::new("bw", 500_000, "500u");
        bw_cap.request_policy = Some(DraRequestPolicy {
            default: Some(100_000),
            valid_values: vec![100_000, 200_000, 400_000],
            valid_range: None,
        });
        dra.upsert_resource_slice(ResourceSliceInput {
            name: "s1".to_owned(),
            driver: "gpu.example.com".to_owned(),
            pool_name: "n1".to_owned(),
            pool_generation: 1,
            resource_slice_count: 1,
            node_selection: DraNodeSelection::NodeName("n1".to_owned()),
            devices: vec![DraDeviceInput {
                name: "g0".to_owned(),
                capacity: vec![mem_cap, bw_cap],
                allow_multiple_allocations: true,
                ..DraDeviceInput::default()
            }],
        });

        // Claim 1 requests memory=3 (rounds up to 4 via step=2), bw=150u (rounds up to 200u via validValues).
        let mk_shared_claim = |name: &str, mem: Option<i128>, bw: Option<i128>| {
            let mut caps = Vec::new();
            if let Some(m) = mem {
                caps.push(("memory".to_owned(), m));
            }
            if let Some(b) = bw {
                caps.push(("bw".to_owned(), b));
            }
            ResourceClaimInput {
                namespace: "ns".to_owned(),
                name: name.to_owned(),
                uid: format!("uid-{name}"),
                resource_version: "1".to_owned(),
                requests: vec![DraRequestInput {
                    name: "r".to_owned(),
                    mode: DraRequestMode::Exactly(DraSubRequestInput {
                        device_class_name: "gpu".to_owned(),
                        allocation_mode: DraAllocationMode::ExactCount(1),
                        capacity_requests: caps,
                        ..DraSubRequestInput::default()
                    }),
                }],
                ..ResourceClaimInput::default()
            }
        };

        dra.upsert_resource_claim(mk_shared_claim("c1", Some(3 * NANO), Some(150_000)));
        let pf1 = dra
            .prefilter_pod(
                "p1",
                &[PodDraClaimRef {
                    pod_claim_name: "g".to_owned(),
                    claim_key: "ns/c1".to_owned(),
                    from_template: false,
                }],
            )
            .unwrap();
        let plan1 = alloc(&dra, &snap, n1, &pf1).unwrap();
        let r1 = &plan1.new_allocations[0].1.results[0];
        let sid1 = r1.share_id.as_deref().expect("shared device gets shareID");
        assert!(
            is_lowercase_uuid(sid1),
            "shareID must be lowercase UUID: {sid1}"
        );
        // Deterministic across retries:
        let plan1_retry = alloc(&dra, &snap, n1, &pf1).unwrap();
        assert_eq!(
            plan1_retry.new_allocations[0].1.results[0]
                .share_id
                .as_deref(),
            Some(sid1)
        );
        assert_eq!(
            sid1,
            share_uuid("uid-c1", "r", &r1.key(), 0),
            "share_uuid deterministic"
        );
        // Policy applied: memory=3->4, bw=150u->200u.
        assert_eq!(
            r1.consumed_capacity,
            vec![("memory".to_owned(), 4 * NANO), ("bw".to_owned(), 200_000)]
        );

        // Reserve c1 in memory (assumed): remaining memory=6, bw=300u.
        let cons1 = DraConsumerRef {
            api_group: String::new(),
            resource: "pods".to_owned(),
            name: "p1".to_owned(),
            uid: "p1".to_owned(),
        };
        dra.reserve("p1", 1, &cons1, &plan1).unwrap();

        // Simulate informer delivering c1's allocation BEFORE unreserve: must NOT double-count!
        let mut c1_persisted = mk_shared_claim("c1", Some(3 * NANO), Some(150_000));
        c1_persisted.resource_version = "2".to_owned();
        c1_persisted.allocation = Some(plan1.new_allocations[0].1.clone());
        c1_persisted.reserved_for = vec![cons1.clone()];
        dra.upsert_resource_claim(c1_persisted.clone());

        // Claim 2 omits memory & bw -> uses defaults (memory=4, bw=100u). Total = 8 memory, 300u bw <= (10, 500u)!
        dra.upsert_resource_claim(mk_shared_claim("c2", None, None));
        let pf2 = dra
            .prefilter_pod(
                "p2",
                &[PodDraClaimRef {
                    pod_claim_name: "g".to_owned(),
                    claim_key: "ns/c2".to_owned(),
                    from_template: false,
                }],
            )
            .unwrap();
        let plan2 = alloc(&dra, &snap, n1, &pf2).unwrap();
        assert_eq!(
            plan2.new_allocations[0].1.results[0].consumed_capacity,
            vec![("memory".to_owned(), 4 * NANO), ("bw".to_owned(), 100_000)]
        );
        let cons2 = DraConsumerRef {
            api_group: String::new(),
            resource: "pods".to_owned(),
            name: "p2".to_owned(),
            uid: "p2".to_owned(),
        };
        dra.reserve("p2", 2, &cons2, &plan2).unwrap();

        // Claim 3 asks for memory=4 -> would need 4+4+4=12 > 10 -> fails!
        dra.upsert_resource_claim(mk_shared_claim("c3", Some(4 * NANO), Some(100_000)));
        let pf3 = dra
            .prefilter_pod(
                "p3",
                &[PodDraClaimRef {
                    pod_claim_name: "g".to_owned(),
                    claim_key: "ns/c3".to_owned(),
                    from_template: false,
                }],
            )
            .unwrap();
        assert_eq!(
            alloc(&dra, &snap, n1, &pf3),
            Err(FailReason::DraCannotAllocate)
        );

        // Claim 3 asks for memory=2, bw=200u -> exact sub-milli 200u+100u+200u=500u fits!
        dra.upsert_resource_claim(mk_shared_claim("c3", Some(2 * NANO), Some(200_000)));
        assert!(alloc(&dra, &snap, n1, &pf3).is_ok());
        // Sub-milli overflow: bw=201u rounds to 400u -> 200u+100u+400u=700u > 500u -> fails!
        dra.upsert_resource_claim(mk_shared_claim("c3", Some(2 * NANO), Some(201_000)));
        assert_eq!(
            alloc(&dra, &snap, n1, &pf3),
            Err(FailReason::DraCannotAllocate)
        );

        // Unreserve p1 & p2; mark c1 as deleting (`deletionTimestamp != None`) while still allocated:
        // c1 MUST still occupy its capacity until deallocated or deleted!
        dra.unreserve("p1", 1);
        dra.unreserve("p2", 2);
        c1_persisted.deleting = true;
        c1_persisted.resource_version = "3".to_owned();
        dra.upsert_resource_claim(c1_persisted.clone());
        // c3 wants memory=8 (violates max=6 anyway; try memory=6 -> 4+6=10 fits; bw=400u -> 200u+400u=600u > 500u fails!)
        dra.upsert_resource_claim(mk_shared_claim("c3", Some(6 * NANO), Some(400_000)));
        assert_eq!(
            alloc(&dra, &snap, n1, &pf3),
            Err(FailReason::DraCannotAllocate),
            "allocated claim with deletionTimestamp must still consume capacity"
        );
        // Once c1 is deallocated (or removed), c3 fits!
        c1_persisted.allocation = None;
        c1_persisted.resource_version = "4".to_owned();
        dra.upsert_resource_claim(c1_persisted);
        assert!(alloc(&dra, &snap, n1, &pf3).is_ok());

        // Existing exclusive allocation (`share_id: None`) stays exclusive even when slice sets allowMultipleAllocations!
        let mut excl = mk_shared_claim("c-excl", None, None);
        excl.allocation = Some(DraClaimAllocation {
            results: vec![DraAllocatedDevice {
                request: "r".to_owned(),
                driver: "gpu.example.com".to_owned(),
                pool: "n1".to_owned(),
                device: "g0".to_owned(),
                share_id: None,
                ..DraAllocatedDevice::default()
            }],
            node_selector: None,
        });
        dra.upsert_resource_claim(excl);
        dra.upsert_resource_claim(mk_shared_claim("c4", Some(2 * NANO), Some(100_000)));
        let pf4 = dra
            .prefilter_pod(
                "p4",
                &[PodDraClaimRef {
                    pod_claim_name: "g".to_owned(),
                    claim_key: "ns/c4".to_owned(),
                    from_template: false,
                }],
            )
            .unwrap();
        assert_eq!(
            alloc(&dra, &snap, n1, &pf4),
            Err(FailReason::DraCannotAllocate),
            "existing exclusive allocation must stay exclusive"
        );
    }

    #[test]
    fn dra_r2_pool_completeness_backtracking_32_limit_errors_list_constraints_and_selectors() {
        use rk_scheduler_core::{
            DeviceSelectorEval, DraAllocError, DraAllocatedDevice, DraClaimAllocation,
            DraDeviceToleration, DraDeviceView, MAX_ALLOCATION_RESULTS, NodeSelectorTermInput,
            RequirementInput,
        };

        let mut snap = ClusterSnapshot::new();
        let n1 = snap
            .upsert_node(
                &NodeInput::new("n1", 8_000, 16 * GI, 110)
                    .label("zone", "a")
                    .label("rack", "r1"),
            )
            .unwrap();
        let mut dra = DraState::new();
        dra.upsert_device_class(DeviceClassInput {
            name: "gpu".to_owned(),
            cel_selectors: Vec::new(),
            ..DeviceClassInput::default()
        });

        // 1. Incomplete pool (resourceSliceCount=2, only 1 slice present):
        //    ExactCount skips it AND All defers (even if another complete pool exists).
        dra.upsert_resource_slice(ResourceSliceInput {
            name: "inc-1".to_owned(),
            driver: "gpu.example.com".to_owned(),
            pool_name: "inc-pool".to_owned(),
            pool_generation: 1,
            resource_slice_count: 2,
            node_selection: DraNodeSelection::NodeName("n1".to_owned()),
            devices: Vec::new(),
        });
        dra.upsert_resource_slice(ResourceSliceInput {
            name: "ok-1".to_owned(),
            driver: "gpu.example.com".to_owned(),
            pool_name: "ok-pool".to_owned(),
            pool_generation: 1,
            resource_slice_count: 1,
            node_selection: DraNodeSelection::NodeName("n1".to_owned()),
            devices: vec![
                gpu_dev("g0", "A100", 40, "d0"),
                gpu_dev("g1", "A100", 40, "d0"),
            ],
        });
        assert!(!dra.pool_complete("gpu.example.com", "inc-pool"));
        assert!(dra.pool_complete("gpu.example.com", "ok-pool"));

        dra.upsert_resource_claim(ResourceClaimInput {
            namespace: "ns".to_owned(),
            name: "c-all".to_owned(),
            uid: "u-all".to_owned(),
            requests: vec![exact_req("r", "gpu", DraAllocationMode::All)],
            ..ResourceClaimInput::default()
        });
        let pf_all = dra
            .prefilter_pod(
                "p-all",
                &[PodDraClaimRef {
                    pod_claim_name: "g".to_owned(),
                    claim_key: "ns/c-all".to_owned(),
                    from_template: false,
                }],
            )
            .unwrap();
        assert_eq!(
            alloc(&dra, &snap, n1, &pf_all),
            Err(FailReason::DraCannotAllocate),
            "All must defer when a visible pool on the node is incomplete"
        );

        // Complete the pool (remove incomplete slice) -> All succeeds on ok-pool (2 devices).
        dra.remove_resource_slice("inc-1");
        let plan_all = alloc(&dra, &snap, n1, &pf_all).unwrap();
        assert_eq!(plan_all.new_allocations[0].1.results.len(), 2);

        // If ANY matching device is occupied, All MUST fail (never partial subset!).
        let mut occupied = ResourceClaimInput {
            namespace: "ns".to_owned(),
            name: "c-occ".to_owned(),
            uid: "u-occ".to_owned(),
            allocation: Some(DraClaimAllocation {
                results: vec![DraAllocatedDevice {
                    request: "r".to_owned(),
                    driver: "gpu.example.com".to_owned(),
                    pool: "ok-pool".to_owned(),
                    device: "g0".to_owned(),
                    ..DraAllocatedDevice::default()
                }],
                node_selector: None,
            }),
            ..ResourceClaimInput::default()
        };
        dra.upsert_resource_claim(occupied.clone());
        assert_eq!(
            alloc(&dra, &snap, n1, &pf_all),
            Err(FailReason::DraCannotAllocate),
            "All must fail if any matching device is occupied"
        );
        occupied.allocation = None;
        dra.remove_resource_claim("ns/c-occ");

        // 2. Multi-claim pod-level backtracking across claim boundaries:
        //    Claim A (`ns/ca`) matches g0 or g1; Claim B (`ns/cb`) ONLY matches g0
        //    (via a capacity request satisfied only by g0). Solver picks g0 for ca,
        //    fails cb, backtracks ca -> g1, then picks g0 for cb!
        dra.upsert_resource_slice(ResourceSliceInput {
            name: "ok-1".to_owned(),
            driver: "gpu.example.com".to_owned(),
            pool_name: "ok-pool".to_owned(),
            pool_generation: 2,
            resource_slice_count: 1,
            node_selection: DraNodeSelection::NodeName("n1".to_owned()),
            devices: vec![
                gpu_dev("g0", "H100", 80, "d0"),
                gpu_dev("g1", "A100", 40, "d0"),
            ],
        });
        dra.upsert_resource_claim(ResourceClaimInput {
            namespace: "ns".to_owned(),
            name: "ca".to_owned(),
            uid: "u-ca".to_owned(),
            requests: vec![exact_req("r", "gpu", DraAllocationMode::ExactCount(1))],
            ..ResourceClaimInput::default()
        });
        dra.upsert_resource_claim(ResourceClaimInput {
            namespace: "ns".to_owned(),
            name: "cb".to_owned(),
            uid: "u-cb".to_owned(),
            requests: vec![DraRequestInput {
                name: "r".to_owned(),
                mode: DraRequestMode::Exactly(DraSubRequestInput {
                    device_class_name: "gpu".to_owned(),
                    allocation_mode: DraAllocationMode::ExactCount(1),
                    capacity_requests: vec![("memory".to_owned(), i128::from(80 * GI) * NANO)],
                    ..DraSubRequestInput::default()
                }),
            }],
            ..ResourceClaimInput::default()
        });
        let pf_multi = dra
            .prefilter_pod(
                "p-multi",
                &[
                    PodDraClaimRef {
                        pod_claim_name: "a".to_owned(),
                        claim_key: "ns/ca".to_owned(),
                        from_template: false,
                    },
                    PodDraClaimRef {
                        pod_claim_name: "b".to_owned(),
                        claim_key: "ns/cb".to_owned(),
                        from_template: false,
                    },
                ],
            )
            .unwrap();
        let plan_multi = alloc(&dra, &snap, n1, &pf_multi).unwrap();
        assert_eq!(plan_multi.new_allocations[0].0, "ns/ca");
        assert_eq!(plan_multi.new_allocations[0].1.results[0].device, "g1");
        assert_eq!(plan_multi.new_allocations[1].0, "ns/cb");
        assert_eq!(plan_multi.new_allocations[1].1.results[0].device, "g0");

        // 3. 32-result per-claim API limit enforced during search (`All` and `ExactCount(33)`
        //    both backtrack in `firstAvailable` to feasible `ExactCount(2)`).
        let many_devs: Vec<DraDeviceInput> = (0..35)
            .map(|i| gpu_dev(&format!("d{i:02}"), "A100", 40, "nv0"))
            .collect();
        dra.upsert_resource_slice(ResourceSliceInput {
            name: "ok-1".to_owned(),
            driver: "gpu.example.com".to_owned(),
            pool_name: "ok-pool".to_owned(),
            pool_generation: 3,
            resource_slice_count: 1,
            node_selection: DraNodeSelection::NodeName("n1".to_owned()),
            devices: many_devs,
        });
        dra.upsert_resource_claim(ResourceClaimInput {
            namespace: "ns".to_owned(),
            name: "c-lim".to_owned(),
            uid: "u-lim".to_owned(),
            requests: vec![DraRequestInput {
                name: "pick".to_owned(),
                mode: DraRequestMode::FirstAvailable(vec![
                    DraSubRequestInput {
                        name: "too-many-all".to_owned(),
                        device_class_name: "gpu".to_owned(),
                        allocation_mode: DraAllocationMode::All,
                        ..DraSubRequestInput::default()
                    },
                    DraSubRequestInput {
                        name: "too-many-exact".to_owned(),
                        device_class_name: "gpu".to_owned(),
                        allocation_mode: DraAllocationMode::ExactCount(
                            (MAX_ALLOCATION_RESULTS + 1) as u64,
                        ),
                        ..DraSubRequestInput::default()
                    },
                    DraSubRequestInput {
                        name: "just-two".to_owned(),
                        device_class_name: "gpu".to_owned(),
                        allocation_mode: DraAllocationMode::ExactCount(2),
                        tolerations: vec![DraDeviceToleration {
                            key: "maint".to_owned(),
                            operator: "Exists".to_owned(),
                            value: String::new(),
                            effect: "NoSchedule".to_owned(),
                            toleration_seconds: Some(30),
                        }],
                        ..DraSubRequestInput::default()
                    },
                ]),
            }],
            ..ResourceClaimInput::default()
        });
        let pf_lim = dra
            .prefilter_pod(
                "p-lim",
                &[PodDraClaimRef {
                    pod_claim_name: "g".to_owned(),
                    claim_key: "ns/c-lim".to_owned(),
                    from_template: false,
                }],
            )
            .unwrap();
        let plan_lim = alloc(&dra, &snap, n1, &pf_lim).unwrap();
        let res_lim = &plan_lim.new_allocations[0].1.results;
        assert_eq!(res_lim.len(), 2);
        assert_eq!(res_lim[0].request, "pick/just-two");
        // Tolerations carried into AllocationResult:
        assert_eq!(res_lim[0].tolerations.len(), 1);
        assert_eq!(res_lim[0].tolerations[0].toleration_seconds, Some(30));

        // 4. A device with `bindingConditions` is allocated like any other (R5: its
        //    conditions are carried into the result for PreBind to wait on); CEL eval
        //    errors are propagated as `DraAllocError::Eval` (never coerced to false).
        let mut bc_dev = gpu_dev("bc-gpu", "A100", 40, "nv0");
        bc_dev.binding_conditions = vec!["FabricReady".to_owned()];
        dra.upsert_resource_slice(ResourceSliceInput {
            name: "ok-1".to_owned(),
            driver: "gpu.example.com".to_owned(),
            pool_name: "ok-pool".to_owned(),
            pool_generation: 4,
            resource_slice_count: 1,
            node_selection: DraNodeSelection::NodeName("n1".to_owned()),
            devices: vec![bc_dev],
        });
        dra.upsert_resource_claim(ResourceClaimInput {
            namespace: "ns".to_owned(),
            name: "c-bc".to_owned(),
            uid: "u-bc".to_owned(),
            requests: vec![exact_req("r", "gpu", DraAllocationMode::ExactCount(1))],
            ..ResourceClaimInput::default()
        });
        let pf_bc = dra
            .prefilter_pod(
                "p-bc",
                &[PodDraClaimRef {
                    pod_claim_name: "g".to_owned(),
                    claim_key: "ns/c-bc".to_owned(),
                    from_template: false,
                }],
            )
            .unwrap();
        let plan_bc = alloc(&dra, &snap, n1, &pf_bc).unwrap();
        let res_bc = &plan_bc.new_allocations[0].1.results[0];
        assert_eq!(res_bc.device, "bc-gpu");
        assert_eq!(res_bc.binding_conditions, ["FabricReady"]);

        // Selector error propagation:
        dra.upsert_resource_slice(ResourceSliceInput {
            name: "ok-1".to_owned(),
            driver: "gpu.example.com".to_owned(),
            pool_name: "ok-pool".to_owned(),
            pool_generation: 5,
            resource_slice_count: 1,
            node_selection: DraNodeSelection::NodeName("n1".to_owned()),
            devices: vec![gpu_dev("g0", "A100", 40, "nv0")],
        });
        dra.upsert_device_class(DeviceClassInput {
            name: "gpu".to_owned(),
            cel_selectors: vec!["boom()".to_owned()],
            ..DeviceClassInput::default()
        });
        struct BoomEval;
        impl DeviceSelectorEval for BoomEval {
            fn eval_selector(
                &mut self,
                _expr: &str,
                _dev: DraDeviceView<'_>,
            ) -> Result<bool, rk_scheduler_core::Error> {
                Err(rk_scheduler_core::Error::new(
                    rk_scheduler_core::ErrorKind::InvalidInput,
                    "cel boom",
                ))
            }
        }
        assert!(matches!(
            dra.allocate_for_node(&snap, n1, &pf_bc, &[], &mut BoomEval),
            Err(DraAllocError::Eval(_))
        ));
        dra.upsert_device_class(DeviceClassInput {
            name: "gpu".to_owned(),
            cel_selectors: Vec::new(),
            ..DeviceClassInput::default()
        });

        // 5. List-valued constraints (`matchAttribute` 3-way intersection & `distinctAttribute`
        //    pairwise disjoint sets) + conjunction of `AllocationResult.nodeSelector`!
        let mk_list_dev = |name: &str, groups: &[&str], tags: &[&str]| DraDeviceInput {
            name: name.to_owned(),
            attributes: vec![
                (
                    "groups".to_owned(),
                    DraAttributeValue::Strings(groups.iter().map(|s| (*s).to_owned()).collect()),
                ),
                (
                    "tags".to_owned(),
                    DraAttributeValue::Strings(tags.iter().map(|s| (*s).to_owned()).collect()),
                ),
            ],
            ..DraDeviceInput::default()
        };
        // Pairwise overlapping {a,b}, {b,c}, {a,c} have EMPTY 3-way intersection!
        dra.upsert_resource_slice(ResourceSliceInput {
            name: "ok-1".to_owned(),
            driver: "gpu.example.com".to_owned(),
            pool_name: "ok-pool".to_owned(),
            pool_generation: 6,
            resource_slice_count: 1,
            node_selection: DraNodeSelection::NodeSelector(vec![NodeSelectorTermInput {
                match_expressions: vec![RequirementInput::new("zone", "In", &["a"])],
                match_fields: Vec::new(),
            }]),
            devices: vec![
                mk_list_dev("l0", &["a", "b"], &["t0", "t1"]),
                mk_list_dev("l1", &["b", "c"], &["t2", "t3"]),
                mk_list_dev("l2", &["a", "c"], &["t4", "t5"]),
            ],
        });
        dra.upsert_resource_claim(ResourceClaimInput {
            namespace: "ns".to_owned(),
            name: "c-list-match".to_owned(),
            uid: "u-lm".to_owned(),
            requests: vec![exact_req("r", "gpu", DraAllocationMode::ExactCount(3))],
            constraints: vec![DraConstraintInput {
                requests: vec!["r".to_owned()],
                match_attribute: Some("groups".to_owned()),
                distinct_attribute: None,
            }],
            ..ResourceClaimInput::default()
        });
        let pf_lm = dra
            .prefilter_pod(
                "p-lm",
                &[PodDraClaimRef {
                    pod_claim_name: "g".to_owned(),
                    claim_key: "ns/c-list-match".to_owned(),
                    from_template: false,
                }],
            )
            .unwrap();
        assert_eq!(
            alloc(&dra, &snap, n1, &pf_lm),
            Err(FailReason::DraCannotAllocate),
            "pairwise intersection without 3-way common element must fail matchAttribute"
        );

        // Add a second slice with `rack=r1` nodeSelector containing l3 = {b, d} ->
        // {l0, l1, l3} share "b" AND have disjoint tags! Allocation nodeSelector MUST be
        // the conjunction `zone=a AND rack=r1`!
        dra.upsert_resource_slice(ResourceSliceInput {
            name: "ok-2".to_owned(),
            driver: "gpu.example.com".to_owned(),
            pool_name: "ok-pool-2".to_owned(),
            pool_generation: 1,
            resource_slice_count: 1,
            node_selection: DraNodeSelection::NodeSelector(vec![NodeSelectorTermInput {
                match_expressions: vec![RequirementInput::new("rack", "In", &["r1"])],
                match_fields: Vec::new(),
            }]),
            devices: vec![mk_list_dev("l3", &["b", "d"], &["t6", "t7"])],
        });
        dra.upsert_resource_claim(ResourceClaimInput {
            namespace: "ns".to_owned(),
            name: "c-list-match".to_owned(),
            uid: "u-lm".to_owned(),
            requests: vec![exact_req("r", "gpu", DraAllocationMode::ExactCount(3))],
            constraints: vec![
                DraConstraintInput {
                    requests: vec!["r".to_owned()],
                    match_attribute: Some("groups".to_owned()),
                    distinct_attribute: None,
                },
                DraConstraintInput {
                    requests: vec!["r".to_owned()],
                    match_attribute: None,
                    distinct_attribute: Some("tags".to_owned()),
                },
            ],
            ..ResourceClaimInput::default()
        });
        let plan_conj = alloc(&dra, &snap, n1, &pf_lm).unwrap();
        let alloc_conj = &plan_conj.new_allocations[0].1;
        let chosen: Vec<&str> = alloc_conj
            .results
            .iter()
            .map(|r| r.device.as_str())
            .collect();
        assert_eq!(chosen, vec!["l0", "l1", "l3"]);
        let terms = alloc_conj
            .node_selector
            .as_deref()
            .expect("conjunction of zone=a and rack=r1");
        assert_eq!(terms.len(), 1);
        assert_eq!(terms[0].match_expressions.len(), 2);
        assert!(
            terms[0]
                .match_expressions
                .contains(&RequirementInput::new("zone", "In", &["a"]))
        );
        assert!(
            terms[0]
                .match_expressions
                .contains(&RequirementInput::new("rack", "In", &["r1"]))
        );

        // Overlapping `tags` on l3 (`t1` overlaps l0's `{t0, t1}`) must fail `distinctAttribute`!
        dra.upsert_resource_slice(ResourceSliceInput {
            name: "ok-2".to_owned(),
            driver: "gpu.example.com".to_owned(),
            pool_name: "ok-pool-2".to_owned(),
            pool_generation: 2,
            resource_slice_count: 1,
            node_selection: DraNodeSelection::NodeSelector(vec![NodeSelectorTermInput {
                match_expressions: vec![RequirementInput::new("rack", "In", &["r1"])],
                match_fields: Vec::new(),
            }]),
            devices: vec![mk_list_dev("l3", &["b", "d"], &["t1", "t7"])],
        });
        assert_eq!(
            alloc(&dra, &snap, n1, &pf_lm),
            Err(FailReason::DraCannotAllocate),
            "overlapping list-valued distinctAttribute must fail"
        );
    }

    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn dra_r3_superseded_persisted_binding_conditions_and_counters() {
        use rk_scheduler_core::{DraAllocatedDevice, DraAllocatedDeviceStatus, DraClaimAllocation};

        // ------------------------------------------------------------------
        // P1-2: a late completion for a prior claim UID (RV 2) must not
        // discard the replacement claim's allocation recorded at RV 4, and a
        // completion for a deleted claim must not charge a ghost.
        // ------------------------------------------------------------------
        {
            let mut dra = DraState::new();
            dra.upsert_device_class(DeviceClassInput {
                name: "gpu".to_owned(),
                cel_selectors: Vec::new(),
                ..DeviceClassInput::default()
            });
            let repl_alloc = DraClaimAllocation {
                results: vec![DraAllocatedDevice {
                    request: "r1".to_owned(),
                    driver: "gpu.example.com".to_owned(),
                    pool: "n1".to_owned(),
                    device: "g0".to_owned(),
                    ..DraAllocatedDevice::default()
                }],
                node_selector: None,
            };
            // The informer holds the replacement UID at RV 3 (unallocated).
            dra.upsert_resource_claim(ResourceClaimInput {
                namespace: "ns".to_owned(),
                name: "c1".to_owned(),
                uid: "uid-repl".to_owned(),
                resource_version: "3".to_owned(),
                requests: vec![exact_req("r1", "gpu", DraAllocationMode::ExactCount(1))],
                ..ResourceClaimInput::default()
            });
            // This scheduler persisted the replacement's allocation at RV 4.
            assert!(dra.record_persisted(
                "ns/c1",
                "uid-repl",
                4,
                Some(repl_alloc.clone()),
                vec!["pod-repl".to_owned()],
            ));
            // The prior UID's write (RV 2, unallocated) completes late.
            assert!(!dra.record_persisted("ns/c1", "uid-old", 2, None, Vec::new()));
            let pf = dra
                .prefilter_pod(
                    "pod-check",
                    &[PodDraClaimRef {
                        pod_claim_name: "gpu".to_owned(),
                        claim_key: "ns/c1".to_owned(),
                        from_template: false,
                    }],
                )
                .unwrap();
            assert_eq!(
                pf.allocated_claims,
                vec!["ns/c1".to_owned()],
                "the replacement claim must still be seen as allocated"
            );
            assert!(pf.unallocated_claims.is_empty());
            assert_eq!(dra.effective_allocation("ns/c1"), Some(&repl_alloc));
            // A newer completion of the prior UID is no better.
            assert!(!dra.record_persisted("ns/c1", "uid-old", 9, None, Vec::new()));
            assert_eq!(dra.effective_allocation("ns/c1"), Some(&repl_alloc));

            // Deleted claim: a completion arriving after the delete was
            // observed records nothing (no ghost charge, no pending record).
            assert!(dra.remove_resource_claim("ns/c1"));
            assert!(!dra.record_persisted(
                "ns/c1",
                "uid-repl",
                4,
                Some(repl_alloc),
                vec!["pod-repl".to_owned()],
            ));
            assert_eq!(dra.num_persisted_pending(), 0);
            assert_eq!(dra.effective_allocation("ns/c1"), None);
        }

        // ------------------------------------------------------------------
        // P1-8 (R4): binding conditions of ALREADY-ALLOCATED claims follow
        // upstream v1.37.3: Filter only rejects a claim whose binding
        // failed or timed out; a pending one passes (PreBind waits).
        // ------------------------------------------------------------------
        {
            use rk_scheduler_core::{DraBindingClock, DraBindingState, claim_binding_state};

            let snap = snap_with(&[node("n1")]);
            let n1 = snap.node_id("n1").unwrap();
            let mut dra = DraState::new();
            let mut claim = ResourceClaimInput {
                namespace: "ns".to_owned(),
                name: "c-bc".to_owned(),
                uid: "uid-bc".to_owned(),
                resource_version: "1".to_owned(),
                allocation_timestamp_secs: Some(1_000),
                allocation: Some(DraClaimAllocation {
                    results: vec![DraAllocatedDevice {
                        request: "r1".to_owned(),
                        driver: "fpga.example.com".to_owned(),
                        pool: "n1".to_owned(),
                        device: "f0".to_owned(),
                        binding_conditions: vec!["FabricReady".to_owned()],
                        binding_failure_conditions: vec!["FabricFailed".to_owned()],
                        ..DraAllocatedDevice::default()
                    }],
                    node_selector: None,
                }),
                ..ResourceClaimInput::default()
            };
            let refs = [PodDraClaimRef {
                pod_claim_name: "fpga".to_owned(),
                claim_key: "ns/c-bc".to_owned(),
                from_template: false,
            }];
            let at = |now_secs: i64| {
                Some(DraBindingClock {
                    now_secs,
                    timeout_secs: 600,
                })
            };
            let state = |c: &ResourceClaimInput, now: i64| {
                claim_binding_state(
                    c.allocation.as_ref().unwrap(),
                    &c.device_statuses,
                    c.allocation_timestamp_secs,
                    at(now),
                )
            };

            // Pending (no device status yet, timeout not reached): the pod
            // passes PreFilter and Filter.
            dra.upsert_resource_claim(claim.clone());
            assert_eq!(state(&claim, 1_600), DraBindingState::Pending);
            let pf = dra.prefilter_pod_at("pod-bc", &refs, at(1_600)).unwrap();
            assert!(
                alloc(&dra, &snap, n1, &pf).is_ok(),
                "a claim whose bindingConditions are pending must pass Filter"
            );
            // Timeout: `allocationTimestamp + bindingTimeout < now`.
            assert_eq!(state(&claim, 1_601), DraBindingState::TimedOut);
            assert_eq!(
                dra.prefilter_pod_at("pod-bc", &refs, at(1_601)).err(),
                Some(FailReason::DraClaimNotAvailable),
                "a timed-out binding makes the claim unavailable"
            );
            // Without a clock (or a timestamp) nothing ever times out.
            assert!(dra.prefilter_pod("pod-bc", &refs).is_ok());
            let mut no_stamp = claim.clone();
            no_stamp.allocation_timestamp_secs = None;
            assert_eq!(state(&no_stamp, i64::MAX), DraBindingState::Pending);

            // FabricReady=True -> ready, even long after the timeout.
            claim.resource_version = "2".to_owned();
            claim.device_statuses = vec![DraAllocatedDeviceStatus {
                driver: "fpga.example.com".to_owned(),
                pool: "n1".to_owned(),
                device: "f0".to_owned(),
                share_id: None,
                conditions: vec![("FabricReady".to_owned(), "True".to_owned())],
            }];
            dra.upsert_resource_claim(claim.clone());
            assert_eq!(state(&claim, 9_999), DraBindingState::Ready);
            let pf = dra.prefilter_pod_at("pod-bc", &refs, at(9_999)).unwrap();
            assert!(alloc(&dra, &snap, n1, &pf).is_ok());

            // FabricFailed=True -> failed: unavailable whatever the clock.
            claim.resource_version = "3".to_owned();
            claim.device_statuses[0]
                .conditions
                .push(("FabricFailed".to_owned(), "True".to_owned()));
            dra.upsert_resource_claim(claim.clone());
            assert_eq!(state(&claim, 1_000), DraBindingState::Failed);
            assert_eq!(
                dra.prefilter_pod_at("pod-bc", &refs, at(1_000)).err(),
                Some(FailReason::DraClaimNotAvailable)
            );
            assert_eq!(
                dra.prefilter_pod("pod-bc", &refs).err(),
                Some(FailReason::DraClaimNotAvailable)
            );
            assert_eq!(
                FailReason::DraClaimNotAvailable.message(),
                "resourceclaim not available on the node"
            );

            // A status entry for another share of the device still counts
            // (upstream looks the status up by driver / pool / device only),
            // and a result without bindingConditions is never waited for.
            let mut shared = claim.clone();
            shared.device_statuses[0].conditions.pop();
            shared.device_statuses[0].share_id = Some("s-1".to_owned());
            assert_eq!(state(&shared, 1_000), DraBindingState::Ready);
            let mut plain = claim;
            plain.device_statuses.clear();
            plain.allocation.as_mut().unwrap().results[0]
                .binding_conditions
                .clear();
            assert_eq!(state(&plain, i64::MAX), DraBindingState::Ready);
        }

        // ------------------------------------------------------------------
        // P1-9: shared pool counters can never be over-allocated. Devices
        // consuming a counter set that no slice of their pool declares make
        // the pool invalid (R5: counter accounting itself is covered by
        // `dra_r5_12_shared_counters_*`).
        // ------------------------------------------------------------------
        {
            let snap = snap_with(&[node("n1")]);
            let n1 = snap.node_id("n1").unwrap();
            let mut dra = DraState::new();
            dra.upsert_device_class(DeviceClassInput {
                name: "gpu".to_owned(),
                cel_selectors: Vec::new(),
                ..DeviceClassInput::default()
            });
            dra.upsert_resource_slice(ResourceSliceInput {
                name: "s-counters".to_owned(),
                driver: "gpu.example.com".to_owned(),
                pool_name: "n1".to_owned(),
                pool_generation: 1,
                resource_slice_count: 1,
                node_selection: DraNodeSelection::NodeName("n1".to_owned()),
                devices: vec![
                    DraDeviceInput {
                        name: "part-0".to_owned(),
                        consumes_counters: vec![consumes("undeclared", "slots", 1)],
                        ..DraDeviceInput::default()
                    },
                    DraDeviceInput {
                        name: "part-1".to_owned(),
                        consumes_counters: vec![consumes("undeclared", "slots", 1)],
                        ..DraDeviceInput::default()
                    },
                ],
            });
            dra.upsert_resource_claim(ResourceClaimInput {
                namespace: "ns".to_owned(),
                name: "c-ctr".to_owned(),
                uid: "uid-ctr".to_owned(),
                resource_version: "1".to_owned(),
                requests: vec![exact_req("r1", "gpu", DraAllocationMode::ExactCount(1))],
                ..ResourceClaimInput::default()
            });
            let pf = dra
                .prefilter_pod(
                    "pod-ctr",
                    &[PodDraClaimRef {
                        pod_claim_name: "gpu".to_owned(),
                        claim_key: "ns/c-ctr".to_owned(),
                        from_template: false,
                    }],
                )
                .unwrap();
            assert_eq!(
                alloc(&dra, &snap, n1, &pf),
                Err(FailReason::DraCannotAllocate),
                "devices consuming an undeclared counter set must not be allocated"
            );
        }
    }

    fn consumes(set: &str, counter: &str, units: i128) -> DraCounterConsumption {
        DraCounterConsumption {
            counter_set: set.to_owned(),
            counters: vec![(counter.to_owned(), units * NANO)],
            ..DraCounterConsumption::default()
        }
    }

    fn slice_in_pool(
        name: &str,
        pool: &str,
        slices_in_pool: i64,
        devices: Vec<DraDeviceInput>,
    ) -> ResourceSliceInput {
        ResourceSliceInput {
            name: name.to_owned(),
            driver: "gpu.example.com".to_owned(),
            pool_name: pool.to_owned(),
            pool_generation: 1,
            resource_slice_count: slices_in_pool,
            node_selection: DraNodeSelection::NodeName("n1".to_owned()),
            devices,
        }
    }

    fn count_claim(name: &str, count: u64) -> ResourceClaimInput {
        ResourceClaimInput {
            namespace: "ns".to_owned(),
            name: name.to_owned(),
            uid: format!("uid-{name}"),
            resource_version: "1".to_owned(),
            requests: vec![exact_req("r1", "gpu", DraAllocationMode::ExactCount(count))],
            ..ResourceClaimInput::default()
        }
    }

    fn claim_ref(name: &str) -> [PodDraClaimRef; 1] {
        [PodDraClaimRef {
            pod_claim_name: "gpu".to_owned(),
            claim_key: format!("ns/{name}"),
            from_template: false,
        }]
    }

    fn pod_consumer(uid: &str) -> DraConsumerRef {
        DraConsumerRef {
            api_group: String::new(),
            resource: "pods".to_owned(),
            name: uid.to_owned(),
            uid: uid.to_owned(),
        }
    }

    /// Devices the next allocation of claim `name` for `pod` gets on `n1`.
    fn devices_for(
        dra: &DraState,
        snap: &ClusterSnapshot,
        pod: &str,
        name: &str,
    ) -> Result<Vec<String>, FailReason> {
        let n1 = snap.node_id("n1").unwrap();
        let pf = dra.prefilter_pod(pod, &claim_ref(name))?;
        let plan = alloc(dra, snap, n1, &pf)?;
        Ok(plan
            .new_allocations
            .iter()
            .flat_map(|(_, a)| a.results.iter().map(|r| r.device.clone()))
            .collect())
    }

    /// Allocates claim `name` for `pod` on `n1` and reserves it in memory.
    fn take(dra: &mut DraState, snap: &ClusterSnapshot, pod: &str, name: &str) -> Vec<String> {
        let n1 = snap.node_id("n1").unwrap();
        let pf = dra.prefilter_pod(pod, &claim_ref(name)).unwrap();
        let plan = alloc(dra, snap, n1, &pf).unwrap();
        dra.reserve(pod, 1, &pod_consumer(pod), &plan).unwrap();
        plan.new_allocations
            .iter()
            .flat_map(|(_, a)| a.results.iter().map(|r| r.device.clone()))
            .collect()
    }

    fn gpu_state() -> (ClusterSnapshot, DraState) {
        let snap = snap_with(&[node("n1")]);
        let mut dra = DraState::new();
        dra.upsert_device_class(DeviceClassInput {
            name: "gpu".to_owned(),
            cel_selectors: Vec::new(),
            ..DeviceClassInput::default()
        });
        (snap, dra)
    }

    /// R5 finding 12 (binding conditions). Invariant (upstream v1.37.3,
    /// `DRADeviceBindingConditions` on by default): a device with
    /// `bindingConditions` is allocatable like any other — its conditions
    /// are copied into the allocation result so that PreBind waits for them
    /// — and pools holding such a device are only drawn on after the pools
    /// that do not make the pod wait (`GatherPools` order).
    #[test]
    fn dra_r5_12_binding_condition_devices_are_allocated_and_tried_last() {
        let fpga = |name: &str| DraDeviceInput {
            name: name.to_owned(),
            binding_conditions: vec!["FabricReady".to_owned()],
            binding_failure_conditions: vec!["FabricFailed".to_owned()],
            ..DraDeviceInput::default()
        };

        // The only device of the node has binding conditions: an initially
        // unallocated claim gets it, conditions included.
        let (snap, mut dra) = gpu_state();
        let n1 = snap.node_id("n1").unwrap();
        dra.upsert_resource_slice(slice_in_pool("s-fpga", "a-fpga", 1, vec![fpga("f0")]));
        dra.upsert_resource_claim(count_claim("c1", 1));
        dra.upsert_resource_claim(count_claim("c2", 1));
        let pf = dra.prefilter_pod("pod-1", &claim_ref("c1")).unwrap();
        let plan = alloc(&dra, &snap, n1, &pf).expect("a binding-condition device is allocatable");
        let res = &plan.new_allocations[0].1.results[0];
        assert_eq!(res.device, "f0");
        assert_eq!(res.binding_conditions, ["FabricReady"]);
        assert_eq!(res.binding_failure_conditions, ["FabricFailed"]);
        // It is exclusive like any other device.
        dra.reserve("pod-1", 1, &pod_consumer("pod-1"), &plan)
            .unwrap();
        assert_eq!(
            devices_for(&dra, &snap, "pod-2", "c2"),
            Err(FailReason::DraCannotAllocate)
        );

        // With a pool that needs no wait on the same node, that pool goes
        // first although it sorts after the binding-condition pool; the
        // binding-condition device is used once nothing else is left.
        let (snap, mut dra) = gpu_state();
        dra.upsert_resource_slice(slice_in_pool("s-fpga", "a-fpga", 1, vec![fpga("f0")]));
        dra.upsert_resource_slice(slice_in_pool(
            "s-plain",
            "z-plain",
            1,
            vec![DraDeviceInput {
                name: "p0".to_owned(),
                ..DraDeviceInput::default()
            }],
        ));
        for c in ["c1", "c2", "c3"] {
            dra.upsert_resource_claim(count_claim(c, 1));
        }
        dra.upsert_resource_claim(count_claim("c-both", 2));
        assert_eq!(
            devices_for(&dra, &snap, "pod-b", "c-both").unwrap(),
            ["p0", "f0"],
            "pools with binding conditions are tried last"
        );
        assert_eq!(take(&mut dra, &snap, "pod-1", "c1"), ["p0"]);
        assert_eq!(take(&mut dra, &snap, "pod-2", "c2"), ["f0"]);
        assert_eq!(
            devices_for(&dra, &snap, "pod-3", "c3"),
            Err(FailReason::DraCannotAllocate)
        );
    }

    /// R5 finding 12 (shared counters). Invariant (upstream v1.37.3
    /// `checkAvailableCounters`, `DRAPartitionableDevices` on by default):
    /// the `consumesCounters` of the devices allocated from a pool —
    /// persisted, assumed, or picked for the claim being allocated — never
    /// exceed any counter of the pool's `sharedCounters`.
    ///
    /// One board with `memory = 8`: two partitions of `4` each fit, a third
    /// one or the whole board (`8`) does not.
    #[test]
    fn dra_r5_12_shared_counters_bound_allocation_across_and_within_claims() {
        use rk_scheduler_core::{DraAllocatedDevice, DraClaimAllocation};

        let part = |name: &str, units: i128| DraDeviceInput {
            name: name.to_owned(),
            consumes_counters: vec![consumes("board", "memory", units)],
            ..DraDeviceInput::default()
        };
        let board = || {
            let (snap, mut dra) = gpu_state();
            // A pool of two slices: its counter sets and its devices.
            dra.upsert_counter_slice(
                slice_in_pool("s-counters", "n1", 2, Vec::new()),
                vec![DraCounterSet {
                    name: "board".to_owned(),
                    counters: vec![("memory".to_owned(), 8 * NANO)],
                    ..DraCounterSet::default()
                }],
            );
            dra.upsert_resource_slice(slice_in_pool(
                "s-devices",
                "n1",
                2,
                vec![
                    part("a-part", 4),
                    part("b-whole", 8),
                    part("c-part", 4),
                    part("d-part", 4),
                ],
            ));
            for c in ["c1", "c2", "c3"] {
                dra.upsert_resource_claim(count_claim(c, 1));
            }
            dra.upsert_resource_claim(count_claim("c-two", 2));
            dra.upsert_resource_claim(count_claim("c-three", 3));
            (snap, dra)
        };

        // An initially unallocated claim gets a counter-backed device.
        let (snap, mut dra) = board();
        assert_eq!(take(&mut dra, &snap, "pod-1", "c1"), ["a-part"]);
        // Across claims: 4 of 8 are left — the whole board no longer fits,
        // the next partition does, and then the counter is exhausted.
        assert_eq!(take(&mut dra, &snap, "pod-2", "c2"), ["c-part"]);
        assert_eq!(
            devices_for(&dra, &snap, "pod-3", "c3"),
            Err(FailReason::DraCannotAllocate),
            "a third partition would over-allocate the board"
        );
        // Releasing one reservation returns its share of the counter.
        assert!(dra.unreserve("pod-2", 1));
        assert_eq!(devices_for(&dra, &snap, "pod-3", "c3").unwrap(), ["c-part"]);

        // Within one claim: the search skips the device that would exceed
        // the counter (`b-whole` after `a-part`) and backs out of it ...
        let (snap, dra) = board();
        assert_eq!(
            devices_for(&dra, &snap, "pod-1", "c-two").unwrap(),
            ["a-part", "c-part"]
        );
        // ... and no three devices of this board fit together.
        assert_eq!(
            devices_for(&dra, &snap, "pod-1", "c-three"),
            Err(FailReason::DraCannotAllocate),
            "three devices would need 12 of 8"
        );

        // A persisted allocation (another scheduler, or before a restart)
        // charges its device's counters too: the whole board is taken.
        let (snap, mut dra) = board();
        let mut taken = count_claim("c-taken", 1);
        taken.allocation = Some(DraClaimAllocation {
            results: vec![DraAllocatedDevice {
                request: "r1".to_owned(),
                driver: "gpu.example.com".to_owned(),
                pool: "n1".to_owned(),
                device: "b-whole".to_owned(),
                ..DraAllocatedDevice::default()
            }],
            node_selector: None,
        });
        dra.upsert_resource_claim(taken);
        assert_eq!(
            devices_for(&dra, &snap, "pod-1", "c1"),
            Err(FailReason::DraCannotAllocate),
            "the allocated whole board leaves nothing for a partition"
        );
        // The reservation guard agrees with the search: a plan computed
        // before another allocation used up the counter is refused, even
        // though its own device is still free.
        let (snap, mut dra) = board();
        assert_eq!(take(&mut dra, &snap, "pod-1", "c1"), ["a-part"]);
        let n1 = snap.node_id("n1").unwrap();
        let pf = dra.prefilter_pod("pod-2", &claim_ref("c2")).unwrap();
        let stale_plan = alloc(&dra, &snap, n1, &pf).unwrap();
        assert_eq!(stale_plan.new_allocations[0].1.results[0].device, "c-part");
        let mut elsewhere = count_claim("c-elsewhere", 1);
        elsewhere.allocation = Some(DraClaimAllocation {
            results: vec![DraAllocatedDevice {
                request: "r1".to_owned(),
                driver: "gpu.example.com".to_owned(),
                pool: "n1".to_owned(),
                device: "d-part".to_owned(),
                ..DraAllocatedDevice::default()
            }],
            node_selector: None,
        });
        dra.upsert_resource_claim(elsewhere);
        assert!(
            dra.reserve("pod-2", 1, &pod_consumer("pod-2"), &stale_plan)
                .is_err(),
            "c-part is free, but a-part + d-part already hold all 8 of the board"
        );
    }

    /// R5 finding 12 (shared counters, invalid pools). Invariant (upstream
    /// `buildPool`): a pool whose counter sets are ambiguous (the same set
    /// declared twice) or whose devices consume a counter the pool does not
    /// declare is invalid — nothing is allocated from it, not even its
    /// devices that consume no counter.
    #[test]
    fn dra_r5_12_invalid_counter_pools_are_never_allocated_from() {
        let set = |units: i128| DraCounterSet {
            name: "board".to_owned(),
            counters: vec![("memory".to_owned(), units * NANO)],
            ..DraCounterSet::default()
        };
        let devices = |counter: &str| {
            vec![
                DraDeviceInput {
                    name: "a-part".to_owned(),
                    consumes_counters: vec![consumes("board", counter, 4)],
                    ..DraDeviceInput::default()
                },
                DraDeviceInput {
                    name: "b-plain".to_owned(),
                    ..DraDeviceInput::default()
                },
            ]
        };

        // Valid: counter slice + device slice.
        let (snap, mut dra) = gpu_state();
        dra.upsert_resource_claim(count_claim("c1", 2));
        dra.upsert_counter_slice(
            slice_in_pool("s-counters", "n1", 2, Vec::new()),
            vec![set(8)],
        );
        dra.upsert_resource_slice(slice_in_pool("s-devices", "n1", 2, devices("memory")));
        assert_eq!(
            devices_for(&dra, &snap, "pod-1", "c1").unwrap(),
            ["a-part", "b-plain"]
        );

        // A device consuming a counter the set does not have.
        dra.upsert_resource_slice(slice_in_pool("s-devices", "n1", 2, devices("cores")));
        assert_eq!(
            devices_for(&dra, &snap, "pod-1", "c1"),
            Err(FailReason::DraCannotAllocate)
        );
        dra.upsert_resource_slice(slice_in_pool("s-devices", "n1", 2, devices("memory")));
        assert!(devices_for(&dra, &snap, "pod-1", "c1").is_ok());

        // The same counter set declared by two slices of the pool.
        dra.upsert_resource_slice(slice_in_pool("s-devices", "n1", 3, devices("memory")));
        dra.upsert_counter_slice(
            slice_in_pool("s-counters", "n1", 3, Vec::new()),
            vec![set(8)],
        );
        dra.upsert_counter_slice(
            slice_in_pool("s-counters-2", "n1", 3, Vec::new()),
            vec![set(16)],
        );
        assert_eq!(
            devices_for(&dra, &snap, "pod-1", "c1"),
            Err(FailReason::DraCannotAllocate)
        );

        // Removing the counter slices leaves the device slice's consumption
        // undeclared (and the pool incomplete): still nothing.
        assert!(dra.remove_resource_slice("s-counters-2"));
        assert!(dra.remove_resource_slice("s-counters"));
        assert_eq!(
            devices_for(&dra, &snap, "pod-1", "c1"),
            Err(FailReason::DraCannotAllocate)
        );
    }

    /// R5 finding 11 (clock). Invariant (upstream `isClaimTimeout`:
    /// `allocationTimestamp.Add(bindingTimeout).Before(time.Now())`): the
    /// binding timeout is judged on the full precision of the wall clock
    /// and of the timeout — neither is truncated to whole seconds.
    #[test]
    fn dra_r5_11_binding_clock_keeps_sub_second_precision() {
        use core::time::Duration;
        use rk_scheduler_core::{
            DraAllocatedDevice, DraBindingClock, DraBindingState, DraClaimAllocation,
            claim_binding_state,
        };

        let alloc = DraClaimAllocation {
            results: vec![DraAllocatedDevice {
                request: "r1".to_owned(),
                driver: "fpga.example.com".to_owned(),
                pool: "n1".to_owned(),
                device: "f0".to_owned(),
                binding_conditions: vec!["FabricReady".to_owned()],
                ..DraAllocatedDevice::default()
            }],
            node_selector: None,
        };
        // Allocated at t = 100 s; no device status yet.
        let state = |now: Duration, timeout: Duration| {
            claim_binding_state(
                &alloc,
                &[],
                Some(100),
                Some(DraBindingClock::at(now, timeout)),
            )
        };
        let secs = Duration::from_secs;
        let t = |s: u64, nanos: u32| Duration::new(s, nanos);

        // 600 s timeout: expired strictly after 700 s.
        assert_eq!(state(t(700, 0), secs(600)), DraBindingState::Pending);
        assert_eq!(state(t(700, 1), secs(600)), DraBindingState::TimedOut);
        assert_eq!(
            state(t(700, 500_000_000), secs(600)),
            DraBindingState::TimedOut
        );
        assert_eq!(
            state(t(699, 999_999_999), secs(600)),
            DraBindingState::Pending
        );
        // A sub-second timeout is honoured too (100 + 600.5 = 700.5).
        let timeout = Duration::from_millis(600_500);
        assert_eq!(
            state(t(700, 400_000_000), timeout),
            DraBindingState::Pending
        );
        assert_eq!(
            state(t(700, 500_000_000), timeout),
            DraBindingState::Pending
        );
        assert_eq!(
            state(t(700, 500_000_001), timeout),
            DraBindingState::TimedOut
        );
        // A timeout longer than the time elapsed since the epoch.
        assert_eq!(state(t(50, 0), secs(600)), DraBindingState::Pending);
        // The whole-second fields keep their meaning.
        let c = DraBindingClock::at(t(1_700, 0), secs(600));
        assert_eq!((c.now_secs, c.timeout_secs), (1_700, 600));
    }

    /// R3 P1-3 / R4 P0-1, P0-2: a reservation whose `/status` write is
    /// unresolved (no response, failed reconciliation read) survives
    /// `unreserve` and keeps its exclusive device charged until its owner
    /// settles it by write identity (`settle_unresolved`), or the claim is
    /// deleted / replaced. No observation of the same claim UID releases it,
    /// and the state recorded for the write *before* it (the finalizer
    /// update, same version) resolves nothing.
    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn dra_r3_unresolved_write_stays_charged_until_outcome_known() {
        use rk_scheduler_core::DraConsumerRef;

        let snap = snap_with(&[node("n1")]);
        let n1 = snap.node_id("n1").unwrap();
        let claim = |name: &str, uid: &str, rv: &str| ResourceClaimInput {
            namespace: "ns".to_owned(),
            name: name.to_owned(),
            uid: uid.to_owned(),
            resource_version: rv.to_owned(),
            requests: vec![exact_req("r1", "gpu", DraAllocationMode::ExactCount(1))],
            ..ResourceClaimInput::default()
        };
        let cref = |name: &str| PodDraClaimRef {
            pod_claim_name: "gpu".to_owned(),
            claim_key: format!("ns/{name}"),
            from_template: false,
        };
        // c1's status write (issued against RV 6, after the finalizer update
        // returned RV 6) is left unresolved by attempt 1 of pod p1.
        let unresolved = || {
            let mut dra = DraState::new();
            dra.upsert_device_class(DeviceClassInput {
                name: "gpu".to_owned(),
                cel_selectors: Vec::new(),
                ..DeviceClassInput::default()
            });
            dra.upsert_resource_slice(ResourceSliceInput {
                name: "s-n1".to_owned(),
                driver: "gpu.example.com".to_owned(),
                pool_name: "n1".to_owned(),
                pool_generation: 1,
                resource_slice_count: 1,
                node_selection: DraNodeSelection::NodeName("n1".to_owned()),
                devices: vec![gpu_dev("g0", "H100", 80, "d0")],
            });
            dra.upsert_resource_claim(claim("c1", "uid-c1", "5"));
            dra.upsert_resource_claim(claim("c2", "uid-c2", "5"));
            let pf1 = dra.prefilter_pod("p1", &[cref("c1")]).unwrap();
            let plan1 = alloc(&dra, &snap, n1, &pf1).unwrap();
            let consumer = DraConsumerRef {
                api_group: String::new(),
                resource: "pods".to_owned(),
                name: "p1".to_owned(),
                uid: "p1".to_owned(),
            };
            dra.reserve("p1", 1, &consumer, &plan1).unwrap();
            assert!(dra.mark_unresolved("p1", 1, "ns/c1", "uid-c1"));
            // The finalizer update's response (RV 6, unallocated) is recorded
            // by the bind completion: it predates the status write.
            assert!(dra.record_persisted("ns/c1", "uid-c1", 6, None, Vec::new()));
            assert!(!dra.unreserve("p1", 1), "an unresolved reservation is kept");
            assert_eq!(dra.num_unresolved_claims(), 1);
            (dra, plan1.new_allocations[0].1.clone())
        };
        let g0_free = |dra: &DraState| {
            let pf2 = dra.prefilter_pod("p2", &[cref("c2")]).unwrap();
            alloc(dra, &snap, n1, &pf2).is_ok()
        };

        // R4 P0-1: still charged, and NO observation of the same claim UID
        // releases it — not at the write's base version (an unchanged claim
        // does not prove the write cannot commit any more) and not past it
        // (a landed write still has to be rolled back by its owner).
        let (mut dra, _) = unresolved();
        assert!(
            !g0_free(&dra),
            "g0 double-booked while c1's write is unresolved"
        );
        dra.upsert_resource_claim(claim("c1", "uid-c1", "6"));
        assert!(
            !g0_free(&dra),
            "an observation at the base version released it"
        );
        dra.upsert_resource_claim(claim("c1", "uid-c1", "7"));
        assert_eq!(dra.num_unresolved_claims(), 1);
        assert!(!g0_free(&dra), "only the write's owner may release it");
        // R4 P0-2: the owner settles by identity — another attempt, pod or
        // claim incarnation releases nothing — and exactly once.
        assert!(!dra.settle_unresolved("p1", 2, "ns/c1", "uid-c1"));
        assert!(!dra.settle_unresolved("p2", 1, "ns/c1", "uid-c1"));
        assert!(!dra.settle_unresolved("p1", 1, "ns/c1", "uid-c1-new"));
        assert!(!dra.settle_unresolved("p1", 1, "ns/c2", "uid-c1"));
        assert!(!g0_free(&dra));
        assert!(dra.settle_unresolved("p1", 1, "ns/c1", "uid-c1"));
        assert!(!dra.settle_unresolved("p1", 1, "ns/c1", "uid-c1"));
        assert_eq!(dra.num_unresolved_claims(), 0);
        assert!(g0_free(&dra));

        // The write landed: the newer observation carries the allocation;
        // the reservation stays until the owner rolled it back.
        let (mut dra, alloc1) = unresolved();
        let mut landed = claim("c1", "uid-c1", "7");
        landed.allocation = Some(alloc1);
        dra.upsert_resource_claim(landed);
        assert_eq!(dra.num_unresolved_claims(), 1);
        assert!(!g0_free(&dra));
        assert!(dra.record_persisted("ns/c1", "uid-c1", 8, None, Vec::new()));
        assert!(dra.settle_unresolved("p1", 1, "ns/c1", "uid-c1"));
        assert!(g0_free(&dra), "rolled back and settled: g0 is free again");

        // Replacement claim / observed deletion: released.
        let (mut dra, _) = unresolved();
        dra.upsert_resource_claim(claim("c1", "uid-c1-new", "8"));
        assert_eq!(dra.num_unresolved_claims(), 0);
        assert!(g0_free(&dra));
        let (mut dra, _) = unresolved();
        assert!(dra.remove_resource_claim("ns/c1"));
        assert_eq!(dra.num_unresolved_claims(), 0);
        assert!(g0_free(&dra));

        // R4 P0-2: claim UID A is replaced by UID B at the same key and B
        // gets its own (unresolved) reservation on g0. A's delayed
        // completion must not release B's reservation.
        let (mut dra, _) = unresolved();
        dra.upsert_resource_claim(claim("c1", "uid-c1-new", "8"));
        let pf_b = dra.prefilter_pod("p3", &[cref("c1")]).unwrap();
        let plan_b = alloc(&dra, &snap, n1, &pf_b).unwrap();
        let consumer_b = DraConsumerRef {
            api_group: String::new(),
            resource: "pods".to_owned(),
            name: "p3".to_owned(),
            uid: "p3".to_owned(),
        };
        dra.reserve("p3", 2, &consumer_b, &plan_b).unwrap();
        assert!(dra.mark_unresolved("p3", 2, "ns/c1", "uid-c1-new"));
        assert!(!dra.unreserve("p3", 2));
        assert!(
            !dra.settle_unresolved("p1", 1, "ns/c1", "uid-c1"),
            "A's completion released something at B's key"
        );
        assert_eq!(dra.num_unresolved_claims(), 1);
        assert!(!g0_free(&dra), "B's device was exposed by A's completion");
        assert!(dra.settle_unresolved("p3", 2, "ns/c1", "uid-c1-new"));
        assert!(g0_free(&dra));
    }

    #[test]
    fn dra_r3_preempt_cd_first_available_score_and_node_selector_conjunction() {
        use rk_scheduler_core::{
            DeviceSelectorEval, DraAllocError, DraAllocatedDevice, DraClaimAllocation,
            DraConsumerRef, DraDeviceView, FIRST_AVAILABLE_DEVICE_REQUEST_MAX_SIZE,
            RequirementInput,
        };

        // ------------------------------------------------------------------
        // P1-11: Preemption simulation keeps incoming preemptor's own
        // already-allocated claim C charged even when C's sole consumer is a
        // victim, preventing claim D of the same preemptor from double-booking
        // C's GPU!
        // ------------------------------------------------------------------
        {
            let snap = snap_with(&[node("n1")]);
            let n1 = snap.node_id("n1").unwrap();
            let mut dra = DraState::new();
            dra.upsert_device_class(DeviceClassInput {
                name: "gpu".to_owned(),
                cel_selectors: Vec::new(),
                ..DeviceClassInput::default()
            });
            dra.upsert_resource_slice(ResourceSliceInput {
                name: "s-cd".to_owned(),
                driver: "gpu.example.com".to_owned(),
                pool_name: "n1".to_owned(),
                pool_generation: 1,
                resource_slice_count: 1,
                node_selection: DraNodeSelection::NodeName("n1".to_owned()),
                devices: vec![gpu_dev("g0", "H100", 80, "d0")],
            });
            // Claim C: already allocated to g0, sole consumer is `victim`.
            dra.upsert_resource_claim(ResourceClaimInput {
                namespace: "ns".to_owned(),
                name: "claim-c".to_owned(),
                uid: "uid-c".to_owned(),
                resource_version: "1".to_owned(),
                allocation: Some(DraClaimAllocation {
                    results: vec![DraAllocatedDevice {
                        request: "r-c".to_owned(),
                        driver: "gpu.example.com".to_owned(),
                        pool: "n1".to_owned(),
                        device: "g0".to_owned(),
                        ..DraAllocatedDevice::default()
                    }],
                    node_selector: Some(vec![NodeSelectorTermInput {
                        match_expressions: Vec::new(),
                        match_fields: vec![RequirementInput::new("metadata.name", "In", &["n1"])],
                    }]),
                }),
                reserved_for: vec![DraConsumerRef {
                    api_group: String::new(),
                    resource: "pods".to_owned(),
                    name: "victim".to_owned(),
                    uid: "uid-victim".to_owned(),
                }],
                ..ResourceClaimInput::default()
            });
            // Claim D: unallocated, wants 1 GPU.
            dra.upsert_resource_claim(ResourceClaimInput {
                namespace: "ns".to_owned(),
                name: "claim-d".to_owned(),
                uid: "uid-d".to_owned(),
                resource_version: "1".to_owned(),
                requests: vec![exact_req("r-d", "gpu", DraAllocationMode::ExactCount(1))],
                ..ResourceClaimInput::default()
            });
            // Preemptor P references BOTH C and D!
            let pf = dra
                .prefilter_pod(
                    "uid-preemptor",
                    &[
                        PodDraClaimRef {
                            pod_claim_name: "c".to_owned(),
                            claim_key: "ns/claim-c".to_owned(),
                            from_template: false,
                        },
                        PodDraClaimRef {
                            pod_claim_name: "d".to_owned(),
                            claim_key: "ns/claim-d".to_owned(),
                            from_template: false,
                        },
                    ],
                )
                .unwrap();
            let res =
                dra.allocate_for_node(&snap, n1, &pf, &["uid-victim"], &mut AcceptAllSelectors);
            assert!(
                matches!(
                    res,
                    Err(DraAllocError::Unschedulable(FailReason::DraCannotAllocate))
                ),
                "removing victim must NOT release C's g0 for D to double-allocate: {res:?}"
            );

            // Adding a second GPU g1 allows D to take g1 while C keeps g0.
            dra.upsert_resource_slice(ResourceSliceInput {
                name: "s-cd".to_owned(),
                driver: "gpu.example.com".to_owned(),
                pool_name: "n1".to_owned(),
                pool_generation: 2,
                resource_slice_count: 1,
                node_selection: DraNodeSelection::NodeName("n1".to_owned()),
                devices: vec![
                    gpu_dev("g0", "H100", 80, "d0"),
                    gpu_dev("g1", "H100", 80, "d1"),
                ],
            });
            let plan = dra
                .allocate_for_node(&snap, n1, &pf, &["uid-victim"], &mut AcceptAllSelectors)
                .unwrap();
            assert_eq!(plan.new_allocations.len(), 1);
            assert_eq!(plan.new_allocations[0].1.results[0].device, "g1");
        }

        // ------------------------------------------------------------------
        // P2-2: `firstAvailable` scores `FIRST_AVAILABLE_DEVICE_REQUEST_MAX_SIZE - index`
        // (8 vs 7 -> 100 vs 87), including already-allocated claims!
        // ------------------------------------------------------------------
        {
            let snap = snap_with(&[node("n1"), node("n2")]);
            let n1 = snap.node_id("n1").unwrap();
            let n2 = snap.node_id("n2").unwrap();
            let mut dra = DraState::new();
            dra.upsert_device_class(DeviceClassInput {
                name: "fast".to_owned(),
                cel_selectors: Vec::new(),
                ..DeviceClassInput::default()
            });
            dra.upsert_device_class(DeviceClassInput {
                name: "slow".to_owned(),
                cel_selectors: Vec::new(),
                ..DeviceClassInput::default()
            });
            dra.upsert_resource_slice(ResourceSliceInput {
                name: "s-n1".to_owned(),
                driver: "fast.example.com".to_owned(),
                pool_name: "n1".to_owned(),
                pool_generation: 1,
                resource_slice_count: 1,
                node_selection: DraNodeSelection::NodeName("n1".to_owned()),
                devices: vec![DraDeviceInput {
                    name: "f0".to_owned(),
                    ..DraDeviceInput::default()
                }],
            });
            dra.upsert_resource_slice(ResourceSliceInput {
                name: "s-n2".to_owned(),
                driver: "slow.example.com".to_owned(),
                pool_name: "n2".to_owned(),
                pool_generation: 1,
                resource_slice_count: 1,
                node_selection: DraNodeSelection::NodeName("n2".to_owned()),
                devices: vec![DraDeviceInput {
                    name: "s0".to_owned(),
                    ..DraDeviceInput::default()
                }],
            });
            dra.upsert_resource_claim(ResourceClaimInput {
                namespace: "ns".to_owned(),
                name: "c-fa".to_owned(),
                uid: "uid-fa".to_owned(),
                resource_version: "1".to_owned(),
                requests: vec![DraRequestInput {
                    name: "r".to_owned(),
                    mode: DraRequestMode::FirstAvailable(vec![
                        DraSubRequestInput {
                            name: "opt0".to_owned(),
                            device_class_name: "fast".to_owned(),
                            cel_selectors: vec!["fast".to_owned()],
                            ..DraSubRequestInput::default()
                        },
                        DraSubRequestInput {
                            name: "opt1".to_owned(),
                            device_class_name: "slow".to_owned(),
                            cel_selectors: vec!["slow".to_owned()],
                            ..DraSubRequestInput::default()
                        },
                    ]),
                }],
                ..ResourceClaimInput::default()
            });
            struct DriverMatch;
            impl DeviceSelectorEval for DriverMatch {
                fn eval_selector(
                    &mut self,
                    expr: &str,
                    device: DraDeviceView<'_>,
                ) -> Result<bool, rk_scheduler_core::Error> {
                    Ok(device.driver.starts_with(expr))
                }
            }
            let pf = dra
                .prefilter_pod(
                    "p-fa",
                    &[PodDraClaimRef {
                        pod_claim_name: "r".to_owned(),
                        claim_key: "ns/c-fa".to_owned(),
                        from_template: false,
                    }],
                )
                .unwrap();
            let p1 = dra
                .allocate_for_node(&snap, n1, &pf, &[], &mut DriverMatch)
                .unwrap();
            let p2 = dra
                .allocate_for_node(&snap, n2, &pf, &[], &mut DriverMatch)
                .unwrap();
            assert_eq!(
                p1.first_available_rank,
                FIRST_AVAILABLE_DEVICE_REQUEST_MAX_SIZE
            );
            assert_eq!(
                p2.first_available_rank,
                FIRST_AVAILABLE_DEVICE_REQUEST_MAX_SIZE - 1
            );
            assert_eq!(p1.first_available_rank * 100 / p1.first_available_rank, 100);
            assert_eq!(p2.first_available_rank * 100 / p1.first_available_rank, 87);

            // Previously allocated `firstAvailable` claim also contributes its
            // chosen subrequest's rank (`8 - 1 = 7`).
            dra.upsert_resource_claim(ResourceClaimInput {
                namespace: "ns".to_owned(),
                name: "c-fa".to_owned(),
                uid: "uid-fa".to_owned(),
                resource_version: "2".to_owned(),
                requests: vec![DraRequestInput {
                    name: "r".to_owned(),
                    mode: DraRequestMode::FirstAvailable(vec![
                        DraSubRequestInput {
                            name: "opt0".to_owned(),
                            device_class_name: "fast".to_owned(),
                            ..DraSubRequestInput::default()
                        },
                        DraSubRequestInput {
                            name: "opt1".to_owned(),
                            device_class_name: "slow".to_owned(),
                            ..DraSubRequestInput::default()
                        },
                    ]),
                }],
                allocation: Some(p2.new_allocations[0].1.clone()),
                ..ResourceClaimInput::default()
            });
            let pf_alloc = dra
                .prefilter_pod(
                    "p-fa",
                    &[PodDraClaimRef {
                        pod_claim_name: "r".to_owned(),
                        claim_key: "ns/c-fa".to_owned(),
                        from_template: false,
                    }],
                )
                .unwrap();
            let p2_alloc = dra
                .allocate_for_node(&snap, n2, &pf_alloc, &[], &mut DriverMatch)
                .unwrap();
            assert_eq!(
                p2_alloc.first_available_rank,
                FIRST_AVAILABLE_DEVICE_REQUEST_MAX_SIZE - 1
            );
        }

        // ------------------------------------------------------------------
        // R4 P1-14: `allocation.nodeSelector` is exactly upstream v1.37.3
        // `createNodeSelector`: one node-local device pins the allocation
        // with the name-only term; the other devices' label terms are NOT
        // conjoined (a later relabel of the node must not strand its own
        // allocation).
        // ------------------------------------------------------------------
        {
            let mut n1 = node("n1");
            n1 = n1.label("zone", "east");
            let snap = snap_with(&[n1]);
            let n1_id = snap.node_id("n1").unwrap();
            let mut dra = DraState::new();
            dra.upsert_device_class(DeviceClassInput {
                name: "local".to_owned(),
                cel_selectors: Vec::new(),
                ..DeviceClassInput::default()
            });
            dra.upsert_device_class(DeviceClassInput {
                name: "zonal".to_owned(),
                cel_selectors: Vec::new(),
                ..DeviceClassInput::default()
            });
            dra.upsert_resource_slice(ResourceSliceInput {
                name: "s-local".to_owned(),
                driver: "local.example.com".to_owned(),
                pool_name: "n1".to_owned(),
                pool_generation: 1,
                resource_slice_count: 1,
                node_selection: DraNodeSelection::NodeName("n1".to_owned()),
                devices: vec![DraDeviceInput {
                    name: "loc0".to_owned(),
                    ..DraDeviceInput::default()
                }],
            });
            dra.upsert_resource_slice(ResourceSliceInput {
                name: "s-zonal".to_owned(),
                driver: "zonal.example.com".to_owned(),
                pool_name: "east".to_owned(),
                pool_generation: 1,
                resource_slice_count: 1,
                node_selection: DraNodeSelection::NodeSelector(vec![NodeSelectorTermInput {
                    match_expressions: vec![RequirementInput::new("zone", "In", &["east"])],
                    match_fields: Vec::new(),
                }]),
                devices: vec![DraDeviceInput {
                    name: "zon0".to_owned(),
                    ..DraDeviceInput::default()
                }],
            });
            dra.upsert_resource_claim(ResourceClaimInput {
                namespace: "ns".to_owned(),
                name: "c-mix".to_owned(),
                uid: "uid-mix".to_owned(),
                resource_version: "1".to_owned(),
                requests: vec![
                    exact_req("r-loc", "local", DraAllocationMode::ExactCount(1)),
                    exact_req("r-zon", "zonal", DraAllocationMode::ExactCount(1)),
                ],
                ..ResourceClaimInput::default()
            });
            // Use CEL selectors on classes so r-loc matches local and r-zon matches zonal.
            dra.upsert_device_class(DeviceClassInput {
                name: "local".to_owned(),
                cel_selectors: vec!["local".to_owned()],
                ..DeviceClassInput::default()
            });
            dra.upsert_device_class(DeviceClassInput {
                name: "zonal".to_owned(),
                cel_selectors: vec!["zonal".to_owned()],
                ..DeviceClassInput::default()
            });
            struct PrefixEval;
            impl DeviceSelectorEval for PrefixEval {
                fn eval_selector(
                    &mut self,
                    expr: &str,
                    device: DraDeviceView<'_>,
                ) -> Result<bool, rk_scheduler_core::Error> {
                    Ok(device.driver.starts_with(expr))
                }
            }
            let pf = dra
                .prefilter_pod(
                    "p-mix",
                    &[PodDraClaimRef {
                        pod_claim_name: "mix".to_owned(),
                        claim_key: "ns/c-mix".to_owned(),
                        from_template: false,
                    }],
                )
                .unwrap();
            let plan = dra
                .allocate_for_node(&snap, n1_id, &pf, &[], &mut PrefixEval)
                .unwrap();
            let allocation = plan.new_allocations[0].1.clone();
            assert_eq!(allocation.results.len(), 2);
            assert_eq!(
                allocation.node_selector,
                Some(vec![NodeSelectorTermInput {
                    match_expressions: Vec::new(),
                    match_fields: vec![RequirementInput::new("metadata.name", "In", &["n1"])],
                }]),
                "a node-local device must yield the name-only selector"
            );

            // The claim is allocated; the node is then relabelled out of the
            // zonal device's selector. A second consumer of the SAME
            // allocation must still be schedulable on n1.
            dra.upsert_resource_claim(ResourceClaimInput {
                namespace: "ns".to_owned(),
                name: "c-mix".to_owned(),
                uid: "uid-mix".to_owned(),
                resource_version: "2".to_owned(),
                requests: vec![
                    exact_req("r-loc", "local", DraAllocationMode::ExactCount(1)),
                    exact_req("r-zon", "zonal", DraAllocationMode::ExactCount(1)),
                ],
                allocation: Some(allocation),
                ..ResourceClaimInput::default()
            });
            let mut relabelled = node("n1");
            relabelled = relabelled.label("zone", "west");
            let snap2 = snap_with(&[relabelled, node("n2")]);
            let pf2 = dra
                .prefilter_pod(
                    "p-mix-2",
                    &[PodDraClaimRef {
                        pod_claim_name: "mix".to_owned(),
                        claim_key: "ns/c-mix".to_owned(),
                        from_template: false,
                    }],
                )
                .unwrap();
            let reuse = dra.allocate_for_node(
                &snap2,
                snap2.node_id("n1").unwrap(),
                &pf2,
                &[],
                &mut PrefixEval,
            );
            assert!(
                reuse.is_ok(),
                "allocation unusable on its own node after a relabel: {reuse:?}"
            );
            // It stays pinned to n1.
            assert!(
                dra.allocate_for_node(
                    &snap2,
                    snap2.node_id("n2").unwrap(),
                    &pf2,
                    &[],
                    &mut PrefixEval
                )
                .is_err()
            );

            // No node-local device: the label terms are still merged.
            let mut zonal_only = DraState::new();
            zonal_only.upsert_device_class(DeviceClassInput {
                name: "zonal".to_owned(),
                cel_selectors: Vec::new(),
                ..DeviceClassInput::default()
            });
            zonal_only.upsert_resource_slice(ResourceSliceInput {
                name: "s-zonal".to_owned(),
                driver: "zonal.example.com".to_owned(),
                pool_name: "east".to_owned(),
                pool_generation: 1,
                resource_slice_count: 1,
                node_selection: DraNodeSelection::NodeSelector(vec![NodeSelectorTermInput {
                    match_expressions: vec![RequirementInput::new("zone", "In", &["east"])],
                    match_fields: Vec::new(),
                }]),
                devices: vec![DraDeviceInput {
                    name: "zon0".to_owned(),
                    ..DraDeviceInput::default()
                }],
            });
            zonal_only.upsert_resource_claim(ResourceClaimInput {
                namespace: "ns".to_owned(),
                name: "c-zon".to_owned(),
                uid: "uid-zon".to_owned(),
                resource_version: "1".to_owned(),
                requests: vec![exact_req(
                    "r-zon",
                    "zonal",
                    DraAllocationMode::ExactCount(1),
                )],
                ..ResourceClaimInput::default()
            });
            let pf3 = zonal_only
                .prefilter_pod(
                    "p-zon",
                    &[PodDraClaimRef {
                        pod_claim_name: "zon".to_owned(),
                        claim_key: "ns/c-zon".to_owned(),
                        from_template: false,
                    }],
                )
                .unwrap();
            let plan3 = zonal_only
                .allocate_for_node(&snap, n1_id, &pf3, &[], &mut PrefixEval)
                .unwrap();
            assert_eq!(
                plan3.new_allocations[0].1.node_selector,
                Some(vec![NodeSelectorTermInput {
                    match_expressions: vec![RequirementInput::new("zone", "In", &["east"])],
                    match_fields: Vec::new(),
                }])
            );
        }
    }

    /// R4 P1-14. Invariant (upstream v1.37.3 `createNodeSelector`): an
    /// allocation holding a node-local device is pinned by the name-only
    /// term alone, so relabelling its node can never make the allocation
    /// unusable for another consumer on that same node.
    #[test]
    fn dra_r4_p1_14_node_local_allocation_survives_a_node_relabel() {
        use rk_scheduler_core::{DeviceSelectorEval, DraDeviceView, RequirementInput};

        struct ByDriverPrefix;
        impl DeviceSelectorEval for ByDriverPrefix {
            fn eval_selector(
                &mut self,
                expr: &str,
                device: DraDeviceView<'_>,
            ) -> Result<bool, rk_scheduler_core::Error> {
                Ok(device.driver.starts_with(expr))
            }
        }

        let snap = snap_with(&[node("n1").label("zone", "east")]);
        let mut dra = DraState::new();
        for class in ["local", "zonal"] {
            dra.upsert_device_class(DeviceClassInput {
                name: class.to_owned(),
                cel_selectors: vec![class.to_owned()],
                ..DeviceClassInput::default()
            });
        }
        dra.upsert_resource_slice(ResourceSliceInput {
            name: "s-local".to_owned(),
            driver: "local.example.com".to_owned(),
            pool_name: "n1".to_owned(),
            pool_generation: 1,
            resource_slice_count: 1,
            node_selection: DraNodeSelection::NodeName("n1".to_owned()),
            devices: vec![DraDeviceInput {
                name: "loc0".to_owned(),
                ..DraDeviceInput::default()
            }],
        });
        dra.upsert_resource_slice(ResourceSliceInput {
            name: "s-zonal".to_owned(),
            driver: "zonal.example.com".to_owned(),
            pool_name: "east".to_owned(),
            pool_generation: 1,
            resource_slice_count: 1,
            node_selection: DraNodeSelection::NodeSelector(vec![NodeSelectorTermInput {
                match_expressions: vec![RequirementInput::new("zone", "In", &["east"])],
                match_fields: Vec::new(),
            }]),
            devices: vec![DraDeviceInput {
                name: "zon0".to_owned(),
                ..DraDeviceInput::default()
            }],
        });
        let claim = |rv: &str| ResourceClaimInput {
            namespace: "ns".to_owned(),
            name: "c-mix".to_owned(),
            uid: "uid-mix".to_owned(),
            resource_version: rv.to_owned(),
            requests: vec![
                exact_req("r-loc", "local", DraAllocationMode::ExactCount(1)),
                exact_req("r-zon", "zonal", DraAllocationMode::ExactCount(1)),
            ],
            ..ResourceClaimInput::default()
        };
        let cref = [PodDraClaimRef {
            pod_claim_name: "mix".to_owned(),
            claim_key: "ns/c-mix".to_owned(),
            from_template: false,
        }];
        dra.upsert_resource_claim(claim("1"));
        let pf = dra.prefilter_pod("p-1", &cref).unwrap();
        let plan = dra
            .allocate_for_node(
                &snap,
                snap.node_id("n1").unwrap(),
                &pf,
                &[],
                &mut ByDriverPrefix,
            )
            .unwrap();
        let allocation = plan.new_allocations[0].1.clone();
        assert_eq!(allocation.results.len(), 2);

        // The allocation is persisted; n1 then leaves the zonal device's
        // zone. A second pod sharing the claim must still fit on n1.
        let mut allocated = claim("2");
        allocated.allocation = Some(allocation);
        dra.upsert_resource_claim(allocated);
        let relabelled = snap_with(&[node("n1").label("zone", "west")]);
        let pf2 = dra.prefilter_pod("p-2", &cref).unwrap();
        let reuse = dra.allocate_for_node(
            &relabelled,
            relabelled.node_id("n1").unwrap(),
            &pf2,
            &[],
            &mut ByDriverPrefix,
        );
        assert!(
            reuse.is_ok(),
            "allocation unusable on its own node after a relabel: {reuse:?}"
        );
    }

    /// R4 P1-8. Invariant (upstream v1.37.3 Filter): an already-allocated
    /// claim whose `bindingConditions` are still pending does not reject the
    /// node — the wait belongs to PreBind; only a failed (or timed-out)
    /// binding makes the claim unavailable.
    #[test]
    fn dra_r4_p1_8_pending_binding_conditions_pass_filter() {
        use rk_scheduler_core::{DraAllocatedDevice, DraAllocatedDeviceStatus, DraClaimAllocation};

        let snap = snap_with(&[node("n1")]);
        let n1 = snap.node_id("n1").unwrap();
        let mut dra = DraState::new();
        let mut claim = ResourceClaimInput {
            namespace: "ns".to_owned(),
            name: "c-bc".to_owned(),
            uid: "uid-bc".to_owned(),
            resource_version: "1".to_owned(),
            allocation: Some(DraClaimAllocation {
                results: vec![DraAllocatedDevice {
                    request: "r1".to_owned(),
                    driver: "fpga.example.com".to_owned(),
                    pool: "n1".to_owned(),
                    device: "f0".to_owned(),
                    binding_conditions: vec!["FabricReady".to_owned()],
                    binding_failure_conditions: vec!["FabricFailed".to_owned()],
                    ..DraAllocatedDevice::default()
                }],
                node_selector: None,
            }),
            ..ResourceClaimInput::default()
        };
        let cref = [PodDraClaimRef {
            pod_claim_name: "fpga".to_owned(),
            claim_key: "ns/c-bc".to_owned(),
            from_template: false,
        }];
        dra.upsert_resource_claim(claim.clone());
        let pending = dra
            .prefilter_pod("pod-bc", &cref)
            .and_then(|pf| alloc(&dra, &snap, n1, &pf));
        assert!(
            pending.is_ok(),
            "pending bindingConditions must pass Filter (PreBind waits): {pending:?}"
        );

        // A failure condition makes the claim unavailable.
        claim.resource_version = "2".to_owned();
        claim.device_statuses = vec![DraAllocatedDeviceStatus {
            driver: "fpga.example.com".to_owned(),
            pool: "n1".to_owned(),
            device: "f0".to_owned(),
            share_id: None,
            conditions: vec![("FabricFailed".to_owned(), "True".to_owned())],
        }];
        dra.upsert_resource_claim(claim);
        let failed = dra
            .prefilter_pod("pod-bc", &cref)
            .and_then(|pf| alloc(&dra, &snap, n1, &pf));
        assert!(failed.is_err(), "a failed binding must reject the claim");
    }

    /// R6 Finding 15 (P1): Counter arithmetic overflow during backtracking must
    /// fail conservatively without mutating / losing accumulated counter usage
    /// via saturating_add + saturating_sub.
    #[test]
    fn dra_r6_f15_counter_overflow_backtracking_does_not_lose_usage() {
        let snap = snap_with(&[node("n1")]);
        let n1 = snap.node_id("n1").unwrap();
        let mut dra = DraState::new();
        dra.upsert_device_class(DeviceClassInput {
            name: "gpu".to_owned(),
            cel_selectors: Vec::new(),
            ..DeviceClassInput::default()
        });
        // Supply is i128::MAX.
        // d0 consumes i128::MAX - 10 (fits).
        // d1 consumes 100 (exceeds remaining 10 AND overflows i128::MAX on add).
        // d2 consumes 50 (exceeds remaining 10, MUST NOT fit after d1 backtracks!).
        dra.upsert_counter_slice(
            slice_in_pool("s-ctr", "p0", 2, Vec::new()),
            vec![DraCounterSet {
                name: "cs".to_owned(),
                counters: vec![("mem".to_owned(), i128::MAX)],
                ..DraCounterSet::default()
            }],
        );
        dra.upsert_resource_slice(slice_in_pool(
            "s-dev",
            "p0",
            2,
            vec![
                DraDeviceInput {
                    name: "d0".to_owned(),
                    consumes_counters: vec![DraCounterConsumption {
                        counter_set: "cs".to_owned(),
                        counters: vec![("mem".to_owned(), i128::MAX - 10)],
                        ..DraCounterConsumption::default()
                    }],
                    ..DraDeviceInput::default()
                },
                DraDeviceInput {
                    name: "d1".to_owned(),
                    consumes_counters: vec![DraCounterConsumption {
                        counter_set: "cs".to_owned(),
                        counters: vec![("mem".to_owned(), 100)],
                        ..DraCounterConsumption::default()
                    }],
                    ..DraDeviceInput::default()
                },
                DraDeviceInput {
                    name: "d2".to_owned(),
                    consumes_counters: vec![DraCounterConsumption {
                        counter_set: "cs".to_owned(),
                        counters: vec![("mem".to_owned(), 50)],
                        ..DraCounterConsumption::default()
                    }],
                    ..DraDeviceInput::default()
                },
            ],
        ));
        // Request 2 devices: tries (d0, d1) -> overflows, backtracks -> tries (d0, d2) ->
        // remaining is only 10 so d2 (50) MUST NOT fit! (Also (d1, d2) = 150 fits, so
        // force d0 to be picked by req1 via a selector/constraint or 2 devices where only
        // d0 matches req1 and d1/d2 match req2!)
        dra.upsert_device_class(DeviceClassInput {
            name: "first".to_owned(),
            cel_selectors: vec!["d0".to_owned()],
            ..DeviceClassInput::default()
        });
        dra.upsert_device_class(DeviceClassInput {
            name: "second".to_owned(),
            cel_selectors: vec!["rest".to_owned()],
            ..DeviceClassInput::default()
        });
        struct ByName;
        impl rk_scheduler_core::DeviceSelectorEval for ByName {
            fn eval_selector(
                &mut self,
                expr: &str,
                device: rk_scheduler_core::DraDeviceView<'_>,
            ) -> Result<bool, rk_scheduler_core::Error> {
                Ok(match expr {
                    "d0" => device.device.name == "d0",
                    "rest" => device.device.name == "d1" || device.device.name == "d2",
                    _ => true,
                })
            }
        }
        let claim = ResourceClaimInput {
            namespace: "ns".to_owned(),
            name: "c-ovf".to_owned(),
            uid: "uid-ovf".to_owned(),
            resource_version: "1".to_owned(),
            requests: vec![
                exact_req("r1", "first", DraAllocationMode::ExactCount(1)),
                exact_req("r2", "second", DraAllocationMode::ExactCount(1)),
            ],
            ..ResourceClaimInput::default()
        };
        dra.upsert_resource_claim(claim);
        let pf = dra.prefilter_pod("p-ovf", &claim_ref("c-ovf")).unwrap();
        let res = dra.allocate_for_node(&snap, n1, &pf, &[], &mut ByName);
        assert!(
            res.is_err(),
            "d0 (MAX-10) + d2 (50) exceeds supply MAX even after d1 (100) overflowed and backtracked: {res:?}"
        );
    }

    /// Upstream v1.37.4 `admin-access-*` allocator cases (#144189): admin
    /// access never blocks the pod's OTHER claims, whatever the claim order,
    /// in the search and in `reserve`; one claim still never gets the same
    /// exclusive device twice.
    #[test]
    fn dra_v1_37_4_admin_access_does_not_block_other_claims() {
        let snap = snap_with(&[node("n1")]);
        let n1 = snap.node_id("n1").unwrap();
        let state = |devices: &[&str]| {
            let mut dra = DraState::new();
            dra.upsert_device_class(DeviceClassInput {
                name: "gpu".to_owned(),
                cel_selectors: Vec::new(),
                ..DeviceClassInput::default()
            });
            dra.upsert_resource_slice(slice_in_pool(
                "s1",
                "p0",
                1,
                devices
                    .iter()
                    .map(|d| DraDeviceInput {
                        name: (*d).to_owned(),
                        ..DraDeviceInput::default()
                    })
                    .collect(),
            ));
            dra
        };
        let req = |name: &str, admin: bool, mode: DraAllocationMode| {
            let mut r = exact_req(name, "gpu", mode);
            if let DraRequestMode::Exactly(s) = &mut r.mode {
                s.admin_access = admin;
            }
            r
        };
        let claim = |name: &str, requests: Vec<DraRequestInput>| ResourceClaimInput {
            namespace: "ns".to_owned(),
            name: name.to_owned(),
            uid: format!("uid-{name}"),
            resource_version: "1".to_owned(),
            requests,
            ..ResourceClaimInput::default()
        };
        let one = DraAllocationMode::ExactCount(1);

        // Two claims of one pod share the only device, in both orders.
        for order in [["admin", "normal"], ["normal", "admin"]] {
            let mut dra = state(&["g0"]);
            dra.upsert_resource_claim(claim("admin", vec![req("r", true, one)]));
            dra.upsert_resource_claim(claim("normal", vec![req("r", false, one)]));
            let refs: Vec<_> = order.iter().flat_map(|c| claim_ref(c)).collect();
            let pf = dra.prefilter_pod("p", &refs).unwrap();
            let plan = alloc(&dra, &snap, n1, &pf)
                .unwrap_or_else(|e| panic!("{order:?} must share g0: {e:?}"));
            assert_eq!(plan.new_allocations.len(), 2);
            for (key, a) in &plan.new_allocations {
                assert_eq!(a.results[0].device, "g0", "{key}");
                assert_eq!(a.results[0].admin_access, key == "ns/admin", "{key}");
            }
            dra.reserve("p", 1, &pod_consumer("p"), &plan)
                .unwrap_or_else(|e| panic!("{order:?} must reserve: {e}"));

            // The normal claim still holds g0 against another normal claim.
            dra.upsert_resource_claim(claim("late", vec![req("r", false, one)]));
            let late = dra.prefilter_pod("p2", &claim_ref("late")).unwrap();
            assert_eq!(
                alloc(&dra, &snap, n1, &late),
                Err(FailReason::DraCannotAllocate)
            );
        }

        // Two normal claims never share the device.
        let mut dra = state(&["g0"]);
        dra.upsert_resource_claim(claim("a", vec![req("r", false, one)]));
        dra.upsert_resource_claim(claim("b", vec![req("r", false, one)]));
        let refs: Vec<_> = ["a", "b"].iter().flat_map(|c| claim_ref(c)).collect();
        let pf = dra.prefilter_pod("p", &refs).unwrap();
        assert_eq!(
            alloc(&dra, &snap, n1, &pf),
            Err(FailReason::DraCannotAllocate)
        );

        for first_admin in [true, false] {
            // Same claim, one device: never the same device twice.
            for second in [one, DraAllocationMode::All] {
                let mut dra = state(&["g0"]);
                dra.upsert_resource_claim(claim(
                    "c",
                    vec![req("r0", first_admin, one), req("r1", !first_admin, second)],
                ));
                let pf = dra.prefilter_pod("p", &claim_ref("c")).unwrap();
                assert_eq!(
                    alloc(&dra, &snap, n1, &pf),
                    Err(FailReason::DraCannotAllocate),
                    "first_admin={first_admin} {second:?}"
                );
            }
            // Same claim, two devices: the second request moves on.
            let mut dra = state(&["g0", "g1"]);
            dra.upsert_resource_claim(claim(
                "c",
                vec![req("r0", first_admin, one), req("r1", !first_admin, one)],
            ));
            let pf = dra.prefilter_pod("p", &claim_ref("c")).unwrap();
            let plan = alloc(&dra, &snap, n1, &pf).unwrap();
            let got: Vec<_> = plan.new_allocations[0]
                .1
                .results
                .iter()
                .map(|r| (r.device.as_str(), r.admin_access))
                .collect();
            assert_eq!(got, [("g0", first_admin), ("g1", !first_admin)]);
        }
    }

    /// R6 Finding 16 (P1): Authorized admin requests must:
    /// (a) not select the same exclusive device twice within ONE claim;
    /// (b) apply shared-capacity accounting and emit share_id on multi-allocatable devices;
    /// (c) preserve cross-claim admin access to an already-allocated exclusive device.
    #[test]
    fn dra_r6_f16_admin_access_same_claim_exclusive_and_shared_capacity() {
        use rk_scheduler_core::{DraAllocatedDevice, DraClaimAllocation};

        let snap = snap_with(&[node("n1")]);
        let n1 = snap.node_id("n1").unwrap();

        // (a) Two adminAccess requests in one claim, only ONE exclusive device g0.
        let mut dra = DraState::new();
        dra.upsert_device_class(DeviceClassInput {
            name: "gpu".to_owned(),
            cel_selectors: Vec::new(),
            ..DeviceClassInput::default()
        });
        dra.upsert_resource_slice(slice_in_pool(
            "s1",
            "p0",
            1,
            vec![DraDeviceInput {
                name: "g0".to_owned(),
                ..DraDeviceInput::default()
            }],
        ));
        let mut admin_r1 = exact_req("r1", "gpu", DraAllocationMode::ExactCount(1));
        let mut admin_r2 = exact_req("r2", "gpu", DraAllocationMode::ExactCount(1));
        if let DraRequestMode::Exactly(s) = &mut admin_r1.mode {
            s.admin_access = true;
        }
        if let DraRequestMode::Exactly(s) = &mut admin_r2.mode {
            s.admin_access = true;
        }
        dra.upsert_resource_claim(ResourceClaimInput {
            namespace: "ns".to_owned(),
            name: "c-two-admin".to_owned(),
            uid: "uid-two-admin".to_owned(),
            resource_version: "1".to_owned(),
            requests: vec![admin_r1.clone(), admin_r2],
            ..ResourceClaimInput::default()
        });
        let pf = dra
            .prefilter_pod("p-admin", &claim_ref("c-two-admin"))
            .unwrap();
        assert_eq!(
            alloc(&dra, &snap, n1, &pf),
            Err(FailReason::DraCannotAllocate),
            "two admin requests in the same claim must not select the same exclusive device"
        );

        // (c) Cross-claim admin access: normal claim holds exclusive g0; separate admin claim can still access g0.
        dra.upsert_resource_claim(ResourceClaimInput {
            namespace: "ns".to_owned(),
            name: "c-normal".to_owned(),
            uid: "uid-normal".to_owned(),
            resource_version: "1".to_owned(),
            allocation: Some(DraClaimAllocation {
                results: vec![DraAllocatedDevice {
                    request: "r1".to_owned(),
                    driver: "gpu.example.com".to_owned(),
                    pool: "p0".to_owned(),
                    device: "g0".to_owned(),
                    ..DraAllocatedDevice::default()
                }],
                node_selector: None,
            }),
            ..ResourceClaimInput::default()
        });
        dra.upsert_resource_claim(ResourceClaimInput {
            namespace: "ns".to_owned(),
            name: "c-admin-other".to_owned(),
            uid: "uid-admin-other".to_owned(),
            resource_version: "1".to_owned(),
            requests: vec![admin_r1],
            ..ResourceClaimInput::default()
        });
        let pf_cross = dra
            .prefilter_pod("p-cross", &claim_ref("c-admin-other"))
            .unwrap();
        let cross_plan = alloc(&dra, &snap, n1, &pf_cross)
            .expect("cross-claim admin access to an allocated exclusive device must still succeed");
        assert_eq!(cross_plan.new_allocations[0].1.results[0].device, "g0");
        assert!(cross_plan.new_allocations[0].1.results[0].admin_access);

        // (b) Multi-allocatable device with 10 units memory: adminAccess must enforce
        // consumed capacity and emit share_id + consumed_capacity.
        let mut dra_shared = DraState::new();
        dra_shared.upsert_device_class(DeviceClassInput {
            name: "gpu".to_owned(),
            cel_selectors: Vec::new(),
            ..DeviceClassInput::default()
        });
        dra_shared.upsert_resource_slice(slice_in_pool(
            "s-shared",
            "p0",
            1,
            vec![DraDeviceInput {
                name: "sg0".to_owned(),
                allow_multiple_allocations: true,
                capacity: vec![DraCapacity::new("memory", 10 * NANO, "10")],
                ..DraDeviceInput::default()
            }],
        ));
        let mut req_6_a = exact_req("r1", "gpu", DraAllocationMode::ExactCount(1));
        if let DraRequestMode::Exactly(s) = &mut req_6_a.mode {
            s.admin_access = true;
            s.capacity_requests = vec![("memory".to_owned(), 6 * NANO)];
        }
        let mut req_6_b = exact_req("r2", "gpu", DraAllocationMode::ExactCount(1));
        if let DraRequestMode::Exactly(s) = &mut req_6_b.mode {
            s.admin_access = true;
            s.capacity_requests = vec![("memory".to_owned(), 6 * NANO)];
        }
        // Single admin request for 6 fits and gets share_id + consumed_capacity.
        dra_shared.upsert_resource_claim(ResourceClaimInput {
            namespace: "ns".to_owned(),
            name: "c-adm-one".to_owned(),
            uid: "uid-adm-one".to_owned(),
            resource_version: "1".to_owned(),
            requests: vec![req_6_a.clone()],
            ..ResourceClaimInput::default()
        });
        let pf_one = dra_shared
            .prefilter_pod("p-one", &claim_ref("c-adm-one"))
            .unwrap();
        let plan_one = alloc(&dra_shared, &snap, n1, &pf_one).expect("6 <= 10 must fit");
        let res_one = &plan_one.new_allocations[0].1.results[0];
        assert!(res_one.admin_access);
        assert!(
            res_one.share_id.is_some(),
            "adminAccess on allowMultipleAllocations device must get a share_id"
        );
        assert_eq!(
            res_one.consumed_capacity,
            vec![("memory".to_owned(), 6 * NANO)],
            "adminAccess on allowMultipleAllocations device must record consumed_capacity"
        );

        // Two admin requests of 6 each (12 > 10) must fail capacity check!
        dra_shared.upsert_resource_claim(ResourceClaimInput {
            namespace: "ns".to_owned(),
            name: "c-adm-over".to_owned(),
            uid: "uid-adm-over".to_owned(),
            resource_version: "1".to_owned(),
            requests: vec![req_6_a, req_6_b],
            ..ResourceClaimInput::default()
        });
        let pf_over = dra_shared
            .prefilter_pod("p-over", &claim_ref("c-adm-over"))
            .unwrap();
        assert_eq!(
            alloc(&dra_shared, &snap, n1, &pf_over),
            Err(FailReason::DraCannotAllocate),
            "two 6-unit admin requests on a 10-unit multi-allocatable device must fail capacity check"
        );
    }
}
