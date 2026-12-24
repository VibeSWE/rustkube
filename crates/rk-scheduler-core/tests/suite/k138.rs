//! Kubernetes v1.38 behaviour of the kernel. Case names follow the upstream
//! tests they are taken from.

use rk_scheduler_core::{
    ExtVerdict, NodeExtension, NodeFeatures, NodeId, PodResize, PreemptionOutcome,
    PreemptionPolicy, ResizeOutcome, ResourceVec, evaluate_deferred_resize,
    select_preemption_candidate_with,
};

use super::*;

// ----------------------------------------------------------------------------
// PodTopologySpread: `podtopologyspread/filtering_test.go`, `scoring_test.go`
// ----------------------------------------------------------------------------

fn zone_nodes() -> ClusterSnapshot {
    snap_with(&[
        zoned("node-a", "zone1"),
        zoned("node-b", "zone1"),
        zoned("node-x", "zone2"),
        zoned("node-y", "zone2"),
    ])
}

fn spread_by_zone(when: &str, selector: Option<LabelSelectorInput>) -> PodInput {
    let mut p = PodInput::new("ns", "p").label("foo", "");
    p.topology_spread.push(TopologySpreadInput {
        max_skew: 1,
        topology_key: "topology.kubernetes.io/zone".to_owned(),
        when_unsatisfiable: when.to_owned(),
        label_selector: selector,
        ..TopologySpreadInput::default()
    });
    p
}

/// "empty (non-nil) label selector should count all namespace pods".
#[test]
fn spread_empty_selector_counts_all_namespace_pods() {
    let mut s = zone_nodes();
    for name in ["p-a1", "p-a2"] {
        bind(&mut s, PodInput::new("ns", name).label("foo", ""), "node-a");
    }
    // Another namespace never counts.
    bind(&mut s, PodInput::new("other", "p-x1"), "node-x");
    let pod = spread_by_zone("DoNotSchedule", Some(LabelSelectorInput::default()));
    assert_eq!(feas(&mut s, &pod), ["node-x", "node-y"]);
}

/// "nil label selector should count no pods".
#[test]
fn spread_nil_selector_counts_no_pods() {
    let mut s = zone_nodes();
    for name in ["p-a1", "p-a2"] {
        bind(&mut s, PodInput::new("ns", name).label("foo", ""), "node-a");
    }
    let pod = spread_by_zone("DoNotSchedule", None);
    assert_eq!(feas(&mut s, &pod), ["node-a", "node-b", "node-x", "node-y"]);
}

/// The Score side of the same fix, for a zone and for the hostname key.
#[test]
fn spread_score_empty_selector_counts_all_namespace_pods() {
    for key in ["topology.kubernetes.io/zone", "kubernetes.io/hostname"] {
        let host = |n: &str, z: &str| zoned(n, z).label("kubernetes.io/hostname", n);
        let mut s = snap_with(&[host("node-a", "zone1"), host("node-x", "zone2")]);
        for i in 0..4 {
            bind(&mut s, PodInput::new("ns", &format!("p{i}")), "node-a");
        }
        let mut pod = spread_by_zone("ScheduleAnyway", Some(LabelSelectorInput::default()));
        for c in &mut pod.topology_spread {
            key.clone_into(&mut c.topology_key);
        }
        let r = run(&mut s, &pod);
        let score = |n: &str| {
            let id = s.node_id(n).unwrap();
            r.scratch.plugin_score(id, ScorePlugin::PodTopologySpread)
        };
        assert_eq!(score("node-x"), Some(100), "{key}");
        assert!(score("node-a") < Some(100), "{key}: {:?}", score("node-a"));
    }
}

// ----------------------------------------------------------------------------
// PodRequests: `component-helpers/resource/helpers_test.go`
// ----------------------------------------------------------------------------

fn cpu(milli: i128) -> Vec<(String, i128)> {
    vec![("cpu".to_owned(), milli)]
}

fn requests_of(pod: &PodInput) -> ResourceVec {
    let mut s = ClusterSnapshot::new();
    s.compile_pod(pod).unwrap().requests.clone()
}

fn container(spec: i128, allocated: i128, actuated: i128) -> ContainerInput {
    ContainerInput {
        requests: cpu(spec),
        allocated: cpu(allocated),
        status_requests: cpu(actuated),
        ..ContainerInput::default()
    }
}

/// Spec, allocated and actuated requests are aggregated over the pod first,
/// then the largest counts. A maximum per container would be 500m.
#[test]
fn requests_max_is_taken_over_pod_aggregates() {
    let mut p = PodInput::new("ns", "p");
    p.containers = vec![container(100, 300, 300), container(200, 100, 100)];
    assert_eq!(requests_of(&p).milli_cpu, 400);
}

/// "status requests with overhead when pod-level spec is unset": the
/// pod-level status includes the overhead, which counts once.
#[test]
fn requests_pod_status_includes_the_overhead() {
    let mut p = PodInput::new("ns", "p");
    p.containers = vec![container(100, 100, 100)];
    p.overhead = cpu(50);
    p.status_pod_allocated = cpu(350);
    p.status_pod_requests = cpu(250);
    assert_eq!(requests_of(&p).milli_cpu, 350);
    // "status resources include overhead for all pod-level resources".
    p.pod_requests = cpu(300);
    assert_eq!(requests_of(&p).milli_cpu, 350);
    p.pod_requests = cpu(400);
    assert_eq!(requests_of(&p).milli_cpu, 450);
}

/// "status requests - infeasible resize": the kubelet rejected the desired
/// requests, so only what it allocated counts.
#[test]
fn requests_infeasible_resize_ignores_the_spec() {
    let mut p = PodInput::new("ns", "p");
    p.containers = vec![container(4000, 500, 400)];
    assert_eq!(requests_of(&p).milli_cpu, 4000);
    p.resize = PodResize::Infeasible;
    assert_eq!(requests_of(&p).milli_cpu, 500);

    let mut p = PodInput::new("ns", "pod-level");
    p.containers = vec![container(100, 100, 100)];
    p.pod_requests = cpu(4000);
    p.status_pod_allocated = cpu(1000);
    p.status_pod_requests = cpu(900);
    p.resize = PodResize::Infeasible;
    assert_eq!(requests_of(&p).milli_cpu, 1000);
    // Without any status the pod-level spec is all there is.
    p.status_pod_allocated.clear();
    p.status_pod_requests.clear();
    assert_eq!(requests_of(&p).milli_cpu, 4000);
}

/// A running container that left the pod spec holds its resources until it
/// stops, but gets no non-zero default.
#[test]
fn requests_count_running_containers_removed_from_the_spec() {
    let mut p = PodInput::new("ns", "p").request(100, 0);
    p.containers.push(ContainerInput {
        allocated: cpu(300),
        removed: true,
        ..ContainerInput::default()
    });
    let mut s = ClusterSnapshot::new();
    let info = s.compile_pod(&p).unwrap();
    assert_eq!(info.requests.milli_cpu, 400);
    p.containers.last_mut().unwrap().allocated.clear();
    let info = s.compile_pod(&p).unwrap();
    assert_eq!((info.requests.milli_cpu, info.non_zero_cpu), (100, 100));
}

/// `status.extraNodeAllocatableResources` adds to the spec and to the
/// containers' allocated requests, not to the actuated ones; a pod-level
/// request covers it.
#[test]
fn requests_count_extra_node_allocatable_resources() {
    let mut p = PodInput::new("ns", "p");
    p.containers = vec![container(1000, 1200, 1300)];
    p.extra_node_allocatable = vec![("cpu".into(), 500), ("hugepages-2Mi".into(), units(4))];
    p.overhead = cpu(10);
    let mut s = ClusterSnapshot::new();
    let info = s.compile_pod(&p).unwrap();
    assert_eq!(info.requests.milli_cpu, 1710);
    let huge = info.requests.scalars.first().map(|&(_, v)| v);
    assert_eq!(huge, Some(4));
    p.pod_requests = cpu(2000);
    assert_eq!(requests_of(&p).milli_cpu, 2010);
}

// ----------------------------------------------------------------------------
// DRANodeAllocatableResources: `nodeallocatabledynamicresources_test.go`
// ----------------------------------------------------------------------------

/// Devices on every node that use `extra` node resources.
#[derive(Default)]
struct Extra {
    on: BTreeMap<NodeId, ResourceVec>,
}

impl NodeExtension for Extra {
    fn active(&self) -> bool {
        true
    }

    fn filter(&mut self, _node: NodeId, _name: &str) -> ExtVerdict {
        ExtVerdict::PASS
    }

    fn extra_requests(&self, node: NodeId) -> Option<&ResourceVec> {
        self.on.get(&node)
    }
}

fn run_extra(s: &mut ClusterSnapshot, pod: &PodInput, extra: &[(&str, ResourceVec)]) -> Run {
    let info = s.compile_pod(pod).unwrap();
    let mut ext = Extra {
        on: extra
            .iter()
            .map(|(n, r)| (s.node_id(n).unwrap(), r.clone()))
            .collect(),
    };
    let mut scratch = ScheduleScratch::new();
    let outcome = GenericScheduler::new(SchedulerConfig::default()).schedule_pod_with(
        s,
        &info,
        &mut scratch,
        &mut ext,
    );
    Run { outcome, scratch }
}

fn extra_cpu(milli_cpu: i128) -> ResourceVec {
    ResourceVec {
        milli_cpu,
        ..ResourceVec::default()
    }
}

#[test]
fn extra_requests_are_checked_against_free_capacity() {
    let mut s = snap_with(&[node("n1"), node("n2")]);
    bind(&mut s, PodInput::new("ns", "used").request(2000, 0), "n1");
    let pod = PodInput::new("ns", "p").request(1000, 0);
    let extra = [("n1", extra_cpu(1500)), ("n2", extra_cpu(1500))];
    let r = run_extra(&mut s, &pod, &extra);
    assert_eq!(chosen(&s, &r).as_deref(), Some("n2"));
    assert_eq!(feasible(&s, &r), ["n2"]);
    let d = r.scratch.diagnosis();
    assert_eq!(d.count(FailReason::InsufficientCpu), 1);
    assert!(d.failed_plugins().contains(Plugin::DynamicResources));
    // The same pod without the devices fits.
    assert_eq!(feas(&mut s, &pod), ["n1", "n2"]);

    // Hugepages are a scalar resource.
    let huge = s.compile_pod(&PodInput::new("ns", "h").request_res("hugepages-2Mi", units(2)));
    let more = huge.unwrap().requests.clone();
    let r = run_extra(&mut s, &pod, &[("n1", more.clone()), ("n2", more)]);
    assert_eq!(
        message(&s, &r),
        "0/2 nodes are available: 2 Insufficient hugepages-2Mi."
    );
}

/// A pod nominated to the node keeps its room.
#[test]
fn extra_requests_respect_nominated_pods() {
    let mut s = snap_with(&[node("n1")]);
    let nominee = s
        .compile_pod(&nominated("nominee", "n1", 100, 2000))
        .unwrap();
    s.upsert_nominated(nominee);
    let pod = PodInput::new("ns", "p").request(1000, 0);
    let r = run_extra(&mut s, &pod, &[("n1", extra_cpu(1000))]);
    assert_eq!(chosen(&s, &r).as_deref(), Some("n1"));
    let r = run_extra(&mut s, &pod, &[("n1", extra_cpu(1001))]);
    assert_eq!(r.outcome, ScheduleOutcome::Unschedulable);
}

/// The devices' node resources count in both `NodeResources` scores, also for
/// a best-effort pod.
#[test]
fn extra_requests_are_scored() {
    let mut s = snap_with(&[node("n1"), node("n2")]);
    let pod = PodInput::new("ns", "p");
    let r = run_extra(&mut s, &pod, &[("n1", extra_cpu(2000))]);
    let score = |plugin| {
        ["n1", "n2"].map(|n| {
            r.scratch
                .plugin_score(s.node_id(n).unwrap(), plugin)
                .unwrap()
        })
    };
    let [with, without] = score(ScorePlugin::NodeResourcesFit);
    assert!(with < without, "{with} {without}");
    let [with, without] = score(ScorePlugin::NodeResourcesBalancedAllocation);
    assert!(with < without && with > 0, "{with} {without}");
    assert_eq!(chosen(&s, &r).as_deref(), Some("n2"));
}

/// Preemption makes room for the devices' node resources too, unless the node
/// is too small for them.
#[test]
fn extra_requests_can_preempt() {
    let mut s = snap_with(&[node("n1")]);
    bind(&mut s, PodInput::new("ns", "low").request(3000, 0), "n1");
    let pod = PodInput::new("ns", "p").request(1000, 0).priority(10);
    let info = s.compile_pod(&pod).unwrap();
    let id = s.node_id("n1").unwrap();
    let candidate = |s: &ClusterSnapshot, milli| {
        let mut ext = Extra {
            on: BTreeMap::from([(id, extra_cpu(milli))]),
        };
        select_preemption_candidate_with(s, &info, &mut ext)
    };
    let PreemptionOutcome::Preempt(c) = candidate(&s, 1000) else {
        panic!("expected a victim");
    };
    assert_eq!(c.victims.len(), 1);
    assert!(matches!(
        candidate(&s, 3001),
        PreemptionOutcome::NoCandidate { .. }
    ));
}

#[test]
fn node_features_are_parsed_from_declared_features() {
    let f = NodeFeatures::parse(["Other", "DRAExtraNodeAllocatableResources"]);
    assert!(f.contains(NodeFeatures::DRA_EXTRA_NODE_ALLOCATABLE));
    assert!(!f.contains(NodeFeatures::DRA_OPTIONAL_NODE_OPERATIONS));
    let n = node("n1").features(&["DRAOptionalNodeOperations"]);
    let s = snap_with(&[n]);
    let info = s.node_info(s.node_id("n1").unwrap()).unwrap();
    assert!(
        info.features
            .contains(NodeFeatures::DRA_OPTIONAL_NODE_OPERATIONS)
    );
}

// ----------------------------------------------------------------------------
// Deferred resizes: `default_preemption_test.go`, `resource_fit_test.go`
// ----------------------------------------------------------------------------

/// A running pod on `n1` that asks for `desired` and has `allocated`.
fn resizing(name: &str, prio: i32, desired: i128, allocated: i128) -> PodInput {
    let mut p = PodInput::new("ns", name).priority(prio);
    p.containers = vec![container(desired, allocated, allocated)];
    p.resize = PodResize::Deferred;
    p
}

fn evaluate(s: &ClusterSnapshot, key: &str) -> ResizeOutcome {
    evaluate_deferred_resize(s, key, &|_| false)
}

fn victims(o: &ResizeOutcome) -> Vec<&str> {
    match o {
        ResizeOutcome::Preempt { candidate, .. } => {
            candidate.victims.iter().map(|v| v.name.as_str()).collect()
        }
        _ => panic!("expected victims, got {o:?}"),
    }
}

fn refusal(o: ResizeOutcome) -> String {
    match o {
        ResizeOutcome::Unschedulable { message } => message,
        _ => panic!("expected a refusal, got {o:?}"),
    }
}

#[test]
fn resize_fits_when_the_node_is_not_overcommitted() {
    let mut s = snap_with(&[NodeInput::new("n1", 4000, GI, 2)]);
    bind(&mut s, resizing("p", 10, 3000, 1000), "n1");
    bind(&mut s, PodInput::new("ns", "low").request(1000, 0), "n1");
    // `TestSelectVictimsOnNode_DeferredResizeAtMaxPods`: the pod is on the
    // node already, so the full node does not reject it.
    assert_eq!(evaluate(&s, "ns/p"), ResizeOutcome::Fits);
    assert_eq!(evaluate(&s, "ns/gone"), ResizeOutcome::NotOnNode);
}

/// "deferred pod resize preemption reprieves victims using max(allocated,
/// actual) (partial reprieve)".
#[test]
fn resize_preempts_only_the_pods_it_needs() {
    let mut s = snap_with(&[node("n1"), node("n2")]);
    bind(&mut s, resizing("p", 10, 2000, 1000), "n1");
    for (name, prio) in [("low", 1), ("lower", 0)] {
        let p = PodInput::new("ns", name).request(1500, 0).priority(prio);
        bind(&mut s, p, "n1");
    }
    let o = evaluate(&s, "ns/p");
    assert_eq!(victims(&o), ["lower"]);
    let ResizeOutcome::Preempt { message, candidate } = o else {
        panic!("expected a preemption")
    };
    assert_eq!(candidate.node_name, "n1");
    assert_eq!(
        message,
        "0/1 nodes are available: 1 Insufficient cpu. preemption: found potential victims for \
         pod resize on node n1, preempting 1 victims"
    );
}

/// "deferred pod resize preemption evaluates non-victim deferred resize pods
/// on the node using max(allocated, actual)".
#[test]
fn resize_counts_other_deferred_resizes_as_allocated() {
    let mut s = snap_with(&[node("n1")]);
    bind(&mut s, resizing("p", 10, 2000, 1000), "n1");
    bind(&mut s, resizing("other", 20, 3000, 2000), "n1");
    assert_eq!(evaluate(&s, "ns/p"), ResizeOutcome::Fits);
    // `other` itself cannot rely on `p` staying small, it counts 1000m too.
    assert_eq!(evaluate(&s, "ns/other"), ResizeOutcome::Fits);
    // A regular pod sees both at their desired size.
    let pod = PodInput::new("ns", "new").request(100, 0);
    assert_eq!(run(&mut s, &pod).outcome, ScheduleOutcome::Unschedulable);
}

/// "reprieves victims with pod-level resources using max(allocated, actual)".
#[test]
fn resize_counts_pod_level_resources_as_allocated() {
    let mut s = snap_with(&[node("n1")]);
    bind(&mut s, resizing("p", 10, 2000, 1000), "n1");
    let mut other = PodInput::new("ns", "other").priority(20);
    other.containers = vec![ContainerInput::default()];
    other.overhead = cpu(100);
    other.pod_requests = cpu(3000);
    other.status_pod_allocated = cpu(2000);
    other.status_pod_requests = cpu(2000);
    other.resize = PodResize::Deferred;
    bind(&mut s, other, "n1");
    assert_eq!(evaluate(&s, "ns/p"), ResizeOutcome::Fits);
}

#[test]
fn resize_reports_why_preemption_does_not_help() {
    // "deferred pod resize preemption is not helpful when the assigned node
    // is unresolvable".
    let mut s = snap_with(&[node("n1")]);
    bind(&mut s, resizing("p", 10, 5000, 1000), "n1");
    bind(&mut s, PodInput::new("ns", "low").request(100, 0), "n1");
    assert_eq!(
        refusal(evaluate(&s, "ns/p")),
        "0/1 nodes are available: 1 Insufficient cpu. preemption: 0/1 nodes are available: 1 \
         Preemption is not helpful for pod resize."
    );

    // Pods with the same priority are no victims.
    let mut s = snap_with(&[node("n1")]);
    bind(&mut s, resizing("p", 10, 3000, 1000), "n1");
    let same = PodInput::new("ns", "same").request(2000, 0).priority(10);
    bind(&mut s, same, "n1");
    assert!(
        refusal(evaluate(&s, "ns/p")).ends_with("1 No preemption victims found for pod resize.")
    );
    bind(&mut s, PodInput::new("ns", "low").request(100, 0), "n1");
    assert!(
        refusal(evaluate(&s, "ns/p"))
            .ends_with("preemption: 0/1 nodes are available: 1 Insufficient cpu.")
    );

    // `preemptionPolicy: Never`.
    let mut never = resizing("p", 10, 4000, 1000);
    never.preemption_policy = PreemptionPolicy::Never;
    bind(&mut s, never, "n1");
    assert!(refusal(evaluate(&s, "ns/p")).ends_with("due to preemptionPolicy=Never."));
}

/// "deferred resize pod: ..." cases of `TestPodEligibleToPreemptOthers`.
#[test]
fn resize_waits_for_terminating_victims_on_its_node() {
    let mut s = snap_with(&[node("n1")]);
    let mut p = resizing("p", 10, 3000, 1000);
    p.nominated_node_name = "n2".to_owned();
    bind(&mut s, p, "n1");
    let low = PodInput::new("ns", "low").request(2000, 0);
    bind(&mut s, low.clone().terminating_by_preemption(), "n1");
    assert!(
        refusal(evaluate(&s, "ns/p"))
            .ends_with("not eligible due to a terminating pod on the assigned node.")
    );
    // A pod that terminates for another reason makes room as well, so nobody
    // else is evicted.
    let mut terminating = low.clone();
    terminating.terminating = true;
    bind(&mut s, terminating, "n1");
    assert!(refusal(evaluate(&s, "ns/p")).ends_with("preempting 0 victims"));
    bind(&mut s, low, "n1");
    assert_eq!(victims(&evaluate(&s, "ns/p")), ["low"]);
}

/// `TestDeferredPodScheduling_Filter`: `spec.podPreemptionPolicy`.
#[test]
fn resize_respects_the_node_preemption_policy() {
    let mut s = ClusterSnapshot::new();
    let mut n = node("n1");
    n.resize_preemption_disabled = true;
    s.upsert_node(&n).unwrap();
    bind(&mut s, resizing("p", 10, 3000, 1000), "n1");
    assert!(
        refusal(evaluate(&s, "ns/p"))
            .starts_with("0/1 nodes are available: 1 node had resize preemption disabled.")
    );
    bind(&mut s, PodInput::new("ns", "low").request(2000, 0), "n1");
    assert_eq!(
        refusal(evaluate(&s, "ns/p")),
        "0/1 nodes are available: 1 Insufficient cpu. preemption: 0/1 nodes are available: 1 \
         node had resize preemption disabled."
    );
}

/// `ShouldDelegateResourceToDRA`: devices that DRA provides are not in the
/// node's allocatable.
#[test]
fn resize_skips_extended_resources_that_dra_provides() {
    let mut s = snap_with(&[node("n1")]);
    let mut p = resizing("p", 10, 3000, 1000);
    p = p.request_res("example.com/gpu", units(1));
    bind(&mut s, p, "n1");
    assert!(refusal(evaluate(&s, "ns/p")).contains("1 Insufficient example.com/gpu"));
    let o = evaluate_deferred_resize(&s, "ns/p", &|r| r == "example.com/gpu");
    assert_eq!(o, ResizeOutcome::Fits);
}
