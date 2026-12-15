//! W5b property tests: the scheduler-side invariants upstream
//! `test/integration/scheduler` (filters, preemption, topology spread)
//! asserts against a live kube-scheduler, checked here as model properties of
//! the pure kernel against independent reference models.
//!
//! | upstream test | invariant | property |
//! | :--- | :--- | :--- |
//! | `TestAllocatable`, `TestNodeResourcesFilter` | a pod never lands on a node whose allocatable it would exceed; a fitting node is always found | [`sequential_scheduling_never_overcommits_and_is_complete`] |
//! | `TestTaintTolerationFilter`, `TestUnschedulableNodes` | a pod never lands on a node with an untolerated `NoSchedule`/`NoExecute` taint or an untolerated `spec.unschedulable` | [`taints_and_unschedulable_are_never_violated_and_filter_is_complete`] |
//! | `TestPodTopologySpreadFilter` | `DoNotSchedule` never lets the skew exceed `maxSkew` | [`hard_topology_spread_never_exceeds_max_skew`] |
//! | `TestPreemption`, `TestNonPreemption`, `TestPreemptionStarvation` | victims are strictly lower priority, on the chosen node, sufficient, and individually necessary; the chosen node matches upstream `SelectVictimsOnNode` + `PickOneNodeForPreemption` | [`preemption_matches_reference_reprieve_and_pick_one_node`] |
//! | `TestPDBInPreemption` | with PDBs the victim set stays valid and minimal and `numPDBViolations` counts exactly the violating victims | [`preemption_with_pdbs_stays_valid_minimal_and_counts_violations`] |
//!
//! Case counts are bounded for CI; set `RK_PROP_CASES` for a heavier
//! nightly sweep.

use std::collections::BTreeMap;

use proptest::prelude::*;
use rk_scheduler_core::{
    ClusterSnapshot, GenericScheduler, LabelSelectorInput, NodeInput, PdbInput, PodInput,
    PreemptionOutcome, ScheduleOutcome, ScheduleScratch, SchedulerConfig,
    select_preemption_candidate,
};

const MI: i64 = 1 << 20;

fn cases(default: u32) -> u32 {
    std::env::var("RK_PROP_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Resource-only node model: `(cpu milli, memory bytes, pod slots)`.
#[derive(Clone, Copy, Debug)]
struct Cap {
    cpu: i64,
    mem: i64,
    pods: i64,
}

#[derive(Clone, Debug)]
struct ModelPod {
    name: String,
    cpu: i64,
    mem: i64,
    priority: i32,
    group: u8,
}

/// Every pod set placed on a node, by node index.
type Placement = Vec<Vec<ModelPod>>;

fn fits<'a>(cap: Cap, pods: impl IntoIterator<Item = &'a ModelPod>, cpu: i64, mem: i64) -> bool {
    let (mut c, mut m, mut n) = (0i64, 0i64, 0i64);
    for p in pods {
        c += p.cpu;
        m += p.mem;
        n += 1;
    }
    c + cpu <= cap.cpu && m + mem <= cap.mem && n < cap.pods
}

fn node_name(i: usize) -> String {
    format!("n{i}")
}

fn pod_input(p: &ModelPod) -> PodInput {
    PodInput::new("ns", &p.name)
        .label("g", &format!("g{}", p.group))
        .request(p.cpu, p.mem)
        .priority(p.priority)
}

fn schedule(snap: &mut ClusterSnapshot, pod: &PodInput) -> Option<String> {
    let info = snap.compile_pod(pod).unwrap();
    let mut scratch = ScheduleScratch::new();
    let mut sched = GenericScheduler::new(SchedulerConfig::default());
    match sched.schedule_pod(snap, &info, &mut scratch) {
        ScheduleOutcome::Scheduled(r) => snap.node_name(r.node).map(str::to_owned),
        ScheduleOutcome::Unschedulable => None,
        ScheduleOutcome::Error(e) => panic!("scheduler error: {e:?}"),
    }
}

fn cap_strategy() -> impl Strategy<Value = Cap> {
    (1u8..=8, 1u8..=8, 1u8..=6).prop_map(|(c, m, p)| Cap {
        cpu: i64::from(c) * 500,
        mem: i64::from(m) * 512 * MI,
        pods: i64::from(p),
    })
}

/// `(cpu milli, memory bytes)` request; zero requests included on purpose.
fn req_strategy() -> impl Strategy<Value = (i64, i64)> {
    (0u8..=12, 0u8..=8).prop_map(|(c, m)| (i64::from(c) * 250, i64::from(m) * 256 * MI))
}

// ---------------------------------------------------------------------------
// NodeResourcesFit
// ---------------------------------------------------------------------------

fn check_sequential_fit(caps: &[Cap], reqs: &[(i64, i64)]) -> Result<(), TestCaseError> {
    let mut snap = ClusterSnapshot::new();
    for (i, c) in caps.iter().enumerate() {
        snap.upsert_node(&NodeInput::new(&node_name(i), c.cpu, c.mem, c.pods))
            .unwrap();
    }
    let mut placed: Placement = vec![Vec::new(); caps.len()];
    for (k, &(cpu, mem)) in reqs.iter().enumerate() {
        let p = ModelPod {
            name: format!("p{k}"),
            cpu,
            mem,
            priority: 0,
            group: 0,
        };
        let fitting: Vec<usize> = (0..caps.len())
            .filter(|&i| fits(caps[i], &placed[i], cpu, mem))
            .collect();
        match schedule(&mut snap, &pod_input(&p)) {
            Some(n) => {
                let i: usize = n[1..].parse().unwrap();
                prop_assert!(
                    fitting.contains(&i),
                    "pod {k} ({cpu}m/{mem}B) placed on {n} which the model says is full; \
                     fitting={fitting:?} placed={placed:?}"
                );
                snap.upsert_pod(&pod_input(&p).on_node(&n)).unwrap();
                placed[i].push(p);
            }
            None => prop_assert!(
                fitting.is_empty(),
                "pod {k} ({cpu}m/{mem}B) unschedulable but nodes {fitting:?} fit"
            ),
        }
        for (i, c) in caps.iter().enumerate() {
            let id = snap.node_id(&node_name(i)).unwrap();
            let (_, count) = snap.node_requested(id).unwrap();
            prop_assert_eq!(count, placed[i].len());
            prop_assert!(i64::try_from(count).unwrap() <= c.pods);
        }
    }
    snap.verify_indexes()
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// TaintToleration + NodeUnschedulable
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ModelTaint {
    key: &'static str,
    value: &'static str,
    effect: &'static str,
}

#[derive(Clone, Debug)]
struct ModelTol {
    key: &'static str,
    op: &'static str,
    value: &'static str,
    effect: &'static str,
}

const KEYS: [&str; 3] = ["k1", "k2", "node.kubernetes.io/unschedulable"];
const VALUES: [&str; 2] = ["a", "b"];
const EFFECTS: [&str; 3] = ["NoSchedule", "PreferNoSchedule", "NoExecute"];

fn taint_strategy() -> impl Strategy<Value = ModelTaint> {
    (0usize..2, 0usize..2, 0usize..3).prop_map(|(k, v, e)| ModelTaint {
        key: KEYS[k],
        value: VALUES[v],
        effect: EFFECTS[e],
    })
}

fn tol_strategy() -> impl Strategy<Value = ModelTol> {
    (0usize..4, any::<bool>(), 0usize..2, 0usize..4).prop_map(|(k, exists, v, e)| {
        // Validation: an empty key requires `Exists`.
        let key = if k == 3 { "" } else { KEYS[k] };
        ModelTol {
            key,
            op: if exists || key.is_empty() {
                "Exists"
            } else {
                "Equal"
            },
            value: if exists || key.is_empty() {
                ""
            } else {
                VALUES[v]
            },
            effect: if e == 3 { "" } else { EFFECTS[e] },
        }
    })
}

/// Reference `ToleratesTaint` written from the upstream API documentation.
fn tolerates(t: &ModelTol, taint: &ModelTaint) -> bool {
    (t.effect.is_empty() || t.effect == taint.effect)
        && (t.key.is_empty() || t.key == taint.key)
        && (t.op == "Exists" || t.value == taint.value)
}

fn node_admits(taints: &[ModelTaint], unschedulable: bool, tols: &[ModelTol]) -> bool {
    let unsched = ModelTaint {
        key: "node.kubernetes.io/unschedulable",
        value: "",
        effect: "NoSchedule",
    };
    if unschedulable && !tols.iter().any(|t| tolerates(t, &unsched)) {
        return false;
    }
    taints
        .iter()
        .filter(|t| t.effect != "PreferNoSchedule")
        .all(|taint| tols.iter().any(|t| tolerates(t, taint)))
}

type TaintNode = (Vec<ModelTaint>, bool);

fn check_taints(nodes: &[TaintNode], pods: &[Vec<ModelTol>]) -> Result<(), TestCaseError> {
    let mut snap = ClusterSnapshot::new();
    for (i, (taints, unsched)) in nodes.iter().enumerate() {
        let mut n =
            NodeInput::new(&node_name(i), 64_000, 64 * 1024 * MI, 1000).unschedulable(*unsched);
        for t in taints {
            n = n.taint(t.key, t.value, t.effect);
        }
        snap.upsert_node(&n).unwrap();
    }
    for (k, tols) in pods.iter().enumerate() {
        let mut p = PodInput::new("ns", &format!("p{k}")).request(10, MI);
        for t in tols {
            p = p.toleration(t.key, t.op, t.value, t.effect);
        }
        let admitting: Vec<usize> = (0..nodes.len())
            .filter(|&i| node_admits(&nodes[i].0, nodes[i].1, tols))
            .collect();
        match schedule(&mut snap, &p) {
            Some(n) => {
                let i: usize = n[1..].parse().unwrap();
                prop_assert!(
                    admitting.contains(&i),
                    "pod {k} tolerations={tols:?} placed on {n} = {:?}; admitting={admitting:?}",
                    nodes[i]
                );
                snap.upsert_pod(&p.on_node(&n)).unwrap();
            }
            None => prop_assert!(
                admitting.is_empty(),
                "pod {k} tolerations={tols:?} unschedulable but {admitting:?} admit it; nodes={nodes:?}"
            ),
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// PodTopologySpread (DoNotSchedule)
// ---------------------------------------------------------------------------

fn check_spread(zones_per_node: &[u8], max_skew: i32, pods: usize) -> Result<(), TestCaseError> {
    let mut snap = ClusterSnapshot::new();
    let mut zone_of = Vec::new();
    for (i, z) in zones_per_node.iter().enumerate() {
        let zone = format!("z{z}");
        snap.upsert_node(
            &NodeInput::new(&node_name(i), 640_000, 640 * 1024 * MI, 10_000)
                .label("topology.kubernetes.io/zone", &zone),
        )
        .unwrap();
        zone_of.push(zone);
    }
    let mut counts: BTreeMap<String, i32> = zone_of.iter().map(|z| (z.clone(), 0)).collect();
    for k in 0..pods {
        let p = PodInput::new("ns", &format!("p{k}"))
            .label("app", "spread")
            .request(10, MI)
            .spread(
                max_skew,
                "topology.kubernetes.io/zone",
                "DoNotSchedule",
                LabelSelectorInput::labels(&[("app", "spread")]),
            );
        // The least-loaded domain always admits the next pod, so the pod must
        // schedule.
        let Some(n) = schedule(&mut snap, &p) else {
            return Err(TestCaseError::fail(format!(
                "pod {k} unschedulable with counts {counts:?} maxSkew {max_skew}"
            )));
        };
        let i: usize = n[1..].parse().unwrap();
        *counts.get_mut(&zone_of[i]).unwrap() += 1;
        snap.upsert_pod(&p.on_node(&n)).unwrap();
        let max = counts.values().copied().max().unwrap_or(0);
        let min = counts.values().copied().min().unwrap_or(0);
        prop_assert!(
            max - min <= max_skew,
            "skew {} > maxSkew {max_skew} after pod {k}: {counts:?}",
            max - min
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// DefaultPreemption
// ---------------------------------------------------------------------------

/// A preemption world: node capacities, pods already bound (by node), the
/// preemptor, and the PDBs as `(group, disruptionsAllowed)`.
#[derive(Clone, Debug)]
struct World {
    caps: Vec<Cap>,
    placed: Placement,
    preemptor: ModelPod,
    pdbs: Vec<(u8, i32)>,
}

fn world_strategy(with_pdbs: bool) -> impl Strategy<Value = World> {
    let pods = prop::collection::vec((req_strategy(), 0usize..6, 0u8..3), 4..28);
    let pdbs = if with_pdbs {
        prop::collection::vec((0u8..3, 0i32..3), 0..3).boxed()
    } else {
        Just(Vec::new()).boxed()
    };
    (
        prop::collection::vec(cap_strategy(), 1..6),
        pods,
        (2i64..=8, 0i64..=4),
        0i32..60,
        pdbs,
    )
        .prop_map(|(caps, pods, (pcpu, pmem), pprio, pdbs)| {
            let (pcpu, pmem) = (pcpu * 250, pmem * 512 * MI);
            let mut placed: Placement = vec![Vec::new(); caps.len()];
            for (k, ((cpu, mem), node, group)) in pods.into_iter().enumerate() {
                // Unique priorities make upstream `MoreImportantPod` a total
                // order, so the reference reprieve is fully determined.
                let p = ModelPod {
                    name: format!("v{k}"),
                    cpu,
                    mem,
                    priority: i32::try_from(k).unwrap() * 2 + 1,
                    group,
                };
                // First fit from a random node, so nodes fill up and the
                // preemptor usually needs victims.
                let n = caps.len();
                if let Some(i) = (0..n)
                    .map(|d| (node + d) % n)
                    .find(|&i| fits(caps[i], &placed[i], cpu, mem))
                {
                    placed[i].push(p);
                }
            }
            World {
                caps,
                placed,
                preemptor: ModelPod {
                    name: "preemptor".to_owned(),
                    cpu: pcpu,
                    mem: pmem,
                    priority: pprio,
                    group: 9,
                },
                pdbs,
            }
        })
}

fn world_snapshot(w: &World) -> ClusterSnapshot {
    let mut snap = ClusterSnapshot::new();
    for (i, c) in w.caps.iter().enumerate() {
        snap.upsert_node(&NodeInput::new(&node_name(i), c.cpu, c.mem, c.pods))
            .unwrap();
    }
    for (i, pods) in w.placed.iter().enumerate() {
        for p in pods {
            snap.upsert_pod(&pod_input(p).on_node(&node_name(i)))
                .unwrap();
        }
    }
    for (k, &(group, allowed)) in w.pdbs.iter().enumerate() {
        snap.upsert_pdb(&PdbInput::new(
            "ns",
            &format!("pdb{k}"),
            LabelSelectorInput::labels(&[("g", &format!("g{group}"))]),
            allowed,
        ));
    }
    snap
}

/// Reference upstream `SelectVictimsOnNode` without PDBs: remove every
/// strictly-lower-priority pod; if the preemptor fits, reprieve them in
/// `MoreImportantPod` order (priority descending) while it still fits.
fn reference_victims(cap: Cap, pods: &[ModelPod], pre: &ModelPod) -> Option<Vec<String>> {
    let (mut lower, mut keep): (Vec<&ModelPod>, Vec<&ModelPod>) =
        pods.iter().partition(|p| p.priority < pre.priority);
    if !fits(cap, keep.iter().copied(), pre.cpu, pre.mem) {
        return None;
    }
    lower.sort_by_key(|p| std::cmp::Reverse(p.priority));
    let mut victims = Vec::new();
    for v in lower {
        keep.push(v);
        if !fits(cap, keep.iter().copied(), pre.cpu, pre.mem) {
            keep.pop();
            victims.push(v.name.clone());
        }
    }
    Some(victims)
}

/// `PickOneNodeForPreemption` ordering key: lower is better.
type PickKey = (i32, i64, usize, String);

/// Reference `PickOneNodeForPreemption` key for one node (no PDBs, no start
/// times): `(max victim priority, sum(priority + 2^31), #victims, node name)`.
fn reference_pick(w: &World) -> Option<(String, Vec<String>)> {
    let prio: BTreeMap<&str, i32> = w
        .placed
        .iter()
        .flatten()
        .map(|p| (p.name.as_str(), p.priority))
        .collect();
    let mut best: Option<(PickKey, Vec<String>)> = None;
    for (i, cap) in w.caps.iter().enumerate() {
        let Some(victims) = reference_victims(*cap, &w.placed[i], &w.preemptor) else {
            continue;
        };
        let max = victims
            .iter()
            .map(|v| prio[v.as_str()])
            .max()
            .unwrap_or(i32::MIN);
        let sum: i64 = victims
            .iter()
            .map(|v| i64::from(prio[v.as_str()]) + (1i64 << 31))
            .sum();
        let key = (max, sum, victims.len(), node_name(i));
        if best.as_ref().is_none_or(|(b, _)| key < *b) {
            best = Some((key, victims));
        }
    }
    best.map(|((_, _, _, n), mut v)| {
        v.sort();
        (n, v)
    })
}

/// Validity + minimality, independent of how the candidate was picked.
fn check_candidate_valid(
    w: &World,
    node: &str,
    victims: &[String],
) -> Result<usize, TestCaseError> {
    let i: usize = node[1..].parse().unwrap();
    let pods = &w.placed[i];
    for v in victims {
        let Some(p) = pods.iter().find(|p| &p.name == v) else {
            return Err(TestCaseError::fail(format!("victim {v} is not on {node}")));
        };
        prop_assert!(
            p.priority < w.preemptor.priority,
            "victim {v} priority {} >= preemptor {}",
            p.priority,
            w.preemptor.priority
        );
    }
    prop_assert!(!victims.is_empty(), "an unschedulable pod needs victims");
    let remaining: Vec<&ModelPod> = pods.iter().filter(|p| !victims.contains(&p.name)).collect();
    prop_assert!(
        fits(
            w.caps[i],
            remaining.iter().copied(),
            w.preemptor.cpu,
            w.preemptor.mem
        ),
        "preemptor does not fit on {node} after evicting {victims:?}"
    );
    for v in victims {
        let mut plus = remaining.clone();
        plus.extend(pods.iter().filter(|p| &p.name == v));
        prop_assert!(
            !fits(
                w.caps[i],
                plus.iter().copied(),
                w.preemptor.cpu,
                w.preemptor.mem
            ),
            "victim {v} on {node} is unnecessary: the preemptor still fits without evicting it"
        );
    }
    Ok(i)
}

/// Which branch a preemption case exercised.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reached {
    /// The preemptor fit without preemption.
    Fits,
    /// A candidate node and victims were chosen and checked.
    Preempted,
    /// No node can be freed; checked against the model.
    NoCandidate,
}

fn preempt(w: &World) -> Result<(Option<String>, PreemptionOutcome), TestCaseError> {
    let mut snap = world_snapshot(w);
    let scheduled = schedule(&mut snap, &pod_input(&w.preemptor));
    let info = snap.compile_pod(&pod_input(&w.preemptor)).unwrap();
    Ok((scheduled, select_preemption_candidate(&snap, &info)))
}

fn check_preemption_reference(w: &World) -> Result<Reached, TestCaseError> {
    let (scheduled, outcome) = preempt(w)?;
    let any_fits =
        (0..w.caps.len()).any(|i| fits(w.caps[i], &w.placed[i], w.preemptor.cpu, w.preemptor.mem));
    prop_assert_eq!(scheduled.is_some(), any_fits);
    if any_fits {
        return Ok(Reached::Fits);
    }
    let expected = reference_pick(w);
    match (&outcome, &expected) {
        (PreemptionOutcome::Preempt(c), Some((node, victims))) => {
            let mut got: Vec<String> = c.victims.iter().map(|v| v.name.clone()).collect();
            got.sort();
            check_candidate_valid(w, &c.node_name, &got)?;
            prop_assert_eq!(&c.node_name, node, "picked node differs from reference");
            prop_assert_eq!(&got, victims, "victim set differs from reference");
            prop_assert_eq!(c.num_pdb_violations, 0);
            prop_assert!(c.victims.iter().all(|v| !v.violates_pdb));
            Ok(Reached::Preempted)
        }
        (PreemptionOutcome::NoCandidate { .. }, None) => Ok(Reached::NoCandidate),
        _ => Err(TestCaseError::fail(format!(
            "outcome {outcome:?} but reference expects {expected:?}"
        ))),
    }
}

fn check_preemption_pdbs(w: &World) -> Result<Reached, TestCaseError> {
    let (scheduled, outcome) = preempt(w)?;
    if scheduled.is_some() {
        return Ok(Reached::Fits);
    }
    // PDBs only reorder the reprieve; whether a node is a candidate at all
    // still depends only on resources.
    let any_candidate = (0..w.caps.len())
        .any(|i| reference_victims(w.caps[i], &w.placed[i], &w.preemptor).is_some());
    match outcome {
        PreemptionOutcome::Preempt(c) => {
            prop_assert!(any_candidate);
            let names: Vec<String> = c.victims.iter().map(|v| v.name.clone()).collect();
            check_candidate_valid(w, &c.node_name, &names)?;
            let counted = c.victims.iter().filter(|v| v.violates_pdb).count();
            prop_assert_eq!(usize::try_from(c.num_pdb_violations).unwrap(), counted);
            // Upstream `filterPodsWithPDBViolation`: a victim violates when
            // some matching PDB has no budget left after the more important
            // pods matching it consumed theirs; a group without a PDB never
            // violates.
            for v in &c.victims {
                let group = w
                    .placed
                    .iter()
                    .flatten()
                    .find(|p| p.name == v.name)
                    .map(|p| p.group)
                    .unwrap();
                if !w.pdbs.iter().any(|(g, _)| *g == group) {
                    prop_assert!(!v.violates_pdb, "{} has no PDB but violates", v.name);
                }
            }
            let max = c.victims.iter().map(|v| v.priority).max().unwrap();
            prop_assert_eq!(c.max_victim_priority, max);
            Ok(Reached::Preempted)
        }
        PreemptionOutcome::NoCandidate { .. } => {
            prop_assert!(
                !any_candidate,
                "NoCandidate although removing lower-priority pods frees a node"
            );
            Ok(Reached::NoCandidate)
        }
        PreemptionOutcome::KeepNomination { .. } => {
            Err(TestCaseError::fail("no nomination was set"))
        }
    }
}

/// Runs a preemption property on a deterministic RNG and fails unless at
/// least a quarter of the cases actually chose victims (the generator must
/// keep exercising the preemption path, not just worlds where the pod fits).
fn run_preemption_property(with_pdbs: bool, check: fn(&World) -> Result<Reached, TestCaseError>) {
    use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
    use std::cell::Cell;
    let (total, preempted) = (Cell::new(0u32), Cell::new(0u32));
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: cases(256),
            ..Config::default()
        },
        TestRng::deterministic_rng(RngAlgorithm::ChaCha),
    );
    let result = runner.run(&world_strategy(with_pdbs), |w| {
        let r = check(&w)?;
        total.set(total.get() + 1);
        if r == Reached::Preempted {
            preempted.set(preempted.get() + 1);
        }
        Ok(())
    });
    if let Err(e) = result {
        panic!("preemption property failed: {e}");
    }
    assert!(
        preempted.get() * 4 >= total.get(),
        "only {}/{} cases reached preemption",
        preempted.get(),
        total.get()
    );
}

#[test]
fn preemption_matches_reference_reprieve_and_pick_one_node() {
    run_preemption_property(false, check_preemption_reference);
}

#[test]
fn preemption_with_pdbs_stays_valid_minimal_and_counts_violations() {
    run_preemption_property(true, check_preemption_pdbs);
}

proptest! {
    #![proptest_config(ProptestConfig { cases: cases(96), ..ProptestConfig::default() })]

    #[test]
    fn sequential_scheduling_never_overcommits_and_is_complete(
        caps in prop::collection::vec(cap_strategy(), 1..6),
        reqs in prop::collection::vec(req_strategy(), 1..40),
    ) {
        check_sequential_fit(&caps, &reqs)?;
    }

    #[test]
    fn taints_and_unschedulable_are_never_violated_and_filter_is_complete(
        nodes in prop::collection::vec(
            (prop::collection::vec(taint_strategy(), 0..3), prop::bool::weighted(0.2)),
            1..6,
        ),
        pods in prop::collection::vec(prop::collection::vec(tol_strategy(), 0..3), 1..16),
    ) {
        check_taints(&nodes, &pods)?;
    }

    #[test]
    fn hard_topology_spread_never_exceeds_max_skew(
        zones in prop::collection::vec(0u8..4, 1..8),
        max_skew in 1i32..3,
        pods in 1usize..30,
    ) {
        check_spread(&zones, max_skew, pods)?;
    }

}
