//! PDB-aware `DefaultPreemption` PostFilter kernel
//! (`k8s.io/kubernetes@v1.38.0/pkg/scheduler/framework/plugins/defaultpreemption`).
//!
//! Pure, deterministic, zero-async simulation over [`ClusterSnapshot`]:
//!
//! * Respects `pod.spec.preemptionPolicy == Never`.
//! * Upstream `PodEligibleToPreemptOthers`: a pod with a
//!   `status.nominatedNodeName` preempts again only when the nominated node's
//!   **Filter status of this cycle** is `UnschedulableAndUnresolvable` (or
//!   the node is gone, upstream's absent-node status); otherwise it waits —
//!   keeping the nomination — while that node still hosts a lower-priority
//!   pod that is terminating **because the scheduler preempted it**
//!   (`DisruptionTarget=True`, reason `PreemptionByScheduler`). No
//!   feasibility simulation is involved: a node that stays infeasible after
//!   removing every lower-priority pod is still plain `Unschedulable`.
//! * Mirror (static) pods are never victims.
//! * Simulates removing lower-priority pods per candidate node and runs the
//!   **full** Filter pipeline (`NodePorts`, `NodeResourcesFit`,
//!   `NodeExtension::filter_without_pods` for `VolumeBinding` / `DRA`,
//!   `PodTopologySpread`, `InterPodAffinity`, plus two-pass higher-or-equal
//!   priority nominated pods).
//! * Upstream `SelectVictimsOnNode` reprieve: potential victims sorted by
//!   `MoreImportantPod`, pre-classified once by `filterPodsWithPDBViolation`
//!   (decrementing `disruptionsAllowed` of every matching PDB in importance
//!   order, skipping pods already in `status.disruptedPods`), then reprieved
//!   violating-first; `numPDBViolations` counts violating victims.
//! * Selects the winning candidate using the exact upstream
//!   `PickOneNodeForPreemption` order:
//!   1. Fewest PDB violations
//!   2. Lowest highest-priority victim (`max_victim_priority`)
//!   3. Lowest `sum(priority + 2^31)` over victims (`sum_victim_priorities`)
//!   4. Fewest victims
//!   5. Latest "earliest start time among the highest-priority victims"
//!   6. Deterministic node-name tie-breaker.

use std::cmp::Ordering;
use std::sync::Arc;

use crate::cycle::ResourceScoringStrategy;
use crate::extension::{NoExtension, NodeExtension};
use crate::info::{NodeInfo, PdbInfo, PodInfo};
use crate::input::PreemptionPolicy;
use crate::intern::Interner;
use crate::plugins::{
    Cycle, FilterCode, PreFilterState, filter_node_code, filter_simulated_node, filter_static_node,
};
use crate::snapshot::{ClusterSnapshot, NodeId, NodeSlot};

/// One victim pod selected for preemption on a candidate node.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VictimPod {
    /// `namespace/name` cache key.
    pub key: Arc<str>,
    /// `metadata.uid`.
    pub uid: Box<str>,
    /// `metadata.namespace`.
    pub namespace: String,
    /// `metadata.name`.
    pub name: String,
    /// `spec.priority`.
    pub priority: i32,
    /// `status.startTime` (Unix epoch seconds, `None` when not yet started).
    pub start_time_secs: Option<i64>,
    /// `true` when evicting this victim violates at least one matching PDB.
    pub violates_pdb: bool,
}

/// A viable preemption candidate node and its minimal victim set.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreemptionCandidate {
    /// Candidate node handle.
    pub node: NodeId,
    /// Candidate node name.
    pub node_name: String,
    /// Minimal non-terminating lower-priority victims to evict on `node`
    /// (may be empty if waiting on already-terminating lower-priority pods
    /// suffices).
    pub victims: Vec<VictimPod>,
    /// Number of victims that violate at least one matching PDB.
    pub num_pdb_violations: u32,
    /// Highest `spec.priority` among `victims` (`i32::MIN` when `victims` is
    /// empty).
    pub max_victim_priority: i32,
    /// Upstream sum: `priority + 2^31` per victim (so every victim adds a
    /// positive amount even for negative priorities; `0` when empty).
    pub sum_victim_priorities: i64,
    /// Upstream `GetEarliestPodStartTime`: the earliest `status.startTime`
    /// (Unix epoch seconds; not-yet-started = `i64::MAX`) among the victims
    /// with the highest priority (`i64::MIN` when `victims` is empty). The
    /// candidate with the LATEST such time wins.
    pub earliest_top_priority_start: i64,
}

/// Result of running `DefaultPreemption` for an unschedulable pod.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PreemptionOutcome {
    /// Nominate `candidate.node` and delete/evict `candidate.victims`.
    Preempt(PreemptionCandidate),
    /// The pod already has a valid `status.nominatedNodeName` on a node that
    /// still carries terminating lower-priority pods; keep the existing
    /// nomination and wait instead of preempting additional pods.
    KeepNomination {
        /// Existing nominated node name.
        node_name: String,
    },
    /// No viable preemption candidate (or the pod is ineligible, e.g.
    /// `preemptionPolicy: Never`).
    NoCandidate {
        /// `true` when the pod currently carries a stale
        /// `status.nominatedNodeName` that the caller should clear.
        clear_nomination: bool,
    },
}

/// Compares two preemption candidates according to upstream
/// `PickOneNodeForPreemption`: [`Ordering::Less`] means `a` is strictly
/// preferred over `b`.
#[must_use]
pub fn cmp_candidate(a: &PreemptionCandidate, b: &PreemptionCandidate) -> Ordering {
    a.num_pdb_violations
        .cmp(&b.num_pdb_violations)
        .then_with(|| a.max_victim_priority.cmp(&b.max_victim_priority))
        .then_with(|| a.sum_victim_priorities.cmp(&b.sum_victim_priorities))
        .then_with(|| a.victims.len().cmp(&b.victims.len()))
        // Prefer the node whose most important victims started latest.
        .then_with(|| {
            b.earliest_top_priority_start
                .cmp(&a.earliest_top_priority_start)
        })
        .then_with(|| a.node_name.cmp(&b.node_name))
}

/// Runs PDB-aware `DefaultPreemption` without an out-of-kernel extension.
#[must_use]
pub fn select_preemption_candidate(
    snap: &ClusterSnapshot,
    preemptor: &PodInfo,
) -> PreemptionOutcome {
    select_preemption_candidate_with(snap, preemptor, &mut NoExtension)
}

/// Filter inputs of a preemption attempt (its scores are never used).
pub(crate) fn preemption_cycle<'a>(snap: &'a ClusterSnapshot, preemptor: &'a PodInfo) -> Cycle<'a> {
    Cycle {
        snap,
        pod: preemptor,
        interner: &snap.interner,
        ns_labels: snap
            .namespace_labels(preemptor.namespace)
            .unwrap_or(&snap.empty_labels),
        hard_pod_affinity_weight: 1,
        strategy: ResourceScoringStrategy::LeastAllocated,
    }
}

/// Runs PDB-aware `DefaultPreemption` with a statically dispatched
/// [`NodeExtension`] (e.g. `VolumeBinding` + `DynamicResources`).
pub fn select_preemption_candidate_with<E: NodeExtension>(
    snap: &ClusterSnapshot,
    preemptor: &PodInfo,
    ext: &mut E,
) -> PreemptionOutcome {
    let has_nomination = !preemptor.nominated_node.is_empty();
    if preemptor.preemption_policy == PreemptionPolicy::Never || preemptor.node_name_conflict {
        return PreemptionOutcome::NoCandidate {
            clear_nomination: has_nomination,
        };
    }
    if snap.live.is_empty() {
        return PreemptionOutcome::NoCandidate {
            clear_nomination: has_nomination,
        };
    }

    let cy = preemption_cycle(snap, preemptor);

    let mut pre = PreFilterState::default();
    pre.compute(&cy);

    // Upstream `PodEligibleToPreemptOthers`: if the pod is already nominated
    // onto a node whose Filter status is not `UnschedulableAndUnresolvable`
    // and that still has a lower-priority pod terminating by scheduler
    // preemption, wait for that termination instead of preempting
    // additional pods (there or elsewhere).
    if has_nomination && existing_nomination_still_waiting(&cy, &pre, ext) {
        return PreemptionOutcome::KeepNomination {
            node_name: snap.interner.resolve(preemptor.nominated_node).to_owned(),
        };
    }

    let pdbs: Vec<&PdbInfo> = snap.pdbs().collect();
    let mut best: Option<PreemptionCandidate> = None;

    for &slot_idx in &snap.live {
        let Some(slot) = snap.nodes.get(slot_idx as usize) else {
            continue;
        };
        let Some(node) = slot.info.as_ref() else {
            continue;
        };
        if filter_static_node(&cy, node).is_some() {
            continue;
        }
        let mut fits = |removed: &[&PodInfo], uids: &[&str]| {
            filter_simulated_node(&cy, &pre, (slot_idx, slot), node, removed, uids, ext)
        };
        if let Ok(cand) = evaluate_candidate_node(&cy, slot_idx, slot, node, &pdbs, &mut fits) {
            let take = best
                .as_ref()
                .is_none_or(|cur| cmp_candidate(&cand, cur) == Ordering::Less);
            if take {
                best = Some(cand);
            }
        }
    }

    match best {
        Some(cand) => PreemptionOutcome::Preempt(cand),
        None => PreemptionOutcome::NoCandidate {
            clear_nomination: has_nomination,
        },
    }
}

/// Upstream `PodEligibleToPreemptOthers` for a pod carrying a nomination:
/// `true` (not eligible; keep the nomination and wait) when the nominated
/// node's Filter status is anything but `UnschedulableAndUnresolvable` and
/// the node hosts a lower-priority pod terminating by scheduler preemption.
///
/// Invariant: eligibility is decided by the **status class** the nominated
/// node got from the Filter plugins (`nominatedNodeStatus.Code()`), never by
/// whether removing pods would make the node feasible. A node missing from
/// the snapshot has upstream's absent-node status
/// (`UnschedulableAndUnresolvable`), so the pod is eligible again.
fn existing_nomination_still_waiting<E: NodeExtension>(
    cy: &Cycle<'_>,
    pre: &PreFilterState,
    ext: &mut E,
) -> bool {
    let node_name = cy.interner.resolve(cy.pod.nominated_node);
    let Some(node_id) = cy.snap.node_id(node_name) else {
        return false;
    };
    let Some(slot) = cy.snap.nodes.get(node_id.0 as usize) else {
        return false;
    };
    let Some(node) = slot.info.as_ref() else {
        return false;
    };
    if filter_node_code(cy, pre, (node_id.0, slot), node, ext)
        == FilterCode::UnschedulableAndUnresolvable
    {
        return false;
    }
    preempted_pod_terminating(cy, slot)
}

/// The node hosts a lower-priority pod that is terminating because the
/// scheduler preempted it.
pub(crate) fn preempted_pod_terminating(cy: &Cycle<'_>, slot: &NodeSlot) -> bool {
    cy.pod_infos_on(slot)
        .any(|p| p.priority < cy.pod.priority && p.terminating && p.preempted_by_scheduler)
}

/// Runs the preemptor's Filter plugins on a node without some pods, given with
/// their UIDs. Cold path: called once per considered victim.
pub(crate) type SimulatedFit<'f> = dyn FnMut(&[&PodInfo], &[&str]) -> bool + 'f;

/// Why [`evaluate_candidate_node`] found no way to make room on a node.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum NoVictims {
    /// The node has no pod that the preemptor may preempt.
    NoLowerPriority,
    /// Preempting all of them would not be enough.
    NotEnough,
}

/// Evaluates a single candidate node (`SelectVictimsOnNode`).
pub(crate) fn evaluate_candidate_node(
    cy: &Cycle<'_>,
    slot_idx: u32,
    slot: &NodeSlot,
    node: &NodeInfo,
    pdbs: &[&PdbInfo],
    fits: &mut SimulatedFit<'_>,
) -> Result<PreemptionCandidate, NoVictims> {
    let mut terminating_lower: Vec<&PodInfo> = Vec::new();
    let mut active_lower: Vec<&PodInfo> = Vec::new();
    for &ps in &slot.pods {
        let Some(p) = cy
            .snap
            .pods
            .get(ps as usize)
            .and_then(|s| s.info.as_deref())
        else {
            continue;
        };
        if p.priority < cy.pod.priority && p.uid != cy.pod.uid {
            if p.mirror && !p.terminating {
                // Mirror pods cannot be preempted: they stay on the node.
                continue;
            }
            if p.terminating {
                terminating_lower.push(p);
            } else {
                active_lower.push(p);
            }
        }
    }

    if terminating_lower.is_empty() && active_lower.is_empty() {
        return Err(NoVictims::NoLowerPriority);
    }

    // Step 1: check if removing ALL lower-priority pods makes the preemptor fit.
    let mut all_removed: Vec<&PodInfo> =
        Vec::with_capacity(terminating_lower.len() + active_lower.len());
    all_removed.extend_from_slice(&terminating_lower);
    all_removed.extend_from_slice(&active_lower);
    let all_uids: Vec<&str> = all_removed.iter().map(|p| &*p.uid).collect();
    if !fits(&all_removed, &all_uids) {
        return Err(NoVictims::NotEnough);
    }

    let node_name = cy.interner.resolve(node.name).to_owned();

    // Step 2: if removing ONLY already-terminating lower-priority pods already
    // makes the preemptor fit, no new victims need to be evicted!
    if !terminating_lower.is_empty() {
        let term_uids: Vec<&str> = terminating_lower.iter().map(|p| &*p.uid).collect();
        if fits(&terminating_lower, &term_uids) {
            return Ok(PreemptionCandidate {
                node: NodeId(slot_idx),
                node_name,
                victims: Vec::new(),
                num_pdb_violations: 0,
                max_victim_priority: i32::MIN,
                sum_victim_priorities: 0,
                earliest_top_priority_start: i64::MIN,
            });
        }
    }

    Ok(select_victims_on_node(
        cy.interner,
        NodeId(slot_idx),
        node_name,
        &terminating_lower,
        &active_lower,
        pdbs,
        fits,
    ))
}

/// Upstream `util.MoreImportantPod`: higher priority first, then earlier
/// start time (not-started sorts last), then key for determinism.
fn more_important(a: &PodInfo, b: &PodInfo) -> Ordering {
    b.priority
        .cmp(&a.priority)
        .then_with(|| start_time_key(a.start_time_secs).cmp(&start_time_key(b.start_time_secs)))
        .then_with(|| a.key.cmp(&b.key))
}

/// Upstream `SelectVictimsOnNode` reprieve with `filterPodsWithPDBViolation`.
fn select_victims_on_node(
    interner: &Interner,
    node: NodeId,
    node_name: String,
    terminating_lower: &[&PodInfo],
    active_lower: &[&PodInfo],
    pdbs: &[&PdbInfo],
    fits: &mut SimulatedFit<'_>,
) -> PreemptionCandidate {
    let mut ordered: Vec<&PodInfo> = active_lower.to_vec();
    ordered.sort_by(|a, b| more_important(a, b));

    // `filterPodsWithPDBViolation`: one pass in importance order, decrementing
    // every matching PDB (not already in `disruptedPods`).
    let mut allowed: Vec<i32> = pdbs.iter().map(|p| p.disruptions_allowed).collect();
    let mut violating: Vec<&PodInfo> = Vec::new();
    let mut non_violating: Vec<&PodInfo> = Vec::new();
    for &p in &ordered {
        let mut violated = false;
        for (j, pdb) in pdbs.iter().enumerate() {
            if !pdb.counts_for_preemption(p, interner) {
                continue;
            }
            if let Some(a) = allowed.get_mut(j) {
                *a = a.saturating_sub(1);
                if *a < 0 {
                    violated = true;
                    break;
                }
            }
        }
        if violated {
            violating.push(p);
        } else {
            non_violating.push(p);
        }
    }

    // Start with every lower-priority pod removed; reprieve one at a time.
    let mut removed: Vec<&PodInfo> = Vec::with_capacity(terminating_lower.len() + ordered.len());
    removed.extend_from_slice(terminating_lower);
    removed.extend_from_slice(&ordered);
    let mut uids: Vec<&str> = Vec::with_capacity(removed.len());
    let mut victims: Vec<(&PodInfo, bool)> = Vec::new();
    for (p, is_violating) in violating
        .iter()
        .map(|p| (*p, true))
        .chain(non_violating.iter().map(|p| (*p, false)))
    {
        removed.retain(|r| r.uid != p.uid);
        uids.clear();
        uids.extend(removed.iter().map(|r| &*r.uid));
        if !fits(&removed, &uids) {
            removed.push(p);
            victims.push((p, is_violating));
        }
    }
    victims.sort_by(|a, b| more_important(a.0, b.0));
    build_candidate(node, node_name, &victims, interner)
}

/// Maps `Option<i64>` start time so unset (`None` = not yet started) is treated
/// as latest / youngest (`i64::MAX`), matching upstream `util.GetPodStartTime`.
#[inline]
const fn start_time_key(start_time_secs: Option<i64>) -> i64 {
    match start_time_secs {
        Some(t) => t,
        None => i64::MAX,
    }
}

fn build_candidate(
    node: NodeId,
    node_name: String,
    chosen: &[(&PodInfo, bool)],
    interner: &Interner,
) -> PreemptionCandidate {
    let mut victims: Vec<VictimPod> = Vec::with_capacity(chosen.len());
    let mut num_pdb_violations = 0u32;
    let mut max_victim_priority = i32::MIN;
    let mut sum_victim_priorities = 0i64;

    // PERF-ALLOW(hot-loop-alloc): cold preemption victim output materialization (runs only on unschedulable pods).
    // PERF-ALLOW(arc-clone-in-loop): cold preemption output materialization (`VictimPod::key` is public `Arc<str>`).
    for &(p, violates) in chosen {
        if violates {
            num_pdb_violations = num_pdb_violations.saturating_add(1);
        }
        max_victim_priority = max_victim_priority.max(p.priority);
        sum_victim_priorities = sum_victim_priorities
            .saturating_add(i64::from(p.priority))
            .saturating_add(1i64 << 31);
        victims.push(VictimPod {
            key: Arc::clone(&p.key),
            uid: p.uid.clone(),
            namespace: interner.resolve(p.namespace).to_owned(),
            name: p.name().to_owned(),
            priority: p.priority,
            start_time_secs: p.start_time_secs,
            violates_pdb: violates,
        });
    }
    let earliest_top_priority_start = chosen
        .iter()
        .filter(|(p, _)| p.priority == max_victim_priority)
        .map(|(p, _)| start_time_key(p.start_time_secs))
        .min()
        .unwrap_or(i64::MIN);

    PreemptionCandidate {
        node,
        node_name,
        victims,
        num_pdb_violations,
        max_victim_priority,
        sum_victim_priorities,
        earliest_top_priority_start,
    }
}
