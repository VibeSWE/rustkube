//! PDB-aware `DefaultPreemption` PostFilter kernel
//! (`k8s.io/kubernetes@v1.37.3/pkg/scheduler/framework/plugins/defaultpreemption`).
//!
//! Pure, deterministic, zero-async simulation over [`ClusterSnapshot`]:
//!
//! * Respects `pod.spec.preemptionPolicy == Never`.
//! * Preserves an existing `status.nominatedNodeName` when the nominated node
//!   still carries terminating lower-priority pods (avoiding cascading
//!   preemptions) and signals stale-nomination cleanup when no candidate exists.
//! * Simulates removing lower-priority pods per candidate node and runs the
//!   **full** Filter pipeline (`NodePorts`, `NodeResourcesFit`,
//!   `NodeExtension::filter_without_pods` for `VolumeBinding` / `DRA`,
//!   `PodTopologySpread`, `InterPodAffinity`, plus two-pass higher-or-equal
//!   priority nominated pods).
//! * Minimizes `PodDisruptionBudget` violations with simultaneous multi-PDB
//!   accounting (when a victim matches multiple PDBs, `disruptionsAllowed` is
//!   decremented across every matching PDB at once).
//! * Selects the winning candidate using the exact upstream
//!   `PickOneNodeForPreemption` order:
//!   1. Fewest PDB violations (`0` beats `>= 1`)
//!   2. Lowest highest-priority victim (`max_victim_priority`)
//!   3. Lowest sum of victim priorities (`sum_victim_priorities`)
//!   4. Fewest victims
//!   5. Latest victim start time (prefer evicting younger pods)
//!   6. Deterministic node-name tie-breaker.

use std::cmp::Ordering;
use std::sync::Arc;

use crate::cycle::ResourceScoringStrategy;
use crate::extension::{NoExtension, NodeExtension};
use crate::info::{NodeInfo, PdbInfo, PodInfo};
use crate::input::PreemptionPolicy;
use crate::plugins::{Cycle, PreFilterState, filter_simulated_node, filter_static_node};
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
    /// Sum of `spec.priority` across `victims` (`0` when `victims` is empty).
    pub sum_victim_priorities: i64,
    /// Latest `status.startTime` (Unix epoch seconds) among `victims`
    /// (`i64::MAX` when any victim has not yet started; `i64::MIN` when
    /// `victims` is empty).
    pub latest_start_time: i64,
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
        // Prefer killing younger pods (larger / more recent start time).
        .then_with(|| b.latest_start_time.cmp(&a.latest_start_time))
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

    let cy = Cycle {
        snap,
        pod: preemptor,
        interner: &snap.interner,
        ns_labels: snap
            .namespace_labels(preemptor.namespace)
            .unwrap_or(&snap.empty_labels),
        hard_pod_affinity_weight: 1,
        strategy: ResourceScoringStrategy::LeastAllocated,
    };

    // Upstream `PodEligibleToPreemptOthers`: if the pod is already nominated
    // onto a live node that passes static node filters and still has a
    // terminating lower-priority pod, wait for that termination instead of
    // preempting additional pods elsewhere.
    if has_nomination && existing_nomination_still_waiting(&cy) {
        return PreemptionOutcome::KeepNomination {
            node_name: snap.interner.resolve(preemptor.nominated_node).to_owned(),
        };
    }

    let mut pre = PreFilterState::default();
    pre.compute(&cy);

    let pdbs: Vec<&PdbInfo> = snap.pdbs().collect();
    let mut best: Option<PreemptionCandidate> = None;

    for &slot_idx in &snap.live {
        let Some(slot) = snap.nodes.get(slot_idx as usize) else {
            continue;
        };
        let Some(node) = slot.info.as_ref() else {
            continue;
        };
        if let Some(cand) = evaluate_candidate_node(&cy, &pre, (slot_idx, slot), node, &pdbs, ext) {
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

/// `true` when `preemptor.nominated_node` is a live, statically feasible node
/// that still hosts at least one terminating lower-priority pod.
fn existing_nomination_still_waiting(cy: &Cycle<'_>) -> bool {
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
    if filter_static_node(cy, node).is_some() {
        return false;
    }
    slot.pods.iter().any(|&ps| {
        cy.snap
            .pods
            .get(ps as usize)
            .and_then(|p| p.info.as_deref())
            .is_some_and(|p| p.terminating && p.priority < cy.pod.priority && p.uid != cy.pod.uid)
    })
}

/// Evaluates a single candidate node (`SelectVictimsOnNode`).
fn evaluate_candidate_node<E: NodeExtension>(
    cy: &Cycle<'_>,
    pre: &PreFilterState,
    (slot_idx, slot): (u32, &NodeSlot),
    node: &NodeInfo,
    pdbs: &[&PdbInfo],
    ext: &mut E,
) -> Option<PreemptionCandidate> {
    if filter_static_node(cy, node).is_some() {
        return None;
    }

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
            if p.terminating {
                terminating_lower.push(p);
            } else {
                active_lower.push(p);
            }
        }
    }

    if terminating_lower.is_empty() && active_lower.is_empty() {
        return None;
    }

    // Step 1: check if removing ALL lower-priority pods makes the preemptor fit.
    let mut all_removed: Vec<&PodInfo> =
        Vec::with_capacity(terminating_lower.len() + active_lower.len());
    all_removed.extend_from_slice(&terminating_lower);
    all_removed.extend_from_slice(&active_lower);
    let all_uids: Vec<&str> = all_removed.iter().map(|p| &*p.uid).collect();
    if !filter_simulated_node(
        cy,
        pre,
        (slot_idx, slot),
        node,
        &all_removed,
        &all_uids,
        ext,
    ) {
        return None;
    }

    let node_name = cy.interner.resolve(node.name).to_owned();

    // Step 2: if removing ONLY already-terminating lower-priority pods already
    // makes the preemptor fit, no new victims need to be evicted!
    if !terminating_lower.is_empty() {
        let term_uids: Vec<&str> = terminating_lower.iter().map(|p| &*p.uid).collect();
        if filter_simulated_node(
            cy,
            pre,
            (slot_idx, slot),
            node,
            &terminating_lower,
            &term_uids,
            ext,
        ) {
            return Some(PreemptionCandidate {
                node: NodeId(slot_idx),
                node_name,
                victims: Vec::new(),
                num_pdb_violations: 0,
                max_victim_priority: i32::MIN,
                sum_victim_priorities: 0,
                latest_start_time: i64::MIN,
            });
        }
    }

    // Collect PDBs relevant to at least one active lower-priority pod on this node.
    let node_pdbs: Vec<&PdbInfo> = pdbs
        .iter()
        .copied()
        .filter(|pdb| active_lower.iter().any(|p| pdb.matches_pod(p, cy.interner)))
        .collect();

    // Pass A: upstream reprieve order with dynamic multi-PDB accounting.
    let cand_a = run_reprieve_pass(
        cy,
        pre,
        (slot_idx, slot),
        node,
        &node_name,
        &terminating_lower,
        &active_lower,
        &node_pdbs,
        false,
        ext,
    );

    // Pass B: if Pass A still incurred PDB violations and had PDB-covered
    // victims, try protecting all PDB-matching pods first (handles shared-PDB
    // cases where reprieving a lower-priority PDB-covered pod avoids violating
    // the PDB by evicting an uncovered pod instead).
    if cand_a.num_pdb_violations > 0 && !node_pdbs.is_empty() {
        let cand_b = run_reprieve_pass(
            cy,
            pre,
            (slot_idx, slot),
            node,
            &node_name,
            &terminating_lower,
            &active_lower,
            &node_pdbs,
            true,
            ext,
        );
        if cmp_candidate(&cand_b, &cand_a) == Ordering::Less {
            return Some(cand_b);
        }
    }

    Some(cand_a)
}

#[allow(clippy::too_many_arguments)]
fn run_reprieve_pass<E: NodeExtension>(
    cy: &Cycle<'_>,
    pre: &PreFilterState,
    (slot_idx, slot): (u32, &NodeSlot),
    node: &NodeInfo,
    node_name: &str,
    terminating_lower: &[&PodInfo],
    active_lower: &[&PodInfo],
    node_pdbs: &[&PdbInfo],
    protect_all_pdb_pods_first: bool,
    ext: &mut E,
) -> PreemptionCandidate {
    let n = active_lower.len();
    // Precompute matching PDB indices per active pod.
    let pod_pdbs: Vec<Vec<usize>> = active_lower
        .iter()
        .map(|p| {
            node_pdbs
                .iter()
                .enumerate()
                .filter_map(|(j, pdb)| pdb.matches_pod(p, cy.interner).then_some(j))
                .collect()
        })
        .collect();

    let mut remaining_allowed: Vec<i32> = node_pdbs.iter().map(|p| p.disruptions_allowed).collect();
    // `is_removed[i] == true` means `active_lower[i]` is currently removed in simulation.
    let mut is_removed = vec![true; n];
    let mut processed = vec![false; n];
    let mut chosen_victims: Vec<usize> = Vec::new();
    let mut sim_removed: Vec<&PodInfo> = Vec::with_capacity(terminating_lower.len() + n);
    let mut sim_uids: Vec<&str> = Vec::with_capacity(terminating_lower.len() + n);

    for _ in 0..n {
        // Pick the highest-priority unprocessed pod to attempt to reprieve,
        // prioritizing pods that would violate a PDB (or match any PDB in Pass B).
        let mut best_idx: Option<usize> = None;
        for i in 0..n {
            if processed.get(i).copied().unwrap_or(true) {
                continue;
            }
            let Some(&cand_pod) = active_lower.get(i) else {
                continue;
            };
            let take = match best_idx {
                None => true,
                Some(cur_i) => {
                    let Some(&cur_pod) = active_lower.get(cur_i) else {
                        continue;
                    };
                    let cand_rank = reprieve_rank(
                        pod_pdbs.get(i).map_or(&[], Vec::as_slice),
                        &remaining_allowed,
                        protect_all_pdb_pods_first,
                    );
                    let cur_rank = reprieve_rank(
                        pod_pdbs.get(cur_i).map_or(&[], Vec::as_slice),
                        &remaining_allowed,
                        protect_all_pdb_pods_first,
                    );
                    cmp_reprieve(cand_rank, cand_pod, cur_rank, cur_pod) == Ordering::Less
                }
            };
            if take {
                best_idx = Some(i);
            }
        }
        let Some(idx) = best_idx else {
            break;
        };
        if let Some(p) = processed.get_mut(idx) {
            *p = true;
        }
        // Try reprieving `active_lower[idx]` (putting it back on the node).
        if let Some(r) = is_removed.get_mut(idx) {
            *r = false;
        }
        sim_removed.clear();
        sim_removed.extend_from_slice(terminating_lower);
        for (i, &pod) in active_lower.iter().enumerate() {
            if is_removed.get(i).copied().unwrap_or(false) {
                sim_removed.push(pod);
            }
        }
        sim_uids.clear();
        sim_uids.extend(sim_removed.iter().map(|p| &*p.uid));

        if !filter_simulated_node(
            cy,
            pre,
            (slot_idx, slot),
            node,
            &sim_removed,
            &sim_uids,
            ext,
        ) {
            // Reprieve failed: this pod MUST be evicted as a victim.
            if let Some(r) = is_removed.get_mut(idx) {
                *r = true;
            }
            chosen_victims.push(idx);
            // Simultaneously decrement disruptionsAllowed across ALL matching PDBs.
            if let Some(matching) = pod_pdbs.get(idx) {
                for &pdb_idx in matching {
                    if let Some(rem) = remaining_allowed.get_mut(pdb_idx) {
                        *rem = rem.saturating_sub(1);
                    }
                }
            }
        }
    }

    build_candidate(
        NodeId(slot_idx),
        node_name.to_owned(),
        active_lower,
        &chosen_victims,
        node_pdbs,
        &pod_pdbs,
        cy.interner,
    )
}

/// Higher-priority reprieve bucket:
/// * `0` = currently violates at least one PDB (`remaining <= 0`)
/// * `1` = matches at least one PDB (only distinguished when `protect_all_pdb_pods_first`)
/// * `2` = matches no PDB (or non-violating in Pass A)
fn reprieve_rank(
    matching_pdbs: &[usize],
    remaining: &[i32],
    protect_all_pdb_pods_first: bool,
) -> u8 {
    let violates = matching_pdbs
        .iter()
        .any(|&j| remaining.get(j).copied().unwrap_or(0) <= 0);
    if violates {
        return 0;
    }
    if protect_all_pdb_pods_first && !matching_pdbs.is_empty() {
        return 1;
    }
    2
}

/// [`Ordering::Less`] means `a` should be reprieved BEFORE `b` (try hardest to
/// keep PDB-violating pods, then higher-priority pods, then older pods).
fn cmp_reprieve(rank_a: u8, a: &PodInfo, rank_b: u8, b: &PodInfo) -> Ordering {
    rank_a
        .cmp(&rank_b)
        .then_with(|| b.priority.cmp(&a.priority))
        .then_with(|| start_time_key(a.start_time_secs).cmp(&start_time_key(b.start_time_secs)))
        .then_with(|| a.key.cmp(&b.key))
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
    active_lower: &[&PodInfo],
    chosen_victims: &[usize],
    node_pdbs: &[&PdbInfo],
    pod_pdbs: &[Vec<usize>],
    interner: &crate::intern::Interner,
) -> PreemptionCandidate {
    // Re-score PDB violations cleanly from initial `disruptions_allowed` across
    // ALL matching PDBs simultaneously for every chosen victim.
    let mut remaining: Vec<i32> = node_pdbs.iter().map(|p| p.disruptions_allowed).collect();
    let mut victims: Vec<VictimPod> = Vec::with_capacity(chosen_victims.len());
    let mut num_pdb_violations = 0u32;
    let mut max_victim_priority = i32::MIN;
    let mut sum_victim_priorities = 0i64;
    let mut latest_start_time = i64::MIN;

    // PERF-ALLOW(hot-loop-alloc): cold preemption victim output materialization (runs only on unschedulable pods).
    for &idx in chosen_victims {
        let Some(&p) = active_lower.get(idx) else {
            continue;
        };
        let mut violates = false;
        if let Some(matching) = pod_pdbs.get(idx) {
            for &pdb_idx in matching {
                if let Some(rem) = remaining.get_mut(pdb_idx) {
                    if *rem <= 0 {
                        violates = true;
                    }
                    *rem = rem.saturating_sub(1);
                }
            }
        }
        if violates {
            num_pdb_violations = num_pdb_violations.saturating_add(1);
        }
        if p.priority > max_victim_priority {
            max_victim_priority = p.priority;
        }
        sum_victim_priorities = sum_victim_priorities.saturating_add(i64::from(p.priority));
        let st = start_time_key(p.start_time_secs);
        if st > latest_start_time {
            latest_start_time = st;
        }
        let ns = interner.resolve(p.namespace).to_owned();
        let name = p
            .key
            .split_once('/')
            .map_or_else(|| p.key.to_string(), |(_, n)| n.to_owned());
        victims.push(VictimPod {
            key: Arc::clone(&p.key),
            uid: p.uid.clone(),
            namespace: ns,
            name,
            priority: p.priority,
            start_time_secs: p.start_time_secs,
            violates_pdb: violates,
        });
    }

    victims.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.key.cmp(&b.key)));

    PreemptionCandidate {
        node,
        node_name,
        victims,
        num_pdb_violations,
        max_victim_priority,
        sum_victim_priorities,
        latest_start_time,
    }
}
