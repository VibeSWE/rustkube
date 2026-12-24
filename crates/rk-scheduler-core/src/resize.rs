//! Scheduler side of deferred in-place pod resizes
//! (`InPlacePodVerticalScalingSchedulerPreemption`,
//! `k8s.io/kubernetes@v1.38.0/pkg/scheduler`: `deferredpodscheduling`, the
//! resize paths of `noderesources` and `defaultpreemption`).
//!
//! The kubelet defers a resize that its node could fit but has no room for
//! now. The scheduler evaluates the pod against that node only: either there
//! is room and the kubelet can go on, or lower-priority pods of the node make
//! room. The pod is bound, so the node already counts it at `max(desired,
//! allocated, actuated)` and the check is whether the node is overcommitted.

use crate::diagnosis::{Diagnosis, FailReason};
use crate::info::{NodeInfo, PodInfo, ResourceVec};
use crate::input::PreemptionPolicy;
use crate::plugins::Cycle;
use crate::preemption::{
    NoVictims, PreemptionCandidate, evaluate_candidate_node, preempted_pod_terminating,
    preemption_cycle,
};
use crate::snapshot::{ClusterSnapshot, NodeSlot};

/// Upstream `deferredpodscheduling.ErrReasonNodeDisablesResizePreemption`.
pub const ERR_REASON_RESIZE_PREEMPTION_DISABLED: &str = "node had resize preemption disabled";

/// Result of [`evaluate_deferred_resize`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResizeOutcome {
    /// The node has room for the resize: the evaluation is complete.
    Fits,
    /// The pod is not bound to a node of the snapshot.
    NotOnNode,
    /// The node has no room and preemption cannot make any now.
    Unschedulable {
        /// `FitError.Error()` with the preemption message.
        message: String,
    },
    /// Evicting the candidate's victims makes room.
    Preempt {
        /// `FitError.Error()` with the preemption message.
        message: String,
        /// The pod's node and the victims.
        candidate: PreemptionCandidate,
    },
}

/// What the Filter plugins that run for a resize say about the pod's node.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
enum FilterResult {
    /// All of them passed.
    Fits,
    /// Rejected, but evicting pods might help.
    Unschedulable,
    /// Rejected, and no eviction can change that.
    Unresolvable,
}

/// Evaluates the deferred resize of the bound pod `key` on its node.
/// `delegated` tells the extended resources that DRA provides
/// ([`crate::NodeExtension::is_dra_extended_resource`]).
#[must_use]
pub fn evaluate_deferred_resize(
    snap: &ClusterSnapshot,
    key: &str,
    delegated: &dyn Fn(&str) -> bool,
) -> ResizeOutcome {
    let located = snap.pod_info(key).zip(snap.pod_node(key));
    let Some((pod, slot_idx, slot)) =
        located.and_then(|(pod, id)| Some((pod, id.0, snap.nodes.get(id.0 as usize)?)))
    else {
        return ResizeOutcome::NotOnNode;
    };
    let Some(node) = slot.info.as_ref() else {
        return ResizeOutcome::NotOnNode;
    };
    let cy = preemption_cycle(snap, pod);
    let filter = |removed: &[&PodInfo]| {
        let mut diag = Diagnosis::default();
        diag.reset(1);
        let result = filter_resize(&cy, slot, node, removed, delegated, &mut diag);
        (result, diag)
    };
    let (result, diag) = filter(&[]);
    let unschedulable = |post_filter: &str| {
        let fit_error = diag.message(&snap.interner);
        format!("{fit_error} preemption: {post_filter}")
    };
    let rejected = |post_filter: &str| ResizeOutcome::Unschedulable {
        message: unschedulable(post_filter),
    };
    if result == FilterResult::Fits {
        return ResizeOutcome::Fits;
    }
    if pod.preemption_policy == PreemptionPolicy::Never {
        return rejected("not eligible due to preemptionPolicy=Never.");
    }
    if preempted_pod_terminating(&cy, slot) {
        return rejected("not eligible due to a terminating pod on the assigned node.");
    }
    if result == FilterResult::Unresolvable {
        return rejected("0/1 nodes are available: 1 Preemption is not helpful for pod resize.");
    }
    let pdbs: Vec<_> = snap.pdbs().collect();
    let mut last = String::new();
    let mut fits = |removed: &[&PodInfo], _: &[&str]| {
        let (result, diag) = filter(removed);
        last = diag.message(&snap.interner);
        result == FilterResult::Fits
    };
    match evaluate_candidate_node(&cy, slot_idx, slot, node, &pdbs, &mut fits) {
        Ok(candidate) => {
            let message = unschedulable(&format!(
                "found potential victims for pod resize on node {}, preempting {} victims",
                candidate.node_name,
                candidate.victims.len()
            ));
            if candidate.victims.is_empty() {
                // Pods that are terminating already make room.
                ResizeOutcome::Unschedulable { message }
            } else {
                ResizeOutcome::Preempt { message, candidate }
            }
        }
        Err(NoVictims::NoLowerPriority) => {
            rejected("0/1 nodes are available: 1 No preemption victims found for pod resize.")
        }
        Err(NoVictims::NotEnough) => rejected(&last),
    }
}

/// `NodeResourcesFit` and `DeferredPodScheduling` Filter for the cycle's pod
/// on its own node, without `removed` and with the pods nominated there.
fn filter_resize(
    cy: &Cycle<'_>,
    slot: &NodeSlot,
    node: &NodeInfo,
    removed: &[&PodInfo],
    delegated: &dyn Fn(&str) -> bool,
    diag: &mut Diagnosis,
) -> FilterResult {
    let used = requested_for_resize(cy, slot, node, removed);
    let req = &cy.pod.requests;
    let alloc = &node.allocatable;
    let mut result = FilterResult::Fits;
    let mut reject = |unresolvable: bool| {
        if unresolvable {
            result = FilterResult::Unresolvable;
        } else if result == FilterResult::Fits {
            result = FilterResult::Unschedulable;
        }
    };
    for (reason, req, used, alloc) in [
        (
            FailReason::InsufficientCpu,
            req.milli_cpu,
            used.milli_cpu,
            alloc.milli_cpu,
        ),
        (
            FailReason::InsufficientMemory,
            req.memory,
            used.memory,
            alloc.memory,
        ),
        (
            FailReason::InsufficientEphemeralStorage,
            req.ephemeral_storage,
            used.ephemeral_storage,
            alloc.ephemeral_storage,
        ),
    ] {
        if req > 0 && used > alloc {
            diag.record(reason);
            reject(req > alloc);
        }
    }
    for &(name, req) in &req.scalars {
        let alloc = alloc.scalar(name);
        if req == 0 || (alloc == 0 && delegated(cy.interner.resolve(name))) {
            continue;
        }
        if used.scalar(name) > alloc {
            diag.record_scalar(name);
            reject(req > alloc);
        }
    }
    if result == FilterResult::Fits && node.resize_preemption_disabled {
        diag.record_text(ERR_REASON_RESIZE_PREEMPTION_DISABLED.to_owned());
        return FilterResult::Unresolvable;
    }
    result
}

/// `effectiveRequestedForResize`: the node's requested resources with the
/// other deferred resizes counted at `max(allocated, actuated)`, like the
/// kubelet's own admission of a resize does.
fn requested_for_resize(
    cy: &Cycle<'_>,
    slot: &NodeSlot,
    node: &NodeInfo,
    removed: &[&PodInfo],
) -> ResourceVec {
    let mut used = slot.requested.clone();
    for p in removed {
        used.accumulate(&p.requests, -1);
    }
    for p in cy.pod_infos_on(slot) {
        let Some(allocated) = p.allocated_requests.as_deref() else {
            continue;
        };
        if p.uid != cy.pod.uid && !removed.iter().any(|r| r.uid == p.uid) {
            used.accumulate(&p.requests, -1);
            used.accumulate(allocated, 1);
        }
    }
    if let Some(nominees) = cy.nominees_on(node) {
        for p in nominees.iter() {
            used.accumulate(&p.requests, 1);
        }
    }
    used
}
