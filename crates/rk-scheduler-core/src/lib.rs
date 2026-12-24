//! # `rk-scheduler-core` — hot `opt-level = 3` scheduling kernel (Track 05)
//!
//! Zero-dependency, zero-async kernel behind `rk-scheduler`:
//!
//! * [`ClusterSnapshot`]: interned, dense `u32`-indexed node/pod state with
//!   incremental `upsert_node` / `remove_node` / `upsert_pod` / `remove_pod`
//!   plus optimistic [`ClusterSnapshot::assume_pod`] /
//!   [`ClusterSnapshot::forget_pod`] while async binds run. Every incremental
//!   index (per-node requested / non-zero requested / pod lists / host-port
//!   multisets, anti-affinity and affinity pod lists, topology domain counts)
//!   is checked against a from-scratch full-scan oracle
//!   ([`ClusterSnapshot::verify_indexes`]).
//! * [`GenericScheduler::schedule_pod`]: upstream `v1.38.0` default-profile
//!   PreFilter / Filter / PreScore / Score / NormalizeScore for `NodeName`,
//!   `NodeUnschedulable`, `TaintToleration`, `NodeAffinity`, `NodePorts`,
//!   `NodeResourcesFit` (`LeastAllocated` / `MostAllocated`),
//!   `NodeResourcesBalancedAllocation`, `PodTopologySpread` (incl. system
//!   default constraints) and `InterPodAffinity`, statically dispatched (no
//!   `&dyn Plugin` per node), the two-pass nominated-pod Filter
//!   (`RunFilterPluginsWithNominatedPods`), `percentageOfNodesToScore`
//!   round-robin, weighted sum, rotating deterministic tie-breaking and an
//!   upstream-format [`Diagnosis`] (`0/N nodes are available: ...`).
//! * [`NodeExtension`]: statically dispatched out-of-kernel Filter / Score
//!   hook ([`GenericScheduler::schedule_pod_with`]) for the Track 09
//!   `NodeVolumeLimits` / `VolumeBinding` plugins driven by `rk-scheduler`
//!   (the kernel stays zero-dependency).
//! * [`ScheduleScratch`]: reusable per-cycle buffers; steady-state cycles and
//!   assume/forget perform **zero heap allocations** (`tests/alloc.rs`).
//!
//! Inputs are owned [`PodInput`] / [`NodeInput`] mirrors of `core/v1` (exact
//! `i128` resource amounts in milli-units; negative or out-of-range amounts
//! are rejected, never clamped) so this crate never links codegen, serde or
//! async crates.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![deny(clippy::redundant_clone)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
    )
)]

pub mod cycle;
pub mod diagnosis;
pub mod dra;
pub mod error;
pub mod extension;
pub mod info;
pub mod input;
pub mod intern;
pub mod plugins;
pub mod preemption;
mod requests;
pub mod resize;
pub mod selector;
pub mod snapshot;

pub use cycle::{
    GenericScheduler, ResourceScoringStrategy, SCRATCH_RETAIN_BYTES, ScheduleError,
    ScheduleOutcome, ScheduleResult, ScheduleScratch, SchedulerConfig, ScoreWeights,
    num_feasible_nodes_to_find,
};
pub use diagnosis::{
    Diagnosis, ERR_NO_NODES_AVAILABLE, ERR_REASON_NODE_AFFINITY_CONFLICT, FailReason, Plugin,
    PluginSet,
};
pub use dra::{
    AcceptAllSelectors, DELETE_PROTECTION_FINALIZER, DeviceClassInput, DeviceKey,
    DeviceSelectorEval, DraAllocError, DraAllocatedDevice, DraAllocatedDeviceStatus,
    DraAllocationMode, DraAttributeValue, DraBindingClock, DraBindingState, DraCapacity,
    DraClaimAllocation, DraConstraintInput, DraConsumerRef, DraCounterConsumption, DraCounterSet,
    DraDeviceInput, DraDeviceTaint, DraDeviceToleration, DraDeviceView, DraExtendedAllocation,
    DraExtendedResourceRequest, DraNodeSelection, DraNodeSolution, DraPodAllocationPlan,
    DraPodPreFilter, DraRequestInput, DraRequestMode, DraRequestPolicy, DraScratch, DraState,
    DraSubRequestInput, DraUsage, DraValidRange, EXTENDED_RESOURCE_CLAIM_ANNOTATION,
    FIRST_AVAILABLE_DEVICE_REQUEST_MAX_SIZE, MAX_ALLOCATION_RESULTS, NANO, PodDraClaimRef, PoolKey,
    RESOURCE_CLAIM_MAX_RESERVED_FOR, RESOURCE_DEVICE_CLASS_PREFIX, ResourceClaimInput,
    ResourceSliceInput, claim_binding_state, is_lowercase_uuid, lookup_device_attribute,
    share_uuid,
};
pub use error::{Error, ErrorKind};
pub use extension::{ExtVerdict, NoExtension, NodeExtension};
pub use info::{LABEL_TOPOLOGY_ZONE, MAX_AMOUNT, NodeInfo, PdbInfo, PodInfo, ResourceVec};
pub use input::{
    ContainerInput, HostPortInput, LabelSelectorInput, NodeFeatures, NodeInput,
    NodeSelectorTermInput, PdbInput, PodAffinityInput, PodAffinityTermInput, PodInput, PodResize,
    PreemptionPolicy, RequirementInput, ResourceList, TaintInput, TolerationInput,
    TopologySpreadInput, units,
};
pub use intern::{Interner, Sym};
pub use plugins::{MAX_NODE_SCORE, ScorePlugin};
pub use preemption::{
    PreemptionCandidate, PreemptionOutcome, VictimPod, cmp_candidate, select_preemption_candidate,
    select_preemption_candidate_with,
};
pub use resize::{ERR_REASON_RESIZE_PREEMPTION_DISABLED, ResizeOutcome, evaluate_deferred_resize};
pub use selector::matches_node_selector_terms;
pub use snapshot::{ClusterSnapshot, IndexDigest, NodeDigest, NodeId};

/// Test-only per-thread work counters read by the scheduling-cycle probes
/// (`cycle::perf_probe`); compiled out of every non-test build.
#[cfg(test)]
pub(crate) mod work {
    use core::cell::Cell;

    /// `ClusterSnapshot::namespace_labels` lookups.
    pub(crate) const NS_LABEL_LOOKUPS: usize = 0;
    /// `LabelSelector::matches` evaluations.
    pub(crate) const SELECTOR_EVALS: usize = 1;
    /// `matchNodeInclusionPolicies` (`Cycle::included`) evaluations.
    pub(crate) const INCLUDED_EVALS: usize = 2;
    /// `(topologyKey, value)` probes of the `InterPodAffinity` Score.
    pub(crate) const IPA_SCORE_PROBES: usize = 3;
    /// Number of counters.
    pub(crate) const N: usize = 4;

    thread_local! {
        static COUNTS: Cell<[usize; N]> = const { Cell::new([0; N]) };
    }

    /// Adds one unit of work to `counter`.
    #[inline]
    pub(crate) fn bump(counter: usize) {
        COUNTS.with(|c| {
            let mut v = c.get();
            if let Some(x) = v.get_mut(counter) {
                *x = x.saturating_add(1);
            }
            c.set(v);
        });
    }

    /// Returns and zeroes this thread's counters.
    pub(crate) fn take() -> [usize; N] {
        COUNTS.with(|c| c.replace([0; N]))
    }
}
