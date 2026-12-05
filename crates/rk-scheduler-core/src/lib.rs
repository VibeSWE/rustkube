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
//! * [`GenericScheduler::schedule_pod`]: upstream `v1.37.3` default-profile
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
pub mod error;
pub mod extension;
pub mod info;
pub mod input;
pub mod intern;
pub mod plugins;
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
pub use error::{Error, ErrorKind};
pub use extension::{ExtVerdict, NoExtension, NodeExtension};
pub use info::{LABEL_TOPOLOGY_ZONE, MAX_AMOUNT, NodeInfo, PodInfo, ResourceVec};
pub use input::{
    ContainerInput, HostPortInput, LabelSelectorInput, NodeInput, NodeSelectorTermInput,
    PodAffinityInput, PodAffinityTermInput, PodInput, RequirementInput, ResourceList, TaintInput,
    TolerationInput, TopologySpreadInput, units,
};
pub use intern::{Interner, Sym};
pub use plugins::{MAX_NODE_SCORE, ScorePlugin};
pub use snapshot::{ClusterSnapshot, IndexDigest, NodeDigest, NodeId};
