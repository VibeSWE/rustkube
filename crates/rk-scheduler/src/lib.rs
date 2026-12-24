//! # `rk-scheduler` — async kube-scheduler framework (Track 05)
//!
//! Drives the hot [`rk_scheduler_core`] kernel from `rk-informer` Pod, Node,
//! Namespace (and, for the system-default topology spread, Service /
//! ReplicationController / ReplicaSet / StatefulSet) informers:
//!
//! * [`queue`]: upstream `PriorityQueue` — `activeQ` (priority DESC, enqueue
//!   time ASC), `backoffQ` (exponential `1s..10s`) and an event-driven
//!   `unschedulableQ` (no timer resync; pods move only on a [`ClusterEvent`]
//!   their failing plugins registered for), with an injectable [`Clock`].
//! * [`scheduler`]: [`SchedulerCore`] (deterministic, `resourceVersion`- and
//!   UID-idempotent event handlers seeded from lister snapshots + one
//!   scheduling cycle: pop → filter/score → `assume_pod` with a
//!   `(uid, attempt)` bind ticket) and the async [`Scheduler::run`] loop that
//!   binds via bounded `pods/binding` tasks (ambiguous errors reconciled by a
//!   `GET`, else an assumption TTL), rolls back with `forget_pod` + backoff
//!   on bind failure, patches `PodScheduled=False` (`Unschedulable` /
//!   `SchedulerError`, UID + resourceVersion preconditioned, obsolete
//!   reports dropped) and emits `Scheduled` / `FailedScheduling` Events.
//! * [`defaults`]: system-default `PodTopologySpread` selector sources.
//! * [`translate`]: `core/v1` → kernel input translation.
//! * [`volume`]: the opt-in (`SchedulerOptions::volume_binding`)
//!   `VolumeBinding` + `NodeVolumeLimits` plugins (Track 09) over
//!   `rk-volume-binding`: PreFilter, a statically dispatched kernel
//!   Filter / Score extension, Reserve / Unreserve (assume cache) and the
//!   async PreBind run before `pods/binding`.
//! * [`objects`]: `ResourceObject` newtypes encoded via `rk-wire`.
//! * [`shadow`]: the read-only shadow mode (`SchedulerOptions::shadow`):
//!   pods of other profiles (e.g. `default-scheduler`) are evaluated against
//!   the snapshot without being assumed or written, and every pick is
//!   re-checked by an independent node-local feasibility oracle
//!   ([`node_admits`]).

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

pub mod defaults;
pub mod dra;
pub mod objects;
pub mod queue;
pub mod report;
mod rv;
pub mod scheduler;
pub mod shadow;
pub mod translate;
pub mod volume;

pub use defaults::{DefaultSpreadSources, SpreadSourceEvent, SpreadSourceKind};
pub use dra::{
    CLAIM_WRITE_FENCE_ANNOTATION, DRA_CLAIM_CLEANUP_CONDITION, DRA_CLAIM_CLEANUP_LEASE,
    DRA_SCORE_WEIGHT, DraCelEvaluator, DraClaimRecovery, DraClaimUpdate, DraControllerState,
    DraCycleResources, DraDeallocation, DraEvent, DraFilter, DraInFlightWrite, DraKind,
    DraLogEntry, DraOptions, DraPreBindPlan, DraRecoveryJob, DraRecoveryOutcome, DraUnavailable,
    DraWriteLog, POD_CLAIM_NAME_ANNOTATION, REASON_BINDING_CONDITIONS_PENDING, STARTUP_FENCE_OWNER,
    allocation_from_api, allocation_to_api, apply_device_taint_rules, bind_pod_dra,
    bind_pod_dra_at, device_class_to_input, device_taint_rule_matches, nanos_quantity,
    quantity_nanos, recover_claim, resource_claim_to_input, resource_slice_to_input,
    rollback_dra_claims,
};
pub use objects::{
    BindingObject, CsiDriverObject, CsiNodeObject, CsiStorageCapacityObject, DeviceClassObject,
    DeviceTaintRuleObject, EventObject, NamespaceObject, NodeObject, PdbObject, PodObject,
    PriorityClassObject, PvObject, PvcObject, ReplicaSetObject, ReplicationControllerObject,
    ResourceClaimObject, ResourceClaimTemplateObject, ResourceSliceObject, ServiceObject,
    StatefulSetObject, StorageClassObject, VolumeAttachmentObject,
};
pub use queue::{
    BackoffPolicy, Clock, ClusterEvent, FakeClock, PoppedPod, QueueLocation, QueueStats,
    SchedulingQueue, TokioClock, interest_of, plugin_interest,
};
pub use report::{
    BindVerdict, CONDITION_SCHEDULER_EVALUATION_COMPLETED, REASON_DEFERRED_POD_RESIZE,
    REASON_PREEMPTED, REASON_PREEMPTION_BY_SCHEDULER, bind_error_is_ambiguous, bind_verdict,
    clear_nominated_node_patch, disruption_target_patch, pod_status_patch_with_nomination,
    report_is_current, resize_evaluated_patch,
};
pub use scheduler::{
    BindCheck, BindCompletion, BindEstablished, BindOutcome, BindReport, BindRequest, CycleOutcome,
    DRA_PREBIND_DISABLED, ErrorReport, InvalidConfig, MAX_ASSUME_TTL, NomineeRef,
    PREBIND_CANCELLED, PreemptBasis, PreemptRequest, PreemptionOptions, PreemptionResult,
    ResizeCycle, ResizeVerdict, RunStats, Scheduler, SchedulerCore, SchedulerEvent,
    SchedulerOptions, UnschedulableReport, WatchConfirmedBind, establish_bind, prebind_and_bind,
    prebind_and_bind_with_dra, run_bind,
};
pub use shadow::{
    ShadowComparison, ShadowDecision, ShadowNodeState, ShadowOptions, ShadowStats, ShadowVerdict,
    host_ports, node_admits, pod_requests, tolerates,
};
pub use translate::{
    DEFAULT_SCHEDULER_NAME, node_to_input, pdb_to_input, pod_key, pod_to_input, quantity_milli,
    resize_awaits_evaluation,
};
pub use volume::{
    MAX_BIND_TIMEOUT, PREBIND_TIMEOUT, VolumeBindingOptions, VolumeEvent, VolumeFilter, VolumeKind,
    VolumeState, bind_pod_volumes, prebind_deadline, verdict_of,
};
