//! # `rk-apf` — Tier 1 Kubernetes v1.37 API Priority and Fairness (Track 04 §2.6)
//!
//! Implements Kubernetes v1.37 API Priority and Fairness (APF) with zero `unsafe`,
//! lock-free uncontended fast paths, shuffle-sharded Fair Queuing for Server
//! Requests (FQSR), seat lending/borrowing with owner-first reclamation,
//! watch-init seat accounting, and atomic live configuration hot-reload:
//!
//! * [`bootstrap`]: all 8 mandatory & suggested `PriorityLevelConfiguration`s
//!   (`exempt`, `catch-all`, `system`, `node-high`, `leader-election`,
//!   `workload-high`, `workload-low`, `global-default`) and all 11 bootstrap
//!   `FlowSchema`s (`exempt`, `probes`, `system-leader-election`,
//!   `system-node-high`, `system-nodes`, `kube-controller-manager`,
//!   `kube-scheduler`, `kube-system-service-accounts`, `service-accounts`,
//!   `global-default`, `catch-all`) with deterministic RFC 4122 UIDs.
//! * [`classifier`]: compiles `FlowSchema` + `PriorityLevelConfiguration` sets
//!   ordered by `(matchingPrecedence, name)`, evaluates `Dangling` and
//!   `ConcurrencyShared` status conditions, matches subjects / resource rules
//!   / non-resource URL rules, computes flow distinguishers (`ByUser`,
//!   `ByNamespace`, `None`), and guarantees total `catch-all` fallback.
//! * [`shuffle`]: deterministic zero-duplicate shuffle-sharding [`Dealer`]
//!   with inline zero-allocation [`Hand`] up to 32 queues.
//! * [`fqsr`]: lock-free atomic fast path for `Exempt` and uncontended
//!   protected seats, virtual-time FQSR, bounded `queueLengthLimit` and
//!   `request_wait_limit`, seat borrowing/reclamation, and cancellation-safe
//!   RAII [`Permit`] / [`SeatGuard`] supporting watch-init seat release.
//! * [`controller`]: [`ApfController`] with atomic [`SnapshotStore`] hot-reload
//!   and ergonomic [`ApfController::handle`] middleware entry point emitting
//!   `X-Kubernetes-PF-FlowSchema-UID` and `X-Kubernetes-PF-PriorityLevel-UID`
//!   headers on both dispatched and `429 Too Many Requests` responses.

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

pub mod bootstrap;
pub mod classifier;
pub mod controller;
pub mod error;
pub mod fqsr;
pub mod hash;
pub mod metrics;
pub mod request;
pub mod shuffle;

pub use rk_api_flowcontrol;

pub use bootstrap::{
    AUTOUPDATE_ANNOTATION, CONDITION_CONCURRENCY_SHARED, CONDITION_DANGLING,
    CONDITION_FLOW_SCHEMA_REFERENCE, CONDITION_STATUS_FALSE, CONDITION_STATUS_TRUE,
    DISTINGUISHER_BY_NAMESPACE, DISTINGUISHER_BY_USER, FS_CATCH_ALL, FS_EXEMPT, FS_GLOBAL_DEFAULT,
    FS_KUBE_CONTROLLER_MANAGER, FS_KUBE_SCHEDULER, FS_KUBE_SYSTEM_SERVICE_ACCOUNTS, FS_PROBES,
    FS_SERVICE_ACCOUNTS, FS_SYSTEM_LEADER_ELECTION, FS_SYSTEM_NODE_HIGH, FS_SYSTEM_NODES,
    LIMIT_RESPONSE_QUEUE, LIMIT_RESPONSE_REJECT, PL_CATCH_ALL, PL_EXEMPT, PL_GLOBAL_DEFAULT,
    PL_LEADER_ELECTION, PL_NODE_HIGH, PL_SYSTEM, PL_WORKLOAD_HIGH, PL_WORKLOAD_LOW,
    PRIORITY_LEVEL_TYPE_EXEMPT, PRIORITY_LEVEL_TYPE_LIMITED, REASON_FOUND, REASON_NOT_FOUND,
    REASON_REFERENCED, REASON_UNREFERENCED, bootstrap_flow_schemas,
    bootstrap_priority_level_configurations, flow_schema_uid, mandatory_catch_all_flow_schema,
    mandatory_catch_all_priority_level, mandatory_exempt_flow_schema,
    mandatory_exempt_priority_level, mandatory_flow_schemas,
    mandatory_priority_level_configurations, priority_level_uid, suggested_flow_schemas,
    suggested_priority_level_configurations,
};
pub use classifier::{
    CompiledClassifier, CompiledFlowSchema, CompiledLimitResponse, CompiledPriorityLevel,
    CompiledPriorityLevelKind, DEFAULT_HAND_SIZE, DEFAULT_MATCHING_PRECEDENCE,
    DEFAULT_NOMINAL_CONCURRENCY_SHARES, DEFAULT_QUEUE_LENGTH_LIMIT, DEFAULT_QUEUES,
    DistinguisherMode,
};
pub use controller::{ApfController, ApfSnapshot, Handled, SnapshotStore};
pub use error::{ApfError, RejectReason};
pub use fqsr::{
    ApfConfig, DEFAULT_MAX_MUTATING_REQUESTS_INFLIGHT, DEFAULT_MAX_REQUESTS_INFLIGHT,
    DEFAULT_REQUEST_WAIT_LIMIT, DEFAULT_RETRY_AFTER_SECS, MAX_PACKED_SEATS, Permit,
    PriorityLevelStats, SeatGuard, scope_queue_wait,
};
pub use hash::{deterministic_uid, flow_hash};
pub use metrics::{ApfMetrics, ApfMetricsSnapshot};
pub use request::{
    Classification, DEFAULT_EVENT_ADDITIONAL_DURATION, DEFAULT_MAX_LIST_SEATS,
    DEFAULT_MAX_MUTATING_SEATS, DEFAULT_OBJECTS_PER_SEAT, DEFAULT_WATCHERS_PER_SEAT,
    HEADER_FLOW_SCHEMA_UID, HEADER_PRIORITY_LEVEL_UID, HEADER_RETRY_AFTER, RequestInfo,
    RequestInfoRef, WorkEstimate,
};
pub use shuffle::{Dealer, Hand, MAX_STACK_HAND};
