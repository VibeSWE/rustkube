//! # `rk-shadow-mirror` — One-Way K3s-to-RustKube Shadow Mirror
//!
//! Watches every mirrorable GroupVersionResource (GVR) on a source Kubernetes
//! or K3s API server and replays creates, updates, `/status` updates, and
//! deletes into a target RustKube API server in near real time.
//!
//! ## Core Safety & Fidelity Guarantees
//! * **Strictly read-only source ([`ReadOnlySource`]):** wraps a private
//!   [`rk_client_remote::RemoteClient`] and structurally exposes ONLY HTTP `GET`
//!   discovery, list, get, and watch operations, reinforced by an internal
//!   `Method::GET` guard.
//! * **Phased bootstrap ordering:** mirrors `CustomResourceDefinition`s first
//!   and waits for each CRD to report `Established=True` + appear in target
//!   discovery, then mirrors `Namespace`s, then synchronizes and watches all
//!   remaining built-in and custom resource GVRs with bounded concurrency.
//! * **Fail-closed same-cluster guard:** startup is refused unless a
//!   well-known anchor Namespace (`kube-system`, `default`, `kube-public`)
//!   exists on both clusters with non-empty, DIFFERENT UIDs.
//! * **Dynamic CRD lifecycle:** a live CRD watch establishes newly added CRDs
//!   and spawns per-GVR watchers automatically; a terminating source CRD is
//!   replayed as a finalizer-retaining target termination, and watchers +
//!   custom resources are torn down only after CONFIRMED source removal and
//!   confirmed target instance cleanup.
//! * **Dedicated target, source-authoritative convergence:** the target is a
//!   dedicated shadow cluster. For every mirrored (non-excluded) GVR the
//!   source is authoritative and the steady-state object sets are equal, so
//!   a target object with no same-name source object is pruned and a
//!   same-name target object is overwritten, whoever created it. Provenance
//!   (the source-uid annotation, uid pins, fresh source `GET`s) decides WHICH
//!   incarnation a write or delete may touch and WHEN, never whether an
//!   unmatched target object is kept. Objects that must survive on the
//!   target belong to an excluded GVR (`--exclude-gvr`).
//! * **`410 Gone` relist & orphan pruning:** initial sync, `410 Gone`/`Expired`
//!   relists, transient disconnect recoveries, and periodic reconciles compute
//!   exact key diffs and prune target orphans deleted during disconnects.
//! * **Finalizer-safe deletion & `/status` fidelity:** replays `labels`,
//!   `annotations`, `ownerReferences`, `finalizers`, `spec`/`data`, and
//!   `/status` subresources, while stripping target finalizers when deleting
//!   objects already removed on source so target never accumulates stuck
//!   terminating zombies.
//! * **Read-only equality verifier ([`verify_mirror`]):** compares source vs
//!   target across all mirrored GVRs normalizing only server-generated fields
//!   and reports any remaining drift.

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

pub mod cli;
pub mod discovery;
pub mod engine;
pub mod error;
pub mod metrics;
pub mod normalize;
pub mod owners;
pub mod pager;
pub mod source;
pub mod target;
pub mod verify;

pub use cli::{CliOptions, RunMode, USAGE, parse_args};
pub use discovery::{
    DEFAULT_EXCLUDED_PATTERNS, DiscoveredResource, DiscoveryFailure, DiscoveryFilter,
    DiscoverySnapshot, GroupResource, crd_gvr, discover_source, group_resource, namespace_gvr,
    resource_from_crd_json,
};
pub use engine::{
    DEFAULT_CRD_ESTABLISHED_TIMEOUT, DEFAULT_LIST_PAGE_LIMIT, DEFAULT_MAX_CONCURRENCY,
    DEFAULT_RECONCILE_INTERVAL, DEFAULT_RETRY_INTERVAL, DEFAULT_WATCH_TIMEOUT_SECS, MirrorConfig,
    MirrorEngine, MirrorHandle, SyncSummary, ensure_distinct_clusters, normalize_endpoint,
};
pub use error::{MirrorError, MirrorErrorKind};
pub use metrics::{MetricsSnapshot, MirrorMetrics, StatusServerHandle, spawn_status_server};
pub use normalize::{
    ObjectIdentity, SOURCE_UID_ANNOTATION, TERMINATING_MARKER, canonicalize_for_compare,
    diff_json_paths, extract_identity, main_body_equal, prepare_clear_finalizers,
    prepare_for_create, prepare_for_update, prepare_status_update, status_equal,
};
pub use pager::{ListEndpoint, PageChunk, Pager};
pub use source::{
    DEFAULT_MAX_LIST_PAGES, DEFAULT_MAX_OBJECTS_PER_GVR, ListPage, ListedCollection, ReadOnlySource,
};
pub use target::{
    Applied, ApplyOutcome, DeletePin, IMMUTABLE_FIELD_DIAGNOSTICS, TargetClient,
    crd_is_established, is_immutable_field_rejection, is_immutable_field_rejection_for,
};
pub use verify::{ObjectDiff, ObjectDiffKind, VerifyReport, verify_mirror};
