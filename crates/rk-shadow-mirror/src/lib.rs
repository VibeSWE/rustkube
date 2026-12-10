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
//! * **One provenance rule for every write and delete:** an event or list
//!   item describes ONE source incarnation `E`. It acts on a target
//!   incarnation only when that incarnation is proven to mirror `E`, or
//!   after a fresh source `GET` confirmed the decision (`E` still current
//!   for a write, the key gone for a delete), and the request is bound to
//!   the target uid that was observed. A buffered event of a deleted
//!   incarnation therefore never touches its live same-name replacement
//!   (see the rule on `proven_mirror_of` in [`engine`]).
//! * **Excluded GVRs are never mutated, on any path:** every target write
//!   verb passes one filter-enforcing gate that owns the target client
//!   privately, so no helper (CRD teardown, namespace creation, finalizer
//!   strip, owner repair) can bypass `--exclude-gvr`. An exclusion is by
//!   `(group, resource)` — never by version, because every version of a
//!   resource is one stored collection ([`DiscoveryFilter`]). Deletes that
//!   would reach an excluded object BY CASCADE are refused by one guard
//!   every delete passes (`TargetClient::guard_delete`) and reported as a
//!   conflict the operator resolves: a CRD whose resource is excluded and,
//!   while an exclusion may select namespaced objects, any Namespace are
//!   never deleted (decided from the rules alone — there is no "is it empty
//!   right now" check to race); an object named in the owner chain of an
//!   excluded object is not deleted. A Namespace the mirror may not create
//!   (`v1/namespaces` excluded) is an unmet prerequisite of the objects in
//!   it, checked before they are written.
//! * **Held objects are never success:** an object the mirror cannot
//!   converge yet (an exclusion conflict, an unmet prerequisite, a Pod whose
//!   ephemeral containers the target cannot accept, a Service whose address
//!   the target's allocator refuses, an object target admission refuses
//!   until another collection is mirrored) is held: everything else is
//!   still mirrored, `--once` fails with the list, continuous mode stays
//!   running with `/readyz` `503` and `rk_shadow_mirror_held_objects > 0`,
//!   and the object is retried (with backoff, whatever the reconcile
//!   interval) until it converges.
//! * **Supported target, checked before the first write
//!   ([`ensure_supported_target`]):** the target must be a PASSIVE shadow
//!   cluster — API server and storage only. A target whose node agent keeps
//!   renewing a node Lease re-creates the Node / Lease the mirror prunes, so
//!   it is refused unless both `v1/nodes` and
//!   `coordination.k8s.io/v1/leases` are excluded (a start-up observation:
//!   an agent started later is not detected); target controllers and a
//!   scheduler would likewise act on mirrored workloads and cannot be
//!   detected through the API, so they must not run at all. The target's
//!   Service ClusterIP range must accept every source Service address AND
//!   keep its bootstrap Services (`default/kubernetes`, cluster DNS) at the
//!   source's addresses (RustKube server: `--service-cidr` set to the
//!   source's range), or `v1/services` must be excluded: addresses are
//!   mirrored exactly, never translated.
//! * **Two-stage Pod replay:** a Pod carrying ephemeral containers is
//!   created without them and receives them through
//!   `pods/<name>/ephemeralcontainers`, as upstream requires. On a target
//!   that does not serve the subresource the base Pod is kept, the Pod is
//!   held with that reason, and `verify` reports the difference.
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
pub(crate) mod gate;
pub mod metrics;
pub mod normalize;
pub mod owners;
pub mod pager;
pub mod preflight;
pub mod source;
pub mod target;
#[cfg(test)]
mod test_stub;
pub mod verify;

pub use cli::{CliOptions, RunMode, USAGE, parse_args};
pub use discovery::{
    DEFAULT_EXCLUDED_PATTERNS, DiscoveredResource, DiscoveryFailure, DiscoveryFilter,
    DiscoverySnapshot, GroupCatalog, GroupResource, crd_gvr, discover_source, group_resource,
    namespace_gvr, resolve_filter_against_clusters, resource_from_crd_json,
};
pub use engine::{
    DEFAULT_AGENT_PROBE_WINDOW, DEFAULT_CRD_ESTABLISHED_TIMEOUT, DEFAULT_LIST_PAGE_LIMIT,
    DEFAULT_MAX_CONCURRENCY, DEFAULT_RECONCILE_INTERVAL, DEFAULT_RETRY_INTERVAL,
    DEFAULT_WATCH_TIMEOUT_SECS, MirrorConfig, MirrorEngine, MirrorHandle, SyncSummary,
    TargetIsolation, ensure_distinct_clusters, normalize_endpoint,
};
pub use error::{MirrorError, MirrorErrorKind};
pub use metrics::{MetricsSnapshot, MirrorMetrics, StatusServerHandle, spawn_status_server};
pub use normalize::{
    ObjectIdentity, SOURCE_UID_ANNOTATION, TERMINATING_MARKER, canonicalize_for_compare,
    diff_json_paths, extract_identity, main_body_equal, prepare_clear_finalizers,
    prepare_for_create, prepare_for_update, prepare_status_update, status_equal,
};
pub use pager::{ListEndpoint, PageChunk, Pager};
pub use preflight::ensure_supported_target;
pub use source::{
    DEFAULT_MAX_LIST_PAGES, DEFAULT_MAX_OBJECTS_PER_GVR, ListPage, ListedCollection,
    MAX_SOURCE_RATE, ReadOnlySource, SourceRateLimit,
};
pub use target::{
    Applied, ApplyOutcome, CrdPinRef, DeletePin, IMMUTABLE_FIELD_DIAGNOSTICS, TargetClient,
    crd_is_established, is_immutable_field_rejection, is_immutable_field_rejection_for,
};
pub use verify::{ObjectDiff, ObjectDiffKind, VerifyReport, verify_mirror};
