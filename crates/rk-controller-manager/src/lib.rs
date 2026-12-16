//! # `rk-controller-manager` — Tier 2 kube-controller-manager core controllers
//!
//! Upstream-parity (Kubernetes v1.37) implementations of the Phase-1
//! controllers, all built on [`rk_controller_runtime::Controller`] over shared
//! [`rk_informer::SharedInformerFactory`] caches, with every mutation routed
//! through a [`rk_controller_runtime::WriteSink`] (live, lease-fenced, or
//! dry-run):
//!
//! * **[`replicaset::ReplicaSetController`]:** adopt/release via
//!   `ControllerRef`, expectations-gated slow-start creation (burst 500),
//!   upstream deletion ranking, `minReadySeconds`-aware status.
//! * **[`deployment::DeploymentController`]:** `pod-template-hash` (FNV-32a,
//!   safe-encoded) ReplicaSets, revision / desired-replicas / max-replicas
//!   annotations, RollingUpdate (`maxSurge`/`maxUnavailable`) with proportional
//!   scaling, Recreate, pause, rollback, `progressDeadlineSeconds`,
//!   `revisionHistoryLimit` cleanup, and full status/conditions.
//! * **[`endpointslice::EndpointSliceController`]:** selector-driven
//!   `discovery.k8s.io/v1` slices with ready/serving/terminating conditions,
//!   named `targetPort` resolution, chunking, and cleanup.
//! * **[`namespace::NamespaceController`]:** content deletion across all
//!   registered namespaced kinds, upstream deletion conditions, `/finalize`.
//! * **[`serviceaccount::ServiceAccountController`]:** per-namespace `default`
//!   ServiceAccount.
//! * **[`rootca::RootCaPublisher`]:** `kube-root-ca.crt` publication with
//!   drift healing.
//! * **[`gc::GarbageCollector`]:** UID dependency graph, Background /
//!   Foreground / Orphan propagation, UID-mismatch-safe quorum checks, and
//!   cycle-safe traversal.
//! * **[`storage`] (Track 09, opt-in):**
//!   [`storage::PersistentVolumeController`] (PV/PVC binder, reclaim,
//!   provisioning hand-off), [`storage::PvcProtectionController`] /
//!   [`storage::PvProtectionController`] (in-use protection finalizers) and
//!   [`storage::AttachDetachController`] (CSI `VolumeAttachment`s, safe
//!   detach, `volumesAttached`, CSINode limits), sharing `rk-volume-binding`
//!   with the scheduler's `VolumeBinding` plugin.
//! * **[`workloads`] (Phase 2, on by default):**
//!   [`workloads::DaemonSetController`] (selector / affinity / taint
//!   placement, RollingUpdate `maxSurge`/`maxUnavailable`, OnDelete),
//!   [`workloads::StatefulSetController`] (OrderedReady / Parallel,
//!   stable identity, claim templates + retention policy, partitioned
//!   RollingUpdate, OnDelete), [`workloads::JobController`] (NonIndexed /
//!   Indexed, backoff, pod failure policy, suspend, deadline, TTL after
//!   finished), [`workloads::DisruptionController`] (PodDisruptionBudget
//!   status) and [`workloads::NodeLifecycleController`] (grace periods,
//!   condition taints, zone-rate-limited NoExecute tainting, taint
//!   eviction), all sharing `ControllerRevision` history and a
//!   [`workloads::DeadlineTimer`] on the injected runtime clock.
//! * **[`csr`] (agent join):** `certificates.k8s.io/v1` kubelet CSR
//!   auto-approver (`nodeclient` / `selfnodeclient` policy) and cluster-CA
//!   signer for `kube-apiserver-client-kubelet` / `kubelet-serving`.
//! * **[`storageversionmigrator::StorageVersionMigrator`] (opt-in):**
//!   `storagemigration.k8s.io/v1` `StorageVersionMigration`s: the resource's
//!   current list `resourceVersion` is stamped, then `Succeeded` (or
//!   `Failed` for a resource that is not served).
//! * **[`manager::ControllerManager`]:** unified runner with shared
//!   informers, optional fenced leader election, per-controller graceful
//!   shutdown, and `--dry-run`.
//! * **[`shadow`] (`--shadow-read-only`):** the Deployment, ReplicaSet and
//!   EndpointSlice controllers against a live cluster through a fail-closed
//!   read-only client gate, diffing their intended writes against what the
//!   cluster's own controller manager wrote (per-controller semantic report,
//!   read-only RBAC manifest + self access / rules review preflight).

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

pub mod clusterroleaggregation;
pub mod csr;
pub mod deployment;
pub mod devicetainteviction;
pub mod discovery;
pub mod endpoints;
pub mod endpointslice;
pub mod endpointslice_mirroring;
pub mod ephemeral;
pub mod gc;
mod gc_monitor;
pub mod manager;
pub mod namespace;
pub(crate) mod patch;
pub mod podautoscaler;
pub mod podgc;
pub mod registry;
pub mod replicaset;
pub mod resource;
pub mod resourceclaim;
pub mod resourcequota;
pub mod rootca;
pub mod satoken;
pub mod serviceaccount;
pub mod servicecidr;
pub mod servicelb;
pub mod shadow;
pub mod sink;
pub mod storage;
pub mod storageversionmigrator;
pub mod template_hash;
pub mod ttl;
pub mod util;
pub mod vapstatus;
pub mod vaptypecheck;
pub mod workloads;

pub use clusterroleaggregation::ClusterRoleAggregationController;
pub use deployment::DeploymentController;
pub use devicetainteviction::{
    DeviceTaintEvictionController, DeviceTaintEvictionInformers, DeviceTaintEvictionKey,
};
pub use discovery::{
    AGGREGATED_DISCOVERY_ACCEPT, CachedDiscoveryClient, ConditionalFetchFuture, ConditionalFetcher,
    ConditionalPayload, DiscoveryCacheStats,
};
pub use endpoints::{EndpointsController, EndpointsInformers};
pub use endpointslice::EndpointSliceController;
pub use endpointslice_mirroring::{
    EndpointSliceMirroringController, EndpointSliceMirroringInformers,
};
pub use ephemeral::EphemeralVolumeController;
pub use gc::{
    DEFAULT_IGNORED_RESOURCES, DependencyGraph, GarbageCollector, GcKey, GcState, GcStats,
    default_ignored_resources, is_ignored_resource,
};
pub use manager::{
    ControllerManager, ControllerManagerConfig, ControllerName, ManagerHandle, ShutdownReport,
    default_holder_identity,
};
pub use namespace::NamespaceController;
pub use podgc::{PodGcConfig, PodGcController};
pub use registry::{
    ConditionalDiscoveryFuture, ConditionalDiscoverySource, DiscoveryFuture, DiscoveryPoll,
    DiscoverySource, RegisterHookGuard, ResourceInfo, ResourceRegistry, ScaleLookup,
};
pub use replicaset::{DeletionTracker, ReplicaSetController};
pub use resource::{ApiKind, Kube};
pub use resourceclaim::{ResourceClaimController, ResourceClaimInformers, ResourceClaimKey};
pub use rootca::RootCaPublisher;
pub use satoken::{
    DEFAULT_LEGACY_TOKEN_CLEAN_UP_PERIOD_SECS, LegacyTokenCleanerController,
    LegacyTokenCleanerDecision, ServiceAccountTokenController, evaluate_legacy_token_cleanup,
};
pub use serviceaccount::ServiceAccountController;
pub use servicecidr::{
    SERVICE_CIDR_FINALIZER, ServiceCidrAction, ServiceCidrController, ip_in_cidr, plan_service_cidr,
};
pub use servicelb::{ServiceLbConfig, ServiceLbController};
pub use sink::{DeleteCollectionSink, FencedCollectionWriteClient, ManagerWriteSink, NoFencing};
pub use storage::{
    AttachDetachController, PersistentVolumeController, PvProtectionController,
    PvcProtectionController,
};
pub use storageversionmigrator::StorageVersionMigrator;
pub use ttl::{NODE_TTL_ANNOTATION, TtlController, desired_node_ttl_update, desired_ttl_seconds};
pub use util::{ControllerContext, DEFAULT_EVENT_QUEUE_CAPACITY, EventRecorder, RecordedEvent};
pub use vapstatus::ValidatingAdmissionPolicyStatusController;
