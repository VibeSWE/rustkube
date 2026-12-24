//! # `rk-apiserver` — Tier-2 Kubernetes v1.37 API server core
//!
//! * [`registry`] — the built-in resource registry (52 resources over
//!   16 API groups): storage prefixes, scope, subresources, short names,
//!   generation tracking, field labels.
//! * [`kind`] — per-kind strategies ([`ApiKind`]): defaulting,
//!   `PrepareForCreate` / `PrepareForUpdate` (status/spec reset rules),
//!   validation, tables, scale views, admission conversion.
//! * [`pipeline`] — [`ApiPipeline<S: KvStore>`]: create / get / list (label +
//!   field selectors, continue tokens, `resourceVersionMatch`) / update (CAS,
//!   create-on-update) / delete (graceful deletion, finalizers, preconditions,
//!   propagation, `dryRun`) / deletecollection, plus [`watch`] (WatchList
//!   bookmarks, `410 Gone`, selector transitions) and [`subresource`]
//!   (`status`, `scale`, `binding`, `eviction` with PDBs,
//!   `namespaces/finalize`). Authentication, authorization and admission
//!   are pluggable and allow-all by default.
//! * [`catalog`] — the live served-API catalog (generation-stamped
//!   snapshots) behind legacy [`discovery`], KEP-3352 [`aggregated`]
//!   discovery and [`openapi`] v2 / v3 (built-in or an external
//!   `openapi.gz` bundle, ETag / `304`, gzip, gnostic protobuf).
//! * [`rest`] — the transport-neutral REST layer (routing, negotiation of
//!   JSON / protobuf / Table / `PartialObjectMetadata`, `fieldValidation`,
//!   PATCH) shared by the in-process [`loopback::LoopbackClient`]
//!   ([`rk_client_api::RkClient`]) and the hyper HTTP/1.1 + HTTP/2 (+ TLS /
//!   mTLS) ingress in [`server`].
//! * [`node_proxy`] — upgrade-aware connect subresources (`pods/log`,
//!   `pods/exec|attach|portforward` over WebSocket v5 / SPDY/3.1,
//!   `pods|services|nodes/proxy`) to verified-mTLS kubelets and backends.
//! * [`aggregation`] — opt-in `apiregistration.k8s.io/v1` `APIService`s
//!   and the aggregation layer: availability, front-proxy mTLS proxying to
//!   extension API servers, merged discovery / OpenAPI and the
//!   `extension-apiserver-authentication` ConfigMap.
//! * [`flowcontrol`] — opt-in live `flowcontrol.apiserver.k8s.io/v1`
//!   configuration: bootstrap `FlowSchema` / `PriorityLevelConfiguration`
//!   maintenance, API Priority and Fairness reload from storage and
//!   `Dangling` status.
//! * [`metrics_api`] — opt-in built-in `metrics.k8s.io/v1beta1`
//!   ([`rk_metrics_api`]): read-only, never written to storage, and
//!   yielding to a user `v1beta1.metrics.k8s.io` `APIService`.

#![recursion_limit = "256"]
#![deny(clippy::indexing_slicing)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
    )
)]

pub mod admission;
pub mod aggregated;
pub mod aggregation;
pub mod alloc;
pub mod auth;
mod auth_review;
pub mod catalog;
pub mod compaction;
pub(crate) mod crd;
mod delete_flow;
pub mod discovery;
pub mod dra;
pub(crate) mod erased;
pub mod error;
pub mod fence;
pub mod flowcontrol;
mod raw_proto;
pub(crate) use rk_apiserver_presentation::hpa;
pub mod httpcache;
pub mod kind;
pub mod legacy_core;
pub mod legacy_token_tracking;
pub mod list_stream;
pub mod loopback;
pub mod metrics_api;
pub mod node_proxy;
pub(crate) mod oidc;
pub mod openapi;
pub mod patch;
pub mod pipeline;
pub mod pod_resize_admission;
mod quota;
pub mod rbac;
pub mod registry;
mod request_deadline;
pub mod rest;
pub mod selector;
pub mod server;
pub(crate) mod server_trust;
mod sharding;
pub mod ssa;
pub mod subresource;
pub(crate) use rk_apiserver_presentation::table;
pub mod watch;
pub(crate) mod watch_cache;
pub mod webhook;
pub(crate) mod yaml_wire;

#[cfg(test)]
mod ca_leaf_tests;
#[cfg(test)]
mod test_cert;

pub use admission::AdmissionPlugin;
pub use aggregation::{
    AggregatedRoute, AggregationConfig, ClusterIpResolver, EndpointResolver, IdentityHeaders,
    ResolveContext, ServiceResolver, StaticResolver, Target, Unavailable,
};
pub use auth::{
    AlwaysAllow, AnonymousAuthenticator, Authenticator, Authorizer, AuthzAttributes,
    BoundObjectSource, BoundObjects, ChainAuthenticator, ConnPeer, Credentials, Decision,
    IMPERSONATION_CACHE_TTL, ImpersonationAudit, ImpersonationOutcome, ImpersonationRequest,
    ImpersonationTarget, InternalWrite, InternalWriteAudit, LEGACY_STAMP_BACKOFF,
    LEGACY_STAMP_TIMEOUT, LegacySecretUse, RESERVED_CLIENT_CERT_EXTRAS, scope_impersonation_audit,
};
pub use catalog::{
    ApiCatalog, CatalogSnapshot, GroupInfo, RemoteVersion, ResourceInfo, SubresourceInfo,
    VersionInfo,
};
pub use compaction::{
    CompactionConfig, CompactionEvent, CompactionGate, CompactionHooks, CompactionMetrics,
    CompactionObserver, CompactionStats, CompactionTracker, DEFAULT_COMPACTION_INTERVAL,
    DEFAULT_COMPACTION_RETENTION, MAX_COMPACTION_DURATION, PeriodicCompactor, run_compaction_loop,
};
pub use crd::{REASON_NOT_SERVED, WarnSink, set_warn_sink};
pub use discovery::KUBE_VERSION;
pub use error::{ApiError, ApiResult};
pub use fence::{FenceLiveness, StorageFence, current_storage_fence, with_storage_fence};
pub use kind::ApiKind;
pub use legacy_core::{COMPONENT_STATUS_DEPRECATION, ComponentHealth, ComponentStatusSource};
pub use loopback::{LoopbackClient, LoopbackWatch};
pub use node_proxy::{
    EndpointTls, KUBELET_WEBSOCKETS_FEATURE, KubeletClientConfig, NodeProxy, NodeProxyConfig,
};
pub use openapi::{BundleError, OpenApiBundle};
pub use pipeline::{
    ApiPipeline, ClientOptions, Clock, CommitObserver, CreatePreconditions, DEFAULT_EVENT_TTL,
    DEFAULT_EVENT_TTL_SECS, DeleteOutcome, ListParams, PipelineConfig, Readiness,
    STORAGE_VERSION_MIGRATOR_USER, StorageCommit, SystemClock, UpdateMode, WriteOpts,
    with_create_preconditions,
};
pub use registry::{ResourceDef, ResourceId};
pub use request_deadline::Received;
pub use rest::{
    PreAuthToken, PreBodyDecision, RawItem, RawList, RestReply, RestRequest, RestResponse,
    RestWatch, StreamResponse, WatchOut,
};
pub use server::{
    ApiServer, ObservedImpersonation, ObservedRequest, ObservedUpgrade, RequestObserver,
    ServerHandle, TlsConfig,
};
pub use ssa::{Tracking, manager_or_user_agent};
pub use watch::{KindWatch, WatchItem, WatchParams};
pub use watch_cache::{DEFAULT_WATCH_FRAME_CACHE_MAX_BYTES, LOW_MEM_WATCH_FRAME_CACHE_MAX_BYTES};
pub use webhook::{
    AdmissionHooks, AuditRecord, ClientIdentity, DialOverride, StoredAdmissionConfig,
    WebhookOptions, scope_audit_annotations,
};

/// The default single-process pipeline over the in-memory MVCC store.
pub type InMemoryPipeline = ApiPipeline<rk_mvcc_cacher::MvccCacher>;

impl InMemoryPipeline {
    /// A pipeline over a fresh in-memory [`rk_mvcc_cacher::MvccCacher`]
    /// (allow-all authorization, no admission).
    #[must_use]
    pub fn in_memory() -> Self {
        Self::new(rk_mvcc_cacher::MvccCacher::new())
    }
}
