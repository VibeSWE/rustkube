//! `ApiPipeline<S: KvStore>`: the typed `genericregistry.Store` equivalent.
//!
//! Every verb follows the upstream v1.37 order of operations:
//!
//! * **create**: namespace match → admission mutate → `BeforeCreate`
//!   (`PrepareForCreate`, system fields, `generateName`, `Validate`,
//!   `ValidateObjectMeta`) → admission validate → `txn(Absent)`
//!   (`409 AlreadyExists`; generated names retry like `RetryGenerateName`),
//!   (`RBAC escalate / bind` checks first for RBAC kinds, Service
//!   ClusterIP / NodePort allocation after the `uid` / generated name are
//!   assigned and before validation like `BeginCreate`),
//! * **update** (`GuaranteedUpdate`): optimistic concurrency on
//!   `metadata.resourceVersion` (`409 Conflict`), unconditional updates retry
//!   on CAS races where the kind allows them (`AllowUnconditionalUpdate`;
//!   `422` "must be specified for an update" otherwise), create-on-update
//!   authorizes verb `create` independently, `BeforeUpdate` (identity fields
//!   preserved, generation bump on spec change, `ValidateUpdate` /
//!   status / finalize validation), byte-identical no-op elision, and
//!   `ShouldDeleteDuringUpdate` (last finalizer removed ⇒ delete),
//! * **delete**: preconditions, kind refusals, DELETE admission, the
//!   namespace lifecycle (`Terminating` until finalized), `BeforeDelete`
//!   graceful deletion, GC finalizers (`orphan` / `foregroundDeletion`),
//!   `markAsDeleting`,
//! * **list**: `ValidateListOptions`, `resourceVersion` /
//!   `resourceVersionMatch` semantics, label and field selectors, `limit` +
//!   opaque `continue` tokens and a bounded `remainingItemCount`.
//!
//! Objects are stored as `k8s\0` protobuf envelopes without
//! `metadata.resourceVersion` (the store's `mod_revision` is authoritative).

use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::collections::VecDeque;
use std::sync::{Arc, PoisonError, RwLock, Weak};
use std::time::SystemTime;

use base64::Engine as _;
use bytes::Bytes;
use ring::rand::{SecureRandom, SystemRandom};
use rk_admission::{AdmissionChain, AdmissionOperation};
use rk_api_meta::validation::{ErrorList, FieldPath};
use rk_api_meta::{DeleteOptions, GroupResource, ListMeta, Time};
use rk_client_api::Identity;
use rk_store_api::{
    BatchOp, BatchTxnRequest, ExpectRev, KvEntry, KvStore, ListPage, Revision, StoreError,
    TxnOutcome, TxnRequest, TxnReturnFlags, WriteOp,
};
use rk_wire::{DecodeOptions, FieldValidation, ResourceVersionMatch};

use crate::admission::{Admit, NamespacePin};
use crate::alloc::{ALLOC_ATTEMPTS, Reserve, SvcPlan, alloc_exhausted};
use crate::auth::{AlwaysAllow, Authorizer, AuthzAttributes, check};
use crate::error::{ApiError, ApiResult, gr};
use crate::kind::{ApiKind, LifecycleDelete};
use crate::registry::ResourceId;
use crate::selector::Selectors;
use crate::ssa::Tracking;

/// Upper bound of objects counted for `remainingItemCount`; a longer tail
/// omits the field instead of issuing an unbounded read.
pub const REMAINING_COUNT_BUDGET: usize = 4096;
/// Bounded `GuaranteedUpdate` retries for unconditional writes.
pub(crate) const MAX_RETRIES: usize = 16;
/// `RetryGenerateName` attempts.
const GENERATE_NAME_ATTEMPTS: usize = 8;
/// Attempts of a namespaced create whose namespace kept changing between
/// the observation of its revision and the commit (see
/// [`ApiPipeline::create`]).
pub(crate) const NS_FENCE_ATTEMPTS: usize = 8;
/// `generateName` random suffix length.
const GENERATED_SUFFIX_LEN: usize = 5;
/// `maxGeneratedNameLength` (63 - 5).
const MAX_GENERATED_BASE: usize = 58;
/// `utilrand.String` alphabet (no vowels, no confusables).
const NAME_ALPHABET: &[u8; 27] = b"bcdfghjklmnpqrstvwxz2456789";

/// Wall clock used for `creationTimestamp`, `deletionTimestamp` and
/// condition transition times.
pub trait Clock: Send + Sync + 'static {
    /// "Now", truncated to seconds like `metav1.Time` on the wire.
    fn now(&self) -> Time;
}

/// [`SystemTime`] clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Time {
        Time::from_system_time(SystemTime::now()).truncate_to_seconds()
    }
}

/// Pipeline behaviour switches.
#[derive(Clone, Copy, Debug)]
pub struct PipelineConfig {
    /// Skip byte-identical updates (upstream etcd3 `GuaranteedUpdate`
    /// behaviour). The reference `K8sModelOracle` always commits, so the
    /// differential sweep disables this.
    pub elide_noop_updates: bool,
    /// Built-in admission chain (`None` = admit everything).
    pub admission: Option<AdmissionChain>,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            elide_noop_updates: true,
            admission: None,
        }
    }
}

/// Per-write request context.
#[derive(Clone, Copy, Debug)]
pub struct WriteOpts<'a> {
    /// Authenticated caller.
    pub identity: &'a Identity,
    /// `dryRun=All`.
    pub dry_run: bool,
    /// `metadata.managedFields` maintenance ([`Tracking::Off`] for
    /// internal writes).
    pub tracking: Tracking<'a>,
}

impl<'a> WriteOpts<'a> {
    /// Untracked options for `identity`.
    #[must_use]
    pub const fn new(identity: &'a Identity, dry_run: bool) -> Self {
        Self {
            identity,
            dry_run,
            tracking: Tracking::Off,
        }
    }
}

/// Extra compare-only store preconditions committed atomically with ONE
/// create of the object stored under [`Self::key`].
///
/// Installed for the duration of a single in-process request future with
/// [`with_create_preconditions`]: the full [`ApiPipeline::create`] path
/// (RBAC `escalate` / `bind` checks, admission, validation and the caller's
/// audit record) runs unchanged, and only the final store transaction
/// additionally asserts every `(key, expect)` check — e.g. that the
/// `ClusterRole` a new `ClusterRoleBinding` references is still at the exact
/// `mod_rev` the caller verified. A failed check surfaces as
/// `409 Conflict` (the object itself stays absent). The fence is scoped to
/// the exact storage key, so no other write issued by the same task
/// (nested admission reads, other kinds) is ever affected.
///
/// The fence travels as a task-local, so it reaches ONLY the in-process
/// `Loopback` transport; [`Self::applied`] lets the caller fail closed when
/// the create committed without it (e.g. over a remote transport).
#[derive(Debug)]
pub struct CreatePreconditions {
    key: Bytes,
    checks: Vec<(Bytes, ExpectRev)>,
    applied: AtomicBool,
}

impl CreatePreconditions {
    /// Fence the create of the object stored under `key` on `checks`.
    #[must_use]
    pub fn new(key: impl Into<Bytes>, checks: Vec<(Bytes, ExpectRev)>) -> Self {
        Self {
            key: key.into(),
            checks,
            applied: AtomicBool::new(false),
        }
    }

    /// `true` once a non-dry-run store transaction for [`Self::key`]
    /// carried every check.
    #[must_use]
    pub fn applied(&self) -> bool {
        self.applied.load(Ordering::Acquire)
    }

    /// Storage key of the fenced create.
    #[must_use]
    pub fn key(&self) -> &[u8] {
        &self.key
    }
}

tokio::task_local! {
    static CREATE_PRECONDITIONS: Arc<CreatePreconditions>;
}

/// The namespace a create commits into, read ONCE before admission and
/// pinned at that exact storage revision (`Exact(mod_rev)` with
/// `mod_rev > 0`, or `Absent`); see [`ApiPipeline::create`]. Admission
/// evaluates [`Self::pin`] (the same read) rather than re-reading the
/// namespace, so the state `NamespaceLifecycle` admitted is exactly the
/// state the create transaction asserts: an `Absent` compare can only pass
/// when admission itself saw no namespace (and `NamespaceLifecycle` then
/// rejected the create with `404`).
///
/// Custom-resource creates (`ApiPipeline::cr_create`) take the same fence.
#[derive(Debug)]
pub(crate) struct NamespaceFence {
    /// Storage key of the namespace.
    pub(crate) key: String,
    /// Its observed storage revision.
    pub(crate) expect: ExpectRev,
    /// Its observed lifecycle state (`None`: absent), handed to admission.
    pub(crate) pin: NamespacePin,
}

/// Why one create attempt wrote nothing and must be retried.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CreateRetry {
    /// An auto-allocated Service value lost a race: re-allocate.
    Realloc,
    /// The namespace moved off its [`NamespaceFence`]: re-admit.
    NamespaceChanged,
}

/// `409` after [`NS_FENCE_ATTEMPTS`] namespace changes during one create.
#[cold]
#[inline(never)]
fn namespace_kept_changing<K: ApiKind>(ns: &str) -> ApiError {
    ApiError::conflict(
        qr::<K>(),
        ns,
        "the namespace kept changing while the object was being created; retry",
    )
}

/// Runs `fut` with `pre` fencing the create of `pre.key()` (see
/// [`CreatePreconditions`]).
pub async fn with_create_preconditions<F: core::future::Future>(
    pre: Arc<CreatePreconditions>,
    fut: F,
) -> F::Output {
    CREATE_PRECONDITIONS.scope(pre, fut).await
}

/// The scoped compare-only checks for a create of `key` (marking the fence
/// applied), or `None` when no fence targets `key`.
fn scoped_create_checks(key: &str) -> Option<Vec<BatchOp>> {
    CREATE_PRECONDITIONS
        .try_with(|pre| {
            (pre.key.as_ref() == key.as_bytes()).then(|| {
                pre.applied.store(true, Ordering::Release);
                pre.checks
                    .iter()
                    .map(|(k, expect)| BatchOp::check(k.clone(), *expect))
                    .collect()
            })
        })
        .ok()
        .flatten()
}

/// Which strategy a PUT runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateMode {
    /// Main resource (status preserved).
    Main,
    /// `/status` (everything but status preserved).
    Status,
    /// `namespaces/{name}/finalize` (status preserved, `spec.finalizers` writable).
    Finalize,
    /// `certificatesigningrequests/{name}/approval` (only the approval
    /// conditions of `status.conditions` are writable).
    Approval,
    /// `/scale`: the main strategy; admission already ran on the `Scale`
    /// objects (sub-resource `scale`), so the kind admission is skipped.
    Scale,
}

impl UpdateMode {
    /// The subresource this mode writes through (`""` = main resource).
    #[must_use]
    pub const fn subresource(self) -> &'static str {
        match self {
            Self::Main => "",
            Self::Status => "status",
            Self::Finalize => "finalize",
            Self::Approval => "approval",
            Self::Scale => "scale",
        }
    }
}

/// Result of a DELETE.
#[derive(Clone, Debug, PartialEq)]
pub enum DeleteOutcome<K> {
    /// Removed from storage (the last stored state).
    Deleted(K),
    /// Still present: graceful deletion or finalizers pending.
    Pending(K),
}

impl<K> DeleteOutcome<K> {
    /// The object.
    pub fn into_inner(self) -> K {
        match self {
            Self::Deleted(k) | Self::Pending(k) => k,
        }
    }
}

/// List request parameters.
#[derive(Clone, Debug, Default)]
pub struct ListParams {
    /// `labelSelector`.
    pub label_selector: String,
    /// `fieldSelector`.
    pub field_selector: String,
    /// `resourceVersion`.
    pub resource_version: String,
    /// `resourceVersionMatch`.
    pub resource_version_match: ResourceVersionMatch,
    /// `limit` (`<= 0` = unlimited).
    pub limit: i64,
    /// `continue`.
    pub continue_token: String,
}

/// Terminal 3-state `/readyz` state machine (`NOT_READY`, `READY`,
/// `SHUTTING_DOWN`) over one [`AtomicU8`].
///
/// `SHUTTING_DOWN` is absorbing: [`Self::mark_ready`] is a
/// `compare_exchange(NOT_READY, READY)`, so a startup/bringup task that
/// finishes AFTER [`Self::begin_shutdown`] can never flip `/readyz` back to
/// `200` during drain.
#[derive(Debug)]
pub struct Readiness(AtomicU8);

impl Readiness {
    /// Starting up (or degraded): `/readyz` fails.
    pub const NOT_READY: u8 = 0;
    /// Every startup gate passed: `/readyz` succeeds.
    pub const READY: u8 = 1;
    /// Terminal graceful-drain state: `/readyz` fails forever.
    pub const SHUTTING_DOWN: u8 = 2;

    /// New state in [`Self::NOT_READY`].
    pub const fn new_not_ready() -> Self {
        Self(AtomicU8::new(Self::NOT_READY))
    }

    /// New state in [`Self::READY`].
    pub const fn new_ready() -> Self {
        Self(AtomicU8::new(Self::READY))
    }

    /// Raw state ([`Self::NOT_READY`], [`Self::READY`] or [`Self::SHUTTING_DOWN`]).
    pub fn state(&self) -> u8 {
        self.0.load(Ordering::Acquire)
    }

    /// `true` only in [`Self::READY`].
    pub fn is_ready(&self) -> bool {
        self.state() == Self::READY
    }

    /// `true` once [`Self::begin_shutdown`] ran.
    pub fn is_shutting_down(&self) -> bool {
        self.state() == Self::SHUTTING_DOWN
    }

    /// `NOT_READY -> READY`. Returns `false` (no transition) in any other
    /// state, in particular NEVER leaving [`Self::SHUTTING_DOWN`].
    pub fn mark_ready(&self) -> bool {
        self.0
            .compare_exchange(
                Self::NOT_READY,
                Self::READY,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// `READY -> NOT_READY` (e.g. hold `/readyz` at `503` during startup).
    /// Returns `false` in any other state, NEVER leaving [`Self::SHUTTING_DOWN`].
    pub fn mark_not_ready(&self) -> bool {
        self.0
            .compare_exchange(
                Self::READY,
                Self::NOT_READY,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Enters the terminal [`Self::SHUTTING_DOWN`] state.
    pub fn begin_shutdown(&self) {
        self.0.store(Self::SHUTTING_DOWN, Ordering::Release);
    }
}

/// Resolution of an [`ApiPipeline`]'s weakly held token reviewer.
pub(crate) enum TokenReviewer {
    /// No custom reviewer was configured; use the fallback chain/issuer.
    Unset,
    /// Configured reviewer is alive.
    Live(Arc<dyn crate::auth::Authenticator>),
    /// Configured reviewer was dropped (e.g. server shutting down); fail closed.
    Dropped,
}

/// The typed REST request pipeline over a [`KvStore`].
pub struct ApiPipeline<S: KvStore> {
    /// Shared so long-lived watches and streams (Event companion lookups,
    /// custom resource watch re-lists after overflow) can reach storage
    /// without borrowing `self`.
    pub(crate) store: Arc<S>,
    pub(crate) cfg: PipelineConfig,
    pub(crate) clock: Box<dyn Clock>,
    pub(crate) authz: Box<dyn Authorizer>,
    rng: SystemRandom,
    readiness: Readiness,
    /// Serializes this pipeline's Service ClusterIP / NodePort allocation +
    /// commit (fairness only: cross-pipeline safety comes from the atomic
    /// conditional `batch_txn`, see [`crate::alloc`]).
    pub(crate) svc_alloc: tokio::sync::Mutex<()>,
    /// Served-API catalog behind discovery and OpenAPI.
    pub(crate) catalog: crate::catalog::ApiCatalog,
    /// Out-of-tree admission plugins (after the built-in chain).
    pub(crate) admission_plugins: Vec<Arc<dyn crate::admission::AdmissionPlugin>>,
    /// Usernames whose RBAC object writes are restricted to removing
    /// garbage-collection metadata (see [`Self::with_gc_only_rbac_writer`]).
    pub(crate) gc_only_rbac_writers: Vec<String>,
    /// Optional ServiceAccount JWT issuer/verifier (`serviceaccounts/token`
    /// and fallback for `authentication.k8s.io/v1` `TokenReview`).
    pub(crate) token_issuer: Option<Arc<rk_authn::ServiceAccountTokenAuthenticator>>,
    /// Optional full server [`rk_authn::AuthenticatorChain`] for audience-aware
    /// `TokenReview` (evaluates both ServiceAccount JWTs and bootstrap/static
    /// bearer tokens identically to HTTPS authentication).
    pub(crate) token_chain: RwLock<Option<Arc<rk_authn::AuthenticatorChain>>>,
    /// Optional full server [`crate::auth::Authenticator`] (typically
    /// [`crate::auth::ChainAuthenticator`]) whose [`Authenticator::review_token`]
    /// invokes `ChainAuthenticator::authenticate_token_with_audiences` directly
    /// with the server's own [`crate::auth::BoundObjectSource`].
    ///
    /// Stored as a [`Weak`] reference to break the
    /// `ApiPipeline <-> ChainAuthenticator` reference cycle (since
    /// `ChainAuthenticator` holds a strong `Arc` to the pipeline as its
    /// `BoundObjectSource`).
    pub(crate) token_reviewer: RwLock<Option<Weak<dyn crate::auth::Authenticator>>>,
    /// Optional live RBAC snapshot store refreshed synchronously after every
    /// committed `rbac.authorization.k8s.io` write.
    pub(crate) rbac_store: Option<Arc<rk_authz::SnapshotStore>>,
    /// Monotonic publication + in-flight / dirty-retry state for
    /// [`Self::rbac_store`].
    pub(crate) rbac_sync: Arc<crate::rbac::RbacSyncState>,
    /// CustomResourceDefinitions + custom resources ([`Self::with_crds`]).
    pub(crate) crds: Option<Arc<crate::crd::CrdState<S::Watch>>>,
    /// `apiregistration.k8s.io/v1` APIServices + the aggregation layer
    /// ([`Self::with_aggregation`]).
    pub(crate) aggregation: Option<Arc<crate::aggregation::AggregationState>>,
    /// Dynamic admission: webhooks and admission policies
    /// ([`crate::webhook`]).
    pub(crate) hooks: Arc<crate::webhook::AdmissionHooks>,
    /// Built-in `metrics.k8s.io/v1beta1` ([`Self::with_metrics_api`]).
    pub(crate) metrics_api: Option<Arc<rk_metrics_api::MetricsApi>>,
}

impl<S: KvStore> core::fmt::Debug for ApiPipeline<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ApiPipeline")
            .field("cfg", &self.cfg)
            .field("revision", &self.store.current_revision())
            .finish_non_exhaustive()
    }
}

/// `schema.GroupResource` of `K`.
pub(crate) fn qr<K: ApiKind>() -> GroupResource<'static> {
    gr(K::DEF.group, K::DEF.resource)
}

/// Renders a revision as the on-wire `resourceVersion`.
#[must_use]
pub fn rv_string(rev: Revision) -> String {
    match rev.to_fixed_ascii() {
        Ok(d) => d.iter().map(|&b| char::from(b)).collect(),
        Err(_) => rev.get().to_string(),
    }
}

#[cold]
#[inline(never)]
fn invalid_rv(raw: &str, detail: &str) -> ApiError {
    ApiError::bad_request(format!(
        "resourceVersion: Invalid value: {raw:?}: strconv.ParseUint: parsing {raw:?}: {detail}"
    ))
}

/// Parses a client `resourceVersion` (`""` = unset).
pub fn parse_rv(raw: &str) -> ApiResult<Option<Revision>> {
    if raw.is_empty() {
        return Ok(None);
    }
    if !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid_rv(raw, "invalid syntax"));
    }
    raw.parse::<u64>()
        .map(|v| Some(Revision(v)))
        .map_err(|_err| invalid_rv(raw, "value out of range"))
}

fn storage_decode_options() -> DecodeOptions {
    DecodeOptions {
        validation: FieldValidation::Ignore,
        max_len: usize::MAX,
        ..DecodeOptions::default()
    }
}

/// Encodes `obj` for storage (envelope, no `resourceVersion`).
pub(crate) fn encode_stored<K: ApiKind>(obj: &mut K) -> ApiResult<Bytes> {
    let rv = core::mem::take(&mut obj.meta_mut().resource_version);
    obj.stamp_type_meta();
    let mut out = Vec::with_capacity(512);
    let r = obj.encode_for_storage(&mut out);
    obj.meta_mut().resource_version = rv;
    r.map_err(|e| ApiError::internal(format!("encode {}: {e}", K::DEF.resource)))?;
    Ok(Bytes::from(out))
}

/// Decodes a stored entry, re-applies scheme defaults and stamps
/// `resourceVersion = mod_revision`.
pub(crate) fn decode_stored<K: ApiKind>(entry: &KvEntry) -> ApiResult<K> {
    let mut obj = K::decode_from_storage(&entry.value, &storage_decode_options())
        .map_err(|e| ApiError::internal(format!("decode {}: {e}", K::DEF.resource)))?;
    obj.apply_defaults();
    obj.normalize_stored();
    obj.meta_mut().resource_version = rv_string(entry.mod_rev);
    Ok(obj)
}

pub(crate) fn put_value<K: ApiKind>(value: Bytes) -> WriteOp {
    WriteOp::Put {
        value,
        ttl_secs: (K::DEF.ttl_secs > 0).then_some(K::DEF.ttl_secs),
        rv_offset: None,
    }
}

/// Outcome of one conditional object write.
pub(crate) enum Commit<K> {
    /// Committed (or elided / dry run).
    Done(K),
    /// The object no longer matches the expected revision.
    Changed,
    /// The object is unchanged, but a Service reservation precondition
    /// failed (an auto-allocated value or an old reservation raced).
    Raced,
}

const NO_RETURN: TxnReturnFlags = TxnReturnFlags {
    return_prev: false,
    return_current: false,
};

impl<S: KvStore> ApiPipeline<S> {
    /// Pipeline over `store` with allow-all authorization and no admission.
    pub fn new(store: S) -> Self {
        Self {
            store: Arc::new(store),
            cfg: PipelineConfig::default(),
            clock: Box::new(SystemClock),
            authz: Box::new(AlwaysAllow),
            rng: SystemRandom::new(),
            readiness: Readiness::new_ready(),
            svc_alloc: tokio::sync::Mutex::new(()),
            catalog: crate::catalog::ApiCatalog::builtin(),
            admission_plugins: Vec::new(),
            gc_only_rbac_writers: Vec::new(),
            token_issuer: None,
            token_chain: RwLock::new(None),
            token_reviewer: RwLock::new(None),
            rbac_store: None,
            rbac_sync: Arc::new(crate::rbac::RbacSyncState::default()),
            crds: None,
            aggregation: None,
            hooks: Arc::new(crate::webhook::AdmissionHooks::default()),
            metrics_api: None,
        }
    }

    /// Serves OpenAPI from an external `openapi.gz` bundle (pruned to the
    /// served catalog).
    #[must_use]
    pub fn with_openapi_bundle(self, bundle: crate::openapi::OpenApiBundle) -> Self {
        self.catalog.set_openapi_bundle(Some(bundle));
        self
    }

    /// The live served-API catalog (install / uninstall group-versions to
    /// update discovery and OpenAPI; ETags rotate automatically).
    pub fn catalog(&self) -> &crate::catalog::ApiCatalog {
        &self.catalog
    }

    /// Replaces the configuration.
    #[must_use]
    pub fn with_config(mut self, cfg: PipelineConfig) -> Self {
        self.cfg = cfg;
        self
    }

    /// Replaces the clock.
    #[must_use]
    pub fn with_clock(mut self, clock: impl Clock) -> Self {
        self.clock = Box::new(clock);
        self
    }

    /// Appends an admission plugin, run after the built-in chain (and the
    /// plugins added before it) for every admitted operation, `CONNECT`
    /// included.
    #[must_use]
    pub fn with_admission_plugin(
        mut self,
        plugin: Arc<dyn crate::admission::AdmissionPlugin>,
    ) -> Self {
        self.admission_plugins.push(plugin);
        self
    }

    /// Restricts every RBAC object write (`roles`, `rolebindings`,
    /// `clusterroles`, `clusterrolebindings`) by `username` — on top of
    /// authorization — to an update that ONLY removes garbage-collection
    /// metadata: `metadata.finalizers` may only lose `foregroundDeletion` /
    /// `orphan` and `metadata.ownerReferences` may only lose entries (or flip
    /// `blockOwnerDeletion`), while `rules`, `aggregationRule`, `subjects`,
    /// `roleRef` and every other field stay byte-for-byte unchanged. Any
    /// create, or any update touching anything else, is `403 Forbidden`.
    ///
    /// Lets a garbage collector clear `foregroundDeletion` / `orphan` on
    /// RBAC objects (granted `patch` on them) without ever being able to
    /// grant, widen or re-target a permission.
    ///
    /// The same confinement covers `apiservices.apiregistration.k8s.io`
    /// (whose `patch` / `update` the garbage collector is granted): a
    /// create, or any update changing `spec` (the aggregated backend
    /// `service`, `caBundle`, `insecureSkipTLSVerify`, ...) or any non-GC
    /// metadata, is `403 Forbidden`, so this identity can never redirect
    /// an aggregated API; deleting an `APIService` stays a plain
    /// authorization decision.
    #[must_use]
    pub fn with_gc_only_rbac_writer(mut self, username: impl Into<String>) -> Self {
        self.gc_only_rbac_writers.push(username.into());
        self
    }

    /// Replaces the authorizer.
    #[must_use]
    pub fn with_authorizer(mut self, authz: impl Authorizer + 'static) -> Self {
        self.authz = Box::new(authz);
        self
    }

    /// Advertises `authentication.k8s.io/v1` and `authorization.k8s.io/v1` in
    /// discovery and OpenAPI.
    #[must_use]
    pub fn with_auth_apis(self) -> Self {
        self.catalog.set_auth_apis(true);
        self
    }

    /// Configures the ServiceAccount JWT issuer/verifier, enabling
    /// `serviceaccounts/token` (`TokenRequest`), `TokenReview`, and
    /// `authentication.k8s.io/v1` + `authorization.k8s.io/v1` in discovery and
    /// OpenAPI.
    #[must_use]
    pub fn with_token_issuer(
        mut self,
        issuer: Arc<rk_authn::ServiceAccountTokenAuthenticator>,
    ) -> Self {
        self.token_issuer = Some(issuer);
        self.catalog.set_auth_apis(true);
        self.catalog.set_service_account_token(true);
        self
    }

    /// Configures the full [`rk_authn::AuthenticatorChain`] used by
    /// `authentication.k8s.io/v1` `TokenReview` so ServiceAccount JWTs and
    /// bootstrap/static bearer tokens authenticate identically to the HTTPS
    /// server, and enables auth APIs in discovery and OpenAPI.
    #[must_use]
    pub fn with_token_authenticator(self, chain: Arc<rk_authn::AuthenticatorChain>) -> Self {
        self.set_token_authenticator(chain);
        self.catalog.set_auth_apis(true);
        self
    }

    /// Configures the full [`crate::auth::ChainAuthenticator`] used by
    /// `authentication.k8s.io/v1` `TokenReview` (invoking
    /// [`crate::auth::ChainAuthenticator::authenticate_token_with_audiences`]
    /// directly with its configured [`crate::auth::BoundObjectSource`]), and
    /// enables auth APIs in discovery and OpenAPI.
    ///
    /// Stored as a [`Weak`] reference so `ChainAuthenticator -> ApiPipeline ->
    /// ChainAuthenticator` never forms a reference cycle; the caller (or
    /// [`crate::ApiServer`]) must keep `authn` alive while serving.
    #[must_use]
    pub fn with_chain_authenticator(self, authn: &Arc<crate::auth::ChainAuthenticator>) -> Self {
        self.set_token_authenticator(authn.authenticator_chain());
        let weak = Arc::downgrade(authn);
        self.set_token_reviewer(weak);
        self.catalog.set_auth_apis(true);
        self
    }

    /// Installs (or replaces) the weakly held [`crate::auth::Authenticator`]
    /// consulted by `TokenReview` on a shared pipeline (invoked automatically
    /// by [`crate::ApiServer::with_authenticator`]) so `TokenReview` shares the
    /// exact [`crate::auth::BoundObjectSource`] used by HTTPS authentication
    /// without creating an `Arc` cycle.
    pub fn set_token_reviewer(&self, authn: Weak<dyn crate::auth::Authenticator>) {
        let mut w = self
            .token_reviewer
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        *w = Some(authn);
    }

    pub(crate) fn token_reviewer(&self) -> TokenReviewer {
        let guard = self
            .token_reviewer
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        match guard.as_ref() {
            None => TokenReviewer::Unset,
            Some(weak) => match weak.upgrade() {
                Some(authn) => TokenReviewer::Live(authn),
                None => TokenReviewer::Dropped,
            },
        }
    }

    /// Installs (or replaces) the [`rk_authn::AuthenticatorChain`] consulted
    /// by `TokenReview` on a shared pipeline (invoked automatically by
    /// [`crate::ApiServer::with_authenticator`]).
    pub fn set_token_authenticator(&self, chain: Arc<rk_authn::AuthenticatorChain>) {
        let mut w = self
            .token_chain
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        *w = Some(chain);
    }

    pub(crate) fn token_authenticator(&self) -> Option<Arc<rk_authn::AuthenticatorChain>> {
        self.token_chain
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Attaches an RBAC [`rk_authz::SnapshotStore`] that is recompiled and
    /// published atomically on every committed `rbac.authorization.k8s.io`
    /// write, ensuring zero watch-lag between RBAC writes and subsequent
    /// authorization / access-review / rules-review checks.
    #[must_use]
    pub fn with_rbac_snapshot_store(mut self, store: Arc<rk_authz::SnapshotStore>) -> Self {
        self.rbac_store = Some(store);
        self
    }

    /// Upstream `WithImpersonation` against this pipeline's authorizer.
    ///
    /// Fails closed (`503`) if a prior post-commit RBAC snapshot refresh
    /// failed or an RBAC write is in flight and has not yet been reconciled
    /// via [`Self::ensure_rbac_fresh`].
    pub fn impersonate(
        &self,
        caller: &Identity,
        req: &crate::auth::ImpersonationRequest,
    ) -> ApiResult<Identity> {
        if self.rbac_is_dirty() {
            return Err(ApiError::unavailable(
                "RBAC authorization state is temporarily unavailable; refresh failed",
            ));
        }
        crate::auth::impersonate(&*self.authz, caller, req)
    }

    /// Async [`Self::impersonate`] that refreshes any dirty / in-flight RBAC
    /// state via [`Self::ensure_rbac_fresh`] before checking impersonation
    /// permissions.
    pub async fn impersonate_fresh(
        &self,
        caller: &Identity,
        req: &crate::auth::ImpersonationRequest,
    ) -> ApiResult<Identity> {
        self.ensure_rbac_fresh().await?;
        crate::auth::impersonate(&*self.authz, caller, req)
    }

    /// The backing store.
    pub fn store(&self) -> &S {
        &self.store
    }

    /// The configuration.
    pub fn config(&self) -> &PipelineConfig {
        &self.cfg
    }

    /// Terminal 3-state `/readyz` state machine of this pipeline.
    pub fn readiness(&self) -> &Readiness {
        &self.readiness
    }

    /// `/readyz` state: `true` only in [`Readiness::READY`] (never while
    /// starting up or once [`Self::begin_shutdown`] ran).
    pub fn is_ready(&self) -> bool {
        self.readiness.is_ready()
    }

    /// `NOT_READY -> READY`; `false` (no-op) once shutdown began. See
    /// [`Readiness::mark_ready`].
    pub fn mark_ready(&self) -> bool {
        self.readiness.mark_ready()
    }

    /// `READY -> NOT_READY` (startup gating); never leaves `SHUTTING_DOWN`.
    /// See [`Readiness::mark_not_ready`].
    pub fn mark_not_ready(&self) -> bool {
        self.readiness.mark_not_ready()
    }

    /// Enters the TERMINAL `SHUTTING_DOWN` state (graceful drain: `/readyz`
    /// fails from now on and no later [`Self::mark_ready`] can revert it).
    pub fn begin_shutdown(&self) {
        self.readiness.begin_shutdown();
    }

    pub(crate) fn now(&self) -> Time {
        self.clock.now()
    }

    fn random_bytes<const N: usize>(&self) -> [u8; N] {
        let mut b = [0_u8; N];
        if self.rng.fill(&mut b).is_err() {
            // `SystemRandom` only fails when the OS RNG is unavailable; fall
            // back to a clock-seeded xorshift rather than aborting the request.
            let seed = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map_or(0x9e37_79b9_7f4a_7c15, |d| {
                    u64::from(d.subsec_nanos()) ^ d.as_secs()
                });
            let mut x = seed | 1;
            for v in &mut b {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *v = x.to_le_bytes().first().copied().unwrap_or(0);
            }
        }
        b
    }

    /// A random RFC 4122 v4 UUID.
    pub fn new_uid(&self) -> String {
        let mut b: [u8; 16] = self.random_bytes();
        if let Some(v) = b.get_mut(6) {
            *v = (*v & 0x0f) | 0x40;
        }
        if let Some(v) = b.get_mut(8) {
            *v = (*v & 0x3f) | 0x80;
        }
        let mut s = String::with_capacity(36);
        for (i, byte) in b.iter().enumerate() {
            if matches!(i, 4 | 6 | 8 | 10) {
                s.push('-');
            }
            for nib in [byte >> 4, byte & 0x0f] {
                s.push(char::from_digit(u32::from(nib), 16).unwrap_or('0'));
            }
        }
        s
    }

    /// `names.SimpleNameGenerator.GenerateName`.
    pub fn generate_name(&self, base: &str) -> String {
        let mut cut = base.len().min(MAX_GENERATED_BASE);
        while !base.is_char_boundary(cut) {
            cut -= 1;
        }
        let mut s = base.get(..cut).unwrap_or(base).to_owned();
        let r: [u8; GENERATED_SUFFIX_LEN] = self.random_bytes();
        for x in r {
            let idx = usize::from(x) % NAME_ALPHABET.len();
            s.push(char::from(NAME_ALPHABET.get(idx).copied().unwrap_or(b'x')));
        }
        s
    }

    pub(crate) async fn read_barrier(&self, rv: &str) -> ApiResult<()> {
        match rv {
            "" => {
                self.store
                    .read_index()
                    .await
                    .map_err(|e| ApiError::store(gr("", ""), "", &e))?;
            }
            "0" => {}
            raw => {
                if let Some(r) = parse_rv(raw)? {
                    self.check_not_too_large(r)?;
                }
            }
        }
        Ok(())
    }

    pub(crate) fn check_not_too_large(&self, r: Revision) -> ApiResult<()> {
        let cur = self.store.current_revision();
        if r > cur {
            return Err(ApiError::too_large_resource_version(r.get(), cur.get()));
        }
        Ok(())
    }

    pub(crate) async fn fetch(&self, key: &str) -> Result<Option<KvEntry>, StoreError> {
        self.store.get(key.as_bytes(), None).await.map(|(e, _)| e)
    }

    /// Fetches the stored entry for `K` at `(ns, name)` along with the storage
    /// key where it resides, falling back to `K::DEF.legacy_key` (e.g.
    /// `/registry/events.k8s.io/events/`) at the exact revision returned by the
    /// primary miss so a concurrent atomic migration never causes a false `404`.
    pub(crate) async fn fetch_entry<K: ApiKind>(
        &self,
        ns: &str,
        name: &str,
    ) -> Result<Option<(String, KvEntry)>, StoreError> {
        let key = K::DEF.key(ns, name);
        let legacy = K::DEF.legacy_key(ns, name);
        for attempt in 0..MAX_RETRIES {
            let (entry, at_rev) = self.store.get(key.as_bytes(), None).await?;
            if let Some(entry) = entry {
                return Ok(Some((key, entry)));
            }
            let Some(legacy_key) = legacy.as_deref() else {
                return Ok(None);
            };
            let at = (at_rev.get() > 0).then_some(at_rev);
            match self.store.get(legacy_key.as_bytes(), at).await {
                Ok((Some(entry), _)) => return Ok(Some((legacy_key.to_owned(), entry))),
                Ok((None, _)) => return Ok(None),
                Err(StoreError::Compacted { .. }) if attempt + 1 < MAX_RETRIES => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(None)
    }

    pub(crate) async fn fetch_obj<K: ApiKind>(
        &self,
        ns: &str,
        name: &str,
    ) -> ApiResult<(KvEntry, K)> {
        let (_, entry) = self
            .fetch_entry::<K>(ns, name)
            .await
            .map_err(|e| ApiError::store(qr::<K>(), name, &e))?
            .ok_or_else(|| ApiError::not_found(qr::<K>(), name))?;
        let obj = decode_stored::<K>(&entry)?;
        Ok((entry, obj))
    }

    /// The stored object, `None` when absent (other storage errors propagate).
    pub async fn lookup<K: ApiKind>(&self, ns: &str, name: &str) -> ApiResult<Option<K>> {
        match self
            .fetch_entry::<K>(ns, name)
            .await
            .map_err(|e| ApiError::store(qr::<K>(), name, &e))?
        {
            Some((_, e)) => decode_stored::<K>(&e).map(Some),
            None => Ok(None),
        }
    }

    /// Every entry under `prefix` at ONE revision (`at`, or the latest),
    /// following store-side pagination; returns the entries and the
    /// revision they were read at.
    pub(crate) async fn list_entries(
        &self,
        prefix: &str,
        at: Option<Revision>,
    ) -> Result<(Vec<KvEntry>, Revision), StoreError> {
        let mut pinned = at;
        let mut start_after: Option<Bytes> = None;
        let mut out = Vec::new();
        loop {
            let page = self
                .store
                .list_page(prefix.as_bytes(), start_after.as_deref(), 0, pinned)
                .await?;
            pinned = Some(page.rev);
            out.extend(page.entries);
            match page.continue_after {
                Some(k) => start_after = Some(k),
                None => return Ok((out, page.rev)),
            }
        }
    }

    /// Every stored object of `K` under `ns` (`""` = all namespaces) at
    /// one revision (`at`, or the latest); storage errors are returned raw
    /// (so callers can retry on `Compacted`), decode errors as `Ok(Err)`.
    pub(crate) async fn list_all_at<K: ApiKind>(
        &self,
        ns: &str,
        at: Option<Revision>,
    ) -> Result<(ApiResult<Vec<K>>, Revision), StoreError> {
        let prefix = K::DEF.collection_prefix(ns);
        let (entries, rev) = self.list_entries(&prefix, at).await?;
        let Some(legacy_prefix) = K::DEF.legacy_collection_prefix(ns) else {
            return Ok((entries.iter().map(decode_stored::<K>).collect(), rev));
        };
        let (legacy_entries, _) = self.list_entries(&legacy_prefix, Some(rev)).await?;
        if legacy_entries.is_empty() {
            return Ok((entries.iter().map(decode_stored::<K>).collect(), rev));
        }
        let merged = merge_primary_and_legacy(&prefix, entries, &legacy_prefix, legacy_entries);
        Ok((merged.values().map(decode_stored::<K>).collect(), rev))
    }

    /// Every stored object of `K` under `ns` (`""` = all namespaces) at
    /// the latest revision; storage and decode errors propagate.
    pub(crate) async fn list_all<K: ApiKind>(&self, ns: &str) -> ApiResult<Vec<K>> {
        let (items, _) = self
            .list_all_at::<K>(ns, None)
            .await
            .map_err(|e| ApiError::store(qr::<K>(), "", &e))?;
        items
    }

    /// GET.
    pub async fn get<K: ApiKind>(&self, ns: &str, name: &str, rv: &str) -> ApiResult<K> {
        self.read_barrier(rv).await?;
        let (_, mut obj) = self.fetch_obj::<K>(ns, name).await?;
        obj.stamp_type_meta();
        Ok(obj)
    }

    /// `txn` with uniform error mapping; `Ok(None)` on a CAS conflict.
    pub(crate) async fn write<K: ApiKind>(
        &self,
        name: &str,
        key: &str,
        expect: ExpectRev,
        op: WriteOp,
    ) -> ApiResult<Option<Revision>> {
        let req = TxnRequest {
            key: Bytes::copy_from_slice(key.as_bytes()),
            expect,
            op,
            return_flags: NO_RETURN,
        };
        if let Some(rbac_guard) = self.begin_rbac_write::<K>() {
            let store = Arc::clone(&self.store);
            let res = tokio::spawn(async move {
                let res = store.txn(req).await;
                match &res {
                    Ok(TxnOutcome::Committed { rev, .. }) => rbac_guard.commit(*rev),
                    Ok(TxnOutcome::Conflict { .. }) | Err(StoreError::Conflict { .. }) => {
                        rbac_guard.disarm_conflict();
                    }
                    Err(_) => drop(rbac_guard),
                }
                res
            })
            .await
            .map_err(|e| ApiError::internal(format!("RBAC write task failed: {e}")))?;
            return match res {
                Ok(TxnOutcome::Committed { rev, .. }) => {
                    self.refresh_rbac_snapshot().await?;
                    Ok(Some(rev))
                }
                Ok(TxnOutcome::Conflict { .. }) | Err(StoreError::Conflict { .. }) => Ok(None),
                Err(e) => Err(ApiError::store(qr::<K>(), name, &e)),
            };
        }
        match self.store.txn(req).await {
            Ok(TxnOutcome::Committed { rev, .. }) => Ok(Some(rev)),
            Ok(TxnOutcome::Conflict { .. }) | Err(StoreError::Conflict { .. }) => Ok(None),
            Err(e) => Err(ApiError::store(qr::<K>(), name, &e)),
        }
    }

    /// [`Self::write`] of the object together with `side` (the Service
    /// reservation ops) in ONE atomic conditional `batch_txn`: either every
    /// op applies at one revision or none does. `Ok(None)` when any
    /// precondition (the object's `expect` or a side op's) failed.
    pub(crate) async fn write_with<K: ApiKind>(
        &self,
        name: &str,
        key: &str,
        expect: ExpectRev,
        op: WriteOp,
        side: &[BatchOp],
    ) -> ApiResult<Option<Revision>> {
        if side.is_empty() {
            return self.write::<K>(name, key, expect, op).await;
        }
        let mut ops = Vec::with_capacity(side.len() + 1);
        ops.push(BatchOp {
            key: Bytes::copy_from_slice(key.as_bytes()),
            op,
            expect,
        });
        ops.extend_from_slice(side);
        let req = BatchTxnRequest::new(ops).with_return_flags(NO_RETURN);
        if let Some(rbac_guard) = self.begin_rbac_write::<K>() {
            let store = Arc::clone(&self.store);
            let res = tokio::spawn(async move {
                let res = store.batch_txn(req).await;
                match &res {
                    Ok(r) => rbac_guard.commit(r.rev),
                    Err(StoreError::Conflict { .. }) => rbac_guard.disarm_conflict(),
                    Err(_) => drop(rbac_guard),
                }
                res
            })
            .await
            .map_err(|e| ApiError::internal(format!("RBAC batch write task failed: {e}")))?;
            return match res {
                Ok(r) => {
                    self.refresh_rbac_snapshot().await?;
                    Ok(Some(r.rev))
                }
                Err(StoreError::Conflict { .. }) => Ok(None),
                Err(e) => Err(ApiError::store(qr::<K>(), name, &e)),
            };
        }
        match self.store.batch_txn(req).await {
            Ok(r) => Ok(Some(r.rev)),
            Err(StoreError::Conflict { .. }) => Ok(None),
            Err(e) => Err(ApiError::store(qr::<K>(), name, &e)),
        }
    }

    /// The store revision at which the object under `key` still matches
    /// `expect` (after a conflicting [`Self::write_with`]), or `None` when
    /// it changed. Conflict diagnosis reads everything else at that same
    /// pinned revision.
    async fn unchanged_at<K: ApiKind>(
        &self,
        name: &str,
        key: &str,
        expect: ExpectRev,
    ) -> ApiResult<Option<Revision>> {
        let (cur, at) = self
            .store
            .get(key.as_bytes(), None)
            .await
            .map_err(|e| ApiError::store(qr::<K>(), name, &e))?;
        let cur = cur.map(|e| e.mod_rev);
        let unchanged = match expect {
            ExpectRev::Any => true,
            ExpectRev::Absent => cur.is_none(),
            ExpectRev::Exact(r) => cur == Some(r),
        };
        Ok(unchanged.then_some(at))
    }

    // -----------------------------------------------------------------------
    // CREATE
    // -----------------------------------------------------------------------

    /// POST (create).
    ///
    /// A namespaced create (with admission configured) reads its namespace
    /// ONCE; admission (`NamespaceLifecycle`) evaluates that very read, and
    /// the create commits only while the namespace is still at that exact
    /// storage revision (or still absent, which admission then saw too and
    /// rejected): the namespace revision is carried into the create
    /// transaction as a compare-only check. If the namespace
    /// changed in between — e.g. it started terminating, or the namespace
    /// controller verified it empty, finalized and deleted it — the commit
    /// fails atomically and the whole create (RBAC, admission against the
    /// fresh namespace, validation) is re-evaluated, so `NamespaceLifecycle`
    /// rejects it (`403` terminating / `404` gone) instead of an orphan
    /// object surviving under the namespace name. Benign namespace updates
    /// merely retry (a bounded number of times, then `409`).
    pub async fn create<K: ApiKind>(
        &self,
        ns: &str,
        mut obj: K,
        w: &WriteOpts<'_>,
    ) -> ApiResult<K> {
        ensure_namespace::<K>(ns, &mut obj)?;
        if !obj.meta().resource_version.is_empty() {
            return Err(ApiError::internal(
                "resourceVersion should not be set on objects to be created",
            ));
        }
        for _ in 1..NS_FENCE_ATTEMPTS {
            let Some(fence) = self.namespace_fence::<K>(ns, w).await? else {
                return Box::pin(self.create_admitted(ns, obj, w, None))
                    .await?
                    .ok_or_else(|| namespace_kept_changing::<K>(ns));
            };
            if let Some(out) =
                Box::pin(self.create_admitted(ns, obj.clone(), w, Some(&fence))).await?
            {
                return Ok(out);
            }
        }
        let fence = self.namespace_fence::<K>(ns, w).await?;
        Box::pin(self.create_admitted(ns, obj, w, fence.as_ref()))
            .await?
            .ok_or_else(|| namespace_kept_changing::<K>(ns))
    }

    /// The namespace-revision fence of a create of `K` in `ns` (see
    /// [`Self::create`]); `None` for cluster-scoped kinds, dry runs and
    /// pipelines without built-in admission (nothing consults the
    /// namespace then).
    async fn namespace_fence<K: ApiKind>(
        &self,
        ns: &str,
        w: &WriteOpts<'_>,
    ) -> ApiResult<Option<NamespaceFence>> {
        if !K::DEF.namespaced || w.dry_run {
            return Ok(None);
        }
        self.namespace_fence_in(qr::<K>(), ns).await
    }

    /// The single pinned read behind every namespace fence (see
    /// [`Self::create`]) of a create of a namespaced `gr` in `ns`; `None`
    /// without a namespace or without built-in admission (nothing consults
    /// the namespace then). The caller rules out cluster-scoped kinds and
    /// dry runs.
    pub(crate) async fn namespace_fence_in(
        &self,
        gr: GroupResource<'_>,
        ns: &str,
    ) -> ApiResult<Option<NamespaceFence>> {
        if ns.is_empty() || self.cfg.admission.is_none() {
            return Ok(None);
        }
        let found = self
            .fetch_entry::<rk_api_core::Namespace>("", ns)
            .await
            .map_err(|e| ApiError::store(gr, ns, &e))?;
        Ok(Some(match found {
            Some((key, entry)) => {
                let live = decode_stored::<rk_api_core::Namespace>(&entry)?;
                NamespaceFence {
                    key,
                    expect: ExpectRev::Exact(entry.mod_rev),
                    pin: NamespacePin {
                        state: Some(rk_admission::NamespaceState::from_namespace(&live)),
                    },
                }
            }
            None => NamespaceFence {
                key: <rk_api_core::Namespace as ApiKind>::DEF.key("", ns),
                expect: ExpectRev::Absent,
                pin: NamespacePin { state: None },
            },
        }))
    }

    /// One attempt of [`Self::create`] (after the namespace and
    /// `resourceVersion` checks): RBAC, mutating admission, then
    /// [`Self::create_allocated`]. `Ok(None)` when the namespace moved off
    /// `ns_fence` before the commit (nothing was written; re-admit).
    async fn create_admitted<K: ApiKind>(
        &self,
        ns: &str,
        mut obj: K,
        w: &WriteOpts<'_>,
        ns_fence: Option<&NamespaceFence>,
    ) -> ApiResult<Option<K>> {
        // The versioned -> internal conversion (Secret `stringData` folded
        // into `data`) precedes field tracking, so ownership is recorded on
        // the stored fields.
        obj.convert_incoming();
        if let Tracking::Update(manager) = w.tracking {
            crate::ssa::track::<K>(None, &mut obj, manager, "", self.now());
        }
        let name = obj.meta().name.clone();
        self.check_rbac_write::<K>(ns, "", None, &obj, w.identity)
            .await?;
        let a = Admit {
            op: AdmissionOperation::Create,
            ns,
            name: &name,
            sub: "",
            ns_pin: ns_fence.map(|f| f.pin),
        };
        self.admit_mutate::<K>(&a, &mut obj, None, w).await?;
        let _alloc = if K::DEF.id == ResourceId::Services {
            Some(self.svc_alloc.lock().await)
        } else {
            None
        };
        Box::pin(self.create_allocated(&a, obj, w, ns_fence)).await
    }

    /// CREATE after mutating admission: `BeforeCreate` identity (`uid`,
    /// generated name), Service allocation, `BeforeCreate` validation,
    /// validating admission and the `RetryGenerateName` store write (the
    /// Service and its reservations in one atomic batch; a lost
    /// auto-allocated value re-allocates). `Ok(None)`: the namespace moved
    /// off `ns_fence` (see [`Self::create`]).
    async fn create_allocated<K: ApiKind>(
        &self,
        a: &Admit<'_>,
        mut obj: K,
        w: &WriteOpts<'_>,
        ns_fence: Option<&NamespaceFence>,
    ) -> ApiResult<Option<K>> {
        let generated = obj.meta().name.is_empty() && !obj.meta().generate_name.is_empty();
        self.prepare_create(&mut obj, w.tracking.is_on());
        obj.stamp_requester(w.identity);
        let requested = obj.service().is_some().then(|| obj.clone());
        let mut plan = self.allocate_and_validate(a, &mut obj, w).await?;
        let (mut renames, mut reallocs) = (0, 0);
        loop {
            match self
                .store_create(&mut obj, w.dry_run, &plan, ns_fence)
                .await
            {
                Ok(Ok(out)) => return Ok(Some(out)),
                Ok(Err(CreateRetry::NamespaceChanged)) => return Ok(None),
                Ok(Err(CreateRetry::Realloc)) => {
                    reallocs += 1;
                    if reallocs >= ALLOC_ATTEMPTS {
                        return Err(alloc_exhausted());
                    }
                }
                Err(e)
                    if generated
                        && e.reason() == "AlreadyExists"
                        && renames + 1 < GENERATE_NAME_ATTEMPTS =>
                {
                    renames += 1;
                    let base = obj.meta().generate_name.clone();
                    let previous =
                        core::mem::replace(&mut obj.meta_mut().name, self.generate_name(&base));
                    obj.prepare_for_create_identified(Some(&previous));
                }
                Err(e) => return Err(e),
            }
            // A Service re-allocates from the requested values under its
            // current name (a new name may change legacy ownership).
            if let Some(req) = &requested {
                let name = core::mem::take(&mut obj.meta_mut().name);
                obj = req.clone();
                obj.meta_mut().name = name;
                plan = self.allocate_and_validate(a, &mut obj, w).await?;
            }
        }
    }

    /// Service allocation (planning the reservation ops), `BeforeCreate`
    /// validation and validating admission of a create.
    async fn allocate_and_validate<K: ApiKind>(
        &self,
        a: &Admit<'_>,
        obj: &mut K,
        w: &WriteOpts<'_>,
    ) -> ApiResult<SvcPlan> {
        let plan = match obj.service_mut() {
            Some(svc) => {
                let reserve = if w.dry_run {
                    Reserve::No
                } else {
                    Reserve::Hold
                };
                self.allocate_service(svc, None, reserve).await?
            }
            None => SvcPlan::default(),
        };
        validate_create(obj)?;
        self.admit_validate::<K>(a, obj, None, w).await?;
        Ok(plan)
    }

    /// `rest.BeforeCreate` up to validation: `PrepareForCreate`, system
    /// fields and the `generateName` name (see [`validate_create`]). The
    /// managed fields the field manager computed survive (`tracked`); an
    /// untracked internal create stores none.
    pub(crate) fn prepare_create<K: ApiKind>(&self, obj: &mut K, tracked: bool) {
        {
            let m = obj.meta_mut();
            m.deletion_timestamp = None;
            m.deletion_grace_period_seconds = None;
            if !tracked {
                m.managed_fields.clear();
            }
            m.self_link.clear();
        }
        obj.prepare_for_create();
        let now = self.now();
        obj.stamp_create_time(now);
        let uid = self.new_uid();
        let m = obj.meta_mut();
        m.creation_timestamp = now;
        m.uid = uid;
        if K::DEF.tracks_generation {
            m.generation = 1;
        }
        if m.name.is_empty() && !m.generate_name.is_empty() {
            let base = m.generate_name.clone();
            obj.meta_mut().name = self.generate_name(&base);
        }
        obj.prepare_for_create_identified(None);
    }

    /// The create write; `Ok(Err(CreateRetry::Realloc))` when an
    /// auto-allocated Service value lost a race (re-allocate),
    /// `Ok(Err(CreateRetry::NamespaceChanged))` when the namespace moved
    /// off `ns_fence` (re-admit; nothing was written).
    async fn store_create<K: ApiKind>(
        &self,
        obj: &mut K,
        dry_run: bool,
        plan: &SvcPlan,
        ns_fence: Option<&NamespaceFence>,
    ) -> ApiResult<Result<K, CreateRetry>> {
        let ns = obj.meta().namespace.clone();
        let key = K::DEF.key(&ns, &obj.meta().name);
        let name = obj.meta().name.clone();
        let legacy = K::DEF.legacy_key(&ns, &name);
        if dry_run {
            if self
                .fetch_entry::<K>(&ns, &name)
                .await
                .map_err(|e| ApiError::store(qr::<K>(), &name, &e))?
                .is_some()
            {
                return Err(ApiError::already_exists(qr::<K>(), &name).storage_race());
            }
            let mut out = obj.clone();
            out.stamp_type_meta();
            return Ok(Ok(out));
        }
        let value = encode_stored(obj)?;
        let expect = ExpectRev::Absent;
        let mut side = plan.ops.clone();
        // Caller-scoped compare-only fence (see `CreatePreconditions`).
        let fence = scoped_create_checks(&key);
        let fenced = fence.as_ref().is_some_and(|c| !c.is_empty());
        if let Some(checks) = fence {
            side.extend(checks);
        }
        if let Some(f) = ns_fence {
            side.push(BatchOp::check(
                Bytes::copy_from_slice(f.key.as_bytes()),
                f.expect,
            ));
        }
        if let Some(legacy_key) = legacy {
            // Atomically fence the legacy key as absent (deleting an absent key
            // is a store no-op, while an existing legacy key triggers Conflict).
            side.push(BatchOp {
                key: Bytes::copy_from_slice(legacy_key.as_bytes()),
                op: WriteOp::Delete,
                expect: ExpectRev::Absent,
            });
        }
        match self
            .write_with::<K>(&name, &key, expect, put_value::<K>(value), &side)
            .await?
        {
            Some(rev) => {
                let mut out = obj.clone();
                out.meta_mut().resource_version = rv_string(rev);
                out.stamp_type_meta();
                Ok(Ok(out))
            }
            None => {
                if let Some(f) = ns_fence {
                    if self
                        .unchanged_at::<K>(&name, &f.key, f.expect)
                        .await?
                        .is_none()
                    {
                        return Ok(Err(CreateRetry::NamespaceChanged));
                    }
                }
                let at = if plan.ops.is_empty() && !fenced {
                    None
                } else {
                    self.unchanged_at::<K>(&name, &key, expect).await?
                };
                let Some(at) = at else {
                    return Err(ApiError::already_exists(qr::<K>(), &name).storage_race());
                };
                if fenced {
                    // The object is still absent: a caller-scoped fence
                    // check failed (never re-allocated or retried here).
                    return Err(ApiError::conflict(
                        qr::<K>(),
                        &name,
                        "a create precondition failed: a fenced object was modified; \
                         re-read and verify it before retrying",
                    ));
                }
                if let Some(svc) = obj.service() {
                    self.check_lost_explicit(svc, plan, at).await?;
                }
                Ok(Err(CreateRetry::Realloc))
            }
        }
    }

    // -----------------------------------------------------------------------
    // UPDATE
    // -----------------------------------------------------------------------

    /// PUT on the main resource, `/status` or `/finalize`. Returns the stored
    /// object and whether it was created (`AllowCreateOnUpdate`).
    pub async fn update<K: ApiKind>(
        &self,
        ns: &str,
        name: &str,
        mut obj: K,
        mode: UpdateMode,
        w: &WriteOpts<'_>,
    ) -> ApiResult<(K, bool)> {
        ensure_namespace::<K>(ns, &mut obj)?;
        if obj.meta().name != name {
            return Err(ApiError::bad_request(format!(
                "the name of the object ({}) does not match the name on the URL ({name})",
                obj.meta().name
            )));
        }
        let want = parse_rv(&obj.meta().resource_version)?;
        let alloc = if K::DEF.id == ResourceId::Services && mode == UpdateMode::Main {
            Some(self.svc_alloc.lock().await)
        } else {
            None
        };
        Box::pin(self.update_locked(ns, name, obj, mode, w, want, alloc)).await
    }

    /// The `GuaranteedUpdate` loop of [`Self::update`] (holding the Service
    /// allocation lock `alloc`, if any).
    #[allow(clippy::too_many_arguments)]
    async fn update_locked<K: ApiKind>(
        &self,
        ns: &str,
        name: &str,
        obj: K,
        mode: UpdateMode,
        w: &WriteOpts<'_>,
        want: Option<Revision>,
        alloc: Option<tokio::sync::MutexGuard<'_, ()>>,
    ) -> ApiResult<(K, bool)> {
        let key = K::DEF.key(ns, name);
        let mut reallocs = 0;
        for _ in 0..MAX_RETRIES {
            let found = self
                .fetch_entry::<K>(ns, name)
                .await
                .map_err(|e| ApiError::store(qr::<K>(), name, &e))?;
            let Some((entry_key, entry)) = found else {
                if mode == UpdateMode::Main && K::DEF.create_on_update && want.is_none() {
                    // `rest.Update` create-on-update: the caller must also
                    // be authorized to `create` this object.
                    self.authorize_create_on_update::<K>(ns, name, w.identity)
                        .await?;
                    drop(alloc);
                    return Box::pin(self.create(ns, obj, w)).await.map(|o| (o, true));
                }
                return Err(ApiError::not_found(qr::<K>(), name).storage_race());
            };
            if want.is_none() && !K::DEF.unconditional_update {
                return Err(unconditional_update_invalid::<K>(name));
            }
            if want.is_some_and(|r| r != entry.mod_rev) {
                return Err(ApiError::conflict_modified(qr::<K>(), name).storage_race());
            }
            let old = decode_stored::<K>(&entry)?;
            let mut attempt = obj.clone();
            if want.is_none() {
                // Unconditional update (`AllowUnconditionalUpdate`): adopt
                // the latest stored resourceVersion.
                attempt.meta_mut().resource_version = rv_string(entry.mod_rev);
            }
            attempt.convert_incoming();
            if mode == UpdateMode::Main {
                // Before tracking rewrites them: caller-directed
                // `managedFields` changes by a GC-only RBAC writer are `403`.
                self.check_gc_only_rbac_managed_fields::<K>(name, &old, &attempt, w.identity)?;
            }
            if let Tracking::Update(manager) = w.tracking {
                crate::ssa::track(
                    Some(&old),
                    &mut attempt,
                    manager,
                    mode.subresource(),
                    self.now(),
                );
            }
            if mode == UpdateMode::Main {
                self.check_rbac_write::<K>(ns, name, Some(&old), &attempt, w.identity)
                    .await?;
            }
            let (mut new, plan) = match self.prepare_update(ns, name, &old, attempt, mode, w).await
            {
                Ok(v) => v,
                // A Service allocation `422` (e.g. a requested NodePort
                // "taken" by a replacement of this very Service, re-created
                // since our read) is only reported against an unchanged
                // object: a changed one is `409` (versioned PUT) / `404`
                // (deleted), and an unconditional PUT retries against the
                // fresh object.
                Err(e)
                    if K::DEF.id == ResourceId::Services
                        && mode == UpdateMode::Main
                        && e.code() == 422 =>
                {
                    let cur = self
                        .fetch(&key)
                        .await
                        .map_err(|e| ApiError::store(qr::<K>(), name, &e))?;
                    match cur {
                        Some(c) if c.mod_rev == entry.mod_rev => return Err(e),
                        None if want.is_some() => {
                            return Err(ApiError::not_found(qr::<K>(), name).storage_race());
                        }
                        Some(_) if want.is_some() => {
                            return Err(ApiError::conflict_modified(qr::<K>(), name).storage_race());
                        }
                        _ => continue,
                    }
                }
                Err(e) => return Err(e),
            };
            match self
                .commit_update(ns, name, &key, &entry_key, &entry, &old, &mut new, w, &plan)
                .await?
            {
                Commit::Done(out) => return Ok((out, false)),
                Commit::Changed if want.is_some() => {
                    return Err(ApiError::conflict_modified(qr::<K>(), name).storage_race());
                }
                // Unconditional: retry against the fresh object (a re-created
                // Service is re-planned under its new uid).
                Commit::Changed => {}
                // The object is unchanged but an auto-allocated value or an
                // old reservation raced: re-allocate (bounded).
                Commit::Raced => {
                    reallocs += 1;
                    if reallocs >= ALLOC_ATTEMPTS {
                        return Err(alloc_exhausted());
                    }
                }
            }
        }
        Err(ApiError::conflict_modified(qr::<K>(), name))
    }

    #[allow(clippy::too_many_arguments)]
    async fn prepare_update<K: ApiKind>(
        &self,
        ns: &str,
        name: &str,
        old: &K,
        new: K,
        mode: UpdateMode,
        w: &WriteOpts<'_>,
    ) -> ApiResult<(K, SvcPlan)> {
        let sub = mode.subresource();
        let mut new = new;
        let a = Admit {
            op: AdmissionOperation::Update,
            ns,
            name,
            sub,
            ns_pin: None,
        };
        if mode != UpdateMode::Scale {
            self.admit_mutate::<K>(&a, &mut new, Some(old), w).await?;
        }
        let mut plan = SvcPlan::default();
        if matches!(mode, UpdateMode::Main | UpdateMode::Scale) {
            // An update that removes the last finalizer of a deleting
            // Service deletes it: values are still verified, nothing new is
            // reserved and every owned old value is released atomically.
            let reserve = if w.dry_run {
                Reserve::No
            } else if should_delete_during_update(&new, old) {
                Reserve::Release
            } else {
                Reserve::Hold
            };
            if let Some(svc) = new.service_mut() {
                plan = self.allocate_service(svc, old.service(), reserve).await?;
            }
        }
        // The tracked managed fields survive `BeforeUpdate` (which
        // otherwise keeps the live object's, like an untracked write).
        let managed = w
            .tracking
            .is_on()
            .then(|| core::mem::take(&mut new.meta_mut().managed_fields));
        let mut new = before_update(old, new, mode)?;
        if let Some(m) = managed {
            new.meta_mut().managed_fields = m;
            keep_managed_timestamps(&mut new, old);
        }
        if let Some((verb, signer)) = new.signer_permission(old, mode) {
            self.authorize_signer(verb, signer, w.identity)?;
        }
        // A `/status` (or `/finalize`) write that removes the last
        // finalizer of a deleting Service deletes it too: its spec is the
        // stored one (reset by the strategy), so every reservation it still
        // owns is released in the same atomic batch as the delete — exactly
        // the plan of an immediate DELETE.
        let finalizing = matches!(mode, UpdateMode::Status | UpdateMode::Finalize)
            && !w.dry_run
            && should_delete_during_update(&new, old);
        if let Some(svc) = old.service().filter(|_| finalizing) {
            plan = self.release_plan(svc).await?;
        }
        if mode != UpdateMode::Scale {
            self.admit_validate::<K>(&a, &new, Some(old), w).await?;
        }
        Ok((new, plan))
    }

    /// Upstream `certificates.IsAuthorizedForSignerName`: `verb` on
    /// `certificates.k8s.io` `signers/<signer>`, else on the domain wildcard
    /// `signers/<domain>/*`; `403` otherwise.
    fn authorize_signer(&self, verb: &str, signer: &str, identity: &Identity) -> ApiResult<()> {
        let attrs = |name: &'_ str| -> bool {
            self.authz.authorize(&AuthzAttributes {
                identity,
                verb,
                resource_request: true,
                api_group: "certificates.k8s.io",
                resource: "signers",
                subresource: "",
                namespace: "",
                name,
                path: "",
            }) == crate::auth::Decision::Allow
        };
        if attrs(signer) {
            return Ok(());
        }
        if let Some((domain, _)) = signer.split_once('/') {
            if attrs(&format!("{domain}/*")) {
                return Ok(());
            }
        }
        Err(signer_forbidden(verb, signer))
    }

    /// Create-on-update authorization (verb `create` on the target).
    pub(crate) async fn authorize_create_on_update<K: ApiKind>(
        &self,
        ns: &str,
        name: &str,
        identity: &Identity,
    ) -> ApiResult<()> {
        self.ensure_rbac_fresh().await?;
        check(
            &*self.authz,
            &AuthzAttributes {
                identity,
                verb: "create",
                resource_request: true,
                api_group: K::DEF.group,
                resource: K::DEF.resource,
                subresource: "",
                namespace: ns,
                name,
                path: "",
            },
        )
    }

    /// Writes `new` over `entry` (or deletes it when the last finalizer of a
    /// deleting object went away), together with the Service reservation
    /// ops of `plan` in one atomic batch.
    #[allow(clippy::too_many_arguments)]
    async fn commit_update<K: ApiKind>(
        &self,
        ns: &str,
        name: &str,
        key: &str,
        entry_key: &str,
        entry: &KvEntry,
        old: &K,
        new: &mut K,
        w: &WriteOpts<'_>,
        plan: &SvcPlan,
    ) -> ApiResult<Commit<K>> {
        let expect = ExpectRev::Exact(entry.mod_rev);
        if should_delete_during_update(new, old) {
            if !w.dry_run {
                let side = delete_side_ops::<K>(ns, name, entry_key, &plan.ops);
                if self
                    .write_with::<K>(name, entry_key, expect, WriteOp::Delete, &side)
                    .await?
                    .is_none()
                {
                    return self.diagnose::<K>(name, entry_key, expect, new, plan).await;
                }
            }
            let mut out = new.clone();
            out.meta_mut().resource_version = rv_string(entry.mod_rev);
            out.stamp_type_meta();
            return Ok(Commit::Done(out));
        }
        let value = encode_stored(new)?;
        let migrating = entry_key != key;
        let noop = !migrating
            && self.cfg.elide_noop_updates
            && value == entry.value
            && plan.ops.is_empty();
        if w.dry_run || noop {
            let mut out = if w.dry_run { new.clone() } else { old.clone() };
            out.meta_mut().resource_version = rv_string(entry.mod_rev);
            out.stamp_type_meta();
            return Ok(Commit::Done(out));
        }
        let rev = if migrating {
            // Atomically write to the unified primary key and delete the
            // pre-upgrade legacy key in one conditional batch.
            let mut side = Vec::with_capacity(plan.ops.len() + 1);
            side.push(BatchOp {
                key: Bytes::copy_from_slice(entry_key.as_bytes()),
                op: WriteOp::Delete,
                expect,
            });
            side.extend_from_slice(&plan.ops);
            match self
                .write_with::<K>(name, key, ExpectRev::Absent, put_value::<K>(value), &side)
                .await?
            {
                Some(rev) => rev,
                None => return Ok(Commit::Changed),
            }
        } else {
            let Some(rev) = self
                .write_with::<K>(name, key, expect, put_value::<K>(value), &plan.ops)
                .await?
            else {
                return self.diagnose::<K>(name, key, expect, new, plan).await;
            };
            rev
        };
        let mut out = new.clone();
        out.meta_mut().resource_version = rv_string(rev);
        out.stamp_type_meta();
        Ok(Commit::Done(out))
    }

    /// Classifies a conflicting [`Self::write_with`]: the object changed,
    /// an explicitly requested Service value was lost (`422`), or an
    /// auto-allocated value / old reservation raced. The object and the
    /// reservations are read at ONE pinned revision, so a delete +
    /// re-create of the object onto a requested value after the object
    /// read is never a spurious `422`: it is not in the snapshot, and the
    /// caller's next round sees the changed object (`409` / retry).
    async fn diagnose<K: ApiKind>(
        &self,
        name: &str,
        key: &str,
        expect: ExpectRev,
        obj: &K,
        plan: &SvcPlan,
    ) -> ApiResult<Commit<K>> {
        if plan.ops.is_empty() {
            return Ok(Commit::Changed);
        }
        let Some(at) = self.unchanged_at::<K>(name, key, expect).await? else {
            return Ok(Commit::Changed);
        };
        if let Some(svc) = obj.service() {
            self.check_lost_explicit(svc, plan, at).await?;
        }
        Ok(Commit::Raced)
    }

    // -----------------------------------------------------------------------
    // DELETE
    // -----------------------------------------------------------------------

    /// DELETE (DELETE admission, kind refusals, namespace lifecycle,
    /// graceful deletion and finalizers).
    pub async fn delete<K: ApiKind>(
        &self,
        ns: &str,
        name: &str,
        opts: &DeleteOptions,
        w: &WriteOpts<'_>,
    ) -> ApiResult<DeleteOutcome<K>> {
        self.delete_with::<K>(ns, name, opts, w, true).await
    }

    /// DELETE; `admit = false` skips DELETE admission (callers that already
    /// ran their own, e.g. `pods/eviction`).
    pub(crate) async fn delete_with<K: ApiKind>(
        &self,
        ns: &str,
        name: &str,
        opts: &DeleteOptions,
        w: &WriteOpts<'_>,
        admit: bool,
    ) -> ApiResult<DeleteOutcome<K>> {
        let unsafe_ignore_read_errors =
            opts.ignore_store_read_error_with_cluster_breaking_potential == Some(true);
        for _ in 0..MAX_RETRIES {
            let (key, entry) = self
                .fetch_entry::<K>(ns, name)
                .await
                .map_err(|e| ApiError::store(qr::<K>(), name, &e))?
                .ok_or_else(|| ApiError::not_found(qr::<K>(), name))?;
            let obj = match decode_stored::<K>(&entry) {
                Ok(obj) => obj,
                Err(_) if unsafe_ignore_read_errors => {
                    match self
                        .unsafe_delete_corrupt::<K>(ns, name, &key, &entry, w)
                        .await?
                    {
                        Some(out) => return Ok(out),
                        None => continue,
                    }
                }
                Err(e) => return Err(e),
            };
            check_preconditions(&obj, opts)?;
            if let Some(why) = obj.delete_forbidden() {
                return Err(ApiError::forbidden(qr::<K>(), name, &why));
            }
            if admit {
                self.admit_delete::<K>(ns, name, &obj, w).await?;
            }
            let out = match obj.lifecycle_delete() {
                LifecycleDelete::Generic => {
                    self.delete_once(ns, name, &key, &entry, obj, opts, w)
                        .await?
                }
                LifecycleDelete::Finalizing => {
                    let mut obj = obj;
                    obj.stamp_type_meta();
                    Some(DeleteOutcome::Pending(obj))
                }
                LifecycleDelete::StartTerminating => {
                    self.start_terminating(name, &key, &entry, obj, opts, w)
                        .await?
                }
            };
            if let Some(out) = out {
                return Ok(out);
            }
        }
        Err(ApiError::conflict_modified(qr::<K>(), name))
    }

    /// Upstream `ignoreStoreReadErrorWithClusterBreakingPotential`: removes a
    /// stored object that can no longer be decoded (corrupt / undecodable
    /// bytes), skipping admission, finalizers and graceful deletion. Requires
    /// the extra verb `unsafe-delete-ignore-read-errors` on the target in
    /// addition to `delete` (so only explicitly privileged callers, e.g.
    /// `system:masters`, can break-glass delete). `Ok(None)` = CAS race.
    async fn unsafe_delete_corrupt<K: ApiKind>(
        &self,
        ns: &str,
        name: &str,
        key: &str,
        entry: &KvEntry,
        w: &WriteOpts<'_>,
    ) -> ApiResult<Option<DeleteOutcome<K>>> {
        self.ensure_rbac_fresh().await?;
        check(
            &*self.authz,
            &AuthzAttributes {
                identity: w.identity,
                verb: "unsafe-delete-ignore-read-errors",
                resource_request: true,
                api_group: K::DEF.group,
                resource: K::DEF.resource,
                subresource: "",
                namespace: ns,
                name,
                path: "",
            },
        )?;
        if !w.dry_run {
            let side = delete_side_ops::<K>(ns, name, key, &[]);
            if self
                .write_with::<K>(
                    name,
                    key,
                    ExpectRev::Exact(entry.mod_rev),
                    WriteOp::Delete,
                    &side,
                )
                .await?
                .is_none()
            {
                return Ok(None);
            }
        }
        let mut obj = K::default();
        let meta = obj.meta_mut();
        name.clone_into(&mut meta.name);
        ns.clone_into(&mut meta.namespace);
        meta.resource_version = rv_string(entry.mod_rev);
        obj.stamp_type_meta();
        Ok(Some(DeleteOutcome::Deleted(obj)))
    }

    /// First DELETE of a namespace: `deletionTimestamp` + `Terminating`,
    /// never removed from storage here. `Ok(None)` = CAS race.
    async fn start_terminating<K: ApiKind>(
        &self,
        name: &str,
        key: &str,
        entry: &KvEntry,
        mut obj: K,
        opts: &DeleteOptions,
        w: &WriteOpts<'_>,
    ) -> ApiResult<Option<DeleteOutcome<K>>> {
        obj.start_terminating(self.now());
        apply_gc_finalizers(obj.meta_mut(), opts, K::ORPHAN_DEPENDENTS_BY_DEFAULT);
        if !w.dry_run {
            let value = encode_stored(&mut obj)?;
            let Some(rev) = self
                .write::<K>(
                    name,
                    key,
                    ExpectRev::Exact(entry.mod_rev),
                    put_value::<K>(value),
                )
                .await?
            else {
                return Ok(None);
            };
            obj.meta_mut().resource_version = rv_string(rev);
        }
        obj.stamp_type_meta();
        Ok(Some(DeleteOutcome::Pending(obj)))
    }

    #[allow(clippy::too_many_arguments)]
    async fn delete_once<K: ApiKind>(
        &self,
        ns: &str,
        name: &str,
        key: &str,
        entry: &KvEntry,
        mut obj: K,
        opts: &DeleteOptions,
        w: &WriteOpts<'_>,
    ) -> ApiResult<Option<DeleteOutcome<K>>> {
        let now = self.now();
        let plan = before_delete(&mut obj, opts, now);
        if plan.pending {
            obj.stamp_type_meta();
            return Ok(Some(DeleteOutcome::Pending(obj)));
        }
        let gc_changed = apply_gc_finalizers(obj.meta_mut(), opts, K::ORPHAN_DEPENDENTS_BY_DEFAULT);
        let mut expect = entry.mod_rev;
        if plan.graceful || gc_changed || !obj.meta().finalizers.is_empty() {
            let pending_finalizers = !obj.meta().finalizers.is_empty();
            if !plan.graceful && !pending_finalizers {
                // errDeleteNow: fall through to the immediate delete.
            } else {
                if !plan.graceful {
                    mark_as_deleting(obj.meta_mut(), now);
                }
                let rev = if w.dry_run {
                    entry.mod_rev
                } else {
                    let value = encode_stored(&mut obj)?;
                    if value == entry.value {
                        entry.mod_rev
                    } else {
                        match self
                            .write::<K>(
                                name,
                                key,
                                ExpectRev::Exact(entry.mod_rev),
                                put_value::<K>(value),
                            )
                            .await?
                        {
                            Some(r) => r,
                            None => return Ok(None),
                        }
                    }
                };
                obj.meta_mut().resource_version = rv_string(rev);
                if pending_finalizers || plan.grace > 0 {
                    obj.stamp_type_meta();
                    return Ok(Some(DeleteOutcome::Pending(obj)));
                }
                expect = rev;
            }
        }
        if !w.dry_run {
            // A removed Service releases every value it still owns in the
            // same atomic batch as its own (fenced) delete.
            let plan = match obj.service() {
                Some(svc) => self.release_plan(svc).await?,
                None => SvcPlan::default(),
            };
            let side = delete_side_ops::<K>(ns, name, key, &plan.ops);
            let out = self
                .write_with::<K>(name, key, ExpectRev::Exact(expect), WriteOp::Delete, &side)
                .await;
            match out {
                Ok(Some(_)) => {}
                // CAS race (the object or a reservation moved): re-read;
                // caller preconditions are re-checked on the fresh object.
                Ok(None) => return Ok(None),
                Err(e) if e.code() == 404 => return Err(ApiError::not_found(qr::<K>(), name)),
                Err(e) => return Err(e),
            }
        }
        obj.stamp_type_meta();
        Ok(Some(DeleteOutcome::Deleted(obj)))
    }

    /// DELETE on a collection: deletes every selected object (missing ones
    /// are skipped) and returns them.
    pub async fn delete_collection<K: ApiKind>(
        &self,
        ns: &str,
        list: &ListParams,
        opts: &DeleteOptions,
        w: &WriteOpts<'_>,
    ) -> ApiResult<(ListMeta, Vec<K>)> {
        let (meta, items) = self.list::<K>(ns, list).await?;
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let (ins, name) = (item.meta().namespace.clone(), item.meta().name.clone());
            match Box::pin(self.delete::<K>(&ins, &name, opts, w)).await {
                Ok(o) => {
                    let mut o = o.into_inner();
                    clear_type_meta(&mut o);
                    out.push(o);
                }
                Err(e) if e.code() == 404 => {}
                Err(e) => return Err(e),
            }
        }
        Ok((meta, out))
    }

    // -----------------------------------------------------------------------
    // LIST
    // -----------------------------------------------------------------------

    /// LIST: returns the list metadata and the (type-meta-less) items.
    pub async fn list<K: ApiKind>(
        &self,
        ns: &str,
        p: &ListParams,
    ) -> ApiResult<(ListMeta, Vec<K>)> {
        validate_list_params(p)?;
        let sel = Selectors::parse::<K>(&p.label_selector, &p.field_selector)?;
        let prefix = K::DEF.collection_prefix(ns);
        let (at, start_from) = self.list_start(p, &prefix).await?;
        let limit = usize::try_from(p.limit).unwrap_or(0);
        let is_continuation = start_from.is_some();
        let legacy_prefix = K::DEF.legacy_collection_prefix(ns);
        let mut fresh_retries = 0u8;
        let (pinned, cont, items) = 'fresh: loop {
            let mut start_after = start_from.clone();
            // The revision every read of this LIST is pinned at. A fresh
            // (`at = None`) LIST over a kind with a legacy prefix pins the
            // primary read at the legacy probe's snapshot revision even when
            // the probe is empty, so a legacy-only object committed between
            // the two reads is either in the snapshot or strictly after the
            // returned `resourceVersion` (a watch resumed from it sees it).
            let mut snapshot = at;
            if let Some(legacy_prefix) = legacy_prefix.as_deref() {
                let start_rel = start_after.as_deref().map(|b| rel_key(b, &prefix));
                let legacy_start = start_rel
                    .as_deref()
                    .map(|r| format!("{legacy_prefix}{r}").into_bytes());
                let probe = self
                    .store
                    .list_page(legacy_prefix.as_bytes(), legacy_start.as_deref(), limit, at)
                    .await
                    .map_err(|e| list_store_error::<K>(&e))?;
                if !probe.entries.is_empty() {
                    let rev = at.unwrap_or(probe.rev);
                    let merged = self
                        .list_merged_with_legacy::<K>(
                            &prefix,
                            legacy_prefix,
                            rev,
                            start_rel.as_deref(),
                            probe,
                            &sel,
                            limit,
                        )
                        .await;
                    match merged {
                        Err(e) if e.reprobes(at, &mut fresh_retries) => continue 'fresh,
                        other => return other.map_err(MergedListError::into_api::<K>),
                    }
                }
                snapshot = Some(at.unwrap_or(probe.rev));
            }
            let mut items: Vec<K> = Vec::new();
            let mut pinned = snapshot;
            let mut cont: Option<String> = None;
            let mut first_page = true;
            loop {
                let page_limit = if limit == 0 {
                    0
                } else {
                    (limit - items.len()).max(1)
                };
                let page = match self
                    .store
                    .list_page(
                        prefix.as_bytes(),
                        start_after.as_deref(),
                        page_limit,
                        pinned,
                    )
                    .await
                {
                    Ok(page) => page,
                    // The probe revision was compacted between the two
                    // reads of a fresh LIST: re-probe at a newer head.
                    Err(StoreError::Compacted { .. })
                        if first_page
                            && at.is_none()
                            && snapshot.is_some()
                            && fresh_retries < FRESH_LIST_RETRIES =>
                    {
                        fresh_retries += 1;
                        continue 'fresh;
                    }
                    Err(e) => return Err(list_store_error::<K>(&e)),
                };
                first_page = false;
                pinned = Some(page.rev);
                let mut last_key: Option<Bytes> = None;
                let n = page.entries.len();
                for (i, e) in page.entries.iter().enumerate() {
                    let mut obj = decode_stored::<K>(e)?;
                    last_key = Some(e.key.clone());
                    if sel.matches(&obj) {
                        clear_type_meta(&mut obj);
                        items.push(obj);
                        if limit > 0 && items.len() >= limit {
                            if i + 1 < n || page.continue_after.is_some() {
                                cont = Some(rel_key(&e.key, &prefix));
                            }
                            break;
                        }
                    }
                }
                if cont.is_some()
                    || page.continue_after.is_none()
                    || (limit > 0 && items.len() >= limit)
                {
                    break;
                }
                start_after = page
                    .continue_after
                    .map(|b| b.to_vec())
                    .or_else(|| last_key.map(|b| b.to_vec()));
            }
            break 'fresh (pinned, cont, items);
        };
        let rev = pinned.unwrap_or_else(|| self.store.current_revision());
        let mut meta = ListMeta {
            resource_version: rv_string(rev),
            ..ListMeta::default()
        };
        if let Some(start) = cont {
            if sel.is_everything() && !(legacy_prefix.is_some() && is_continuation) {
                meta.remaining_item_count = self.count_after(&prefix, &start, rev).await?;
            }
            meta.continue_ = encode_continue(rev, &start);
        }
        Ok((meta, items))
    }

    /// Upgrade-safe bounded two-way sorted merge `LIST` across the unified
    /// primary prefix and unexpired pre-upgrade entries under `legacy_prefix`
    /// at a single pinned revision `rev` (primary keys always win over
    /// shadowed legacy keys).
    ///
    /// Both prefixes seek directly from `start_after_rel` and fetch bounded
    /// chunks (`limit` at a time, refilling only as shadowed duplicates or
    /// selector misses consume entries), avoiding `O(N^2)` full-prefix rescans
    /// under paginated traversal.
    #[allow(clippy::too_many_arguments)]
    async fn list_merged_with_legacy<K: ApiKind>(
        &self,
        prefix: &str,
        legacy_prefix: &str,
        rev: Revision,
        start_after_rel: Option<&str>,
        legacy_probe: ListPage,
        sel: &Selectors,
        limit: usize,
    ) -> Result<(ListMeta, Vec<K>), MergedListError> {
        let mut primary_cur = PrefixCursor::new(prefix, rev, start_after_rel);
        let mut legacy_cur = PrefixCursor::from_page(legacy_prefix, rev, legacy_probe);
        let mut items = Vec::new();
        let mut cont: Option<String> = None;

        loop {
            let want = if limit == 0 {
                0
            } else {
                (limit - items.len()).max(1)
            };
            primary_cur.ensure_buf::<S>(&self.store, want).await?;
            legacy_cur.ensure_buf::<S>(&self.store, want).await?;

            let next_entry = match (primary_cur.buf.front(), legacy_cur.buf.front()) {
                (Some((pr, _)), Some((lr, _))) => match pr.cmp(lr) {
                    core::cmp::Ordering::Less => primary_cur.buf.pop_front(),
                    core::cmp::Ordering::Greater => legacy_cur.buf.pop_front(),
                    core::cmp::Ordering::Equal => {
                        // Primary key always shadows duplicate legacy key.
                        let _ = legacy_cur.buf.pop_front();
                        primary_cur.buf.pop_front()
                    }
                },
                (Some(_), None) => primary_cur.buf.pop_front(),
                (None, Some(_)) => legacy_cur.buf.pop_front(),
                (None, None) => None,
            };

            let Some((rel, entry)) = next_entry else {
                break;
            };
            let mut obj = decode_stored::<K>(&entry).map_err(MergedListError::Api)?;
            if sel.matches(&obj) {
                clear_type_meta(&mut obj);
                items.push(obj);
                if limit > 0 && items.len() >= limit {
                    let has_more = !primary_cur.buf.is_empty()
                        || !primary_cur.exhausted
                        || !legacy_cur.buf.is_empty()
                        || !legacy_cur.exhausted;
                    if has_more {
                        cont = Some(rel);
                    }
                    break;
                }
            }
        }

        // If we are issuing a fresh continue token on page 1 and neither
        // prefix individually exceeded `limit` (e.g. 1 primary + 1 legacy with
        // `limit=1`), pin `rev` via a limit-1 read on their common prefix so
        // store-side snapshot leases are created before page 2 resumes.
        if start_after_rel.is_none()
            && cont.is_some()
            && !primary_cur.saw_more
            && !legacy_cur.saw_more
        {
            let common = common_prefix(prefix, legacy_prefix);
            self.store
                .list_page(common.as_bytes(), None, 1, Some(rev))
                .await?;
        }

        let mut meta = ListMeta {
            resource_version: rv_string(rev),
            ..ListMeta::default()
        };
        if let Some(start) = cont {
            meta.continue_ = encode_continue(rev, &start);
        }
        Ok((meta, items))
    }

    /// Objects after `rel` at `rev`, counted with one read bounded by
    /// [`REMAINING_COUNT_BUDGET`]; `None` (field omitted) past the budget.
    pub(crate) async fn count_after(
        &self,
        prefix: &str,
        rel: &str,
        rev: Revision,
    ) -> ApiResult<Option<i64>> {
        let key = format!("{prefix}{rel}");
        let page = self
            .store
            .list_page(
                prefix.as_bytes(),
                Some(key.as_bytes()),
                REMAINING_COUNT_BUDGET + 1,
                Some(rev),
            )
            .await
            .map_err(|e| ApiError::store(gr("", ""), "", &e))?;
        let n = page.entries.len();
        if n > REMAINING_COUNT_BUDGET || page.continue_after.is_some() {
            return Ok(None);
        }
        Ok(i64::try_from(n).ok())
    }

    pub(crate) async fn list_start(
        &self,
        p: &ListParams,
        prefix: &str,
    ) -> ApiResult<(Option<Revision>, Option<Vec<u8>>)> {
        if !p.continue_token.is_empty() {
            if !p.resource_version.is_empty() && p.resource_version != "0" {
                return Err(ApiError::bad_request(
                    "specifying resource version is not allowed when using continue",
                ));
            }
            let (rev, rel) = decode_continue(&p.continue_token)?;
            if rev < self.store.compacted_revision() {
                return Err(ApiError::expired(CONTINUE_EXPIRED));
            }
            return Ok((Some(rev), Some(format!("{prefix}{rel}").into_bytes())));
        }
        let at = match (p.resource_version.as_str(), p.resource_version_match) {
            ("", _) => {
                self.read_barrier("").await?;
                None
            }
            ("0", _) => None,
            (raw, m) => {
                let r = parse_rv(raw)?.unwrap_or(Revision(0));
                let exact = m == ResourceVersionMatch::Exact
                    || (m == ResourceVersionMatch::Unset && p.limit > 0);
                if exact {
                    if r < self.store.compacted_revision() {
                        return Err(ApiError::expired(format!(
                            "too old resource version: {} ({})",
                            r.get(),
                            self.store.compacted_revision().get()
                        )));
                    }
                    self.check_not_too_large(r)?;
                    Some(r)
                } else {
                    self.check_not_too_large(r)?;
                    None
                }
            }
        };
        Ok((at, None))
    }
}

/// `ValidateListOptions` (non-watch): `422 meta.k8s.io ListOptions`.
pub fn validate_list_params(p: &ListParams) -> ApiResult<()> {
    let mut errs = ErrorList::new();
    let path = FieldPath::new("resourceVersionMatch");
    if p.resource_version_match != ResourceVersionMatch::Unset {
        if p.resource_version.is_empty() {
            errs.push(rk_api_meta::validation::FieldError::forbidden(
                &path,
                "resourceVersionMatch is forbidden unless resourceVersion is provided",
            ));
        }
        if !p.continue_token.is_empty() {
            errs.push(rk_api_meta::validation::FieldError::forbidden(
                &path,
                "resourceVersionMatch is forbidden when continue is provided",
            ));
        }
        if p.resource_version_match == ResourceVersionMatch::Exact && p.resource_version == "0" {
            errs.push(rk_api_meta::validation::FieldError::forbidden(
                &path,
                "resourceVersionMatch \"exact\" is forbidden for resourceVersion \"0\"",
            ));
        }
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(ApiError::invalid("meta.k8s.io", "ListOptions", "", &errs))
    }
}

/// `422` for an update without `metadata.resourceVersion` on a kind that
/// disallows unconditional updates (upstream reports the plural resource
/// as the kind).
#[cold]
#[inline(never)]
pub(crate) fn unconditional_update_invalid<K: ApiKind>(name: &str) -> ApiError {
    let mut errs = ErrorList::new();
    errs.push(rk_api_meta::validation::FieldError::invalid(
        &FieldPath::new("metadata").child("resourceVersion"),
        0_i64,
        "must be specified for an update",
    ));
    ApiError::invalid(K::DEF.group, K::DEF.resource, name, &errs)
}

/// Upstream `410 Expired` message for a compacted `continue` token.
pub const CONTINUE_EXPIRED: &str = "The provided continue parameter is too old to display a consistent list result. You can start a new list without the continue parameter, or use the continue token in this response to retrieve the remainder of the results. Continuing with the provided token results in an inconsistent list - objects that were created, modified, or deleted between the time the first chunk was returned and now may show up in the list.";

/// Re-probes a fresh dual-prefix `LIST` whose probe revision was compacted
/// before the primary read could be pinned at it.
const FRESH_LIST_RETRIES: u8 = 3;

fn list_store_error<K: ApiKind>(e: &StoreError) -> ApiError {
    match e {
        StoreError::Compacted {
            requested,
            compacted,
        } => ApiError::expired(format!(
            "too old resource version: {} ({})",
            requested.get(),
            compacted.get()
        )),
        other => ApiError::store(qr::<K>(), "", other),
    }
}

pub(crate) fn rel_key(key: &[u8], prefix: &str) -> String {
    let rel = key.strip_prefix(prefix.as_bytes()).unwrap_or(key);
    String::from_utf8_lossy(rel).into_owned()
}

/// Companion batch ops for deleting a key on a resource that may also have a
/// pre-upgrade legacy prefix:
/// - Deleting the primary key atomically deletes any shadowed legacy key in
///   the same revision-checked batch (`ExpectRev::Any`, a store no-op when
///   absent).
/// - Deleting a legacy key fences the primary key as `ExpectRev::Absent` so a
///   concurrently migrated/created primary key forces a CAS retry instead of
///   deleting only the shadowed legacy entry.
fn delete_side_ops<K: ApiKind>(ns: &str, name: &str, key: &str, extra: &[BatchOp]) -> Vec<BatchOp> {
    let companion = K::DEF.legacy_key(ns, name).map(|legacy| {
        if key == legacy {
            let primary = K::DEF.key(ns, name);
            BatchOp {
                key: Bytes::copy_from_slice(primary.as_bytes()),
                op: WriteOp::Delete,
                expect: ExpectRev::Absent,
            }
        } else {
            BatchOp {
                key: Bytes::copy_from_slice(legacy.as_bytes()),
                op: WriteOp::Delete,
                expect: ExpectRev::Any,
            }
        }
    });
    let mut ops = Vec::with_capacity(extra.len() + usize::from(companion.is_some()));
    if let Some(op) = companion {
        ops.push(op);
    }
    ops.extend_from_slice(extra);
    ops
}

/// Failure of [`ApiPipeline::list_merged_with_legacy`]: raw store errors stay
/// typed so a fresh LIST can re-probe on [`StoreError::Compacted`].
enum MergedListError {
    Store(StoreError),
    Api(ApiError),
}

impl MergedListError {
    /// The probe revision of a fresh (`at = None`) LIST was compacted before
    /// its merged reads finished: re-probe at a newer head exactly like an
    /// empty probe (bounded by [`FRESH_LIST_RETRIES`], counted in `retries`).
    fn reprobes(&self, at: Option<Revision>, retries: &mut u8) -> bool {
        let retry = matches!(self, MergedListError::Store(StoreError::Compacted { .. }))
            && at.is_none()
            && *retries < FRESH_LIST_RETRIES;
        *retries += u8::from(retry);
        retry
    }

    fn into_api<K: ApiKind>(self) -> ApiError {
        match self {
            MergedListError::Store(e) => list_store_error::<K>(&e),
            MergedListError::Api(e) => e,
        }
    }
}

impl From<StoreError> for MergedListError {
    fn from(e: StoreError) -> Self {
        MergedListError::Store(e)
    }
}

struct PrefixCursor {
    prefix: String,
    rev: Revision,
    start_after: Option<Vec<u8>>,
    buf: VecDeque<(String, KvEntry)>,
    exhausted: bool,
    saw_more: bool,
}

impl PrefixCursor {
    fn new(prefix: &str, rev: Revision, start_after_rel: Option<&str>) -> Self {
        Self {
            prefix: prefix.to_owned(),
            rev,
            start_after: start_after_rel.map(|r| format!("{prefix}{r}").into_bytes()),
            buf: VecDeque::new(),
            exhausted: false,
            saw_more: false,
        }
    }

    fn from_page(prefix: &str, rev: Revision, page: ListPage) -> Self {
        let saw_more = page.continue_after.is_some();
        let last_key = page.entries.last().map(|e| e.key.to_vec());
        let buf = page
            .entries
            .into_iter()
            .map(|e| (rel_key(&e.key, prefix), e))
            .collect();
        let (start_after, exhausted) = match page.continue_after {
            Some(k) => (Some(k.to_vec()), false),
            None => (last_key, true),
        };
        Self {
            prefix: prefix.to_owned(),
            rev,
            start_after,
            buf,
            exhausted,
            saw_more,
        }
    }

    async fn ensure_buf<S: KvStore>(
        &mut self,
        store: &S,
        batch_size: usize,
    ) -> Result<(), StoreError> {
        if !self.buf.is_empty() || self.exhausted {
            return Ok(());
        }
        let page = store
            .list_page(
                self.prefix.as_bytes(),
                self.start_after.as_deref(),
                batch_size,
                Some(self.rev),
            )
            .await?;
        if page.continue_after.is_some() {
            self.saw_more = true;
        }
        let last_key = page.entries.last().map(|e| e.key.to_vec());
        for e in page.entries {
            let rel = rel_key(&e.key, &self.prefix);
            self.buf.push_back((rel, e));
        }
        match page.continue_after {
            Some(k) => self.start_after = Some(k.to_vec()),
            None => {
                self.start_after = last_key;
                self.exhausted = true;
            }
        }
        Ok(())
    }
}

fn common_prefix<'a>(a: &'a str, b: &str) -> &'a str {
    let mut cut = a.bytes().zip(b.bytes()).take_while(|(x, y)| x == y).count();
    while !a.is_char_boundary(cut) {
        cut -= 1;
    }
    a.get(..cut).unwrap_or("")
}

/// Merges primary and legacy prefix entries by relative key (`{ns}/{name}` or
/// `{name}`), with primary entries always taking precedence over legacy ones.
fn merge_primary_and_legacy(
    prefix: &str,
    primary: Vec<KvEntry>,
    legacy_prefix: &str,
    legacy: Vec<KvEntry>,
) -> std::collections::BTreeMap<String, KvEntry> {
    let mut merged = std::collections::BTreeMap::new();
    for e in legacy {
        merged.insert(rel_key(&e.key, legacy_prefix), e);
    }
    for e in primary {
        merged.insert(rel_key(&e.key, prefix), e);
    }
    merged
}

/// Opaque `continue` token (`storage.EncodeContinue`).
#[must_use]
pub fn encode_continue(rev: Revision, rel_key: &str) -> String {
    let mut start = String::with_capacity(rel_key.len() + 1);
    start.push_str(rel_key);
    start.push('\u{0}');
    let start = serde_json::Value::String(start).to_string();
    let json = format!(
        r#"{{"v":"meta.k8s.io/v1","rv":{},"start":{start}}}"#,
        rev.get()
    );
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json)
}

/// Inverse of [`encode_continue`].
pub fn decode_continue(token: &str) -> ApiResult<(Revision, String)> {
    let bad = |why: &str| ApiError::bad_request(format!("continue key is not valid: {why}"));
    let trimmed = token.trim_end_matches('=');
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(trimmed)
        .map_err(|_err| bad("illegal base64 data"))?;
    let v: serde_json::Value = serde_json::from_slice(&raw).map_err(|_err| bad("invalid JSON"))?;
    if v.get("v").and_then(serde_json::Value::as_str) != Some("meta.k8s.io/v1") {
        return Err(bad("server does not recognize this encoded version"));
    }
    let rv = v
        .get("rv")
        .and_then(serde_json::Value::as_u64)
        .filter(|r| *r > 0)
        .ok_or_else(|| bad("incorrect encoded start resourceVersion (version meta.k8s.io/v1)"))?;
    let start = v
        .get("start")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| bad("encoded start key empty (version meta.k8s.io/v1)"))?;
    let start = start.strip_suffix('\u{0}').unwrap_or(start);
    if start.starts_with('/') || start.split('/').any(|seg| seg == "..") {
        return Err(bad("path traversal attempt detected"));
    }
    Ok((Revision(rv), start.to_owned()))
}

/// `rest.EnsureObjectNamespaceMatchesRequestNamespace`.
pub(crate) fn ensure_namespace<K: ApiKind>(ns: &str, obj: &mut K) -> ApiResult<()> {
    let m = obj.meta_mut();
    if !K::DEF.namespaced {
        m.namespace.clear();
        return Ok(());
    }
    if m.namespace.is_empty() {
        ns.clone_into(&mut m.namespace);
    } else if m.namespace != ns {
        return Err(ApiError::bad_request(
            "the namespace of the provided object does not match the namespace sent on the request",
        ));
    }
    Ok(())
}

pub(crate) fn invalid<K: ApiKind>(name: &str, errs: &ErrorList) -> ApiError {
    ApiError::invalid(K::DEF.group, K::DEF.kind, name, errs)
}

/// Clears `apiVersion` / `kind` (list items carry none).
pub(crate) fn clear_type_meta<K: ApiKind>(obj: &mut K) {
    let tm = obj.type_meta_mut();
    tm.api_version.clear();
    tm.kind.clear();
}

/// `rest.BeforeCreate` validation (after [`ApiPipeline::prepare_create`]).
pub(crate) fn validate_create<K: ApiKind>(obj: &K) -> ApiResult<()> {
    let errs = obj.validate();
    if errs.is_empty() {
        Ok(())
    } else {
        Err(invalid::<K>(&obj.meta().name, &errs))
    }
}

/// `rest.BeforeUpdate` + the mode's `PrepareForUpdate`.
pub(crate) fn before_update<K: ApiKind>(old: &K, new: K, mode: UpdateMode) -> ApiResult<K> {
    let mut new = match mode {
        UpdateMode::Main | UpdateMode::Scale => {
            let mut n = new;
            let generation = old.meta().generation;
            n.meta_mut().generation = generation;
            n.prepare_for_update(old);
            if K::DEF.tracks_generation && !n.spec_eq(old) {
                n.meta_mut().generation = generation + 1;
            }
            n
        }
        UpdateMode::Status => status_base(old, new),
        UpdateMode::Approval => approval_base(old, new),
        UpdateMode::Finalize => {
            let mut n = new;
            n.meta_mut().generation = old.meta().generation;
            n.adopt_status(old);
            n
        }
    };
    fill_identity(new.meta_mut(), old.meta());
    let errs = match mode {
        UpdateMode::Main | UpdateMode::Scale => new.validate_update(old),
        UpdateMode::Status => new.validate_status_update(old),
        UpdateMode::Finalize => new.validate_finalize_update(old),
        UpdateMode::Approval => new.validate_approval_update(old),
    };
    if !errs.is_empty() {
        return Err(invalid::<K>(&new.meta().name, &errs));
    }
    Ok(new)
}

#[cold]
#[inline(never)]
fn signer_forbidden(verb: &str, signer: &str) -> ApiError {
    let action = if verb == "approve" { "approve" } else { "sign" };
    ApiError::forbidden(
        crate::error::gr("certificates.k8s.io", "certificatesigningrequests"),
        "",
        &format!("user not permitted to {action} requests with signerName {signer:?}"),
    )
}

/// The object an `/approval` write stores: `old` with the request's
/// approval conditions (upstream `csrApprovalStrategy.PrepareForUpdate`).
fn approval_base<K: ApiKind>(old: &K, mut new: K) -> K {
    let rv = core::mem::take(&mut new.meta_mut().resource_version);
    let mut base = old.clone();
    base.adopt_approval(&new);
    base.meta_mut().resource_version = rv;
    base
}

/// The object a `/status` write stores: `old` with the request's status
/// (and, under a [`ApiKind::STATUS_RESET`] strategy, the request's metadata
/// minus the reset paths).
fn status_base<K: ApiKind>(old: &K, mut new: K) -> K {
    let rv = core::mem::take(&mut new.meta_mut().resource_version);
    let mut base = old.clone();
    base.adopt_status(&new);
    if let Some(reset) = K::STATUS_RESET {
        *base.meta_mut() = status_reset_meta(core::mem::take(new.meta_mut()), old.meta(), reset);
    }
    base.meta_mut().resource_version = rv;
    base
}

/// The status strategy keeps only `spec` (and the listed metadata paths):
/// metadata comes from the request.
fn status_reset_meta(
    mut meta: rk_api_meta::ObjectMeta,
    old: &rk_api_meta::ObjectMeta,
    reset: &[&[&str]],
) -> rk_api_meta::ObjectMeta {
    meta.generation = old.generation;
    for path in reset {
        match *path {
            ["metadata", field] => keep_meta_field(&mut meta, old, field),
            ["metadata", "annotations", key] => keep_annotation_key(&mut meta, old, key),
            _ => {}
        }
    }
    meta
}

/// Restores a single `metadata.annotations[key]` entry from the stored object.
fn keep_annotation_key(
    meta: &mut rk_api_meta::ObjectMeta,
    old: &rk_api_meta::ObjectMeta,
    key: &str,
) {
    match old.annotations.as_ref().and_then(|a| a.get(key)) {
        Some(v) => {
            meta.annotations
                .get_or_insert_with(Default::default)
                .insert(key.to_owned(), v.clone());
        }
        None => {
            if let Some(a) = meta.annotations.as_mut() {
                a.remove(key);
                if a.is_empty() {
                    meta.annotations = None;
                }
            }
        }
    }
}

/// Restores `metadata.<field>` of a `/status` write from the stored object
/// (a status strategy's metadata reset path).
fn keep_meta_field(meta: &mut rk_api_meta::ObjectMeta, old: &rk_api_meta::ObjectMeta, field: &str) {
    match field {
        "labels" => meta.labels.clone_from(&old.labels),
        "annotations" => meta.annotations.clone_from(&old.annotations),
        "ownerReferences" => meta.owner_references.clone_from(&old.owner_references),
        "finalizers" => meta.finalizers.clone_from(&old.finalizers),
        "deletionTimestamp" => meta.deletion_timestamp = old.deletion_timestamp,
        _ => {}
    }
}

/// `IgnoreManagedFieldsTimestampsTransformer`: when a tracked write leaves
/// the object semantically unchanged (typed equality, so `2048Mi` equals a
/// stored `2Gi`) and its managed fields differ from the stored ones only in
/// `time`, the stored managed fields are kept, so the write is a true no-op
/// (no new `resourceVersion` once the bytes match).
fn keep_managed_timestamps<K: ApiKind>(new: &mut K, old: &K) {
    let (nm, om) = (&new.meta().managed_fields, &old.meta().managed_fields);
    let same_but_time = nm.len() == om.len()
        && nm != om
        && nm.iter().zip(om).all(|(a, b)| {
            a.manager == b.manager
                && a.operation == b.operation
                && a.api_version == b.api_version
                && a.fields_type == b.fields_type
                && a.fields_v1 == b.fields_v1
                && a.subresource == b.subresource
        });
    if !same_but_time {
        return;
    }
    // Compare everything but the type meta, resourceVersion and managed
    // fields (rare path: only reached when just the timestamps differ).
    let mut probe = old.clone();
    probe.type_meta_mut().clone_from(new.type_meta_mut());
    probe
        .meta_mut()
        .resource_version
        .clone_from(&new.meta().resource_version);
    probe
        .meta_mut()
        .managed_fields
        .clone_from(&new.meta().managed_fields);
    if probe == *new {
        new.meta_mut()
            .managed_fields
            .clone_from(&old.meta().managed_fields);
    }
}

fn fill_identity(new: &mut rk_api_meta::ObjectMeta, old: &rk_api_meta::ObjectMeta) {
    if new.uid.is_empty() {
        new.uid.clone_from(&old.uid);
    }
    if !old.creation_timestamp.is_zero() {
        new.creation_timestamp = old.creation_timestamp;
    }
    if old.deletion_timestamp.is_some() {
        new.deletion_timestamp = old.deletion_timestamp;
    }
    if old.deletion_grace_period_seconds.is_some() && new.deletion_grace_period_seconds.is_none() {
        new.deletion_grace_period_seconds = old.deletion_grace_period_seconds;
    }
    new.managed_fields.clone_from(&old.managed_fields);
    new.self_link.clear();
}

/// `genericregistry.ShouldDeleteDuringUpdate` (+ the namespace variant).
pub(crate) fn should_delete_during_update<K: ApiKind>(new: &K, old: &K) -> bool {
    new.meta().finalizers.is_empty()
        && old.meta().deletion_timestamp.is_some()
        && old
            .meta()
            .deletion_grace_period_seconds
            .is_none_or(|g| g == 0)
        && new.deletable_on_update()
}

/// DELETE preconditions (`storage.Preconditions.Check`).
pub(crate) fn check_preconditions<K: ApiKind>(obj: &K, opts: &DeleteOptions) -> ApiResult<()> {
    let Some(p) = opts.preconditions.as_deref() else {
        return Ok(());
    };
    let m = obj.meta();
    if let Some(uid) = p.uid.as_deref() {
        if uid != m.uid {
            return Err(ApiError::precondition_uid(
                K::DEF.group,
                K::DEF.kind,
                &m.name,
                uid,
                &m.uid,
            ));
        }
    }
    if let Some(rv) = p.resource_version.as_deref() {
        if rv != m.resource_version {
            return Err(ApiError::precondition_rv(
                K::DEF.group,
                K::DEF.kind,
                &m.name,
                rv,
                &m.resource_version,
            ));
        }
    }
    Ok(())
}

/// Outcome of `rest.BeforeDelete`.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct DeletePlan {
    pub(crate) graceful: bool,
    pub(crate) pending: bool,
    pub(crate) grace: i64,
}

/// `rest.BeforeDelete` (graceful deletion bookkeeping).
///
/// A negative `gracePeriodSeconds` is normalized to `1` first (upstream:
/// "Negative values will be treated as the value `1s` on the delete path"),
/// so it can only shorten a pending grace period to one second. A shortened
/// `deletionTimestamp` is never moved into the past (clamped to `now`) and
/// all timestamp arithmetic saturates.
pub(crate) fn before_delete<K: ApiKind>(
    obj: &mut K,
    opts: &DeleteOptions,
    now: Time,
) -> DeletePlan {
    let requested = opts.grace_period_seconds.map(|g| if g < 0 { 1 } else { g });
    if let Some(ts) = obj.meta().deletion_timestamp {
        let Some(cur) = obj.meta().deletion_grace_period_seconds.filter(|g| *g != 0) else {
            return DeletePlan::default();
        };
        return match requested {
            Some(p) if p < cur => {
                let shortened = ts
                    .unix_seconds()
                    .saturating_sub(cur)
                    .saturating_add(p)
                    .max(now.unix_seconds());
                let m = obj.meta_mut();
                m.deletion_timestamp = Some(Time::from_unix_seconds(shortened));
                m.deletion_grace_period_seconds = Some(p);
                DeletePlan {
                    graceful: true,
                    pending: false,
                    grace: p,
                }
            }
            _ => DeletePlan {
                graceful: false,
                pending: true,
                grace: cur,
            },
        };
    }
    let Some(period) = obj.graceful_delete_seconds(requested) else {
        return DeletePlan::default();
    };
    let m = obj.meta_mut();
    m.deletion_timestamp = Some(Time::from_unix_seconds(
        now.unix_seconds().saturating_add(period),
    ));
    m.deletion_grace_period_seconds = Some(period);
    if m.generation > 0 {
        m.generation += 1;
    }
    DeletePlan {
        graceful: true,
        pending: false,
        grace: period,
    }
}

/// `markAsDeleting`.
pub(crate) fn mark_as_deleting(m: &mut rk_api_meta::ObjectMeta, now: Time) {
    if m.deletion_timestamp.is_none() && m.generation > 0 {
        m.generation += 1;
    }
    if m.deletion_timestamp.is_none_or(|ts| ts > now) {
        m.deletion_timestamp = Some(now);
    }
    m.deletion_grace_period_seconds = Some(0);
}

/// `orphan` finalizer.
pub const FINALIZER_ORPHAN: &str = "orphan";
/// `foregroundDeletion` finalizer.
pub const FINALIZER_FOREGROUND: &str = "foregroundDeletion";

/// `deletionFinalizersForGarbageCollection`; `true` when the set changed.
/// `default_orphan` is the strategy's `DefaultGarbageCollectionPolicy ==
/// OrphanDependents` (`shouldOrphanDependents`): without an explicit policy
/// or an existing GC finalizer the dependents are orphaned.
pub(crate) fn apply_gc_finalizers(
    m: &mut rk_api_meta::ObjectMeta,
    opts: &DeleteOptions,
    default_orphan: bool,
) -> bool {
    let has = |f: &str| m.finalizers.iter().any(|x| x == f);
    let policy = opts.propagation_policy.as_deref();
    let orphan = opts.orphan_dependents.unwrap_or_else(|| match policy {
        Some("Orphan") => true,
        Some("Background" | "Foreground") => false,
        _ => has(FINALIZER_ORPHAN) || (default_orphan && !has(FINALIZER_FOREGROUND)),
    });
    let foreground = if opts.orphan_dependents.is_some() {
        false
    } else {
        match policy {
            Some("Foreground") => true,
            Some("Background" | "Orphan") => false,
            _ => has(FINALIZER_FOREGROUND) && !has(FINALIZER_ORPHAN),
        }
    };
    let mut next: Vec<String> = m
        .finalizers
        .iter()
        .filter(|f| *f != FINALIZER_ORPHAN && *f != FINALIZER_FOREGROUND)
        .cloned()
        .collect();
    if orphan {
        next.push(FINALIZER_ORPHAN.to_owned());
    }
    if foreground {
        next.push(FINALIZER_FOREGROUND.to_owned());
    }
    let mut a: Vec<&String> = m.finalizers.iter().collect();
    let mut b: Vec<&String> = next.iter().collect();
    a.sort();
    a.dedup();
    b.sort();
    b.dedup();
    if a == b {
        return false;
    }
    m.finalizers = next;
    true
}

/// Shared helper for subresource handlers: the namespace of `K` in a
/// request (`""` for cluster-scoped kinds).
pub(crate) fn scope_ns<K: ApiKind>(ns: &str) -> &str {
    if K::DEF.namespaced { ns } else { "" }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_core::ConfigMap;

    #[test]
    fn continue_token_roundtrip() {
        let t = encode_continue(Revision(1_000_000_000_042), "ns/b");
        assert_eq!(
            decode_continue(&t).unwrap(),
            (Revision(1_000_000_000_042), "ns/b".to_owned())
        );
        assert!(decode_continue("!!").is_err());
        let evil = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(r#"{"v":"meta.k8s.io/v1","rv":5,"start":"../x"}"#);
        assert!(decode_continue(&evil).is_err());
    }

    #[test]
    fn rv_rendering() {
        assert_eq!(rv_string(Revision(1_000_000_000_001)), "1000000000001");
        assert_eq!(rv_string(Revision(7)), "7");
        assert_eq!(parse_rv("").unwrap(), None);
        let bad = parse_rv("notanumber").unwrap_err();
        assert_eq!(bad.code(), 400);
        assert_eq!(
            bad.message(),
            r#"resourceVersion: Invalid value: "notanumber": strconv.ParseUint: parsing "notanumber": invalid syntax"#,
        );
        let overflow = parse_rv("99999999999999999999999999").unwrap_err();
        assert_eq!(overflow.code(), 400);
        assert_eq!(
            overflow.message(),
            r#"resourceVersion: Invalid value: "99999999999999999999999999": strconv.ParseUint: parsing "99999999999999999999999999": value out of range"#,
        );
    }

    #[test]
    fn gc_finalizers() {
        let mut m = rk_api_meta::ObjectMeta::default();
        let mut o = DeleteOptions {
            propagation_policy: Some("Foreground".into()),
            ..DeleteOptions::default()
        };
        assert!(apply_gc_finalizers(&mut m, &o, false));
        assert_eq!(m.finalizers, vec![FINALIZER_FOREGROUND.to_owned()]);
        assert!(!apply_gc_finalizers(&mut m, &o, false));
        // An existing GC finalizer beats the strategy default.
        o.propagation_policy = None;
        assert!(!apply_gc_finalizers(&mut m, &o, true));
        o.propagation_policy = Some("Orphan".into());
        assert!(apply_gc_finalizers(&mut m, &o, false));
        assert_eq!(m.finalizers, vec![FINALIZER_ORPHAN.to_owned()]);
        o.propagation_policy = None;
        assert!(!apply_gc_finalizers(&mut m, &o, false));
        o.propagation_policy = Some("Background".into());
        assert!(apply_gc_finalizers(&mut m, &o, false));
        assert!(m.finalizers.is_empty());
        // `batch/v1` Jobs orphan their pods unless a policy says otherwise
        // (`jobStrategy.DefaultGarbageCollectionPolicy`).
        o.propagation_policy = None;
        assert!(apply_gc_finalizers(&mut m, &o, true));
        assert_eq!(m.finalizers, vec![FINALIZER_ORPHAN.to_owned()]);
        o.propagation_policy = Some("Background".into());
        assert!(apply_gc_finalizers(&mut m, &o, true));
        assert!(m.finalizers.is_empty());
    }

    #[test]
    fn namespace_matching() {
        let mut cm = ConfigMap::default();
        ensure_namespace("a", &mut cm).unwrap();
        assert_eq!(cm.metadata.namespace, "a");
        assert!(ensure_namespace("b", &mut cm).is_err());
    }

    /// Astra R5 P1-1: a scoped [`CreatePreconditions`] fence commits
    /// atomically with the full `create` of EXACTLY its key: a failed check
    /// is `409 Conflict` with the object still absent, a create of any other
    /// key is never fenced, and a passing check creates normally.
    #[tokio::test]
    async fn r6_p1_1_create_preconditions_fence_only_the_target_key() {
        use rk_api_core::Namespace;

        let p = ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new());
        let admin = Identity::new("admin").with_group("system:masters");
        let w = WriteOpts::new(&admin, false);
        let mut ns = Namespace::default();
        "fence".clone_into(&mut ns.metadata.name);
        Box::pin(p.create::<Namespace>("", ns, &w)).await.unwrap();
        let cm = |name: &str| {
            let mut c = ConfigMap::default();
            name.clone_into(&mut c.metadata.name);
            c
        };
        let guard = Box::pin(p.create::<ConfigMap>("fence", cm("guard"), &w))
            .await
            .unwrap();
        let guard_rev = parse_rv(&guard.metadata.resource_version).unwrap().unwrap();
        let guard_key = Bytes::from(<ConfigMap as ApiKind>::DEF.key("fence", "guard"));
        let target_key = <ConfigMap as ApiKind>::DEF.key("fence", "target");

        // Failing check (`guard` is not absent): 409, target stays absent.
        let failing = Arc::new(CreatePreconditions::new(
            target_key.clone(),
            vec![(guard_key.clone(), ExpectRev::Absent)],
        ));
        let err = with_create_preconditions(
            Arc::clone(&failing),
            Box::pin(p.create::<ConfigMap>("fence", cm("target"), &w)),
        )
        .await
        .unwrap_err();
        assert_eq!((err.code(), err.reason()), (409, "Conflict"));
        assert!(failing.applied());
        assert!(
            p.store
                .get(target_key.as_bytes(), None)
                .await
                .unwrap()
                .0
                .is_none()
        );

        // The same failing fence never touches a create of another key.
        let other = Arc::new(CreatePreconditions::new(
            target_key.clone(),
            vec![(guard_key.clone(), ExpectRev::Absent)],
        ));
        with_create_preconditions(
            Arc::clone(&other),
            Box::pin(p.create::<ConfigMap>("fence", cm("unrelated"), &w)),
        )
        .await
        .unwrap();
        assert!(!other.applied());

        // Passing check (`guard` still at its observed revision): created.
        let passing = Arc::new(CreatePreconditions::new(
            target_key.clone(),
            vec![(guard_key, ExpectRev::Exact(guard_rev))],
        ));
        let created = with_create_preconditions(
            Arc::clone(&passing),
            Box::pin(p.create::<ConfigMap>("fence", cm("target"), &w)),
        )
        .await
        .unwrap();
        assert!(passing.applied());
        assert_eq!(created.metadata.name, "target");
    }

    /// Astra R6 P1-6: an admission plugin that runs LAST (after the
    /// built-in `NamespaceLifecycle` admitted the create) mutates the
    /// namespace directly in storage, exactly like the namespace controller
    /// verifying it empty and deleting it between admission and commit.
    struct NamespaceRacer {
        store: Arc<rk_mvcc_cacher::MvccCacher>,
        ns_key: Vec<u8>,
        /// `Some(value)`: re-put the namespace (benign update); `None`:
        /// delete it (finalized + gone).
        reput: Option<Bytes>,
        calls: core::sync::atomic::AtomicUsize,
    }

    impl crate::admission::AdmissionPlugin for NamespaceRacer {
        fn validate(
            &self,
            attrs: &rk_admission::AdmissionAttributes,
            _obj: &rk_admission::AdmissionObject,
            _old: Option<&rk_admission::AdmissionObject>,
        ) -> Result<(), rk_admission::AdmissionError> {
            if attrs.gvr.resource != "configmaps" {
                return Ok(());
            }
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                let req = match &self.reput {
                    Some(v) => TxnRequest::put(self.ns_key.clone(), v.clone()),
                    None => TxnRequest::delete(self.ns_key.clone(), None),
                };
                self.store.txn_sync(req).unwrap();
            }
            Ok(())
        }
    }

    /// A pipeline with ONLY `NamespaceLifecycle` built in, plus a
    /// [`NamespaceRacer`], over a store holding namespace `race`.
    async fn racing_pipeline(
        delete_ns: bool,
    ) -> (ApiPipeline<rk_mvcc_cacher::MvccCacher>, Arc<NamespaceRacer>) {
        use rk_admission::{AdmissionConfig, BuiltinPlugin};
        use rk_api_core::Namespace;

        let p = ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new()).with_config(PipelineConfig {
            elide_noop_updates: true,
            admission: Some(AdmissionChain::with_config(
                AdmissionConfig::none().with_plugin(BuiltinPlugin::NamespaceLifecycle, true),
            )),
        });
        let admin = Identity::new("admin").with_group("system:masters");
        let mut ns = Namespace::default();
        "race".clone_into(&mut ns.metadata.name);
        Box::pin(p.create::<Namespace>("", ns, &WriteOpts::new(&admin, false)))
            .await
            .unwrap();
        let ns_key = <Namespace as ApiKind>::DEF.key("", "race").into_bytes();
        let stored = p.store.get(&ns_key, None).await.unwrap().0.unwrap();
        let racer = Arc::new(NamespaceRacer {
            store: Arc::clone(&p.store),
            ns_key,
            reput: (!delete_ns).then_some(stored.value),
            calls: core::sync::atomic::AtomicUsize::new(0),
        });
        let plugin: Arc<dyn crate::admission::AdmissionPlugin> =
            Arc::<NamespaceRacer>::clone(&racer);
        (p.with_admission_plugin(plugin), racer)
    }

    /// Astra R6 P1-6: the namespace revision observed before admission is
    /// carried into the create transaction. When the namespace is finalized
    /// and deleted after `NamespaceLifecycle` admitted a create, the commit
    /// fails atomically, the create is re-admitted against the fresh state
    /// and rejected (`404`), and NO orphan object exists under the deleted
    /// namespace. A benign namespace update in the same window merely
    /// re-admits and creates.
    #[tokio::test]
    async fn r7_p1_6_admitted_create_never_commits_after_namespace_finalization() {
        let admin = Identity::new("admin").with_group("system:masters");
        let w = WriteOpts::new(&admin, false);
        let cm = |name: &str| {
            let mut c = ConfigMap::default();
            name.clone_into(&mut c.metadata.name);
            c
        };

        // The exact race: namespace deleted between admission and commit.
        let (p, racer) = racing_pipeline(true).await;
        let err = Box::pin(p.create::<ConfigMap>("race", cm("orphan"), &w))
            .await
            .unwrap_err();
        assert_eq!(err.code(), 404, "{err:?}");
        assert_eq!(
            racer.calls.load(Ordering::SeqCst),
            1,
            "re-admission rejects"
        );
        let cm_key = <ConfigMap as ApiKind>::DEF.key("race", "orphan");
        assert!(
            p.store
                .get(cm_key.as_bytes(), None)
                .await
                .unwrap()
                .0
                .is_none(),
            "no orphan object may survive under a deleted namespace"
        );
        let (orphans, _) = p.list_entries("/registry/configmaps/", None).await.unwrap();
        assert_eq!(orphans.len(), 0, "zero orphan objects");

        // Benign: the namespace is merely updated in the window.
        let (p, racer) = racing_pipeline(false).await;
        let created = Box::pin(p.create::<ConfigMap>("race", cm("kept"), &w))
            .await
            .unwrap();
        assert_eq!(created.metadata.name, "kept");
        assert_eq!(racer.calls.load(Ordering::SeqCst), 2, "re-admitted once");
    }

    #[test]
    fn uids_and_generated_names() {
        let p = ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new());
        let u = p.new_uid();
        assert_eq!(u.len(), 36);
        assert_eq!(u.as_bytes()[14], b'4');
        assert_ne!(u, p.new_uid());
        let n = p.generate_name("web-");
        assert_eq!(n.len(), 9);
        assert!(n.starts_with("web-"));
        assert_eq!(p.generate_name(&"x".repeat(80)).len(), 63);
    }

    /// R2 P2-1: a v1 HPA `/status` write preserves the two spec-carrying
    /// annotations (`metrics`, `behavior`) from the stored object while
    /// accepting updates to `conditions` and `current-metrics` annotations.
    #[test]
    fn r2_p2_1_v1_hpa_status_preserves_spec_annotations_and_accepts_status_annotations() {
        use rk_api_autoscaling::HorizontalPodAutoscaler as HpaV1;
        use std::collections::BTreeMap;

        let mut old = HpaV1::default();
        old.metadata.name = "web".to_owned();
        old.metadata.namespace = "default".to_owned();
        old.metadata.generation = 3;
        old.metadata.annotations = Some(BTreeMap::from([
            (
                crate::hpa::METRIC_SPECS_ANNOTATION.to_owned(),
                r#"[{"type":"External"}]"#.to_owned(),
            ),
            (
                crate::hpa::BEHAVIOR_ANNOTATION.to_owned(),
                r#"{"scaleDown":{"stabilizationWindowSeconds":60}}"#.to_owned(),
            ),
            (
                crate::hpa::CONDITIONS_ANNOTATION.to_owned(),
                r#"[{"type":"ScalingActive","status":"False"}]"#.to_owned(),
            ),
        ]));

        let mut incoming = old.clone();
        incoming.metadata.generation = 99;
        incoming.status.desired_replicas = 4;
        incoming.metadata.annotations = Some(BTreeMap::from([
            (
                crate::hpa::METRIC_SPECS_ANNOTATION.to_owned(),
                r#"[{"type":"Tampered"}]"#.to_owned(),
            ),
            (
                crate::hpa::CONDITIONS_ANNOTATION.to_owned(),
                r#"[{"type":"ScalingActive","status":"True"}]"#.to_owned(),
            ),
            (
                crate::hpa::METRIC_STATUSES_ANNOTATION.to_owned(),
                r#"[{"type":"Resource"}]"#.to_owned(),
            ),
        ]));

        let merged = status_base(&old, incoming);
        let ann = merged.metadata.annotations.as_ref().unwrap();
        assert_eq!(merged.metadata.generation, 3);
        assert_eq!(merged.status.desired_replicas, 4);
        assert_eq!(
            ann.get(crate::hpa::METRIC_SPECS_ANNOTATION)
                .map(String::as_str),
            Some(r#"[{"type":"External"}]"#),
            "spec-carrying metrics annotation must be preserved from stored object"
        );
        assert_eq!(
            ann.get(crate::hpa::BEHAVIOR_ANNOTATION).map(String::as_str),
            Some(r#"{"scaleDown":{"stabilizationWindowSeconds":60}}"#),
            "spec-carrying behavior annotation must be restored even if dropped by status writer"
        );
        assert_eq!(
            ann.get(crate::hpa::CONDITIONS_ANNOTATION)
                .map(String::as_str),
            Some(r#"[{"type":"ScalingActive","status":"True"}]"#),
            "status conditions annotation update must be accepted"
        );
        assert_eq!(
            ann.get(crate::hpa::METRIC_STATUSES_ANNOTATION)
                .map(String::as_str),
            Some(r#"[{"type":"Resource"}]"#),
            "status current-metrics annotation update must be accepted"
        );
    }
}
