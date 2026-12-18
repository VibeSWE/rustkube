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
use std::time::{Duration, Instant, SystemTime};

use base64::Engine as _;
use bytes::Bytes;
use ring::rand::{SecureRandom, SystemRandom};
use rk_admission::{AdmissionChain, AdmissionOperation};
use rk_api_meta::validation::{ErrorList, FieldError, FieldPath};
use rk_api_meta::{DeleteOptions, GroupResource, ListMeta, ObjectMeta, Time};
use rk_client_api::Identity;
use rk_store_api::{
    BatchOp, BatchTxnRequest, ExpectRev, KvEntry, KvStore, ListBound, ListPage, ListPageOpts,
    Revision, StoreError, TxnOutcome, TxnRequest, TxnReturnFlags, WriteOp, check_batch_object_size,
    check_txn_object_size,
};
use rk_wire::{DecodeOptions, FieldValidation, ResourceVersionMatch};

use crate::admission::{Admit, NamespacePin};
use crate::alloc::{ALLOC_ATTEMPTS, Reserve, SvcPlan, alloc_exhausted};
use crate::auth::{AlwaysAllow, Authorizer, AuthzAttributes, check};
use crate::delete_flow::{Begin, DeleteFlow, Next, Phase, Rounds};
use crate::erased::{DynApiObj, ErasedObj, ErasedVec, KindOps, kind_ops_of};
use crate::error::{ApiError, ApiResult, gr};
use crate::kind::{AdmissionParamObject, ApiKind, GarbageCollectionPolicy, LifecycleDelete};
use crate::quota::ChargeReq;
use crate::registry::{ResourceDef, ResourceId};
use crate::selector::Selectors;
use crate::ssa::Tracking;

/// Private publication records used during reverse migration (ConfigMaps and
/// `ClusterRoleBinding/system:node`). Records contain only domain-separated
/// digests. Neither API object shape nor user-controlled metadata is evidence
/// that a publisher actually ran.
pub mod publication {
    use super::{ApiError, ApiResult, qr};
    use crate::aggregation::EXTENSION_AUTH_MANAGED_KEYS;
    use crate::erased::DynApiObj;
    use bytes::Bytes;
    use ring::digest::{Context, SHA256};
    use rk_api_core::ConfigMap;
    use rk_api_rbac::ClusterRoleBinding;
    use rk_client_api::publication::{Operation, Writer, capture};
    use rk_store_api::{BatchOp, ExpectRev, KvStore};
    use std::sync::Arc;

    /// Internal key prefix for ConfigMap publication records. Never served as an API resource.
    pub const PREFIX: &str = "/registry/rustkube.internal/configmap-publication/";
    /// Internal key for `ClusterRoleBinding/system:node` publication records.
    /// Never served as an API resource.
    pub const NODE_BINDING_KEY: &str =
        "/registry/rustkube.internal/system-node-binding-publication";
    const FORMAT: &[u8] = b"rk-cm-v1/";
    const AMBIGUOUS: &[u8] = b"rk-cm-v1/ambiguous";
    const NODE_BINDING_FORMAT: &[u8] = b"rk-node-binding-v1/";
    const NODE_BINDING_AMBIGUOUS: &[u8] = b"rk-node-binding-v1/ambiguous";

    /// Whether `key` is a private publication record carried across RustKube re-imports.
    #[must_use]
    pub fn is_record_key(key: &str) -> bool {
        key.starts_with(PREFIX) || key == NODE_BINDING_KEY
    }

    /// Key for the one record belonging to this namespaced ConfigMap.
    #[must_use]
    pub fn key(cm: &ConfigMap) -> String {
        format!("{PREFIX}{}/{}", cm.metadata.namespace, cm.metadata.name)
    }

    #[derive(Clone, Copy, Eq, PartialEq)]
    pub(super) enum ConfigMapWriter {
        NodeSettings,
        ExtensionTrust,
        NamespaceCa,
    }

    impl ConfigMapWriter {
        fn as_writer(self) -> Writer {
            match self {
                Self::NodeSettings => Writer::NodeSettings,
                Self::ExtensionTrust => Writer::ExtensionTrust,
                Self::NamespaceCa => Writer::NamespaceCa,
            }
        }
    }

    fn writer(cm: &ConfigMap) -> Option<ConfigMapWriter> {
        match (cm.metadata.namespace.as_str(), cm.metadata.name.as_str()) {
            ("kube-system", "rustkube-node-config") => Some(ConfigMapWriter::NodeSettings),
            ("kube-system", "extension-apiserver-authentication") => {
                Some(ConfigMapWriter::ExtensionTrust)
            }
            (_, "kube-root-ca.crt") => Some(ConfigMapWriter::NamespaceCa),
            _ => None,
        }
    }

    fn part(ctx: &mut Context, value: &[u8]) {
        ctx.update(&u64::try_from(value.len()).unwrap_or(u64::MAX).to_be_bytes());
        ctx.update(value);
    }

    // BTreeMap iteration supplies a deterministic order. Length framing and
    // section counts distinguish missing values from empty strings/bytes.
    fn digest(w: ConfigMapWriter, cm: &ConfigMap, uid: &str) -> [u8; 32] {
        let mut ctx = Context::new(&SHA256);
        ctx.update(FORMAT);
        part(&mut ctx, cm.metadata.namespace.as_bytes());
        part(&mut ctx, cm.metadata.name.as_bytes());
        part(&mut ctx, uid.as_bytes());
        let data = cm.data.as_ref();
        match w {
            ConfigMapWriter::ExtensionTrust => {
                for k in EXTENSION_AUTH_MANAGED_KEYS {
                    if let Some(value) = data.and_then(|d| d.get(k)) {
                        part(&mut ctx, k.as_bytes());
                        part(&mut ctx, value.as_bytes());
                    }
                }
            }
            ConfigMapWriter::NodeSettings | ConfigMapWriter::NamespaceCa => {
                let label = if w == ConfigMapWriter::NodeSettings {
                    cm.metadata
                        .labels
                        .as_ref()
                        .and_then(|m| m.get("rustkube.io/addon"))
                } else {
                    cm.metadata
                        .annotations
                        .as_ref()
                        .and_then(|m| m.get("kubernetes.io/description"))
                };
                ctx.update(&[u8::from(label.is_some())]);
                if let Some(value) = label {
                    part(&mut ctx, value.as_bytes());
                }
                ctx.update(
                    &u64::try_from(data.map_or(0, std::collections::BTreeMap::len))
                        .unwrap_or(u64::MAX)
                        .to_be_bytes(),
                );
                for (k, v) in cm.data.iter().flatten() {
                    part(&mut ctx, k.as_bytes());
                    part(&mut ctx, v.as_bytes());
                }
                if w == ConfigMapWriter::NodeSettings {
                    for (k, v) in cm.binary_data.iter().flatten() {
                        part(&mut ctx, k.as_bytes());
                        part(&mut ctx, v.as_deref().unwrap_or_default());
                    }
                }
            }
        }
        let mut result = [0u8; 32];
        result.copy_from_slice(ctx.finish().as_ref());
        result
    }

    /// Construct the versioned record from a successful publication's two
    /// images. The first predecessor stays fixed across subsequent repairs.
    /// Never promote an unexplained intermediate edit into publisher history.
    #[must_use]
    pub fn record(old: Option<&ConfigMap>, new: &ConfigMap, prior: Option<&[u8]>) -> Vec<u8> {
        let Some(w) = writer(new) else {
            return AMBIGUOUS.to_vec();
        };
        let origin = old.map_or([0; 32], |cm| digest(w, cm, &cm.metadata.uid));
        let mut first: &[u8] = &origin;
        if let (Some(before), Some(previous)) = (old, prior) {
            let Some((start, end)) = previous
                .strip_prefix(FORMAT)
                .and_then(|v| v.split_at_checked(32))
            else {
                return AMBIGUOUS.to_vec();
            };
            if end != origin || before.metadata.uid != new.metadata.uid {
                return AMBIGUOUS.to_vec();
            }
            first = start;
        }
        [FORMAT, first, &digest(w, new, &new.metadata.uid)].concat()
    }

    /// Verify the actual published fields for this UID and the exact
    /// predecessor that rollback intends to restore (or proven creation).
    #[must_use]
    pub fn proves(old: Option<&ConfigMap>, live: &ConfigMap, receipt: &[u8]) -> bool {
        !live.metadata.uid.is_empty()
            && writer(live).is_some()
            && receipt == record(old, live, None)
    }

    fn is_system_node_binding(crb: &ClusterRoleBinding) -> bool {
        crb.metadata.name == "system:node" && crb.metadata.namespace.is_empty()
    }

    fn node_binding_digest(crb: &ClusterRoleBinding, uid: &str) -> [u8; 32] {
        let mut ctx = Context::new(&SHA256);
        ctx.update(NODE_BINDING_FORMAT);
        part(&mut ctx, crb.metadata.name.as_bytes());
        part(&mut ctx, uid.as_bytes());
        part(&mut ctx, crb.role_ref.api_group.as_bytes());
        part(&mut ctx, crb.role_ref.kind.as_bytes());
        part(&mut ctx, crb.role_ref.name.as_bytes());
        ctx.update(
            &u64::try_from(crb.subjects.len())
                .unwrap_or(u64::MAX)
                .to_be_bytes(),
        );
        for subject in &crb.subjects {
            part(&mut ctx, subject.kind.as_bytes());
            part(&mut ctx, subject.api_group.as_bytes());
            part(&mut ctx, subject.name.as_bytes());
            part(&mut ctx, subject.namespace.as_bytes());
        }
        let mut result = [0u8; 32];
        result.copy_from_slice(ctx.finish().as_ref());
        result
    }

    /// Construct the versioned record for `ClusterRoleBinding/system:node` from
    /// a successful writer publication's two images. The first predecessor stays
    /// fixed across subsequent writer runs (restarts, node-name changes, or
    /// `--disable-agent`). Never promote an unexplained edit into writer history.
    #[must_use]
    pub fn record_node_binding(
        old: Option<&ClusterRoleBinding>,
        new: &ClusterRoleBinding,
        prior: Option<&[u8]>,
    ) -> Vec<u8> {
        if !is_system_node_binding(new) || old.is_some_and(|b| !is_system_node_binding(b)) {
            return NODE_BINDING_AMBIGUOUS.to_vec();
        }
        let origin = old.map_or([0; 32], |b| node_binding_digest(b, &b.metadata.uid));
        let mut first: &[u8] = &origin;
        if let (Some(before), Some(previous)) = (old, prior) {
            let Some((start, end)) = previous
                .strip_prefix(NODE_BINDING_FORMAT)
                .and_then(|v| v.split_at_checked(32))
            else {
                return NODE_BINDING_AMBIGUOUS.to_vec();
            };
            if end != origin || before.metadata.uid != new.metadata.uid {
                return NODE_BINDING_AMBIGUOUS.to_vec();
            }
            first = start;
        }
        [
            NODE_BINDING_FORMAT,
            first,
            &node_binding_digest(new, &new.metadata.uid),
        ]
        .concat()
    }

    /// Verify the actual published `ClusterRoleBinding/system:node` state for
    /// this UID and exact predecessor (or proven creation).
    #[must_use]
    pub fn proves_node_binding(
        old: Option<&ClusterRoleBinding>,
        live: &ClusterRoleBinding,
        receipt: &[u8],
    ) -> bool {
        !live.metadata.uid.is_empty()
            && is_system_node_binding(live)
            && old.is_none_or(|b| !b.metadata.uid.is_empty() && b.metadata.uid == live.metadata.uid)
            && receipt == record_node_binding(old, live, None)
    }

    /// Captured once per storage attempt, before any asynchronous handoff.
    /// Update intent is bound to the observed UID and exact resourceVersion.
    pub(super) enum Write<'a> {
        ConfigMap {
            old: Option<&'a ConfigMap>,
            live: &'a ConfigMap,
            intent: Option<Arc<ConfigMap>>,
            writer: ConfigMapWriter,
        },
        SystemNodeBinding {
            old: Option<&'a ClusterRoleBinding>,
            live: &'a ClusterRoleBinding,
            intent: Option<Arc<ClusterRoleBinding>>,
        },
    }

    impl<'a> Write<'a> {
        pub(super) fn capture(
            old: Option<&'a dyn DynApiObj>,
            obj: &'a dyn DynApiObj,
        ) -> Option<Self> {
            let op = if old.is_none() {
                Operation::Create
            } else {
                Operation::Update
            };
            if let Some(live) = obj.as_any().downcast_ref::<ConfigMap>() {
                let writer = writer(live)?;
                let old = old.and_then(|v| v.as_any().downcast_ref::<ConfigMap>());
                let intent = capture::<ConfigMap>(op)
                    .filter(|(w, cm)| {
                        *w == writer.as_writer()
                            && cm.metadata.name == live.metadata.name
                            && cm.metadata.namespace == live.metadata.namespace
                    })
                    .map(|(_, cm)| cm);
                return Some(Self::ConfigMap {
                    old,
                    live,
                    intent,
                    writer,
                });
            }
            if let Some(live) = obj.as_any().downcast_ref::<ClusterRoleBinding>() {
                if !is_system_node_binding(live) {
                    return None;
                }
                let old = old.and_then(|v| v.as_any().downcast_ref::<ClusterRoleBinding>());
                let intent = capture::<ClusterRoleBinding>(op)
                    .filter(|(w, crb)| {
                        *w == Writer::SystemNodeBinding && is_system_node_binding(crb)
                    })
                    .map(|(_, crb)| crb);
                return Some(Self::SystemNodeBinding { old, live, intent });
            }
            None
        }

        pub(super) async fn side_op<S: KvStore>(self, store: &S) -> ApiResult<Option<BatchOp>> {
            match self {
                Self::ConfigMap {
                    old,
                    live,
                    intent,
                    writer: w,
                } => {
                    let uid = &live.metadata.uid;
                    let after = digest(w, live, uid);
                    if let Some(want) = &intent {
                        let predecessor = old.is_none_or(|cm| {
                            !cm.metadata.resource_version.is_empty()
                                && cm.metadata.uid == *uid
                                && want.metadata.uid == *uid
                                && want.metadata.resource_version == cm.metadata.resource_version
                        });
                        if uid.is_empty() || !predecessor || after != digest(w, want, uid) {
                            return Err(ApiError::internal(
                                "ConfigMap publication changed during admission",
                            ));
                        }
                    }
                    if old.is_some_and(|cm| digest(w, cm, &cm.metadata.uid) == after) {
                        return Ok(None);
                    }
                    let path = key(live);
                    let (previous, _) = store
                        .get(path.as_bytes(), None)
                        .await
                        .map_err(|e| ApiError::store(qr::<ConfigMap>(), &live.metadata.name, &e))?;
                    let expect = previous
                        .as_ref()
                        .map_or(ExpectRev::Absent, |e| ExpectRev::Exact(e.mod_rev));
                    let bytes = if intent.is_some() {
                        record(old, live, previous.as_ref().map(|v| v.value.as_ref()))
                    } else if previous.is_some() {
                        // A managed-field edit invalidates the chain even if another
                        // edit restores the exact same bytes before export.
                        AMBIGUOUS.to_vec()
                    } else {
                        return Ok(None);
                    };
                    Ok(Some(
                        BatchOp::put(Bytes::from(path), bytes).with_expect(expect),
                    ))
                }
                Self::SystemNodeBinding { old, live, intent } => {
                    let uid = &live.metadata.uid;
                    let after = node_binding_digest(live, uid);
                    if let Some(want) = &intent {
                        let predecessor = old.is_none_or(|b| {
                            !b.metadata.resource_version.is_empty()
                                && b.metadata.uid == *uid
                                && want.metadata.uid == *uid
                                && want.metadata.resource_version == b.metadata.resource_version
                        });
                        if uid.is_empty() || !predecessor || after != node_binding_digest(want, uid)
                        {
                            return Err(ApiError::internal(
                                "ClusterRoleBinding/system:node publication changed during admission",
                            ));
                        }
                    }
                    if old.is_some_and(|b| node_binding_digest(b, &b.metadata.uid) == after) {
                        return Ok(None);
                    }
                    let (previous, _) = store
                        .get(NODE_BINDING_KEY.as_bytes(), None)
                        .await
                        .map_err(|e| {
                            ApiError::store(qr::<ClusterRoleBinding>(), &live.metadata.name, &e)
                        })?;
                    let expect = previous
                        .as_ref()
                        .map_or(ExpectRev::Absent, |e| ExpectRev::Exact(e.mod_rev));
                    let bytes = if intent.is_some() {
                        record_node_binding(old, live, previous.as_ref().map(|v| v.value.as_ref()))
                    } else if previous.is_some() {
                        // An operator subject edit invalidates the chain even if a
                        // later writer run restores the exact same subjects.
                        NODE_BINDING_AMBIGUOUS.to_vec()
                    } else {
                        return Ok(None);
                    };
                    Ok(Some(
                        BatchOp::put(Bytes::from_static(NODE_BINDING_KEY.as_bytes()), bytes)
                            .with_expect(expect),
                    ))
                }
            }
        }
    }
}

/// Upper bound of objects counted for `remainingItemCount`; a longer tail
/// omits the field instead of issuing an unbounded read.
pub const REMAINING_COUNT_BUDGET: usize = 4096;
/// Default storage TTL for Kubernetes Events (`--event-ttl`, upstream
/// `pkg/controlplane/apiserver/options/options.go:129`, `1 * time.Hour`).
pub const DEFAULT_EVENT_TTL: Duration = Duration::from_secs(3600);
/// Default Event TTL in seconds.
pub const DEFAULT_EVENT_TTL_SECS: u32 = 3600;
/// Retry limit for operations such as reads racing compaction.
pub(crate) const MAX_RETRIES: usize = 16;
/// How long a PATCH or PUT keeps re-reading after lost write races
/// (F-297, F-308; a DELETE runs until its request deadline, [`Rounds`]). Upstream
/// `etcd3/store.go` `GuaranteedUpdate` retries every lost CAS with no
/// count limit; only the request deadline ends it (`--request-timeout`,
/// default `1m`, then `504` from `endpoints/handlers/finisher/finisher.go:146`).
pub(crate) const PATCH_RETRY_DEADLINE: Duration = Duration::from_secs(60);
/// Backstop on write re-read rounds, so a store that reports a lost race
/// on every write still ends long before [`PATCH_RETRY_DEADLINE`].
pub(crate) const PATCH_MAX_ROUNDS: usize = 1024;

/// The re-read budget of one PATCH (JSON, merge, strategic merge and
/// server-side apply) or PUT, main resource and `/scale`, built-in and
/// custom resources (F-308: PUT used to stop after 16). A DELETE runs
/// until its request deadline instead ([`Rounds`]).
/// When a patch WITHOUT a resourceVersion precondition loses
/// the write race, the caller re-reads the latest object and re-applies the
/// patch to it (admission and webhooks run again on the result). It stops
/// only at the deadline or the backstop, then answers upstream's `504`.
/// A patch that carries a resourceVersion still gets its `409` on the
/// first mismatch: callers never retry a pinned patch.
pub(crate) struct PatchRetry {
    started: Instant,
    rounds: usize,
}

impl PatchRetry {
    pub(crate) fn new() -> Self {
        Self {
            started: Instant::now(),
            rounds: 0,
        }
    }

    /// `true` when another round may run. A retry first yields, so the
    /// writer that won the race (or any other contender sharing the
    /// executor) can make progress.
    pub(crate) async fn next_round(&mut self) -> bool {
        if self.rounds > 0 {
            if self.rounds >= PATCH_MAX_ROUNDS || self.started.elapsed() >= PATCH_RETRY_DEADLINE {
                return false;
            }
            tokio::task::yield_now().await;
        }
        self.rounds += 1;
        true
    }
}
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
#[derive(Clone, Debug)]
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

/// Kind of one COMMITTED storage mutation reported to a [`CommitObserver`]:
/// the `operation` label of `etcd_request_duration_seconds` (upstream
/// `etcd3` storage `create` / `update` / `delete` / `txn`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StorageCommit {
    /// Single-key put conditioned on the key being absent.
    Create,
    /// Single-key put over an existing (or unconditioned) key.
    Update,
    /// Single-key delete.
    Delete,
    /// Multi-key atomic conditional `batch_txn` with no single primary
    /// object write. An object write committed with companion keys (quota
    /// charge, lease fence, CRD check, side ops) keeps its primary
    /// `create`/`update`/`delete`.
    Txn,
}

impl StorageCommit {
    /// Classifies a single-key [`TxnRequest`] by its precondition and op.
    #[must_use]
    pub const fn of_txn(expect: ExpectRev, op: &WriteOp) -> Self {
        match (op, expect) {
            (WriteOp::Delete, _) => Self::Delete,
            (WriteOp::Put { .. }, ExpectRev::Absent) => Self::Create,
            _ => Self::Update,
        }
    }

    /// The upstream `operation` label value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Update => "update",
            Self::Delete => "delete",
            Self::Txn => "txn",
        }
    }
}

/// Called exactly once per storage mutation that the store reports as
/// COMMITTED (never for a CAS conflict, a store error or a dry run) with the
/// written object's group/resource and the measured store commit latency.
/// The server wires it to `etcd_request_duration_seconds` so `/metrics`
/// carries the production commit-latency histogram the control-plane soak
/// gate reads. A plain `fn` pointer: zero allocation, no dependency of this
/// crate on the metrics registry.
pub type CommitObserver = fn(StorageCommit, GroupResource<'_>, Duration);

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
    /// The request verb is `patch` (not `update`): strategy authorization
    /// checks (`resourceclaims/binding`, `resourceclaims/driver`) repeat the
    /// verb of the request.
    pub patch: bool,
    /// An internal write whose whole change its caller fixed (F-251: the
    /// legacy-token last-used stamp may change one label and nothing else):
    /// if mutating admission (a built-in plugin or a webhook) changes the
    /// object, the write is abandoned before validation and commit with
    /// [`ApiError::admission_changed_exact_write`].
    pub exact: bool,
    /// The options the client decoded with the operation, presented to
    /// dynamic admission as `request.options` ([`ClientOptions::None`]
    /// for internal writes).
    pub options: ClientOptions<'a>,
}

/// The decoded options of a client operation, borrowed from the request:
/// converted into [`rk_admission::policy::OperationOptions`] only when a
/// dynamic admission hook is presented the request.
#[derive(Clone, Copy, Debug, Default)]
pub enum ClientOptions<'a> {
    /// No client options (internal writes).
    #[default]
    None,
    /// `CreateOptions` / `UpdateOptions` / `PatchOptions` (converted like
    /// upstream `patchToCreateOptions` / `patchToUpdateOptions`).
    Write {
        /// Explicit `fieldManager` (`""`: not given).
        field_manager: &'a str,
        /// Explicit `fieldValidation` (`None`: not given).
        field_validation: Option<FieldValidation>,
        /// How many `dryRun=All` values the query repeated.
        dry_run: u16,
    },
    /// A named DELETE's `DeleteOptions` as decoded from the body or the
    /// query. Admission reads them as upstream storage has updated them at
    /// that point (the period `rest.BeforeDelete` left on `Store.Delete`,
    /// see [`before_delete_erased`]) and, for Namespaces and CRDs, with the
    /// server-pinned UID precondition.
    Delete(&'a DeleteOptions),
    /// A DELETE collection's `DeleteOptions`: every item's admission sees
    /// these original options unchanged (upstream
    /// `endpoints/handlers/delete.go` builds the admission attributes on
    /// them, while `Store.DeleteCollection` hands each storage delete its
    /// own deep copy to normalize).
    DeleteCollection(&'a DeleteOptions),
}

impl<'a> ClientOptions<'a> {
    /// The write options a request's query decodes (`fieldManager` and
    /// `fieldValidation` exactly as given; `dryRun` travels separately).
    #[must_use]
    pub const fn write(q: &rk_wire::QueryOptions<'a>) -> Self {
        Self::Write {
            field_manager: q.field_manager,
            field_validation: q.field_validation_explicit(),
            dry_run: q.dry_run_count(),
        }
    }

    /// A DELETE's options: [`Self::DeleteCollection`] for an item of a
    /// DELETE collection, else [`Self::Delete`].
    #[must_use]
    pub const fn delete(opts: &'a DeleteOptions, collection: bool) -> Self {
        if collection {
            Self::DeleteCollection(opts)
        } else {
            Self::Delete(opts)
        }
    }

    /// The owned admission view.
    pub(crate) fn to_admission(self) -> rk_admission::policy::OperationOptions {
        use rk_admission::policy::OperationOptions as O;
        match self {
            Self::None => O::Implied,
            Self::Write {
                field_manager,
                field_validation,
                dry_run,
            } => O::Write {
                field_manager: field_manager.to_owned(),
                field_validation: field_validation.map_or("", FieldValidation::as_str),
                dry_run,
            },
            Self::Delete(d) | Self::DeleteCollection(d) => O::Delete(Box::new(d.clone())),
        }
    }
}

impl<'a> WriteOpts<'a> {
    /// Untracked options for `identity`.
    #[must_use]
    pub const fn new(identity: &'a Identity, dry_run: bool) -> Self {
        Self {
            identity,
            dry_run,
            tracking: Tracking::Off,
            patch: false,
            exact: false,
            options: ClientOptions::None,
        }
    }

    /// `true` for a write of the storage version migrator
    /// ([`STORAGE_VERSION_MIGRATOR_USER`]): a storage migration rewrite that
    /// must reach the store even when its decoded bytes equal the stored
    /// ones. The store layer below the pipeline re-encrypts every put under
    /// the CURRENT KMS write key (the pipeline only ever sees plaintext, so
    /// a Secret still sealed under a rotated key compares equal), which is
    /// exactly what the rewrite exists for (upstream `GuaranteedUpdate`
    /// writes when the transformer reports the stored value `stale`).
    #[must_use]
    pub fn storage_rewrite(&self) -> bool {
        self.identity.username == STORAGE_VERSION_MIGRATOR_USER
    }
}

/// Username of upstream's storage version migrator ServiceAccount
/// (`kube-system/storage-version-migrator-controller`, KEP-4192, matching
/// upstream `kube-controller-manager --use-service-account-credentials`).
/// Its updates are never elided as byte-identical no-ops
/// ([`WriteOpts::storage_rewrite`]).
pub const STORAGE_VERSION_MIGRATOR_USER: &str =
    "system:serviceaccount:kube-system:storage-version-migrator-controller";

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
fn namespace_kept_changing_def(def: &ResourceDef, ns: &str) -> ApiError {
    ApiError::conflict(
        gr(def.group, def.resource),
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
    /// `pods/{name}/ephemeralcontainers` (only `spec.ephemeralContainers` is
    /// writable; existing entries are immutable).
    EphemeralContainers,
    /// `/scale`: the main strategy; admission already ran on the `Scale`
    /// objects (sub-resource `scale`), so the kind admission is skipped.
    Scale,
    /// `pods/{name}/resize` (`podResizeStrategy`, KEP-1287): only container
    /// `resources` / `resizePolicy` are writable.
    Resize,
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
            Self::EphemeralContainers => "ephemeralcontainers",
            Self::Scale => "scale",
            Self::Resize => "resize",
        }
    }
}

/// Pre-parsed [`rk_dyndoc::DynDoc`] views carried from PATCH into
/// [`ApiPipeline::update_with_warnings_live_erased`] so SSA tracking avoids
/// re-encoding `live` (and `new`, when `patched_doc` is provably canonical).
#[derive(Clone, Copy)]
pub(crate) struct PatchDocs<'a> {
    pub(crate) live: &'a rk_dyndoc::DynDoc,
    pub(crate) new: Option<&'a rk_dyndoc::DynDoc>,
    pub(crate) rev: Revision,
}

/// Original client payload passed into the per-attempt `GuaranteedUpdate` loop
/// ([`ApiPipeline::update_locked`]): either the resource itself (main /
/// `/status` / `/finalize` / `/approval`) or an `autoscaling/v1.Scale` payload
/// transformed against the stored parent on every attempt.
enum UpdateInput<'a> {
    Object(Option<ErasedObj>, Option<PatchDocs<'a>>),
    Scale(&'a rk_api_autoscaling::Scale),
}

/// Result of a DELETE.
#[derive(Clone, Debug, PartialEq)]
pub enum DeleteOutcome<K> {
    /// Removed from storage (the last stored state).
    Deleted(K),
    /// Still present: graceful deletion or finalizers pending.
    Pending(K),
    /// The allocated but never filled output object a dry run returns when
    /// the graceful / finalizer update ends in `errDeleteNow`
    /// (`staging/src/k8s.io/apiserver/pkg/registry/generic/registry/store.go:1189-1190,1272-1277`):
    /// replied as that empty object, never as a `Status`.
    Unfilled(K),
}

impl<K> DeleteOutcome<K> {
    /// The object.
    pub fn into_inner(self) -> K {
        match self {
            Self::Deleted(k) | Self::Pending(k) | Self::Unfilled(k) => k,
        }
    }
}

impl DeleteOutcome<ErasedObj> {
    pub(crate) fn into_typed<K: ApiKind>(self) -> DeleteOutcome<K> {
        match self {
            Self::Deleted(o) => DeleteOutcome::Deleted(o.into_typed::<K>()),
            Self::Pending(o) => DeleteOutcome::Pending(o.into_typed::<K>()),
            Self::Unfilled(o) => DeleteOutcome::Unfilled(o.into_typed::<K>()),
        }
    }
}

/// How a create reached the shared create path (`create_via`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CreateVia<'a> {
    /// `POST` to the collection (request name `""`, subresource `""`).
    Post,
    /// `PUT` on a missing object of an `AllowCreateOnUpdate` kind: upstream
    /// `Store.Update`'s create branch
    /// (`staging/src/k8s.io/apiserver/pkg/registry/generic/registry/store.go:714-785`
    /// at v1.37.3). It is the full create path (`BeforeCreate`, admission as
    /// `CREATE`, `201`), plus:
    /// * `sub` carries the subresource (`""` for main resources; `"status"`
    ///   for `Service/status`, which skips `BeginCreate` IP/NodePort
    ///   allocation per `pkg/registry/core/service/storage/storage.go:106`);
    /// * the RBAC escalation check runs once after mutating admission and sees
    ///   the URL name (`RoleEscalationAuthorized` reads `RequestInfo.Name`);
    /// * the caller must also be allowed to `create` the target
    ///   resource/subresource (`withAuthorization`,
    ///   `endpoints/handlers/update.go:192-215,258`);
    /// * a supplied numeric `resourceVersion` is preserved for dry-run echo
    ///   (`rest/meta.go:30`, `registry/generic/registry/dryrun.go:101`).
    Update { sub: &'a str },
}

impl CreateVia<'_> {
    /// Check the admitted object just before the storage operation.
    fn prepare_resource_version(self, obj: &mut dyn DynApiObj) -> ApiResult<()> {
        // Upstream `storage/etcd3/store.go` `Create` checks this only after
        // `PrepareForCreate` and the validating-admission chain have run, so
        // admission policies see the object first (e.g. VAP by-node tests
        // reuse an object whose `resourceVersion` was populated by the API).
        // A create-on-update `PUT` takes upstream `Store.Update`'s
        // `GuaranteedUpdate` branch instead: it wipes/ignores the supplied RV
        // (dry-run echoes a numeric one), so the error only applies to `POST`.
        if matches!(self, Self::Post) && !obj.meta().resource_version.is_empty() {
            if crate::rest::parse_rv_u64(&obj.meta().resource_version).is_some_and(|v| v != 0) {
                return Err(ApiError::internal(
                    "resourceVersion should not be set on objects to be created",
                ));
            }
            obj.meta_mut().resource_version.clear();
        }
        Ok(())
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
    /// Unrecognized `resourceVersionMatch` value (`""` when valid or absent).
    pub resource_version_match_raw: String,
    /// `limit` (`<= 0` = unlimited).
    pub limit: i64,
    /// `continue`.
    pub continue_token: String,
    /// `sendInitialEvents` (forbidden on non-watch LIST / DELETECOLLECTION,
    /// upstream `apimachinery/pkg/apis/meta/internalversion/validation/validation.go:47`).
    pub send_initial_events: Option<bool>,
    /// `watch` (when set on `DELETECOLLECTION`, upstream applies
    /// `SetListOptionsDefaults` + `validateWatchOptions` in
    /// `endpoints/handlers/delete.go:242-247`).
    pub watch: bool,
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

/// Watch-backed read-through cache for one or more MVCC storage prefixes.
///
/// Lazily loads on first read, subscribes a [`rk_store_api::WatchCursor`] at
/// the exact snapshot revision, and serves subsequent reads in O(1) after a
/// non-blocking `poll_event` check. Any mutation on the watched prefix (from
/// this or any other pipeline sharing the store) or cursor error invalidates
/// the entry immediately so the next read reloads cleanly.
pub(crate) struct WatchedPrefixCache<W, V: ?Sized> {
    state: std::sync::Mutex<Option<WatchedPrefixEntry<W, V>>>,
}

struct WatchedPrefixEntry<W, V: ?Sized> {
    cursor: W,
    value: Arc<V>,
}

impl<W, V: ?Sized> Default for WatchedPrefixCache<W, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<W, V: ?Sized> WatchedPrefixCache<W, V> {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(None),
        }
    }

    /// Returns the cached snapshot if the watched prefix cursor confirms it has
    /// drained through the current storage head with no non-bookmark event or
    /// error; otherwise drops any invalidated entry and returns `None`.
    pub(crate) fn get_if_fresh<S: KvStore<Watch = W>>(&self, store: &S) -> Option<Arc<V>>
    where
        W: rk_store_api::WatchCursor,
    {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = guard.as_mut()?;
        let head = store.current_revision();
        let progress = store.watch_progress_revision();
        let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
        loop {
            match entry.cursor.poll_event(&mut cx) {
                core::task::Poll::Pending => {
                    if entry.cursor.is_closed() {
                        *guard = None;
                        return None;
                    }
                    if entry
                        .cursor
                        .confirmed_progress(progress)
                        .is_some_and(|c| c >= head)
                    {
                        return Some(Arc::clone(&entry.value));
                    }
                    return None;
                }
                core::task::Poll::Ready(Ok(rk_store_api::WatchEvent::Bookmark { .. })) => {}
                core::task::Poll::Ready(_) => {
                    *guard = None;
                    return None;
                }
            }
        }
    }

    /// Installs a freshly loaded snapshot paired with a cursor subscribed
    /// strictly after its snapshot revision.
    pub(crate) fn set(&self, cursor: W, value: Arc<V>) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(WatchedPrefixEntry { cursor, value });
    }
}

/// Zero-allocation extraction of `Pod.spec.nodeName` (protobuf tag 2 -> tag 10)
/// from a stored `k8s\0` protobuf Pod envelope.
///
/// Returns `Some("")` when `spec` or `spec.nodeName` is omitted (valid Pod with
/// empty `nodeName`), and `None` when `raw` cannot be parsed as a valid
/// protobuf envelope (callers fall back to full decoding).
pub(crate) fn extract_pod_node_name(raw: &[u8]) -> Option<&str> {
    match rk_wire::extract_protobuf_nested_str(raw, &[2, 10]) {
        Ok(Some(s)) => Some(s),
        Ok(None) => Some(""),
        Err(_) => None,
    }
}

const PODS_STORAGE_PREFIX: &[u8] = b"/registry/pods/";

struct PodNodeIndexState<W> {
    cursor: W,
    rev: Revision,
    by_node: std::collections::HashMap<String, std::collections::BTreeSet<Bytes>>,
    key_to_node: std::collections::HashMap<Bytes, String>,
}

/// Watch-maintained secondary index mapping `Pod.spec.nodeName -> sorted keys`
/// over `/registry/pods/` so kubelet and scheduler Pod `LIST` requests with
/// `fieldSelector=spec.nodeName=<node>` read only matching Pods instead of
/// scanning the whole cluster.
pub(crate) struct PodNodeIndex<W> {
    state: std::sync::Mutex<Option<PodNodeIndexState<W>>>,
}

impl<W> PodNodeIndex<W> {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(None),
        }
    }

    fn apply_event(st: &mut PodNodeIndexState<W>, ev: rk_store_api::WatchEvent) -> bool {
        match ev {
            rk_store_api::WatchEvent::Added { entry }
            | rk_store_api::WatchEvent::Modified { entry, .. } => {
                let Some(node) = extract_pod_node_name(&entry.value) else {
                    return false;
                };
                st.rev = st.rev.max(entry.mod_rev);
                if st.key_to_node.get(&entry.key).map(String::as_str) == Some(node) {
                    return true;
                }
                if let Some(old_node) = st.key_to_node.remove(&entry.key) {
                    if let Some(set) = st.by_node.get_mut(&old_node) {
                        set.remove(&entry.key);
                        if set.is_empty() {
                            st.by_node.remove(&old_node);
                        }
                    }
                }
                st.by_node
                    .entry(node.to_owned())
                    .or_default()
                    .insert(entry.key.clone());
                st.key_to_node.insert(entry.key, node.to_owned());
                true
            }
            rk_store_api::WatchEvent::Deleted { prev, rev } => {
                st.rev = st.rev.max(rev);
                if let Some(old_node) = st.key_to_node.remove(&prev.key) {
                    if let Some(set) = st.by_node.get_mut(&old_node) {
                        set.remove(&prev.key);
                        if set.is_empty() {
                            st.by_node.remove(&old_node);
                        }
                    }
                }
                true
            }
            rk_store_api::WatchEvent::Bookmark { rev, .. } => {
                st.rev = st.rev.max(rev);
                true
            }
        }
    }

    fn drain_locked(st: &mut PodNodeIndexState<W>) -> Result<bool, ()>
    where
        W: rk_store_api::WatchCursor,
    {
        let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
        let mut changed = false;
        loop {
            match st.cursor.poll_event(&mut cx) {
                core::task::Poll::Pending => return Ok(changed),
                core::task::Poll::Ready(Ok(ev)) => {
                    if !Self::apply_event(st, ev) {
                        return Err(());
                    }
                    changed = true;
                }
                core::task::Poll::Ready(Err(_)) => return Err(()),
            }
        }
    }

    fn try_lookup_locked<S: KvStore<Watch = W>>(
        &self,
        store: &S,
        prefix: &[u8],
        node_name: &str,
    ) -> PodNodeIndexLookup
    where
        W: rk_store_api::WatchCursor,
    {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(st) = guard.as_mut() else {
            return PodNodeIndexLookup::Cold;
        };
        for _ in 0..4 {
            let head = store.current_revision();
            let progress = store.watch_progress_revision();
            match Self::drain_locked(st) {
                Ok(changed) => {
                    if st.cursor.is_closed() {
                        *guard = None;
                        return PodNodeIndexLookup::Cold;
                    }
                    if st.cursor.rev_has_more() {
                        continue;
                    }
                    if let Some(confirmed) = st.cursor.confirmed_progress(progress) {
                        if confirmed >= head && confirmed >= st.rev {
                            let keys = st
                                .by_node
                                .get(node_name)
                                .map(|set| {
                                    set.iter()
                                        .filter(|k| k.starts_with(prefix))
                                        .cloned()
                                        .collect::<Vec<_>>()
                                })
                                .unwrap_or_default();
                            return PodNodeIndexLookup::Hit(confirmed, keys);
                        }
                    }
                    if !changed {
                        return PodNodeIndexLookup::Unconfirmed;
                    }
                }
                Err(()) => {
                    *guard = None;
                    return PodNodeIndexLookup::Cold;
                }
            }
        }
        PodNodeIndexLookup::Unconfirmed
    }

    async fn keys_for_node<S: KvStore<Watch = W>>(
        &self,
        store: &S,
        prefix: &[u8],
        node_name: &str,
    ) -> Option<(Revision, Vec<Bytes>)>
    where
        W: rk_store_api::WatchCursor,
    {
        match self.try_lookup_locked(store, prefix, node_name) {
            PodNodeIndexLookup::Hit(rev, keys) => return Some((rev, keys)),
            PodNodeIndexLookup::Unconfirmed => return None,
            PodNodeIndexLookup::Cold => {}
        }
        // Cold seed: paginate `/registry/pods/` at one pinned snapshot revision
        // and open a watch cursor strictly after it.
        let mut by_node: std::collections::HashMap<String, std::collections::BTreeSet<Bytes>> =
            std::collections::HashMap::new();
        let mut key_to_node: std::collections::HashMap<Bytes, String> =
            std::collections::HashMap::new();
        let mut cursor_key: Option<Bytes> = None;
        let mut pinned: Option<Revision> = None;
        loop {
            let opts = match cursor_key.as_deref() {
                Some(after) => ListPageOpts {
                    bound: ListBound::After(after),
                    limit: 512,
                    at: pinned,
                    require_lease: false,
                },
                None => ListPageOpts {
                    bound: ListBound::Prefix,
                    limit: 512,
                    at: pinned,
                    require_lease: false,
                },
            };
            let page = store.list_page_opts(PODS_STORAGE_PREFIX, opts).await.ok()?;
            pinned = Some(page.rev);
            for e in page.entries {
                let node = extract_pod_node_name(&e.value)?;
                by_node
                    .entry(node.to_owned())
                    .or_default()
                    .insert(e.key.clone());
                key_to_node.insert(e.key, node.to_owned());
            }
            if page.continue_after.is_none() {
                break;
            }
            cursor_key = page.continue_after;
        }
        let snap_rev = pinned?;
        let cursor = store
            .subscribe_prefixes(&[PODS_STORAGE_PREFIX], snap_rev)
            .ok()?;
        {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.is_none() {
                *guard = Some(PodNodeIndexState {
                    cursor,
                    rev: snap_rev,
                    by_node,
                    key_to_node,
                });
            }
        }
        match self.try_lookup_locked(store, prefix, node_name) {
            PodNodeIndexLookup::Hit(rev, keys) => Some((rev, keys)),
            PodNodeIndexLookup::Cold | PodNodeIndexLookup::Unconfirmed => None,
        }
    }
}

enum PodNodeIndexLookup {
    Hit(Revision, Vec<Bytes>),
    Cold,
    Unconfirmed,
}

/// The typed REST request pipeline over a [`KvStore`].
pub struct ApiPipeline<S: KvStore> {
    /// Shared so long-lived watches and streams (Event companion lookups,
    /// custom resource watch re-lists after overflow) can reach storage
    /// without borrowing `self`.
    pub(crate) store: Arc<S>,
    /// Shared by this pipeline's live node-filtered Pod watches only.
    pub(crate) pod_nodes: std::sync::Mutex<Weak<crate::watch::PodNodes>>,
    pub(crate) cfg: PipelineConfig,
    /// Shared so `Table` watches can sample "now" per event.
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) authz: Arc<dyn Authorizer>,
    rng: SystemRandom,
    readiness: Arc<Readiness>,
    /// Serializes this pipeline's Service ClusterIP / NodePort allocation +
    /// commit (fairness only: cross-pipeline safety comes from the atomic
    /// conditional `batch_txn`, see [`crate::alloc`]).
    pub(crate) svc_alloc: Arc<tokio::sync::Mutex<()>>,
    /// Cluster-configured Service ClusterIP CIDRs and NodePort range
    /// (`--service-cluster-ip-range` / `--service-node-port-range`).
    pub(crate) service_alloc: crate::alloc::ServiceAllocConfig,
    /// Incremental in-memory bitmap/index of allocated Service ClusterIPs and
    /// NodePorts (seeded lazily on first Service allocation and updated on
    /// commit/conflict to avoid full-cluster Service scans).
    pub(crate) service_alloc_index: Arc<std::sync::Mutex<crate::alloc::ServiceAllocIndex>>,
    /// Storage TTL in seconds for Events (`core/v1` and `events.k8s.io/v1`);
    /// `0` disables expiry (upstream `pkg/registry/generic/registry/store.go:1555`).
    pub(crate) event_ttl_secs: u32,
    /// Per-namespace striped locks serializing writes charging a
    /// `ResourceQuota` (fairness only: the quota `Put`s are fenced in the
    /// write's own conditional `batch_txn`, see [`crate::quota`]).
    pub(crate) quota_locks: Arc<crate::quota::QuotaLocks>,
    /// Watch-backed cache tracking which namespaces hold active
    /// `ResourceQuota`s and their generation key revisions.
    pub(crate) quota_cache: Arc<crate::quota::QuotaPresenceCache<S::Watch>>,
    /// Watch-backed cache of cluster-wide / per-namespace admission inputs
    /// (`PriorityClass`, `StorageClass`, `IngressClass`, `LimitRange`).
    pub(crate) admission_cache: Arc<crate::admission::AdmissionCache<S::Watch>>,
    /// Watch-maintained secondary index mapping `Pod.spec.nodeName -> keys`
    /// for kubelet / scheduler field-selector push-down.
    pub(crate) pod_node_index: Arc<PodNodeIndex<S::Watch>>,
    /// Served-API catalog behind discovery and OpenAPI.
    pub(crate) catalog: Arc<crate::catalog::ApiCatalog>,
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
    pub(crate) token_chain: Arc<RwLock<Option<Arc<rk_authn::AuthenticatorChain>>>>,
    /// Optional full server [`crate::auth::Authenticator`] (typically
    /// [`crate::auth::ChainAuthenticator`]) whose [`Authenticator::review_token`]
    /// invokes `ChainAuthenticator::authenticate_token_with_audiences` directly
    /// with the server's own [`crate::auth::BoundObjectSource`].
    ///
    /// Stored as a [`Weak`] reference to break the
    /// `ApiPipeline <-> ChainAuthenticator` reference cycle (since
    /// `ChainAuthenticator` holds a strong `Arc` to the pipeline as its
    /// `BoundObjectSource`).
    pub(crate) token_reviewer: Arc<RwLock<Option<Weak<dyn crate::auth::Authenticator>>>>,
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
    /// `resource.k8s.io/v1` `resourceclaims` storage
    /// ([`Self::with_dynamic_resources`]).
    pub(crate) dynamic_resources: bool,
    /// Dynamic admission: webhooks and admission policies
    /// ([`crate::webhook`]).
    pub(crate) hooks: Arc<crate::webhook::AdmissionHooks>,
    /// Built-in `metrics.k8s.io/v1beta1` ([`Self::with_metrics_api`]).
    pub(crate) metrics_api: Option<Arc<rk_metrics_api::MetricsApi>>,
    /// Legacy core `v1` `bindings` + `componentstatuses`
    /// ([`Self::with_legacy_core_apis`]).
    pub(crate) component_statuses: Option<crate::legacy_core::ComponentStatusSource>,
    /// Live `flowcontrol.apiserver.k8s.io/v1` configuration of an APF
    /// controller ([`Self::with_flowcontrol`]).
    pub(crate) flowcontrol: Option<Arc<crate::flowcontrol::FlowControlState>>,
    /// Committed-write latency sink ([`Self::with_commit_observer`]).
    pub(crate) commit_observer: Option<CommitObserver>,
    /// Bounded shared watch-frame serialization cache so concurrent watchers
    /// receiving the same event clone [`Bytes`] in O(1) with zero re-encoding.
    pub(crate) watch_cache: Arc<crate::rest::WatchFrameCache>,
    /// Failure backoff of the legacy-token last-used stamp (F-225).
    pub(crate) legacy_stamp_backoff: crate::auth::LegacyStampBackoff,
    /// Audit sink of the server's own writes
    /// ([`Self::with_internal_write_audit`]).
    pub(crate) internal_write_audit: Option<Arc<dyn crate::auth::InternalWriteAudit>>,
    /// This pipeline, for work on tasks it owns ([`Self::bind_self`]).
    me: std::sync::OnceLock<Weak<Self>>,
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

/// Parses a client `resourceVersion` (`""` or `"0"` = unset / any version,
/// matching upstream `APIObjectVersioner.ObjectResourceVersion` and
/// `ParseResourceVersion`).
pub fn parse_rv(raw: &str) -> ApiResult<Option<Revision>> {
    if raw.is_empty() {
        return Ok(None);
    }
    if !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid_rv(raw, "invalid syntax"));
    }
    match raw.parse::<u64>() {
        Ok(0) => Ok(None),
        Ok(v) => Ok(Some(Revision(v))),
        Err(_) => Err(invalid_rv(raw, "value out of range")),
    }
}

/// `APIObjectVersioner.ObjectResourceVersion`
/// (`storage/api_object_versioner.go:74-84` at v1.37.3): parses an object's
/// `metadata.resourceVersion` inside `Store.Update`. Unlike
/// `ParseResourceVersion` (query parameters), `ObjectResourceVersion` returns
/// the raw `strconv.ParseUint` error, which `storeerr.InterpretUpdateError`
/// passes through unchanged and `responsewriters.ErrorToAPIStatus`
/// (`endpoints/handlers/responsewriters/status.go:60-81`) writes as HTTP `500`
/// with an empty `reason`.
fn parse_object_rv(raw: &str) -> ApiResult<Option<Revision>> {
    if raw.is_empty() {
        return Ok(None);
    }
    if !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ApiError::unknown_internal(format!(
            "strconv.ParseUint: parsing {raw:?}: invalid syntax"
        )));
    }
    match raw.parse::<u64>() {
        Ok(0) => Ok(None),
        Ok(v) => Ok(Some(Revision(v))),
        Err(_) => Err(ApiError::unknown_internal(format!(
            "strconv.ParseUint: parsing {raw:?}: value out of range"
        ))),
    }
}

/// Validates the incoming `metadata.resourceVersion` against `mod_rev` and
/// adopts `mod_rev` when `AllowUnconditionalUpdate` permits an empty RV
/// (`registry/generic/registry/store.go:730-735, 789-809`).
fn check_update_rv_erased(
    def: &ResourceDef,
    attempt: &mut dyn DynApiObj,
    name: &str,
    mod_rev: Revision,
) -> ApiResult<Option<Revision>> {
    let want = parse_object_rv(&attempt.meta().resource_version)?;
    if want.is_none() && !def.unconditional_update {
        return Err(unconditional_update_invalid_def(def, name));
    }
    if want.is_some_and(|r| r != mod_rev) {
        return Err(ApiError::conflict_modified(gr(def.group, def.resource), name).storage_race());
    }
    if want.is_none() {
        // Unconditional update (`AllowUnconditionalUpdate`): adopt the latest
        // stored resourceVersion (`store.go:789-795`).
        attempt.meta_mut().resource_version = rv_string(mod_rev);
    }
    Ok(want)
}

const fn allows_create_on_update_def(def: &ResourceDef, mode: UpdateMode) -> bool {
    if !def.create_on_update {
        return false;
    }
    matches!(mode, UpdateMode::Main)
        || (matches!(def.id, ResourceId::Services) && matches!(mode, UpdateMode::Status))
}

pub(crate) fn storage_decode_options() -> DecodeOptions {
    DecodeOptions {
        validation: FieldValidation::Ignore,
        max_len: usize::MAX,
        ..DecodeOptions::default()
    }
}

thread_local! {
    /// Reusable per-thread buffer for [`encode_stored`]; dropped if capacity
    /// grows beyond 64 KiB so large objects never pin scratch RAM.
    static STORE_SCRATCH: core::cell::Cell<Vec<u8>> = const { core::cell::Cell::new(Vec::new()) };
}

/// Encodes `obj` for storage (envelope, no `resourceVersion`) via a reusable
/// thread-local scratch buffer and allocates an exact-sized [`Bytes`] so MVCC
/// stored entries never retain geometric `Vec` doubling slack.
pub(crate) fn encode_stored<K: ApiKind>(obj: &mut K) -> ApiResult<Bytes> {
    encode_stored_erased(K::DEF, obj)
}

pub(crate) fn encode_stored_erased(def: &ResourceDef, obj: &mut dyn DynApiObj) -> ApiResult<Bytes> {
    let rv = core::mem::take(&mut obj.meta_mut().resource_version);
    obj.stamp_type_meta();
    let mut out = STORE_SCRATCH.with(core::cell::Cell::take);
    out.clear();
    if out.capacity() < 512 {
        out.reserve(512);
    }
    let r = obj.encode_for_storage(&mut out);
    obj.meta_mut().resource_version = rv;
    if let Err(e) = r {
        if out.capacity() <= 64 * 1024 {
            out.clear();
            STORE_SCRATCH.with(|s| s.set(out));
        }
        return Err(ApiError::internal(format!("encode {}: {e}", def.resource)));
    }
    let bytes = Bytes::copy_from_slice(&out);
    if out.capacity() <= 64 * 1024 {
        out.clear();
        STORE_SCRATCH.with(|s| s.set(out));
    }
    Ok(bytes)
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

pub(crate) fn decode_stored_erased(ops: &KindOps, entry: &KvEntry) -> ApiResult<ErasedObj> {
    let mut obj = (ops.decode_from_storage)(&entry.value, &storage_decode_options())
        .map_err(|e| ApiError::internal(format!("decode {}: {e}", ops.def.resource)))?;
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
            pod_nodes: std::sync::Mutex::default(),
            cfg: PipelineConfig::default(),
            clock: Arc::new(SystemClock),
            authz: Arc::new(AlwaysAllow),
            rng: SystemRandom::new(),
            readiness: Arc::new(Readiness::new_ready()),
            svc_alloc: Arc::new(tokio::sync::Mutex::new(())),
            service_alloc: crate::alloc::ServiceAllocConfig::default(),
            service_alloc_index: Arc::new(std::sync::Mutex::new(
                crate::alloc::ServiceAllocIndex::default(),
            )),
            event_ttl_secs: DEFAULT_EVENT_TTL_SECS,
            quota_locks: Arc::new(crate::quota::QuotaLocks::new()),
            quota_cache: Arc::new(crate::quota::QuotaPresenceCache::new()),
            admission_cache: Arc::new(crate::admission::AdmissionCache::new()),
            pod_node_index: Arc::new(PodNodeIndex::new()),
            catalog: Arc::new(crate::catalog::ApiCatalog::builtin()),
            admission_plugins: Vec::new(),
            gc_only_rbac_writers: Vec::new(),
            token_issuer: None,
            token_chain: Arc::new(RwLock::new(None)),
            token_reviewer: Arc::new(RwLock::new(None)),
            rbac_store: None,
            rbac_sync: Arc::new(crate::rbac::RbacSyncState::default()),
            crds: None,
            aggregation: None,
            dynamic_resources: false,
            hooks: Arc::new(crate::webhook::AdmissionHooks::default()),
            metrics_api: None,
            component_statuses: None,
            flowcontrol: None,
            commit_observer: None,
            watch_cache: Arc::new(crate::rest::WatchFrameCache::new()),
            legacy_stamp_backoff: crate::auth::LegacyStampBackoff::default(),
            internal_write_audit: None,
            me: std::sync::OnceLock::new(),
        }
    }

    /// Lets the pipeline run work on tasks it owns, independent of the
    /// request that needs it: the single-flight CRD refresh
    /// ([`Self::crd_refresh`]), which a timed-out request then never
    /// cancels. The servers and the loopback client bind it; idempotent.
    pub fn bind_self(self: &Arc<Self>) {
        let _bound = self.me.set(Arc::downgrade(self));
    }

    /// This pipeline when bound ([`Self::bind_self`]).
    pub(crate) fn me(&self) -> Option<Arc<Self>> {
        self.me.get().and_then(Weak::upgrade)
    }

    /// Reports the writes this server makes on its own behalf (the
    /// legacy-token last-used stamp, [`Self::mark_legacy_token_used`]) to
    /// `audit`, as upstream's loopback client would audit them.
    #[must_use]
    pub fn with_internal_write_audit(
        mut self,
        audit: Arc<dyn crate::auth::InternalWriteAudit>,
    ) -> Self {
        self.internal_write_audit = Some(audit);
        self
    }

    /// Reports every committed store mutation of this pipeline (object
    /// writes, multi-key `batch_txn`s and custom-resource writes) to
    /// `observer` with its storage commit latency.
    #[must_use]
    pub fn with_commit_observer(mut self, observer: CommitObserver) -> Self {
        self.commit_observer = Some(observer);
        self
    }

    /// Start of a store mutation, measured only when an observer is set.
    #[inline]
    pub(crate) fn commit_clock(&self) -> Option<Instant> {
        self.commit_observer.map(|_| Instant::now())
    }

    /// Reports one COMMITTED mutation started at `started`.
    #[inline]
    pub(crate) fn observe_commit(
        &self,
        kind: StorageCommit,
        gr: GroupResource<'_>,
        started: Option<Instant>,
    ) {
        if let (Some(observer), Some(t0)) = (self.commit_observer, started) {
            observer(kind, gr, t0.elapsed());
        }
    }

    /// Allocates and validates Service ClusterIPs against `cidr` instead of
    /// [`crate::alloc::DEFAULT_SERVICE_CIDR`] (upstream
    /// `--service-cluster-ip-range`, single-stack IPv4 shorthand for
    /// [`Self::with_service_alloc`]).
    #[must_use]
    pub fn with_service_cidr(mut self, cidr: crate::alloc::ServiceCidr) -> Self {
        self.service_alloc.primary_cidr = cidr.to_ip_cidr();
        self.service_alloc.secondary_cidr = None;
        self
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

    /// Configures the storage TTL for Kubernetes Events (`core/v1` and
    /// `events.k8s.io/v1`), mirroring upstream `--event-ttl`
    /// (`pkg/controlplane/apiserver/options/options.go:162`,
    /// `pkg/registry/core/event/storage/storage.go:42`).
    ///
    /// A zero duration disables event expiry (`ttl_secs: None`), matching
    /// upstream `pkg/registry/generic/registry/store.go:1555` ("Zero means no
    /// TTL, not expire immediately").
    #[must_use]
    pub fn with_event_ttl(mut self, ttl: Duration) -> Self {
        self.event_ttl_secs = u32::try_from(ttl.as_secs()).unwrap_or(u32::MAX);
        self
    }

    /// Effective storage TTL configured for Kubernetes Events (`0` = no expiry).
    #[must_use]
    pub const fn event_ttl(&self) -> Duration {
        Duration::from_secs(self.event_ttl_secs as u64)
    }

    #[cfg(test)]
    fn put_op<K: ApiKind>(&self, value: Bytes) -> WriteOp {
        self.put_op_def(K::DEF, value)
    }

    fn put_op_def(&self, def: &ResourceDef, value: Bytes) -> WriteOp {
        let ttl_secs = if def.ttl_secs > 0 {
            (self.event_ttl_secs > 0).then_some(self.event_ttl_secs)
        } else {
            None
        };
        WriteOp::Put {
            value,
            ttl_secs,
            rv_offset: None,
        }
    }

    /// Configures the cluster's supported Service IP families using default
    /// CIDRs (single-stack IPv4 by default, matching upstream single-CIDR
    /// `--service-cluster-ip-range`).
    #[must_use]
    pub fn with_service_ip_families(mut self, families: crate::alloc::ClusterIpFamilies) -> Self {
        self.service_alloc = crate::alloc::ServiceAllocConfig::from_families(families);
        self
    }

    /// Configures the cluster's Service ClusterIP CIDR(s) and NodePort range
    /// (`--service-cluster-ip-range` and `--service-node-port-range`).
    #[must_use]
    pub fn with_service_alloc(mut self, alloc: crate::alloc::ServiceAllocConfig) -> Self {
        self.service_alloc = alloc;
        self
    }

    /// Decodes a stored entry and applies kind-specific read decoration
    /// (upstream `pkg/registry/core/service/storage/storage.go:124,227-326`
    /// `defaultOnRead` / `storage.go:378` `beginUpdate`).
    pub(crate) fn decode_stored_for_read<K: ApiKind>(&self, entry: &KvEntry) -> ApiResult<K> {
        let mut obj = decode_stored::<K>(entry)?;
        if let Some(svc) = obj.service_mut() {
            crate::alloc::default_on_read_service(svc, self.service_alloc.ip_families());
        }
        Ok(obj)
    }

    pub(crate) fn decode_stored_for_read_erased(
        &self,
        ops: &KindOps,
        entry: &KvEntry,
    ) -> ApiResult<ErasedObj> {
        let mut obj = decode_stored_erased(ops, entry)?;
        if let Some(svc) = obj.service_mut() {
            crate::alloc::default_on_read_service(svc, self.service_alloc.ip_families());
        }
        Ok(obj)
    }

    fn service_validation_options(&self) -> rk_api_core::validation::ServiceValidationOptions {
        rk_api_core::validation::ServiceValidationOptions {
            node_port_range: self.service_alloc.node_port_range.as_range_inclusive(),
        }
    }

    /// Replaces the clock.
    #[must_use]
    pub fn with_clock(mut self, clock: impl Clock) -> Self {
        self.clock = Arc::new(clock);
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
        self.authz = Arc::new(authz);
        self
    }

    /// Creates a lightweight view of this pipeline that shares ALL mutable and
    /// cached state (`store`, `catalog`, OpenAPI/discovery caches, `crds`,
    /// `aggregation`, `hooks`, `svc_alloc`, `service_alloc_index`,
    /// `watch_cache`, `quota_locks`, `rbac_store`, `rbac_sync`, `readiness`,
    /// `flowcontrol`, `metrics_api`) while substituting `authz`.
    #[must_use]
    pub fn with_authorizer_override(&self, authz: impl Authorizer + 'static) -> Self {
        self.with_shared_authorizer(Arc::new(authz))
    }

    /// Removes every registered [`crate::admission::AdmissionPlugin`] whose
    /// [`crate::admission::AdmissionPlugin::name`] equals `name` from this
    /// pipeline view (used by private internal loopbacks that omit an
    /// external-only guard plugin while sharing all other pipeline state).
    #[must_use]
    pub fn without_admission_plugin(mut self, name: &str) -> Self {
        self.admission_plugins.retain(|p| p.name() != Some(name));
        self
    }

    /// Like [`Self::with_authorizer_override`], accepting a pre-wrapped
    /// `Arc<dyn Authorizer>`.
    #[must_use]
    pub fn with_shared_authorizer(&self, authz: Arc<dyn Authorizer>) -> Self {
        Self {
            store: Arc::clone(&self.store),
            cfg: self.cfg.clone(),
            clock: Arc::clone(&self.clock),
            authz,
            rng: SystemRandom::new(),
            readiness: Arc::clone(&self.readiness),
            pod_nodes: std::sync::Mutex::default(),
            svc_alloc: Arc::clone(&self.svc_alloc),
            service_alloc: self.service_alloc,
            service_alloc_index: Arc::clone(&self.service_alloc_index),
            event_ttl_secs: self.event_ttl_secs,
            quota_locks: Arc::clone(&self.quota_locks),
            quota_cache: Arc::clone(&self.quota_cache),
            admission_cache: Arc::clone(&self.admission_cache),
            pod_node_index: Arc::clone(&self.pod_node_index),
            catalog: Arc::clone(&self.catalog),
            admission_plugins: self.admission_plugins.clone(),
            gc_only_rbac_writers: self.gc_only_rbac_writers.clone(),
            token_issuer: self.token_issuer.clone(),
            token_chain: Arc::clone(&self.token_chain),
            token_reviewer: Arc::clone(&self.token_reviewer),
            rbac_store: self.rbac_store.clone(),
            rbac_sync: Arc::clone(&self.rbac_sync),
            crds: self.crds.clone(),
            aggregation: self.aggregation.clone(),
            dynamic_resources: self.dynamic_resources,
            hooks: Arc::clone(&self.hooks),
            metrics_api: self.metrics_api.clone(),
            component_statuses: self.component_statuses.clone(),
            flowcontrol: self.flowcontrol.clone(),
            commit_observer: self.commit_observer,
            watch_cache: Arc::clone(&self.watch_cache),
            legacy_stamp_backoff: crate::auth::LegacyStampBackoff::default(),
            internal_write_audit: self.internal_write_audit.clone(),
            me: std::sync::OnceLock::new(),
        }
    }

    /// Shares `other`'s live served-API discovery catalog, dynamic admission
    /// hook registry (`ValidatingAdmissionPolicy`, `MutatingAdmissionPolicy`,
    /// `ValidatingWebhookConfiguration`, `MutatingWebhookConfiguration`, plus
    /// webhook client identity), CRD registry/conversion state, and RBAC
    /// snapshot sync state so runtime updates installed on `other` take effect
    /// atomically on this pipeline.
    #[must_use]
    pub fn with_shared_runtime(mut self, other: &Self) -> Self {
        self.catalog = Arc::clone(&other.catalog);
        self.hooks = Arc::clone(&other.hooks);
        self.rbac_sync = Arc::clone(&other.rbac_sync);
        if let Some(crds) = &other.crds {
            self.crds = Some(Arc::clone(crds));
        }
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
        let oidc_served = issuer.oidc_discovery().is_some();
        self.token_issuer = Some(issuer);
        self.catalog.set_auth_apis(true);
        self.catalog.set_service_account_token(true);
        self.catalog.set_oidc_discovery(oidc_served);
        self
    }

    /// The ServiceAccount token signer set by [`Self::with_token_issuer`]
    /// (the tokens controller signs legacy Secret tokens with it).
    #[must_use]
    pub fn token_issuer(&self) -> Option<&Arc<rk_authn::ServiceAccountTokenAuthenticator>> {
        self.token_issuer.as_ref()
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

    /// `true` once [`Self::begin_shutdown`] entered the terminal `SHUTTING_DOWN` state.
    pub fn is_shutting_down(&self) -> bool {
        self.readiness.is_shutting_down()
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

    pub(crate) fn random_bytes<const N: usize>(&self) -> [u8; N] {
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
        self.fetch_entry_def(K::DEF, ns, name).await
    }

    pub(crate) async fn fetch_entry_def(
        &self,
        def: &'static ResourceDef,
        ns: &str,
        name: &str,
    ) -> Result<Option<(String, KvEntry)>, StoreError> {
        let key = def.key(ns, name);
        let legacy = def.legacy_key(ns, name);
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
        let (entry, obj) = self.fetch_obj_erased(kind_ops_of::<K>(), ns, name).await?;
        Ok((entry, obj.into_typed::<K>()))
    }

    pub(crate) async fn fetch_obj_erased(
        &self,
        ops: &'static KindOps,
        ns: &str,
        name: &str,
    ) -> ApiResult<(KvEntry, ErasedObj)> {
        if let Some(err) = ApiError::invalid_name_param(name) {
            return Err(err);
        }
        if ApiError::has_dot_segment(ns) || ApiError::has_dot_segment(name) {
            ApiError::validate_storage_key(&ops.def.key(ns, name))?;
        }
        let (_, entry) = self
            .fetch_entry_def(ops.def, ns, name)
            .await
            .map_err(|e| ApiError::store(ops.qr(), name, &e))?
            .ok_or_else(|| ApiError::not_found(ops.qr(), name))?;
        let obj = self.decode_stored_for_read_erased(ops, &entry)?;
        Ok((entry, obj))
    }

    /// The stored object, `None` when absent (other storage errors propagate).
    pub async fn lookup<K: ApiKind>(&self, ns: &str, name: &str) -> ApiResult<Option<K>> {
        Ok(self
            .lookup_erased(kind_ops_of::<K>(), ns, name)
            .await?
            .map(ErasedObj::into_typed::<K>))
    }

    pub(crate) async fn lookup_erased(
        &self,
        ops: &'static KindOps,
        ns: &str,
        name: &str,
    ) -> ApiResult<Option<ErasedObj>> {
        check_item_scope_def(ops.def, ns)?;
        match self
            .fetch_entry_def(ops.def, ns, name)
            .await
            .map_err(|e| ApiError::store(ops.qr(), name, &e))?
        {
            Some((_, e)) => self.decode_stored_for_read_erased(ops, &e).map(Some),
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
            return Ok((
                entries
                    .iter()
                    .map(|e| self.decode_stored_for_read::<K>(e))
                    .collect(),
                rev,
            ));
        };
        let (legacy_entries, _) = self.list_entries(&legacy_prefix, Some(rev)).await?;
        if legacy_entries.is_empty() {
            return Ok((
                entries
                    .iter()
                    .map(|e| self.decode_stored_for_read::<K>(e))
                    .collect(),
                rev,
            ));
        }
        let merged = merge_primary_and_legacy(&prefix, entries, &legacy_prefix, legacy_entries);
        Ok((
            merged
                .values()
                .map(|e| self.decode_stored_for_read::<K>(e))
                .collect(),
            rev,
        ))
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
        Ok(self
            .get_erased(kind_ops_of::<K>(), ns, name, rv)
            .await?
            .into_typed::<K>())
    }

    pub(crate) async fn get_erased(
        &self,
        ops: &'static KindOps,
        ns: &str,
        name: &str,
        rv: &str,
    ) -> ApiResult<ErasedObj> {
        check_item_scope_def(ops.def, ns)?;
        self.read_barrier(rv).await?;
        let (_, mut obj) = self.fetch_obj_erased(ops, ns, name).await?;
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
        self.write_def(K::DEF, name, key, expect, op).await
    }

    pub(crate) async fn write_def(
        &self,
        def: &'static ResourceDef,
        name: &str,
        key: &str,
        expect: ExpectRev,
        op: WriteOp,
    ) -> ApiResult<Option<Revision>> {
        if let Some(fence) = crate::fence::current_storage_fence() {
            return self
                .write_batch_def(def, name, key, expect, op, &[], Some(fence))
                .await;
        }
        let kind = StorageCommit::of_txn(expect, &op);
        let gr_k = gr(def.group, def.resource);
        let req = TxnRequest {
            key: Bytes::copy_from_slice(key.as_bytes()),
            expect,
            op,
            return_flags: NO_RETURN,
        };
        check_txn_object_size(&req).map_err(|e| ApiError::store(gr_k, name, &e))?;
        // No mutation starts after the request deadline; while it is in
        // flight the request is not dropped at its deadline.
        let _submitting = crate::request_deadline::begin_write()?;
        let started = self.commit_clock();
        if let Some(rbac_guard) = self.begin_rbac_write_def(def) {
            let store = Arc::clone(&self.store);
            // The task checks the deadline again where it submits.
            let submit_by = crate::request_deadline::submit_deadline();
            let res = tokio::spawn(async move {
                if crate::request_deadline::passed(submit_by) {
                    rbac_guard.settle_unsubmitted();
                    return None;
                }
                let res = store.txn(req).await;
                match &res {
                    Ok(TxnOutcome::Committed { rev, .. }) => rbac_guard.commit(*rev),
                    Ok(TxnOutcome::Conflict { .. }) | Err(StoreError::Conflict { .. }) => {
                        rbac_guard.disarm_conflict();
                    }
                    Err(_) => drop(rbac_guard),
                }
                Some(res)
            })
            .await
            .map_err(|e| ApiError::internal(format!("RBAC write task failed: {e}")))?
            .ok_or_else(ApiError::patch_retry_timeout)?;
            return match res {
                Ok(TxnOutcome::Committed { rev, .. }) => {
                    self.observe_commit(kind, gr_k, started);
                    self.refresh_rbac_snapshot().await?;
                    Ok(Some(rev))
                }
                Ok(TxnOutcome::Conflict { .. }) | Err(StoreError::Conflict { .. }) => Ok(None),
                Err(e) => Err(ApiError::store(gr_k, name, &e)),
            };
        }
        let res = match self.begin_api_service_write_def(def) {
            Some(fence) => Box::pin(self.fenced_txn(req, fence)).await?,
            None => self.store.txn(req).await,
        };
        match res {
            Ok(TxnOutcome::Committed { rev, .. }) => {
                self.observe_commit(kind, gr_k, started);
                Ok(Some(rev))
            }
            Ok(TxnOutcome::Conflict { .. }) | Err(StoreError::Conflict { .. }) => Ok(None),
            Err(e) => Err(ApiError::store(gr_k, name, &e)),
        }
    }

    pub(crate) async fn write_with_def(
        &self,
        def: &'static ResourceDef,
        name: &str,
        key: &str,
        expect: ExpectRev,
        op: WriteOp,
        side: &[BatchOp],
    ) -> ApiResult<Option<Revision>> {
        let fence = crate::fence::current_storage_fence();
        if side.is_empty() && fence.is_none() {
            return self.write_def(def, name, key, expect, op).await;
        }
        self.write_batch_def(def, name, key, expect, op, side, fence)
            .await
    }

    /// `true` when the Lease behind `fence` no longer has the fenced
    /// `mod_rev` (renewed by another holder, taken over, or deleted).
    pub(crate) async fn fence_lost(&self, fence: &crate::fence::StorageFence) -> ApiResult<bool> {
        let (live, _) = self
            .store
            .get(&fence.key, None)
            .await
            .map_err(|e| ApiError::internal(format!("read leader-election fence: {e}")))?;
        Ok(live.is_none_or(|e| e.mod_rev != fence.mod_rev))
    }

    /// The batch body of [`Self::write_with_def`] (optionally fenced).
    #[allow(clippy::too_many_arguments)]
    async fn write_batch_def(
        &self,
        def: &'static ResourceDef,
        name: &str,
        key: &str,
        expect: ExpectRev,
        op: WriteOp,
        side: &[BatchOp],
        mut fence: Option<crate::fence::StorageFence>,
    ) -> ApiResult<Option<Revision>> {
        let kind = StorageCommit::of_txn(expect, &op);
        let gr_k = gr(def.group, def.resource);
        if let Some(f) = fence.as_mut() {
            f.refresh();
        }
        let can_retry = fence
            .as_ref()
            .is_some_and(crate::fence::StorageFence::has_liveness);
        let mut ops = Vec::with_capacity(side.len() + 2);
        ops.push(BatchOp {
            key: Bytes::copy_from_slice(key.as_bytes()),
            op,
            expect,
        });
        ops.extend_from_slice(side);
        if let Some(f) = &fence {
            ops.push(f.check_op());
        }
        for attempt in 0..2u8 {
            if let Some(f) = &fence {
                f.ensure_live(gr_k, name)?;
            }
            let batch = if attempt == 0 && can_retry {
                ops.clone()
            } else {
                core::mem::take(&mut ops)
            };
            let res = self.commit_batch_def(def, name, kind, batch).await?;
            if res.is_none() {
                if let Some(f) = fence.as_mut() {
                    f.ensure_live(gr_k, name)?;
                    if self.fence_lost(f).await? {
                        if attempt == 0 && f.refresh() {
                            if let Some(last) = ops.last_mut() {
                                *last = f.check_op();
                            }
                            continue;
                        }
                        return Err(crate::fence::fence_conflict(gr_k, name));
                    }
                }
            }
            return Ok(res);
        }
        Ok(None)
    }

    /// One atomic batch with RBAC-snapshot bookkeeping; `Ok(None)` on any
    /// failed precondition.
    async fn commit_batch_def(
        &self,
        def: &'static ResourceDef,
        name: &str,
        kind: StorageCommit,
        ops: Vec<BatchOp>,
    ) -> ApiResult<Option<Revision>> {
        let gr_k = gr(def.group, def.resource);
        let req = BatchTxnRequest::new(ops).with_return_flags(NO_RETURN);
        check_batch_object_size(&req).map_err(|e| ApiError::store(gr_k, name, &e))?;
        // No mutation starts after the request deadline; while it is in
        // flight the request is not dropped at its deadline.
        let _submitting = crate::request_deadline::begin_write()?;
        let started = self.commit_clock();
        if let Some(rbac_guard) = self.begin_rbac_write_def(def) {
            let store = Arc::clone(&self.store);
            // The task checks the deadline again where it submits.
            let submit_by = crate::request_deadline::submit_deadline();
            let res = tokio::spawn(async move {
                if crate::request_deadline::passed(submit_by) {
                    rbac_guard.settle_unsubmitted();
                    return None;
                }
                let res = store.batch_txn(req).await;
                match &res {
                    Ok(r) => rbac_guard.commit(r.rev),
                    Err(StoreError::Conflict { .. }) => rbac_guard.disarm_conflict(),
                    Err(_) => drop(rbac_guard),
                }
                Some(res)
            })
            .await
            .map_err(|e| ApiError::internal(format!("RBAC batch write task failed: {e}")))?
            .ok_or_else(ApiError::patch_retry_timeout)?;
            return match res {
                Ok(r) => {
                    self.observe_commit(kind, gr_k, started);
                    self.refresh_rbac_snapshot().await?;
                    Ok(Some(r.rev))
                }
                Err(StoreError::Conflict { .. }) => Ok(None),
                Err(e) => Err(ApiError::store(gr_k, name, &e)),
            };
        }
        let res = match self.begin_api_service_write_def(def) {
            Some(fence) => Box::pin(self.fenced_batch_txn(req, fence)).await?,
            None => self.store.batch_txn(req).await,
        };
        match res {
            Ok(r) => {
                self.observe_commit(kind, gr_k, started);
                Ok(Some(r.rev))
            }
            Err(StoreError::Conflict { .. }) => Ok(None),
            Err(e) => Err(ApiError::store(gr_k, name, &e)),
        }
    }

    async fn unchanged_at_def(
        &self,
        def: &ResourceDef,
        name: &str,
        key: &str,
        expect: ExpectRev,
    ) -> ApiResult<Option<Revision>> {
        let (cur, at) = self
            .store
            .get(key.as_bytes(), None)
            .await
            .map_err(|e| ApiError::store(gr(def.group, def.resource), name, &e))?;
        let cur = cur.map(|e| e.mod_rev);
        let unchanged = match expect {
            ExpectRev::Any => true,
            ExpectRev::Absent => cur.is_none(),
            ExpectRev::Exact(r) => cur == Some(r),
        };
        Ok(unchanged.then_some(at))
    }

    async fn absent_at_def(
        &self,
        def: &ResourceDef,
        name: &str,
        key: &str,
        legacy_key: Option<&str>,
    ) -> ApiResult<Option<Revision>> {
        let gr_k = gr(def.group, def.resource);
        for attempt in 0..MAX_RETRIES {
            let (cur, at_rev) = self
                .store
                .get(key.as_bytes(), None)
                .await
                .map_err(|e| ApiError::store(gr_k, name, &e))?;
            if cur.is_some() {
                return Ok(None);
            }
            let Some(legacy) = legacy_key else {
                return Ok(Some(at_rev));
            };
            let at = (at_rev.get() > 0).then_some(at_rev);
            match self.store.get(legacy.as_bytes(), at).await {
                Ok((Some(_), _)) => return Ok(None),
                Ok((None, _)) => return Ok(Some(at_rev)),
                Err(StoreError::Compacted { .. }) if attempt + 1 < MAX_RETRIES => continue,
                Err(e) => return Err(ApiError::store(gr_k, name, &e)),
            }
        }
        Err(ApiError::internal(
            "storage compacted repeatedly while checking create conflict",
        ))
    }

    // -----------------------------------------------------------------------
    // CREATE
    // -----------------------------------------------------------------------

    /// POST (create).
    pub async fn create<K: ApiKind>(&self, ns: &str, obj: K, w: &WriteOpts<'_>) -> ApiResult<K> {
        let (out, _warnings) = self
            .create_named_with_warnings_erased(kind_ops_of::<K>(), ns, "", ErasedObj::new(obj), w)
            .await?;
        Ok(out.into_typed::<K>())
    }

    pub(crate) async fn create_with_warnings_erased(
        &self,
        ops: &'static KindOps,
        ns: &str,
        obj: ErasedObj,
        w: &WriteOpts<'_>,
    ) -> ApiResult<(ErasedObj, Vec<String>)> {
        Box::pin(self.create_via_erased(ops, ns, "", obj, w, CreateVia::Post)).await
    }

    pub(crate) async fn create_named_with_warnings_erased(
        &self,
        ops: &'static KindOps,
        ns: &str,
        url_name: &str,
        obj: ErasedObj,
        w: &WriteOpts<'_>,
    ) -> ApiResult<(ErasedObj, Vec<String>)> {
        Box::pin(self.create_via_erased(ops, ns, url_name, obj, w, CreateVia::Post)).await
    }

    /// The create path shared by `POST`, SSA create, and create-on-update
    /// `PUT` (`via`).
    async fn create_via_erased(
        &self,
        ops: &'static KindOps,
        ns: &str,
        url_name: &str,
        mut obj: ErasedObj,
        w: &WriteOpts<'_>,
        via: CreateVia<'_>,
    ) -> ApiResult<(ErasedObj, Vec<String>)> {
        check_item_scope_def(ops.def, ns)?;
        ensure_namespace_erased(ops.def, ns, &mut *obj)?;
        for _ in 1..NS_FENCE_ATTEMPTS {
            let Some(fence) = self.namespace_fence_def(ops.def, ns, w).await? else {
                return Box::pin(self.create_admitted_erased(ops, ns, url_name, obj, w, None, via))
                    .await?
                    .ok_or_else(|| namespace_kept_changing_def(ops.def, ns));
            };
            if let Some(out) = Box::pin(self.create_admitted_erased(
                ops,
                ns,
                url_name,
                obj.clone(),
                w,
                Some(&fence),
                via,
            ))
            .await?
            {
                return Ok(out);
            }
        }
        let fence = self.namespace_fence_def(ops.def, ns, w).await?;
        Box::pin(self.create_admitted_erased(ops, ns, url_name, obj, w, fence.as_ref(), via))
            .await?
            .ok_or_else(|| namespace_kept_changing_def(ops.def, ns))
    }

    async fn namespace_fence_def(
        &self,
        def: &'static ResourceDef,
        ns: &str,
        w: &WriteOpts<'_>,
    ) -> ApiResult<Option<NamespaceFence>> {
        if !def.namespaced || w.dry_run {
            return Ok(None);
        }
        self.namespace_fence_in(gr(def.group, def.resource), ns)
            .await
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
                let state = rk_admission::NamespaceState::from_namespace(&live);
                NamespaceFence {
                    key,
                    expect: ExpectRev::Exact(entry.mod_rev),
                    pin: NamespacePin {
                        state: Some(state),
                        labels: live.metadata.labels,
                    },
                }
            }
            None => NamespaceFence {
                key: <rk_api_core::Namespace as ApiKind>::DEF.key("", ns),
                expect: ExpectRev::Absent,
                pin: NamespacePin {
                    state: None,
                    labels: None,
                },
            },
        }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_admitted_erased(
        &self,
        ops: &'static KindOps,
        ns: &str,
        url_name: &str,
        mut obj: ErasedObj,
        w: &WriteOpts<'_>,
        ns_fence: Option<&NamespaceFence>,
        via: CreateVia<'_>,
    ) -> ApiResult<Option<(ErasedObj, Vec<String>)>> {
        let sub = match via {
            CreateVia::Post => "",
            CreateVia::Update { sub } => sub,
        };
        obj.convert_incoming();
        obj.default_incoming(self.now());
        let mut dedup_warnings = Vec::new();
        if let Some(w_msg) = dedup_owner_references(&mut obj.meta_mut().owner_references, false) {
            dedup_warnings.push(w_msg);
        }
        if let Tracking::Update(manager) = w.tracking {
            crate::ssa::track_with_live_doc_erased(
                ops,
                None,
                None,
                None,
                &mut *obj,
                manager,
                sub,
                self.now(),
            );
        }
        let name = obj.meta().name.clone();
        let a = Admit {
            op: AdmissionOperation::Create,
            ns,
            name: &name,
            sub,
            ns_pin: ns_fence.map(|f| &f.pin),
        };
        // Upstream `staging/src/k8s.io/apiserver/pkg/endpoints/handlers/create.go:202-209`,
        // `endpoints/handlers/update.go:170-185`, and
        // `pkg/registry/rbac/{role,clusterrole,rolebinding,clusterrolebinding}/policybased/storage.go:80`:
        // mutating admission runs BEFORE the policy-based RBAC escalation/bind
        // check, so a mutating webhook may rewrite `roleRef` before escalation
        // is checked on the resulting object while preserving the URL request
        // name on SSA creates and create-via-PUT.
        let mutate_snap = Box::pin(self.admit_mutate_erased(ops, &a, &mut obj, None, w)).await?;
        // `create.go:208`: dedup again after mutating admission.
        if let Some(w_msg) = dedup_owner_references(&mut obj.meta_mut().owner_references, true) {
            dedup_warnings.push(w_msg);
        }
        if sub.is_empty() {
            self.check_rbac_write_erased(ops.def, ns, url_name, None, &*obj, w.identity)
                .await?;
            Box::pin(self.check_admission_param_write_erased(None, &*obj, w.identity)).await?;
        }
        let _alloc = if ops.def.id == ResourceId::Services && sub.is_empty() {
            Some(self.svc_alloc.lock().await)
        } else {
            None
        };
        let Some((out, strategy_warnings)) =
            Box::pin(self.create_allocated_erased(ops, &a, obj, w, ns_fence, via, mutate_snap))
                .await?
        else {
            return Ok(None);
        };
        dedup_warnings.extend(strategy_warnings);
        Ok(Some((out, dedup_warnings)))
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_allocated_erased(
        &self,
        ops: &'static KindOps,
        a: &Admit<'_>,
        mut obj: ErasedObj,
        w: &WriteOpts<'_>,
        ns_fence: Option<&NamespaceFence>,
        via: CreateVia<'_>,
        mutate_snap: Option<Box<crate::admission::Snapshot>>,
    ) -> ApiResult<Option<(ErasedObj, Vec<String>)>> {
        let generated = !ops.noop_name_generator
            && obj.meta().name.is_empty()
            && !obj.meta().generate_name.is_empty();
        self.prepare_create_erased(ops, &mut *obj, w.tracking.is_on());
        obj.stamp_requester(w.identity);
        if let Some((verb, signer)) = obj.create_signer_permission() {
            self.authorize_signer(verb, signer, w.identity)?;
        }
        let requested = (a.sub.is_empty() && obj.service().is_some()).then(|| obj.clone());
        let mut plan = self
            .allocate_and_validate_erased(ops, a, &mut obj, w, via, mutate_snap)
            .await?;
        let (mut renames, mut reallocs) = (0, 0);
        loop {
            let name = obj.meta().name.clone();
            let key = ops.def.key(a.ns, &name);
            let stage = if self.quota_enabled() {
                if let Some(q) = obj.resource_quota_mut() {
                    Box::pin(self.stage_quota_write(a.ns, &key, q, None, w.dry_run)).await?
                } else {
                    crate::quota::QuotaStage::default()
                }
            } else {
                crate::quota::QuotaStage::default()
            };
            let req = ChargeReq {
                ns: a.ns,
                name: &name,
                key: &key,
                enforce: true,
                dry_run: w.dry_run,
                bump_gen: stage.bump_gen,
            };
            let charge =
                Box::pin(self.quota_charge_erased(ops.def, &req, Some(&*obj), None)).await?;
            let base = plan.ops.len();
            plan.ops.extend(charge.ops.iter().cloned());
            let res = self
                .store_create_erased(ops, &mut obj, w.dry_run, &plan, ns_fence, via)
                .await;
            plan.ops.truncate(base);
            drop(charge);
            match res {
                Ok(Ok(())) => {
                    let mut out = obj;
                    // The committed quota owes initialization, including
                    // acquiring the quota lock and reading the stored spec.
                    if stage.needs_reconcile {
                        if let Some(reconciled) = Box::pin(crate::request_deadline::owed(
                            self.reconcile_quota_by_key(a.ns, &key),
                        ))
                        .await?
                        {
                            if let Some(q) = out.resource_quota_mut() {
                                *q = reconciled;
                            }
                        }
                    }
                    let warnings = out.warnings_on_create();
                    return Ok(Some((out, warnings)));
                }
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
                    let next = self.generate_name(&base);
                    let lost = core::mem::replace(&mut obj.meta_mut().name, next);
                    obj.prepare_named(Some(&lost));
                }
                Err(e) => return Err(e),
            }
            if let Some(req) = &requested {
                let name = core::mem::take(&mut obj.meta_mut().name);
                obj = req.clone();
                obj.meta_mut().name = name;
                plan = self
                    .allocate_and_validate_erased(ops, a, &mut obj, w, via, None)
                    .await?;
            }
        }
    }

    async fn allocate_and_validate_erased(
        &self,
        ops: &'static KindOps,
        a: &Admit<'_>,
        obj: &mut ErasedObj,
        w: &WriteOpts<'_>,
        via: CreateVia<'_>,
        mutate_snap: Option<Box<crate::admission::Snapshot>>,
    ) -> ApiResult<SvcPlan> {
        let plan = match obj.service_mut().filter(|_| a.sub.is_empty()) {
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
        let strategy_errs = self.dra_create_errors(&**obj).await;
        validate_create_with_erased(
            ops,
            &**obj,
            &self.service_validation_options(),
            strategy_errs,
        )?;
        if matches!(via, CreateVia::Update { .. }) {
            self.authorize_create_on_update_def(ops.def, a.ns, a.name, a.sub, w.identity)
                .await?;
        }
        self.admit_validate_erased(ops, a, obj, None, w, mutate_snap)
            .await?;
        Ok(plan)
    }

    pub(crate) fn prepare_create_erased(
        &self,
        ops: &KindOps,
        obj: &mut dyn DynApiObj,
        tracked: bool,
    ) {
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
        if ops.def.tracks_generation {
            m.generation = 1;
        }
        if m.name.is_empty() && !m.generate_name.is_empty() {
            let base = m.generate_name.clone();
            obj.meta_mut().name = if ops.noop_name_generator {
                base
            } else {
                self.generate_name(&base)
            };
        }
        obj.prepare_named(None);
    }

    #[allow(clippy::too_many_arguments)]
    async fn store_create_erased(
        &self,
        ops: &'static KindOps,
        obj: &mut ErasedObj,
        dry_run: bool,
        plan: &SvcPlan,
        ns_fence: Option<&NamespaceFence>,
        via: CreateVia<'_>,
    ) -> ApiResult<Result<(), CreateRetry>> {
        via.prepare_resource_version(&mut **obj)?;
        let ns = obj.meta().namespace.clone();
        let key = ops.def.key(&ns, &obj.meta().name);
        ApiError::validate_storage_key(&key)?;
        let name = obj.meta().name.clone();
        let legacy = ops.def.legacy_key(&ns, &name);
        // An external `v1beta1.metrics.k8s.io` (metrics-server) replaces the
        // local built-in one in place (cold; `None` for every other create).
        let takeover = obj
            .as_any()
            .downcast_ref::<crate::kind::types::APIService>()
            .is_some_and(crate::aggregation::builtin_metrics_takeover);
        let takeover = if takeover {
            Box::pin(self.builtin_metrics_local_rev()).await?
        } else {
            None
        };
        if dry_run {
            if takeover.is_none()
                && self
                    .fetch_entry_def(ops.def, &ns, &name)
                    .await
                    .map_err(|e| ApiError::store(ops.qr(), &name, &e))?
                    .is_some()
            {
                return Err(ApiError::already_exists(ops.qr(), &name).storage_race());
            }
            obj.stamp_type_meta();
            return Ok(Ok(()));
        }
        let value = encode_stored_erased(ops.def, &mut **obj)?;
        let expect = ExpectRev::Absent;
        let mut side = plan.ops.clone();
        if let Some(write) = publication::Write::capture(None, &**obj) {
            if let Some(op) = Box::pin(write.side_op(self.store())).await? {
                side.push(op);
            }
        }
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
        if let Some(legacy_key) = legacy.as_deref() {
            side.push(BatchOp {
                key: Bytes::copy_from_slice(legacy_key.as_bytes()),
                op: WriteOp::Delete,
                expect: ExpectRev::Absent,
            });
        }
        let written = match takeover {
            None => {
                self.write_with_def(
                    ops.def,
                    &name,
                    &key,
                    expect,
                    self.put_op_def(ops.def, value),
                    &side,
                )
                .await?
            }
            Some(rev) => {
                Box::pin(self.write_builtin_takeover_def(ops.def, &name, &key, rev, &value, &side))
                    .await?
            }
        };
        match written {
            Some(rev) => {
                if !plan.ops.is_empty() {
                    self.record_service_plan_committed(plan, rev);
                }
                obj.meta_mut().resource_version = rv_string(rev);
                obj.stamp_type_meta();
                Ok(Ok(()))
            }
            None => {
                if let Some(f) = ns_fence {
                    if self
                        .unchanged_at_def(ops.def, &name, &f.key, f.expect)
                        .await?
                        .is_none()
                    {
                        return Ok(Err(CreateRetry::NamespaceChanged));
                    }
                }
                let at = if plan.ops.is_empty() && !fenced {
                    None
                } else {
                    self.absent_at_def(ops.def, &name, &key, legacy.as_deref())
                        .await?
                };
                let Some(at) = at else {
                    return Err(ApiError::already_exists(ops.qr(), &name).storage_race());
                };
                if fenced {
                    return Err(ApiError::conflict(
                        ops.qr(),
                        &name,
                        "a create precondition failed: a fenced object was modified; \
                         re-read and verify it before retrying",
                    ));
                }
                if let Some(svc) = obj.service() {
                    self.check_lost_explicit(svc, plan, at).await?;
                }
                self.on_service_alloc_race();
                Ok(Err(CreateRetry::Realloc))
            }
        }
    }

    /// The create of an external `v1beta1.metrics.k8s.io` over the local
    /// built-in one, read at `rev` ([`crate::aggregation::builtin_metrics_takeover`]):
    /// replaces it only at the exact revision it was read at. A concurrent
    /// write re-reads it — still the local built-in (e.g. a status write by
    /// the aggregation controller): retried at its new revision; gone: a
    /// plain create; external (another owner won the race): the plain
    /// create fails and the caller answers `409 AlreadyExists`. `None` when
    /// no attempt committed.
    #[cold]
    #[inline(never)]
    async fn write_builtin_takeover_def(
        &self,
        def: &'static ResourceDef,
        name: &str,
        key: &str,
        rev: Revision,
        value: &Bytes,
        side: &[BatchOp],
    ) -> ApiResult<Option<Revision>> {
        let mut expect = ExpectRev::Exact(rev);
        for _ in 0..crate::aggregation::BUILTIN_TAKEOVER_ATTEMPTS {
            let put = self.put_op_def(def, value.clone());
            if let Some(done) = self
                .write_with_def(def, name, key, expect, put, side)
                .await?
            {
                return Ok(Some(done));
            }
            expect = match Box::pin(self.builtin_metrics_local_rev()).await? {
                Some(r) => ExpectRev::Exact(r),
                None => ExpectRev::Absent,
            };
        }
        Ok(None)
    }

    // -----------------------------------------------------------------------
    // UPDATE
    // -----------------------------------------------------------------------

    /// Update of the main resource, `/status`, `/finalize`, `/approval` or
    /// `/scale`. Returns the stored object and whether it was created.
    ///
    /// Non-PUT callers (PATCH / SSA / internal writers) use [`Self::update`]
    /// (`is_put = false`):
    /// * no client PUT UID precondition is enforced;
    /// * a pinned `resourceVersion` of a missing object returns `404`, so a
    ///   PATCH / apply racing a delete never re-creates it.
    ///
    /// Client `PUT` requests go through [`Self::update_put`] (`is_put = true`).
    pub async fn update<K: ApiKind>(
        &self,
        ns: &str,
        name: &str,
        obj: K,
        mode: UpdateMode,
        w: &WriteOpts<'_>,
    ) -> ApiResult<(K, bool)> {
        let (out, created, _warnings) = self
            .update_with_warnings_erased(kind_ops_of::<K>(), ns, name, ErasedObj::new(obj), mode, w)
            .await?;
        Ok((out.into_typed::<K>(), created))
    }

    pub(crate) async fn update_with_warnings_erased(
        &self,
        ops: &'static KindOps,
        ns: &str,
        name: &str,
        obj: ErasedObj,
        mode: UpdateMode,
        w: &WriteOpts<'_>,
    ) -> ApiResult<(ErasedObj, bool, Vec<String>)> {
        self.update_with_erased(ops, ns, name, obj, mode, w, false, None)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn update_with_warnings_live_erased(
        &self,
        ops: &'static KindOps,
        ns: &str,
        name: &str,
        obj: ErasedObj,
        mode: UpdateMode,
        w: &WriteOpts<'_>,
        patch_docs: Option<PatchDocs<'_>>,
    ) -> ApiResult<(ErasedObj, bool, Vec<String>)> {
        self.update_with_erased(ops, ns, name, obj, mode, w, false, patch_docs)
            .await
    }

    /// Client `PUT` update with upstream UID precondition and create-on-update
    /// semantics.
    pub async fn update_put<K: ApiKind>(
        &self,
        ns: &str,
        name: &str,
        obj: K,
        mode: UpdateMode,
        w: &WriteOpts<'_>,
    ) -> ApiResult<(K, bool)> {
        let (out, created, _warnings) = self
            .update_put_with_warnings_erased(
                kind_ops_of::<K>(),
                ns,
                name,
                ErasedObj::new(obj),
                mode,
                w,
            )
            .await?;
        Ok((out.into_typed::<K>(), created))
    }

    pub(crate) async fn update_put_with_warnings_erased(
        &self,
        ops: &'static KindOps,
        ns: &str,
        name: &str,
        obj: ErasedObj,
        mode: UpdateMode,
        w: &WriteOpts<'_>,
    ) -> ApiResult<(ErasedObj, bool, Vec<String>)> {
        self.update_with_erased(ops, ns, name, obj, mode, w, true, None)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn update_with_erased(
        &self,
        ops: &'static KindOps,
        ns: &str,
        name: &str,
        mut obj: ErasedObj,
        mode: UpdateMode,
        w: &WriteOpts<'_>,
        is_put: bool,
        patch_docs: Option<PatchDocs<'_>>,
    ) -> ApiResult<(ErasedObj, bool, Vec<String>)> {
        check_item_scope_def(ops.def, ns)?;
        if obj.meta().name.is_empty() {
            return Err(ApiError::bad_request(format!(
                "the name of the object ({name} based on URL) was undeterminable: name must be provided"
            )));
        }
        if obj.meta().name != name {
            return Err(ApiError::bad_request(format!(
                "the name of the object ({}) does not match the name on the URL ({name})",
                obj.meta().name
            )));
        }
        ensure_namespace_erased(ops.def, ns, &mut *obj)?;
        let alloc = if ops.def.id == ResourceId::Services && mode == UpdateMode::Main {
            Some(self.svc_alloc.lock().await)
        } else {
            None
        };
        Box::pin(self.update_locked_erased(
            ops,
            ns,
            name,
            UpdateInput::Object(Some(obj), patch_docs),
            mode,
            w,
            is_put,
            alloc,
        ))
        .await
    }

    async fn stage_update_quota_erased(
        &self,
        ns: &str,
        entry_key: &str,
        new: &mut dyn DynApiObj,
        old: &dyn DynApiObj,
        dry_run: bool,
    ) -> ApiResult<crate::quota::QuotaStage> {
        if self.quota_enabled() {
            if let Some(q) = new.resource_quota_mut() {
                return Box::pin(self.stage_quota_write(
                    ns,
                    entry_key,
                    q,
                    old.resource_quota(),
                    dry_run,
                ))
                .await;
            }
        }
        Ok(crate::quota::QuotaStage::default())
    }

    async fn after_update_quota_erased(
        &self,
        ns: &str,
        entry_key: &str,
        stage: crate::quota::QuotaStage,
        recount_after: bool,
        out: &mut dyn DynApiObj,
    ) -> ApiResult<()> {
        Box::pin(self.recount_quota_usage(ns, recount_after)).await;
        if stage.needs_reconcile {
            if let Some(reconciled) = Box::pin(crate::request_deadline::owed(
                self.reconcile_quota_by_key(ns, entry_key),
            ))
            .await?
            {
                if let Some(q) = out.resource_quota_mut() {
                    *q = reconciled;
                }
            }
        }
        Ok(())
    }

    pub(crate) async fn update_scale_locked<K: ApiKind>(
        &self,
        ns: &str,
        name: &str,
        scale: &rk_api_autoscaling::Scale,
        w: &WriteOpts<'_>,
        is_put: bool,
    ) -> ApiResult<K> {
        let (out, _, _) = Box::pin(self.update_locked_erased(
            kind_ops_of::<K>(),
            ns,
            name,
            UpdateInput::Scale(scale),
            UpdateMode::Scale,
            w,
            is_put,
            None,
        ))
        .await?;
        Ok(out.into_typed::<K>())
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn update_locked_erased(
        &self,
        ops: &'static KindOps,
        ns: &str,
        name: &str,
        mut input: UpdateInput<'_>,
        mode: UpdateMode,
        w: &WriteOpts<'_>,
        is_put: bool,
        mut alloc: Option<tokio::sync::MutexGuard<'_, ()>>,
    ) -> ApiResult<(ErasedObj, bool, Vec<String>)> {
        if !ops.def.has(crate::registry::SUB_SCALE) && mode == UpdateMode::Scale {
            return Err(ApiError::route_not_found());
        }
        if let Some(err) = ApiError::invalid_name_param(name) {
            return Err(err);
        }
        let key = ops.def.key(ns, name);
        ApiError::validate_storage_key(&key)?;
        let allows_create = matches!(input, UpdateInput::Object(_, _))
            && allows_create_on_update_def(ops.def, mode);
        let mut reallocs = 0;
        // F-308: lost CAS races retry until the request deadline
        // (`GuaranteedUpdate`), not for a fixed count.
        let mut budget = PatchRetry::new();
        while budget.next_round().await {
            let found = self
                .fetch_entry_def(ops.def, ns, name)
                .await
                .map_err(|e| ApiError::store(ops.qr(), name, &e))?;
            let Some((entry_key, entry)) = found else {
                let UpdateInput::Object(Some(ref obj), _) = input else {
                    return Err(ApiError::not_found(ops.qr(), name).storage_race());
                };
                if !allows_create {
                    return Err(ApiError::not_found(ops.qr(), name).storage_race());
                }
                if is_put && !obj.meta().uid.is_empty() {
                    return Err(ApiError::update_precondition_uid(
                        ops.qr(),
                        name,
                        &key,
                        &obj.meta().uid,
                        "",
                    ));
                }
                let want = parse_object_rv(&obj.meta().resource_version)?;
                if !(is_put || want.is_none()) {
                    return Err(ApiError::not_found(ops.qr(), name).storage_race());
                }
                drop(alloc.take());
                let via = CreateVia::Update {
                    sub: mode.subresource(),
                };
                match Box::pin(self.create_via_erased(ops, ns, name, obj.clone(), w, via)).await {
                    Ok((out, warnings)) => return Ok((out, true, warnings)),
                    Err(e) if e.reason() == "AlreadyExists" && e.is_storage_race() => {
                        if ops.def.id == ResourceId::Services && mode == UpdateMode::Main {
                            alloc = Some(self.svc_alloc.lock().await);
                        }
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            };
            let old = self.decode_stored_for_read_erased(ops, &entry)?;
            let (attempt, want, mut dedup_warnings, attempt_w, mutate_snap) = self
                .build_update_candidate_erased(
                    ops,
                    ns,
                    name,
                    &entry_key,
                    entry.mod_rev,
                    &old,
                    &mut input,
                    mode,
                    w,
                    is_put,
                )
                .await?;
            let (mut new, mut plan, post_dedup_warning) = match self
                .prepare_update_erased(
                    ops,
                    ns,
                    name,
                    &old,
                    attempt,
                    mode,
                    &attempt_w,
                    is_put,
                    mutate_snap,
                )
                .await
            {
                Ok(v) => v,
                Err(e)
                    if ops.def.id == ResourceId::Services
                        && mode == UpdateMode::Main
                        && e.code() == 422 =>
                {
                    self.classify_service_alloc_422_def(
                        ops.def,
                        &key,
                        name,
                        entry.mod_rev,
                        want,
                        is_put,
                        e,
                    )
                    .await?;
                    continue;
                }
                Err(e) => return Err(e),
            };
            if let Some(w_msg) = post_dedup_warning {
                dedup_warnings.push(w_msg);
            }
            let removing = should_delete_during_update_erased(&*new, &*old);
            let stage = if mode == UpdateMode::Main && !removing {
                self.stage_update_quota_erased(ns, &entry_key, &mut *new, &*old, w.dry_run)
                    .await?
            } else {
                crate::quota::QuotaStage::default()
            };
            let req = ChargeReq {
                ns,
                name,
                key: &entry_key,
                enforce: enforce_quota_on_update_def(ops.def, removing, mode),
                dry_run: w.dry_run,
                bump_gen: stage.bump_gen,
            };
            let charge = Box::pin(self.quota_charge_erased(
                ops.def,
                &req,
                (!removing).then_some(&*new),
                Some(&*old),
            ))
            .await?;
            plan.ops.extend(charge.ops.iter().cloned());
            let committed = self
                .commit_update_erased(ops, ns, name, &key, &entry_key, &entry, &old, new, w, &plan)
                .await;
            let recount_after = charge.finish();
            match committed? {
                Commit::Done(mut out) => {
                    let after = self.after_update_quota_erased(
                        ns,
                        &entry_key,
                        stage,
                        recount_after,
                        &mut *out,
                    );
                    Box::pin(after).await?;
                    if mode == UpdateMode::Main {
                        dedup_warnings.extend((ops.warnings_on_update)(&out, &old));
                    }
                    return Ok((out, false, dedup_warnings));
                }
                Commit::Changed if is_put => {}
                Commit::Changed if want.is_some() => {
                    return Err(ApiError::conflict_modified(ops.qr(), name).storage_race());
                }
                Commit::Changed => {}
                // The object is unchanged but a side operation (quota gen/usage
                // or reservation) raced. When `build_update_candidate_erased`
                // moved a versioned non-Service PATCH/SSA input out of `*obj`,
                // return a `storage_race` conflict to the outer re-patch loop
                // rather than retrying internally with a cleared input.
                Commit::Raced
                    if !is_put && want.is_some() && ops.def.id != ResourceId::Services =>
                {
                    return Err(ApiError::conflict_modified(ops.qr(), name).storage_race());
                }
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
        Err(ApiError::patch_retry_timeout())
    }

    #[allow(clippy::too_many_arguments)]
    async fn classify_service_alloc_422_def(
        &self,
        def: &ResourceDef,
        key: &str,
        name: &str,
        mod_rev: Revision,
        want: Option<Revision>,
        is_put: bool,
        err: ApiError,
    ) -> ApiResult<()> {
        let gr_k = gr(def.group, def.resource);
        let cur = self
            .fetch(key)
            .await
            .map_err(|e| ApiError::store(gr_k, name, &e))?;
        match cur {
            Some(c) if c.mod_rev == mod_rev => Err(err),
            _ if is_put => Ok(()),
            None if want.is_some() => Err(ApiError::not_found(gr_k, name).storage_race()),
            Some(_) if want.is_some() => {
                Err(ApiError::conflict_modified(gr_k, name).storage_race())
            }
            _ => Ok(()),
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn build_update_candidate_erased<'w>(
        &self,
        ops: &'static KindOps,
        ns: &str,
        name: &str,
        entry_key: &str,
        mod_rev: Revision,
        old: &ErasedObj,
        input: &mut UpdateInput<'_>,
        mode: UpdateMode,
        w: &WriteOpts<'w>,
        is_put: bool,
    ) -> ApiResult<(
        ErasedObj,
        Option<Revision>,
        Vec<String>,
        WriteOpts<'w>,
        Option<Box<crate::admission::Snapshot>>,
    )> {
        let mut dedup_warnings = Vec::new();
        match input {
            UpdateInput::Object(obj_slot, patch_docs) => {
                let Some(obj_ref) = obj_slot.as_ref() else {
                    return Err(ApiError::conflict_modified(ops.qr(), name).storage_race());
                };
                let reused_docs = (*patch_docs)
                    .filter(|d| d.rev == mod_rev)
                    .map(|d| (d.live, d.new));
                if is_put && !obj_ref.meta().uid.is_empty() && obj_ref.meta().uid != old.meta().uid
                {
                    return Err(ApiError::update_precondition_uid(
                        ops.qr(),
                        name,
                        entry_key,
                        &obj_ref.meta().uid,
                        &old.meta().uid,
                    ));
                }
                let has_versioned_rv = matches!(
                    parse_object_rv(&obj_ref.meta().resource_version),
                    Ok(Some(_))
                );
                let can_move = w.dry_run
                    || (!is_put && has_versioned_rv && ops.def.id != ResourceId::Services);
                let mut attempt = if can_move {
                    match obj_slot.take() {
                        Some(o) => o,
                        None => {
                            return Err(ApiError::conflict_modified(ops.qr(), name).storage_race());
                        }
                    }
                } else {
                    obj_ref.clone()
                };
                let mut mutate_snap = None;
                let want = if is_put {
                    self.track_incoming_update_erased(
                        ops,
                        name,
                        &**old,
                        reused_docs.map(|(l, _)| l),
                        reused_docs.and_then(|(_, n)| n),
                        &mut *attempt,
                        mode,
                        w,
                        true,
                        &mut dedup_warnings,
                    )?;
                    if mode != UpdateMode::Scale {
                        let a = Admit {
                            op: AdmissionOperation::Update,
                            ns,
                            name,
                            sub: mode.subresource(),
                            ns_pin: None,
                        };
                        mutate_snap = self
                            .admit_mutate_erased(ops, &a, &mut attempt, Some(old), w)
                            .await?;
                        if let Some(w_msg) =
                            dedup_owner_references(&mut attempt.meta_mut().owner_references, true)
                        {
                            dedup_warnings.push(w_msg);
                        }
                    }
                    if mode == UpdateMode::Main {
                        self.check_rbac_write_erased(
                            ops.def,
                            ns,
                            name,
                            Some(&**old),
                            &*attempt,
                            w.identity,
                        )
                        .await?;
                        Box::pin(self.check_admission_param_write_erased(
                            Some(&**old),
                            &*attempt,
                            w.identity,
                        ))
                        .await?;
                    }
                    check_update_rv_erased(ops.def, &mut *attempt, name, mod_rev)?
                } else {
                    let want = check_update_rv_erased(ops.def, &mut *attempt, name, mod_rev)?;
                    self.track_incoming_update_erased(
                        ops,
                        name,
                        &**old,
                        reused_docs.map(|(l, _)| l),
                        reused_docs.and_then(|(_, n)| n),
                        &mut *attempt,
                        mode,
                        w,
                        false,
                        &mut dedup_warnings,
                    )?;
                    if mode == UpdateMode::Main {
                        Box::pin(self.check_admission_param_write_erased(
                            Some(&**old),
                            &*attempt,
                            w.identity,
                        ))
                        .await?;
                    }
                    want
                };
                Ok((attempt, want, dedup_warnings, *w, mutate_snap))
            }
            UpdateInput::Scale(scale) => {
                if !ops.def.has(crate::registry::SUB_SCALE) {
                    return Err(ApiError::route_not_found());
                }
                if is_put {
                    if !scale.metadata.uid.is_empty() && scale.metadata.uid != old.meta().uid {
                        return Err(ApiError::update_precondition_uid(
                            ops.qr(),
                            name,
                            entry_key,
                            &scale.metadata.uid,
                            &old.meta().uid,
                        ));
                    }
                } else {
                    crate::subresource::check_scale_replicas(name, scale)?;
                    crate::subresource::check_scale_uid_erased(ops.def, &**old, scale, name)?;
                    let mut probe = old.clone();
                    probe
                        .meta_mut()
                        .resource_version
                        .clone_from(&scale.metadata.resource_version);
                    check_update_rv_erased(ops.def, &mut *probe, name, mod_rev)?;
                }
                let old_scale = crate::subresource::scale_of_erased(&**old)?;
                let admitted = self
                    .admit_scale_mutate_erased(ops.def, &**old, scale, ns, name, w)
                    .await?;
                crate::subresource::validate_scale_update_erased(
                    ops.def, ns, name, &**old, &admitted,
                )?;
                let mut attempt = old.clone();
                let mut attempt_w = *w;
                if let Tracking::Update(manager) = w.tracking {
                    let mut new_scale = old_scale.clone();
                    new_scale.spec.replicas = admitted.spec.replicas;
                    match crate::ssa::track_scale_erased(
                        ops.def,
                        &**old,
                        &old_scale,
                        &new_scale,
                        manager,
                        self.now(),
                    ) {
                        Some(m) => {
                            attempt.meta_mut().managed_fields = m;
                            attempt_w.tracking = Tracking::Applied;
                        }
                        None => attempt_w.tracking = Tracking::Off,
                    }
                }
                if !attempt.set_replicas(admitted.spec.replicas) {
                    return Err(ApiError::route_not_found());
                }
                attempt
                    .meta_mut()
                    .resource_version
                    .clone_from(&admitted.metadata.resource_version);
                let want = check_update_rv_erased(ops.def, &mut *attempt, name, mod_rev)?;
                Ok((attempt, want, dedup_warnings, attempt_w, None))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn track_incoming_update_erased(
        &self,
        ops: &KindOps,
        name: &str,
        old: &dyn DynApiObj,
        live_doc: Option<&rk_dyndoc::DynDoc>,
        new_doc: Option<&rk_dyndoc::DynDoc>,
        attempt: &mut dyn DynApiObj,
        mode: UpdateMode,
        w: &WriteOpts<'_>,
        is_put: bool,
        dedup_warnings: &mut Vec<String>,
    ) -> ApiResult<()> {
        attempt.convert_incoming();
        attempt.default_incoming(self.now());
        if is_put {
            if let Some(w_msg) =
                dedup_owner_references(&mut attempt.meta_mut().owner_references, false)
            {
                dedup_warnings.push(w_msg);
            }
        }
        if mode == UpdateMode::Main {
            self.check_gc_only_rbac_managed_fields_erased(ops.def, name, old, attempt, w.identity)?;
        }
        if let Tracking::Update(manager) = w.tracking {
            crate::ssa::track_with_live_doc_erased(
                ops,
                Some(old),
                live_doc,
                new_doc,
                attempt,
                manager,
                mode.subresource(),
                self.now(),
            );
        }
        Ok(())
    }

    async fn validate_prepared_update_erased(
        &self,
        ops: &'static KindOps,
        old: &ErasedObj,
        new: &ErasedObj,
        mode: UpdateMode,
        w: &WriteOpts<'_>,
    ) -> ApiResult<()> {
        // Strategy checks that need the namespace or the authorizer run on
        // the prepared object and report before the field validation.
        let strategy_errs = if mode == UpdateMode::Status {
            self.dra_status_errors(&**new, &**old, w).await?
        } else {
            ErrorList::new()
        };
        validate_update_with_erased(
            ops,
            old,
            new,
            mode,
            &self.service_validation_options(),
            strategy_errs,
        )?;
        if ops.def.id == ResourceId::PersistentVolumes {
            self.check_adopted_volume_erased(ops, old, new).await?;
        }
        Ok(())
    }

    // Check the prepared object on every attempt. PV status updates also
    // allow metadata writes. Adoption records are immutable outside import.
    async fn check_adopted_volume_erased(
        &self,
        ops: &'static KindOps,
        old: &ErasedObj,
        new: &ErasedObj,
    ) -> ApiResult<()> {
        let (Some(before), Some(after)) = (
            old.as_any().downcast_ref::<rk_api_core::PersistentVolume>(),
            new.as_any().downcast_ref::<rk_api_core::PersistentVolume>(),
        ) else {
            return Err(ApiError::internal("expected PersistentVolume update"));
        };
        if !adoption_transition(before, after) {
            return Ok(());
        }
        let name = &before.metadata.name;
        let key = format!("/registry/rustkube.internal/adopted-pvs/{name}");
        if self
            .fetch(&key)
            .await
            .map_err(|e| ApiError::store(ops.qr(), name, &e))?
            .is_some_and(|record| previous_adoption(&record.value, before) != Some(true))
        {
            return Err(ApiError::forbidden(
                ops.qr(),
                name,
                "cannot change the class or remove local-path classification of an adopted volume without a verified replacement UID",
            ));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn prepare_update_erased(
        &self,
        ops: &'static KindOps,
        ns: &str,
        name: &str,
        old: &ErasedObj,
        new: ErasedObj,
        mode: UpdateMode,
        w: &WriteOpts<'_>,
        already_mutated: bool,
        mut mutate_snap: Option<Box<crate::admission::Snapshot>>,
    ) -> ApiResult<(ErasedObj, SvcPlan, Option<String>)> {
        let sub = mode.subresource();
        let mut new = new;
        let a = Admit {
            op: AdmissionOperation::Update,
            ns,
            name,
            sub,
            ns_pin: None,
        };
        let mut post_dedup_warning = None;
        if !already_mutated && mode != UpdateMode::Scale {
            mutate_snap = self
                .admit_mutate_erased(ops, &a, &mut new, Some(old), w)
                .await?;
            // `update.go:187`, `patch.go:702-708`: dedup owner references
            // after mutating admission and before validation.
            post_dedup_warning = dedup_owner_references(&mut new.meta_mut().owner_references, true);
        }
        if !already_mutated && mode == UpdateMode::Main {
            self.check_rbac_write_erased(ops.def, ns, name, Some(&**old), &*new, w.identity)
                .await?;
        }
        let mut plan = SvcPlan::default();
        if matches!(mode, UpdateMode::Main | UpdateMode::Scale) {
            let reserve = if w.dry_run {
                Reserve::No
            } else if should_delete_during_update_erased(&*new, &**old) {
                Reserve::Release
            } else {
                Reserve::Hold
            };
            if let Some(svc) = new.service_mut() {
                plan = self.allocate_service(svc, old.service(), reserve).await?;
            }
        }
        let managed = w
            .tracking
            .is_on()
            .then(|| core::mem::take(&mut new.meta_mut().managed_fields));
        let mut new = prepare_for_update_erased(ops, old, new, mode, self.now());
        // Strategy checks that need the namespace or the authorizer run on
        // the prepared object and report before the field validation.
        self.validate_prepared_update_erased(ops, old, &new, mode, w)
            .await?;
        if let Some(m) = managed {
            new.meta_mut().managed_fields = m;
            keep_managed_timestamps_erased(ops, &mut new, old);
        }
        if let Some((verb, signer)) = (ops.signer_permission)(&new, old, mode) {
            self.authorize_signer(verb, signer, w.identity)?;
        }
        let finalizing = matches!(mode, UpdateMode::Status | UpdateMode::Finalize)
            && !w.dry_run
            && should_delete_during_update_erased(&*new, &**old);
        if let Some(svc) = old.service().filter(|_| finalizing) {
            plan = self.release_plan(svc).await?;
        }
        if ops.def.has(crate::registry::SUB_SCALE) && mode == UpdateMode::Scale {
            // Upstream `apps/deployment/storage/storage.go:356` (and RS/STS/RC)
            // + `registry/generic/registry/store.go:849`: `toScaleUpdateValidation`
            // projects `Scale` from the updated parent AFTER parent validation,
            // so validating webhooks see the parent's live `status.selector`
            // and `status.replicas` even when the client omitted `status`.
            let new_scale = crate::subresource::scale_of_erased(&*new)?;
            self.admit_scale_validate_erased(ops.def, &**old, &new_scale, ns, name, w)
                .await?;
        } else {
            self.admit_validate_erased(ops, &a, &new, Some(old), w, mutate_snap)
                .await?;
        }
        if ops.def.has(crate::registry::SUB_RESIZE)
            && mode == UpdateMode::Resize
            && self.static_admits()
        {
            if let (Some(pod), Some(old_pod)) = (
                new.as_any().downcast_ref::<rk_api_core::Pod>(),
                old.as_any().downcast_ref::<rk_api_core::Pod>(),
            ) {
                let node = if pod.spec.node_name.is_empty() {
                    None
                } else {
                    self.lookup::<rk_api_core::Node>("", &pod.spec.node_name)
                        .await?
                };
                crate::pod_resize_admission::validate_pod_resize_against_node(
                    pod,
                    old_pod,
                    node.as_ref(),
                )?;
            }
        }
        Ok((new, plan, post_dedup_warning))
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
                api_version: "*",
                resource: "signers",
                subresource: "",
                namespace: "",
                name,
                path: "",
                field_selector: "",
                label_selector: "",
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

    pub(crate) async fn authorize_create_on_update_def(
        &self,
        def: &ResourceDef,
        ns: &str,
        name: &str,
        subresource: &str,
        identity: &Identity,
    ) -> ApiResult<()> {
        self.ensure_rbac_fresh().await?;
        check(
            &*self.authz,
            &AuthzAttributes {
                identity,
                verb: "create",
                resource_request: true,
                api_group: def.group,
                api_version: def.version,
                resource: def.resource,
                subresource,
                namespace: ns,
                name,
                path: "",
                field_selector: "",
                label_selector: "",
            },
        )
    }

    pub(crate) async fn check_admission_param_write_erased(
        &self,
        old: Option<&dyn DynApiObj>,
        new: &dyn DynApiObj,
        identity: &Identity,
    ) -> ApiResult<()> {
        let Some(obj) = new.admission_param() else {
            return Ok(());
        };
        self.check_admission_param_write_obj(
            old.and_then(DynApiObj::admission_param),
            obj,
            identity,
        )
        .await
    }

    async fn check_admission_param_write_obj(
        &self,
        old_obj: Option<AdmissionParamObject<'_>>,
        obj: AdmissionParamObject<'_>,
        identity: &Identity,
    ) -> ApiResult<()> {
        match obj {
            AdmissionParamObject::ValidatingPolicy(_) | AdmissionParamObject::MutatingPolicy(_) => {
                let new_pk = match obj {
                    AdmissionParamObject::ValidatingPolicy(p) => p.spec.param_kind.as_deref(),
                    AdmissionParamObject::MutatingPolicy(p) => p.spec.param_kind.as_deref(),
                    AdmissionParamObject::ValidatingBinding(_)
                    | AdmissionParamObject::MutatingBinding(_) => None,
                };
                let old_pk = old_obj.and_then(|o| match o {
                    AdmissionParamObject::ValidatingPolicy(p) => p.spec.param_kind.as_deref(),
                    AdmissionParamObject::MutatingPolicy(p) => p.spec.param_kind.as_deref(),
                    AdmissionParamObject::ValidatingBinding(_)
                    | AdmissionParamObject::MutatingBinding(_) => None,
                });
                let unchanged = old_obj.is_some() && old_pk == new_pk;
                if !unchanged {
                    if let Some(pk) = new_pk {
                        self.authorize_param_kind_get(pk, identity).await?;
                    }
                }
            }
            AdmissionParamObject::ValidatingBinding(n) => {
                let unchanged = matches!(
                    old_obj,
                    Some(AdmissionParamObject::ValidatingBinding(o))
                        if n.spec.param_ref == o.spec.param_ref
                            && n.spec.policy_name == o.spec.policy_name
                );
                if !unchanged {
                    if let Some(pr) = n.spec.param_ref.as_deref() {
                        let pk = self
                            .lookup_param_kind::<rk_api_admissionregistration::ValidatingAdmissionPolicy>(
                                &n.spec.policy_name,
                                |p| p.spec.param_kind.as_deref().cloned(),
                            )
                            .await?;
                        self.authorize_param_ref_read(pk.as_ref(), pr, identity)
                            .await?;
                    }
                }
            }
            AdmissionParamObject::MutatingBinding(n) => {
                let unchanged = matches!(
                    old_obj,
                    Some(AdmissionParamObject::MutatingBinding(o))
                        if n.spec.param_ref == o.spec.param_ref
                            && n.spec.policy_name == o.spec.policy_name
                );
                if !unchanged {
                    if let Some(pr) = n.spec.param_ref.as_deref() {
                        let pk = self
                            .lookup_param_kind::<rk_api_admissionregistration::MutatingAdmissionPolicy>(
                                &n.spec.policy_name,
                                |p| p.spec.param_kind.as_deref().cloned(),
                            )
                            .await?;
                        self.authorize_param_ref_read(pk.as_ref(), pr, identity)
                            .await?;
                    }
                }
            }
        }
        Ok(())
    }

    async fn lookup_param_kind<P: ApiKind>(
        &self,
        policy_name: &str,
        extract: fn(&P) -> Option<rk_api_admissionregistration::ParamKind>,
    ) -> ApiResult<Option<rk_api_admissionregistration::ParamKind>> {
        if policy_name.is_empty() {
            return Ok(None);
        }
        Ok(self
            .lookup::<P>("", policy_name)
            .await?
            .and_then(|p| extract(&p)))
    }

    fn resolve_param_kind_gvr(
        &self,
        pk: &rk_api_admissionregistration::ParamKind,
    ) -> (String, String, Option<bool>) {
        if pk.api_version.is_empty() {
            return ("*".to_owned(), "*".to_owned(), None);
        }
        let (group, version) = pk
            .api_version
            .rsplit_once('/')
            .unwrap_or(("", pk.api_version.as_str()));
        if let Some(d) = crate::registry::ALL
            .iter()
            .find(|d| d.group == group && d.version == version && d.kind == pk.kind)
        {
            return (
                d.group.to_owned(),
                d.resource.to_owned(),
                Some(d.namespaced),
            );
        }
        if let Some(st) = &self.crds {
            let snap = st.registry.load();
            if let Some(c) = snap.iter().find(|c| {
                c.established
                    && c.group == group
                    && c.names.kind == pk.kind
                    && c.served_version(version).is_some()
            }) {
                return (c.group.clone(), c.names.plural.clone(), Some(c.namespaced));
            }
        }
        (group.to_owned(), "*".to_owned(), None)
    }

    async fn authorize_param_kind_get(
        &self,
        pk: &rk_api_admissionregistration::ParamKind,
        identity: &Identity,
    ) -> ApiResult<()> {
        self.ensure_rbac_fresh().await?;
        let (group, resource, _) = self.resolve_param_kind_gvr(pk);
        check(
            &*self.authz,
            &AuthzAttributes {
                identity,
                verb: "get",
                resource_request: true,
                api_group: &group,
                api_version: "",
                resource: &resource,
                subresource: "",
                namespace: "",
                name: "",
                path: "",
                field_selector: "",
                label_selector: "",
            },
        )
    }

    async fn authorize_param_ref_read(
        &self,
        pk: Option<&rk_api_admissionregistration::ParamKind>,
        pr: &rk_api_admissionregistration::ParamRef,
        identity: &Identity,
    ) -> ApiResult<()> {
        self.ensure_rbac_fresh().await?;
        let (group, resource, namespaced) = match pk {
            Some(pk) => self.resolve_param_kind_gvr(pk),
            None => ("*".to_owned(), "*".to_owned(), None),
        };
        let ns = if namespaced == Some(false) {
            ""
        } else {
            pr.namespace.as_str()
        };
        if !pr.name.is_empty() && pr.name != "*" {
            check(
                &*self.authz,
                &AuthzAttributes {
                    identity,
                    verb: "get",
                    resource_request: true,
                    api_group: &group,
                    api_version: "",
                    resource: &resource,
                    subresource: "",
                    namespace: ns,
                    name: &pr.name,
                    path: "",
                    field_selector: "",
                    label_selector: "",
                },
            )?;
        }
        if pr.selector.is_some() || pr.name.is_empty() || pr.name == "*" {
            check(
                &*self.authz,
                &AuthzAttributes {
                    identity,
                    verb: "list",
                    resource_request: true,
                    api_group: &group,
                    api_version: "",
                    resource: &resource,
                    subresource: "",
                    namespace: ns,
                    name: "",
                    path: "",
                    field_selector: "",
                    label_selector: "",
                },
            )?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn commit_update_erased(
        &self,
        ops: &'static KindOps,
        ns: &str,
        name: &str,
        key: &str,
        entry_key: &str,
        entry: &KvEntry,
        old: &ErasedObj,
        mut new: ErasedObj,
        w: &WriteOpts<'_>,
        plan: &SvcPlan,
    ) -> ApiResult<Commit<ErasedObj>> {
        let expect = ExpectRev::Exact(entry.mod_rev);
        if should_delete_during_update_erased(&*new, &**old) {
            if !w.dry_run {
                let side = delete_side_ops_def(ops.def, ns, name, entry_key, &plan.ops);
                let Some(rev) = self
                    .write_with_def(ops.def, name, entry_key, expect, WriteOp::Delete, &side)
                    .await?
                else {
                    return self
                        .diagnose_erased(ops.def, name, entry_key, expect, &*new, plan)
                        .await;
                };
                if !plan.ops.is_empty() {
                    self.record_service_plan_committed(plan, rev);
                }
            }
            new.meta_mut().resource_version = rv_string(entry.mod_rev);
            new.stamp_type_meta();
            return Ok(Commit::Done(new));
        }
        let value = encode_stored_erased(ops.def, &mut *new)?;
        let migrating = entry_key != key;
        let noop = !migrating
            && self.cfg.elide_noop_updates
            && !w.storage_rewrite()
            && value == entry.value
            && plan.ops.iter().all(|o| o.op.is_check());
        if w.dry_run || noop {
            let mut out = if w.dry_run { new } else { old.clone() };
            out.meta_mut().resource_version = rv_string(entry.mod_rev);
            out.stamp_type_meta();
            return Ok(Commit::Done(out));
        }
        let mut augmented;
        let mut batch_ops = plan.ops.as_slice();
        if let Some(write) = publication::Write::capture(Some(&**old), &*new) {
            if let Some(op) = Box::pin(write.side_op(self.store())).await? {
                augmented = plan.ops.clone();
                augmented.push(op);
                batch_ops = &augmented;
            }
        }
        let rev = if migrating {
            // Atomically write to the unified primary key and delete the
            // pre-upgrade legacy key in one conditional batch.
            let mut side = Vec::with_capacity(batch_ops.len() + 1);
            side.push(BatchOp {
                key: Bytes::copy_from_slice(entry_key.as_bytes()),
                op: WriteOp::Delete,
                expect,
            });
            side.extend_from_slice(batch_ops);
            match self
                .write_with_def(
                    ops.def,
                    name,
                    key,
                    ExpectRev::Absent,
                    self.put_op_def(ops.def, value),
                    &side,
                )
                .await?
            {
                Some(rev) => rev,
                None => return Ok(Commit::Changed),
            }
        } else {
            let Some(rev) = self
                .write_with_def(
                    ops.def,
                    name,
                    key,
                    expect,
                    self.put_op_def(ops.def, value),
                    batch_ops,
                )
                .await?
            else {
                return self
                    .diagnose_erased(ops.def, name, key, expect, &*new, plan)
                    .await;
            };
            rev
        };
        if !plan.ops.is_empty() {
            self.record_service_plan_committed(plan, rev);
        }
        new.meta_mut().resource_version = rv_string(rev);
        new.stamp_type_meta();
        Ok(Commit::Done(new))
    }

    async fn diagnose_erased(
        &self,
        def: &ResourceDef,
        name: &str,
        key: &str,
        expect: ExpectRev,
        obj: &dyn DynApiObj,
        plan: &SvcPlan,
    ) -> ApiResult<Commit<ErasedObj>> {
        if plan.ops.is_empty() {
            return Ok(Commit::Changed);
        }
        let Some(at) = self.unchanged_at_def(def, name, key, expect).await? else {
            return Ok(Commit::Changed);
        };
        if let Some(svc) = obj.service() {
            self.check_lost_explicit(svc, plan, at).await?;
        }
        self.on_service_alloc_race();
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

    pub(crate) async fn delete_with<K: ApiKind>(
        &self,
        ns: &str,
        name: &str,
        opts: &DeleteOptions,
        w: &WriteOpts<'_>,
        admit: bool,
    ) -> ApiResult<DeleteOutcome<K>> {
        Ok(self
            .delete_with_erased(kind_ops_of::<K>(), ns, name, opts, w, admit)
            .await?
            .into_typed::<K>())
    }

    pub(crate) async fn delete_with_erased(
        &self,
        ops: &'static KindOps,
        ns: &str,
        name: &str,
        opts: &DeleteOptions,
        w: &WriteOpts<'_>,
        admit: bool,
    ) -> ApiResult<DeleteOutcome<ErasedObj>> {
        check_item_scope_def(ops.def, ns)?;
        validate_delete_options(opts)?;
        if let Some(err) = ApiError::invalid_name_param(name) {
            return Err(err);
        }
        if ApiError::has_dot_segment(ns) || ApiError::has_dot_segment(name) {
            ApiError::validate_storage_key(&ops.def.key(ns, name))?;
        }
        let unsafe_ignore_read_errors =
            opts.ignore_store_read_error_with_cluster_breaking_potential == Some(true);
        if unsafe_ignore_read_errors {
            if !ops.def.allows_unsafe_delete() {
                return Err(ApiError::internal(
                    "no unsafe deleter provided, can not honor ignoreStoreReadErrorWithClusterBreakingPotential",
                ));
            }
            self.ensure_rbac_fresh_for(w.identity).await?;
            check(
                &*self.authz,
                &AuthzAttributes {
                    identity: w.identity,
                    verb: "unsafe-delete-ignore-read-errors",
                    resource_request: true,
                    api_group: ops.def.group,
                    api_version: ops.def.version,
                    resource: ops.def.resource,
                    subresource: "",
                    namespace: ns,
                    name,
                    path: "",
                    field_selector: "",
                    label_selector: "",
                },
            )?;
        }
        let pin_first_uid = matches!(
            ops.def.id,
            ResourceId::Namespaces | ResourceId::CustomResourceDefinitions
        ) && opts
            .preconditions
            .as_deref()
            .and_then(|p| p.uid.as_deref())
            .is_none();
        let pinned_rv = opts
            .preconditions
            .as_deref()
            .is_some_and(|p| p.resource_version.is_some());
        let mut st = NamedDelete {
            ops,
            flow: DeleteFlow::new(pinned_rv, w.dry_run),
            grace: opts.grace_period_seconds,
            pinned_uid: None,
            pin_first_uid,
        };
        let r = DeleteReq {
            ns,
            name,
            opts,
            w,
            admit,
        };
        // Refreshes, phase changes and lost writes retry until the request
        // deadline.
        let mut rounds = Rounds::of_request();
        while rounds.next().await {
            let read = match st.flow.take_read() {
                Some(read) => read,
                None => self
                    .fetch_entry_def(ops.def, ns, name)
                    .await
                    .map_err(|e| ApiError::store(ops.qr(), name, &e))?,
            };
            let Some((key, entry)) = read else {
                return st.gone(name);
            };
            let obj = match self.decode_stored_for_read_erased(ops, &entry) {
                // Upstream `staging/src/k8s.io/apiserver/pkg/storage/etcd3/store.go:1233-1235`
                // + `corrupt_obj_deleter.go:135` -> `storeerr.InterpretDeleteError`:
                // refusing unsafe delete on a decodable (healthy) object returns
                // 409 Conflict even for a fully authorized caller.
                Ok(_) if unsafe_ignore_read_errors => {
                    return Err(ApiError::storage_invalid_obj_conflict(
                        ops.qr(),
                        name,
                        &key,
                        "unsafe deletion is not allowed because the object is decodable from storage",
                    ));
                }
                Ok(obj) => obj,
                Err(_) if unsafe_ignore_read_errors => {
                    match self
                        .unsafe_delete_corrupt_erased(ops, ns, name, &key, &entry, opts, w)
                        .await?
                    {
                        Some(out) => return Ok(out),
                        None => continue,
                    }
                }
                Err(e) => return Err(e),
            };
            match st.open_round(&obj, opts, &key, entry.mod_rev)? {
                Round::Run => {}
                Round::Again => continue,
                Round::Done(out) => return Ok(out),
            }
            if let Some(why) = obj.delete_forbidden() {
                return Err(ApiError::forbidden(ops.qr(), name, &why));
            }
            let step = self.delete_step(r, &key, &entry, obj, &mut st);
            if let Some(out) = Box::pin(step).await? {
                return Ok(out);
            }
        }
        Err(ApiError::patch_retry_timeout())
    }

    /// One round of a named DELETE on the stored `obj`, driven by
    /// [`DeleteFlow`]. The storage path is chosen ONCE, from the first read,
    /// and every round re-runs that same step on the object read (upstream
    /// `GuaranteedUpdate` / `conditionalDelete` retry their callback on the
    /// fresh object, `staging/src/k8s.io/apiserver/pkg/storage/etcd3/store.go:371-470,495-552,617-625`):
    ///
    /// * a Namespace still finalizing returns before admission
    ///   (`pkg/registry/core/namespace/storage/storage.go:250-253`), only
    ///   when THIS request first observes it so;
    /// * a first Namespace / CRD DELETE keeps its conditional update
    ///   ([`Phase::Terminate`], namespace `storage.go:174-237`, CRD
    ///   `customresourcedefinition/etcd.go:119-159`);
    /// * anything else is `Store.Delete`
    ///   (`pkg/registry/generic/registry/store.go:1203-1301`): the initial
    ///   `rest.BeforeDelete` on the first read sets the shared options'
    ///   effective period (`store.go:1223-1231`) and a deletion already
    ///   pending returns before admission; then either the graceful /
    ///   finalizer update ([`Self::graceful_update`]) or the removal
    ///   ([`Self::remove_now`]).
    ///
    /// `Ok(None)` = write conflict.
    async fn delete_step(
        &self,
        r: DeleteReq<'_, '_>,
        key: &str,
        entry: &KvEntry,
        obj: ErasedObj,
        st: &mut NamedDelete,
    ) -> ApiResult<Option<DeleteOutcome<ErasedObj>>> {
        let ops = st.ops;
        if st.flow.is_first() {
            match obj.lifecycle_delete() {
                LifecycleDelete::Finalizing => return Ok(Some(pending_outcome(obj))),
                LifecycleDelete::StartTerminating => st.flow.enter(Phase::Terminate),
                LifecycleDelete::Generic => {
                    let mut initial = obj.clone();
                    let plan = before_delete_erased(&mut *initial, &mut st.grace, self.now());
                    if plan.pending {
                        // `store.go:1228-1231`: `finalizeDelete(obj)`.
                        return Ok(Some(pending_outcome(initial)));
                    }
                    // `store.go:1236-1246`.
                    let mut probe = obj.meta().clone();
                    let update = plan.graceful
                        || !probe.finalizers.is_empty()
                        || apply_gc_finalizers(&mut probe, r.opts, ops.gc_policy);
                    st.flow.enter(if update {
                        Phase::Update { initial }
                    } else {
                        Phase::Remove {
                            last: None,
                            rv: None,
                            recount: false,
                        }
                    });
                }
            }
        }
        match st.flow.phase {
            Phase::Update { .. } => self.graceful_update(r, key, entry, obj, st).await,
            Phase::Remove { .. } => self.remove_now(r, key, entry.mod_rev, obj, st).await,
            // (`First` was resolved above.)
            Phase::First | Phase::Terminate => {
                if r.admit {
                    // The client's own period with the pinned UID: no
                    // `rest.BeforeDelete` on this path.
                    let pinned = st.pinned_uid.as_deref();
                    let grace = r.opts.grace_period_seconds;
                    let admitted = self.admit_named_delete(ops, r, &obj, pinned, grace).await;
                    if let Err(e) = admitted {
                        st.flow.failed(entry.mod_rev, e)?;
                        return Ok(None);
                    }
                }
                self.start_terminating_erased(r, key, entry, obj, st).await
            }
        }
    }

    /// `Store.updateForGracefulDeletionAndFinalizers`
    /// (`pkg/registry/generic/registry/store.go:1116-1199`), one
    /// `GuaranteedUpdate` callback on the current `obj`: admission with the
    /// shared options as `rest.BeforeDelete` left them (`store.go:1127-1129`),
    /// then `rest.BeforeDelete` again on `obj` (a deletion found pending now
    /// returns the first read, `finalizeDelete(in)`, `store.go:1130-1136,1191-1193`),
    /// the GC finalizers and the deletion-metadata write. Not graceful and
    /// nothing to finalize is `errDeleteNow` (`store.go:1157-1158,1188-1190`);
    /// a zero period written continues as the removal of the written object
    /// (`store.go:1180-1186,1257-1265`). A failure, `errAlreadyDeleting` and
    /// `errDeleteNow` go through [`DeleteFlow`]. `Ok(None)` = read again.
    async fn graceful_update(
        &self,
        r: DeleteReq<'_, '_>,
        key: &str,
        entry: &KvEntry,
        mut obj: ErasedObj,
        st: &mut NamedDelete,
    ) -> ApiResult<Option<DeleteOutcome<ErasedObj>>> {
        let ops = st.ops;
        if r.admit {
            let pinned = st.pinned_uid.as_deref();
            let admitted = self
                .admit_named_delete(ops, r, &obj, pinned, st.grace)
                .await;
            if let Err(e) = admitted {
                st.flow.failed(entry.mod_rev, e)?;
                return Ok(None);
            }
        }
        let now = self.now();
        // The stored Pod, before its deletion metadata is rewritten: its
        // compute usage depends on `deletionTimestamp +
        // deletionGracePeriodSeconds`, so the rewrite is a quota transition
        // charged against exactly this object (Astra R3 P1-2).
        let stored = (ops.def.id == ResourceId::Pods && !r.w.dry_run).then(|| obj.clone());
        let plan = before_delete_erased(&mut *obj, &mut st.grace, now);
        if plan.pending {
            return Ok(match st.flow.already_deleting(entry.mod_rev) {
                Next::Done(first) => Some(pending_outcome(first)),
                Next::Retry => None,
            });
        }
        apply_gc_finalizers(obj.meta_mut(), r.opts, ops.gc_policy);
        let pending_finalizers = !obj.meta().finalizers.is_empty();
        if !plan.graceful {
            if !pending_finalizers {
                return Ok(match st.flow.delete_now(entry.mod_rev) {
                    Next::Done(()) => Some(unfilled_outcome(ops)),
                    Next::Retry => None,
                });
            }
            mark_as_deleting(obj.meta_mut(), now);
        }
        let (rev, recount) = if r.w.dry_run {
            (entry.mod_rev, false)
        } else {
            let rewrite = self.write_deletion_rewrite_erased(
                ops,
                r.ns,
                r.name,
                key,
                entry,
                &mut obj,
                stored.as_ref(),
            );
            let Some((rev, recount)) = Box::pin(rewrite).await? else {
                st.flow.write_conflict();
                return Ok(None);
            };
            if rev != entry.mod_rev {
                (rev, recount)
            } else if let Some(rev) = self.confirm_unchanged(ops, r, entry, st).await? {
                // Nothing written (the stored bytes already hold it).
                (rev, recount)
            } else {
                return Ok(None);
            }
        };
        obj.meta_mut().resource_version = rv_string(rev);
        if pending_finalizers || plan.grace > 0 {
            Box::pin(self.recount_quota_usage(r.ns, recount)).await;
            return Ok(Some(pending_outcome(obj)));
        }
        if r.w.dry_run {
            // `store.go:1275-1277`: a dry run returns the updated object.
            return Ok(Some(deleted_outcome(obj)));
        }
        let rv = r
            .opts
            .preconditions
            .as_deref()
            .and_then(|p| p.resource_version.as_ref())
            .map(|_| rv_string(rev));
        st.flow.enter(Phase::Remove {
            last: Some(obj.clone()),
            rv,
            recount,
        });
        Box::pin(self.remove_now(r, key, rev, obj, st)).await
    }

    /// DELETE admission of one stored object. A named DELETE's options
    /// (`ClientOptions::Delete`) are presented as upstream admission reads
    /// the shared options at that point: `grace` is their
    /// `gracePeriodSeconds` (the client's own on a first Namespace / CRD
    /// DELETE, the one `rest.BeforeDelete` left on `Store.Delete`), and
    /// Namespace / CRD storage writes the server-pinned UID (`pinned_uid`)
    /// into their preconditions. A collection's options are presented
    /// unchanged (`Store.DeleteCollection` hands storage a deep copy).
    async fn admit_named_delete(
        &self,
        ops: &'static KindOps,
        r: DeleteReq<'_, '_>,
        obj: &ErasedObj,
        pinned_uid: Option<&str>,
        grace: Option<i64>,
    ) -> ApiResult<()> {
        let (ns, name, w) = (r.ns, r.name, r.w);
        let adjusted;
        let w_admit = match w.options {
            ClientOptions::Delete(o) if grace != o.grace_period_seconds || pinned_uid.is_some() => {
                let mut d = match pinned_uid {
                    Some(uid) => with_uid_precondition(o, uid),
                    None => o.clone(),
                };
                d.grace_period_seconds = grace;
                adjusted = d;
                WriteOpts {
                    options: ClientOptions::Delete(&adjusted),
                    ..*w
                }
            }
            _ => *w,
        };
        self.admit_delete_erased(ops, ns, name, obj, &w_admit).await
    }

    /// Upstream `ignoreStoreReadErrorWithClusterBreakingPotential`: removes a
    /// stored object that can no longer be decoded (corrupt / undecodable
    /// bytes), skipping admission, finalizers and graceful deletion. Requires
    /// the extra verb `unsafe-delete-ignore-read-errors` on the target in
    /// addition to `delete` (so only explicitly privileged callers, e.g.
    /// `system:masters`, can break-glass delete). A pinned
    /// `preconditions.resourceVersion` must name exactly this (re-fetched on every
    /// retry) corrupt entry's revision, else `409 Conflict` and the entry stays (an
    /// undecodable entry has no uid to check). `Ok(None)` = CAS race.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    async fn unsafe_delete_corrupt<K: ApiKind>(
        &self,
        ns: &str,
        name: &str,
        key: &str,
        entry: &KvEntry,
        opts: &DeleteOptions,
        w: &WriteOpts<'_>,
    ) -> ApiResult<Option<DeleteOutcome<K>>> {
        Ok(self
            .unsafe_delete_corrupt_erased(kind_ops_of::<K>(), ns, name, key, entry, opts, w)
            .await?
            .map(DeleteOutcome::into_typed::<K>))
    }

    #[allow(clippy::too_many_arguments)]
    async fn unsafe_delete_corrupt_erased(
        &self,
        ops: &'static KindOps,
        ns: &str,
        name: &str,
        key: &str,
        entry: &KvEntry,
        opts: &DeleteOptions,
        w: &WriteOpts<'_>,
    ) -> ApiResult<Option<DeleteOutcome<ErasedObj>>> {
        self.ensure_rbac_fresh_for(w.identity).await?;
        check(
            &*self.authz,
            &AuthzAttributes {
                identity: w.identity,
                verb: "unsafe-delete-ignore-read-errors",
                resource_request: true,
                api_group: ops.def.group,
                api_version: ops.def.version,
                resource: ops.def.resource,
                subresource: "",
                namespace: ns,
                name,
                path: "",
                field_selector: "",
                label_selector: "",
            },
        )?;
        if let Some(want) = opts
            .preconditions
            .as_deref()
            .and_then(|p| p.resource_version.as_deref())
        {
            let have = rv_string(entry.mod_rev);
            if want != have {
                return Err(precondition_rv_conflict_def(ops.def, name, want, &have));
            }
        }
        if !w.dry_run {
            let side = delete_side_ops_def(ops.def, ns, name, key, &[]);
            if self
                .write_with_def(
                    ops.def,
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
        let mut obj = (ops.default_obj)();
        let meta = obj.meta_mut();
        name.clone_into(&mut meta.name);
        ns.clone_into(&mut meta.namespace);
        meta.resource_version = rv_string(entry.mod_rev);
        obj.stamp_type_meta();
        Ok(Some(DeleteOutcome::Deleted(obj)))
    }

    /// First DELETE of a Namespace / CRD, the conditional update callback of
    /// namespace `storage.go:180-233` / CRD `etcd.go:126-155` on the current
    /// `obj`: an existing `deletionTimestamp` and finalizers are kept
    /// ([`ApiKind::start_terminating`]), never removed from storage here. A
    /// byte-identical result (a retry finding nothing left to change) is not
    /// written (`etcd3/store.go:555-585`, [`Self::confirm_unchanged`]).
    /// `Ok(None)` = read again (a CAS race: the same callback runs on the
    /// fresh object).
    async fn start_terminating_erased(
        &self,
        r: DeleteReq<'_, '_>,
        key: &str,
        entry: &KvEntry,
        mut obj: ErasedObj,
        st: &mut NamedDelete,
    ) -> ApiResult<Option<DeleteOutcome<ErasedObj>>> {
        let ops = st.ops;
        obj.start_terminating(self.now());
        apply_gc_finalizers(obj.meta_mut(), r.opts, ops.gc_policy);
        if !r.w.dry_run {
            let value = encode_stored_erased(ops.def, &mut *obj)?;
            let rev = if self.cfg.elide_noop_updates && value == entry.value {
                let Some(rev) = self.confirm_unchanged(ops, r, entry, st).await? else {
                    return Ok(None);
                };
                rev
            } else {
                let put = self.put_op_def(ops.def, value);
                let expect = ExpectRev::Exact(entry.mod_rev);
                let Some(rev) = self.write_def(ops.def, r.name, key, expect, put).await? else {
                    st.flow.write_conflict();
                    return Ok(None);
                };
                rev
            };
            obj.meta_mut().resource_version = rv_string(rev);
        }
        obj.stamp_type_meta();
        Ok(Some(DeleteOutcome::Pending(obj)))
    }

    /// A named DELETE's update that wrote nothing on `entry`, its result
    /// equal to the stored bytes (`etcd3/store.go:562-585`): the revision
    /// that result stands at, or `None` to read again. On a suggested state
    /// storage is read again ([`DeleteFlow::confirm_unchanged`]): the same
    /// bytes, the result stands at the revision read; changed or gone, the
    /// update runs again on that read ([`DeleteFlow::restart_on`]).
    async fn confirm_unchanged(
        &self,
        ops: &'static KindOps,
        r: DeleteReq<'_, '_>,
        entry: &KvEntry,
        st: &mut NamedDelete,
    ) -> ApiResult<Option<Revision>> {
        if !st.flow.confirm_unchanged() {
            return Ok(Some(entry.mod_rev));
        }
        let read = self
            .fetch_entry_def(ops.def, r.ns, r.name)
            .await
            .map_err(|e| ApiError::store(ops.qr(), r.name, &e))?;
        match read {
            Some((_, fresh)) if fresh.value == entry.value => Ok(Some(fresh.mod_rev)),
            read => {
                st.flow.restart_on(read);
                Ok(None)
            }
        }
    }

    /// `Storage.Delete` (`staging/src/k8s.io/apiserver/pkg/storage/etcd3/store.go:371-470`
    /// `conditionalDelete`) of the current `obj` at revision `expect`:
    /// admission with the shared options (`store.go:419`), then the fenced
    /// removal (a Service's values and the quota usage released in the same
    /// batch). A conflict re-runs this step on the fresh object, never
    /// `rest.BeforeDelete` again; the request's `resourceVersion`
    /// precondition names the revision a graceful update wrote
    /// (`generic/registry/store.go:1257-1265`) and an object already gone
    /// after that update is the update's (`store.go:1281-1287`). The one
    /// deviation: an object that gained finalizers since the step was chosen
    /// is never removed (upstream would remove it); it returns to
    /// [`Self::graceful_update`]. `Ok(None)` = write conflict.
    async fn remove_now(
        &self,
        r: DeleteReq<'_, '_>,
        key: &str,
        expect: Revision,
        mut obj: ErasedObj,
        st: &mut NamedDelete,
    ) -> ApiResult<Option<DeleteOutcome<ErasedObj>>> {
        let ops = st.ops;
        let (ns, name, w) = (r.ns, r.name, r.w);
        // A committed deletion-metadata rewrite owes its recount once, here
        // before admission may refuse (recounting is valid at any time).
        if let Phase::Remove { recount, .. } = &mut st.flow.phase {
            let owed = core::mem::take(recount);
            Box::pin(self.recount_quota_usage(ns, owed)).await;
        }
        let mut probe = obj.meta().clone();
        apply_gc_finalizers(&mut probe, r.opts, ops.gc_policy);
        if !probe.finalizers.is_empty() {
            st.flow.back_to_update(obj.clone());
            return Ok(None);
        }
        if r.admit {
            let pinned = st.pinned_uid.as_deref();
            let admitted = self
                .admit_named_delete(ops, r, &obj, pinned, st.grace)
                .await;
            if let Err(e) = admitted {
                st.flow.failed(expect, e)?;
                return Ok(None);
            }
        }
        if !w.dry_run {
            // A removed Service releases every value it still owns in the
            // same atomic batch as its own (fenced) delete.
            let mut plan = match obj.service() {
                Some(svc) => self.release_plan(svc).await?,
                None => SvcPlan::default(),
            };
            // A removed object releases its `ResourceQuota` usage in the
            // same batch.
            let req = ChargeReq {
                ns,
                name,
                key,
                enforce: false,
                dry_run: false,
                bump_gen: false,
            };
            let charge =
                Box::pin(self.quota_charge_erased(ops.def, &req, None, Some(&*obj))).await?;
            plan.ops.extend(charge.ops.iter().cloned());
            let side = delete_side_ops_def(ops.def, ns, name, key, &plan.ops);
            let out = self
                .write_with_def(
                    ops.def,
                    name,
                    key,
                    ExpectRev::Exact(expect),
                    WriteOp::Delete,
                    &side,
                )
                .await;
            Box::pin(self.recount_quota_usage(ns, charge.finish())).await;
            match out {
                Ok(Some(rev)) => {
                    if !plan.ops.is_empty() {
                        self.record_service_plan_committed(&plan, rev);
                    }
                    obj.meta_mut().resource_version = rv_string(rev);
                }
                // CAS race (the object or a reservation moved): re-read;
                // caller preconditions are re-checked on the fresh object.
                Ok(None) => {
                    st.flow.write_conflict();
                    return Ok(None);
                }
                Err(e) if e.code() == 404 => return st.gone(name).map(Some),
                Err(e) => return Err(e),
            }
        }
        Ok(Some(deleted_outcome(obj)))
    }

    #[allow(clippy::too_many_arguments)]
    async fn write_deletion_rewrite_erased(
        &self,
        ops: &'static KindOps,
        ns: &str,
        name: &str,
        key: &str,
        entry: &KvEntry,
        obj: &mut ErasedObj,
        stored: Option<&ErasedObj>,
    ) -> ApiResult<Option<(Revision, bool)>> {
        let value = encode_stored_erased(ops.def, &mut **obj)?;
        if value == entry.value {
            return Ok(Some((entry.mod_rev, false)));
        }
        let charge = match stored {
            Some(stored) => {
                let req = ChargeReq {
                    ns,
                    name,
                    key,
                    enforce: false,
                    dry_run: false,
                    bump_gen: false,
                };
                Box::pin(self.quota_charge_erased(ops.def, &req, Some(&**obj), Some(&**stored)))
                    .await?
            }
            None => crate::quota::QuotaCharge::none(),
        };
        let expect = ExpectRev::Exact(entry.mod_rev);
        let written = self
            .write_with_def(
                ops.def,
                name,
                key,
                expect,
                self.put_op_def(ops.def, value),
                &charge.ops,
            )
            .await;
        let recount_after = charge.finish();
        Ok(written?.map(|rev| (rev, recount_after)))
    }

    /// DELETE on a collection: deletes every selected object and returns the
    /// original list snapshot.
    pub async fn delete_collection<K: ApiKind>(
        &self,
        ns: &str,
        list: &ListParams,
        opts: &DeleteOptions,
        w: &WriteOpts<'_>,
    ) -> ApiResult<(ListMeta, Vec<K>)> {
        let (meta, items) = self
            .delete_collection_erased(kind_ops_of::<K>(), ns, list, opts, w)
            .await?;
        Ok((meta, items.into_typed::<K>()))
    }

    pub(crate) async fn delete_collection_erased(
        &self,
        ops: &'static KindOps,
        ns: &str,
        list: &ListParams,
        opts: &DeleteOptions,
        w: &WriteOpts<'_>,
    ) -> ApiResult<(ListMeta, ErasedVec)> {
        check_cluster_scope_def(ops.def, ns)?;
        if !ops.def.allows_delete_collection() || (ops.def.namespaced && ns.is_empty()) {
            return Err(ApiError::method_not_allowed());
        }
        validate_list_params(list)?;
        check_delete_collection_options(opts)?;
        let (meta, mut items) = self.list_erased(ops, ns, list).await?;
        for idx in 0..items.len() {
            let Some((ins, name)) = items.ns_name_at(idx) else {
                continue;
            };
            // The collection's request deadline bounds every item
            // (`handlers/delete.go:225-226,328-330`): no item starts after it.
            crate::request_deadline::check()?;
            match Box::pin(self.delete_with_erased(ops, ins, name, opts, w, true)).await {
                // Upstream `registry/generic/registry/store.go:1353,1431`
                // (`DeleteCollection`): ignore per-item `NotFound` (concurrent
                // delete) and return every originally listed item (snapshot RV
                // <= list RV), keeping delete-revision stamping for named DELETE.
                Ok(_) => {}
                Err(e) if e.code() == 404 => {}
                Err(e) => return Err(e),
            }
        }
        items.clear_type_meta_all();
        Ok((meta, items))
    }

    // -----------------------------------------------------------------------
    // LIST
    // -----------------------------------------------------------------------

    /// LIST: returns the list metadata and the (type-meta-less) items.
    #[allow(clippy::too_many_lines)]
    pub async fn list<K: ApiKind>(
        &self,
        ns: &str,
        p: &ListParams,
    ) -> ApiResult<(ListMeta, Vec<K>)> {
        let (meta, items) = self.list_erased(kind_ops_of::<K>(), ns, p).await?;
        Ok((meta, items.into_typed::<K>()))
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) async fn list_erased(
        &self,
        ops: &'static KindOps,
        ns: &str,
        p: &ListParams,
    ) -> ApiResult<(ListMeta, ErasedVec)> {
        self.list_erased_with_confirmed(ops, ns, p, None).await
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) async fn list_erased_with_confirmed(
        &self,
        ops: &'static KindOps,
        ns: &str,
        p: &ListParams,
        confirmed_read_index: Option<Revision>,
    ) -> ApiResult<(ListMeta, ErasedVec)> {
        check_cluster_scope_def(ops.def, ns)?;
        validate_list_params(p)?;
        let sel = Selectors::parse_ops(ops, &p.label_selector, &p.field_selector)?;
        let prefix = ops.def.collection_prefix(ns);
        ApiError::validate_storage_key(&prefix)?;
        let (at, start_from) = self
            .list_start_with_confirmed(p, &prefix, confirmed_read_index)
            .await?;
        // Upstream `staging/src/k8s.io/apiserver/pkg/storage/cacher/cacher.go:701-715`:
        // LIST with `resourceVersion=0` (and no `continue` token) is served from
        // the watch cache without pagination, ignoring `limit`.
        let limit = if p.resource_version == "0" && p.continue_token.is_empty() {
            0
        } else {
            usize::try_from(p.limit).unwrap_or(0)
        };
        let is_continuation = start_from.is_some();
        let mut require_lease = at.is_some() && is_continuation;
        let legacy_prefix = ops.def.legacy_collection_prefix(ns);
        let scan_prefix = match resolve_list_pushdown_def(
            ops.def,
            ns,
            &prefix,
            &sel,
            legacy_prefix.is_some(),
            start_from.as_deref(),
        ) {
            ListPushdown::Impossible if at.is_none() && !is_continuation => {
                let meta =
                    self.finish_list_meta(Some(self.store.current_revision()), None, None, false);
                return Ok((meta, ErasedVec::new(ops)));
            }
            ListPushdown::PointKey(key) => {
                let (entry, rev) = self
                    .store
                    .get(key.as_bytes(), at)
                    .await
                    .map_err(|e| list_store_error_def(ops.def, &e, None))?;
                let mut items = ErasedVec::new(ops);
                if let Some(e) = entry {
                    let _ = items.decode_and_push_if_matches(
                        &e,
                        self.service_alloc.ip_families(),
                        &sel,
                    )?;
                }
                let meta = self.finish_list_meta(Some(rev), None, None, false);
                return Ok((meta, items));
            }
            ListPushdown::ScanPrefix(p) => p,
            ListPushdown::Impossible => std::borrow::Cow::Borrowed(prefix.as_str()),
        };
        if ops.def.id == ResourceId::Pods
            && legacy_prefix.is_none()
            && !is_continuation
            && at.is_none()
        {
            if let crate::selector::ExactField::Exact(node_name) = sel.fields.exact_node_name() {
                if let Some((pin_rev, keys)) = self
                    .pod_node_index
                    .keys_for_node(&*self.store, scan_prefix.as_bytes(), node_name)
                    .await
                {
                    if limit == 0 || keys.len() <= limit {
                        let mut items = ErasedVec::new(ops);
                        let ip_families = self.service_alloc.ip_families();
                        let mut compacted = false;
                        for key in keys {
                            match self.store.get(&key, Some(pin_rev)).await {
                                Ok((Some(e), _)) => {
                                    let _ =
                                        items.decode_and_push_if_matches(&e, ip_families, &sel)?;
                                }
                                Ok((None, _)) => {}
                                Err(StoreError::Compacted { .. }) => {
                                    compacted = true;
                                    break;
                                }
                                Err(e) => return Err(list_store_error_def(ops.def, &e, None)),
                            }
                        }
                        if !compacted {
                            let meta = self.finish_list_meta(Some(pin_rev), None, None, false);
                            return Ok((meta, items));
                        }
                    }
                }
            }
        }
        let mut fresh_retries = 0u8;
        let (pinned, cont, remaining, items) = 'fresh: loop {
            let mut cursor = start_from.clone();
            let mut snapshot = at;
            if let Some(legacy_prefix) = legacy_prefix.as_deref() {
                let start_rel = cursor.as_deref().map(|b| rel_key(b, &prefix));
                let legacy_start = start_rel
                    .as_deref()
                    .map(|r| format!("{legacy_prefix}{r}").into_bytes());
                let continue_rel = is_continuation.then_some(start_rel.as_deref()).flatten();
                let opts = list_opts(legacy_start.as_deref(), limit, at, require_lease);
                let probe = self
                    .list_page_with_lease_fallback(
                        legacy_prefix.as_bytes(),
                        opts,
                        &mut require_lease,
                    )
                    .await
                    .map_err(|e| list_store_error_def(ops.def, &e, continue_rel))?;
                if !probe.entries.is_empty() {
                    let rev = at.unwrap_or(probe.rev);
                    let merged = self
                        .list_merged_with_legacy_erased(
                            ops,
                            &prefix,
                            legacy_prefix,
                            rev,
                            start_rel.as_deref(),
                            probe,
                            &sel,
                            limit,
                            require_lease,
                        )
                        .await;
                    match merged {
                        Err(e) if e.reprobes(at, &mut fresh_retries) => continue 'fresh,
                        other => return other.map_err(|e| e.into_api_def(ops.def, continue_rel)),
                    }
                }
                snapshot = Some(at.unwrap_or(probe.rev));
            }
            let mut items = ErasedVec::new(ops);
            let mut pinned = snapshot;
            let mut cont: Option<String> = None;
            let mut remaining: Option<u64> = None;
            let mut fetch_limit = limit;
            loop {
                let opts = list_opts(cursor.as_deref(), fetch_limit, pinned, require_lease);
                let page = match self
                    .list_page_with_lease_fallback(scan_prefix.as_bytes(), opts, &mut require_lease)
                    .await
                {
                    Ok(page) => page,
                    Err(StoreError::Compacted { .. })
                        if at.is_none() && fresh_retries < FRESH_LIST_RETRIES =>
                    {
                        fresh_retries += 1;
                        continue 'fresh;
                    }
                    Err(e) => {
                        return Err(list_page_error_def(
                            ops.def,
                            &e,
                            is_continuation,
                            start_from.as_deref(),
                            &prefix,
                        ));
                    }
                };
                pinned = Some(page.rev);
                let (continue_after, last_key) = self.collect_list_page_erased(
                    page,
                    &prefix,
                    &sel,
                    limit,
                    &mut items,
                    &mut cont,
                    &mut remaining,
                )?;
                if cont.is_some() || continue_after.is_none() || (limit > 0 && items.len() >= limit)
                {
                    break;
                }
                cursor = continue_after
                    .as_deref()
                    .or(last_key.as_deref())
                    .map(advance_cursor);
                fetch_limit = grow_list_fetch_limit(fetch_limit);
            }
            break 'fresh (pinned, cont, remaining, items);
        };
        let count_remaining = sel.is_everything() && !(legacy_prefix.is_some() && is_continuation);
        let meta = self.finish_list_meta(pinned, cont, remaining, count_remaining);
        Ok((meta, items))
    }

    /// Metadata-only LIST for `PartialObjectMetadataList` responses.
    ///
    /// When `K::METADATA_ONLY_PROTO_DECODE` holds, the `fieldSelector` touches
    /// only `metadata.name`/`metadata.namespace`, and there is no legacy
    /// storage prefix, decodes only protobuf field 1 (`metadata: ObjectMeta`)
    /// per entry — skipping `spec`, `status`, and `data` allocations completely.
    pub async fn list_metadata<K: ApiKind>(
        &self,
        ns: &str,
        p: &ListParams,
    ) -> ApiResult<(ListMeta, Vec<rk_api_meta::ObjectMeta>)> {
        self.list_metadata_erased(kind_ops_of::<K>(), ns, p).await
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) async fn list_metadata_erased(
        &self,
        ops: &'static KindOps,
        ns: &str,
        p: &ListParams,
    ) -> ApiResult<(ListMeta, Vec<rk_api_meta::ObjectMeta>)> {
        self.list_metadata_erased_with_confirmed(ops, ns, p, None)
            .await
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) async fn list_metadata_erased_with_confirmed(
        &self,
        ops: &'static KindOps,
        ns: &str,
        p: &ListParams,
        confirmed_read_index: Option<Revision>,
    ) -> ApiResult<(ListMeta, Vec<rk_api_meta::ObjectMeta>)> {
        check_cluster_scope_def(ops.def, ns)?;
        validate_list_params(p)?;
        let sel = Selectors::parse_ops(ops, &p.label_selector, &p.field_selector)?;
        if !ops.metadata_only_proto_decode
            || !sel.fields.is_metadata_only()
            || ops.def.legacy_collection_prefix(ns).is_some()
        {
            let (meta, items) = self
                .list_erased_with_confirmed(ops, ns, p, confirmed_read_index)
                .await?;
            let metas = (0..items.len())
                .filter_map(|i| items.meta_at(i).cloned())
                .collect();
            return Ok((meta, metas));
        }
        let prefix = ops.def.collection_prefix(ns);
        ApiError::validate_storage_key(&prefix)?;
        let (at, start_from) = self
            .list_start_with_confirmed(p, &prefix, confirmed_read_index)
            .await?;
        let limit = usize::try_from(p.limit).unwrap_or(0);
        let is_continuation = start_from.is_some();
        let mut require_lease = at.is_some() && is_continuation;
        let scan_prefix = match resolve_list_pushdown_def(
            ops.def,
            ns,
            &prefix,
            &sel,
            false,
            start_from.as_deref(),
        ) {
            ListPushdown::Impossible if at.is_none() && !is_continuation => {
                let meta =
                    self.finish_list_meta(Some(self.store.current_revision()), None, None, false);
                return Ok((meta, Vec::new()));
            }
            ListPushdown::PointKey(key) => {
                let (entry, rev) = self
                    .store
                    .get(key.as_bytes(), at)
                    .await
                    .map_err(|e| list_store_error_def(ops.def, &e, None))?;
                let mut items = Vec::new();
                if let Some(e) = entry {
                    let meta = decode_stored_metadata_def(ops.def, &e)?;
                    if sel.matches_meta(&meta) {
                        items.push(meta);
                    }
                }
                let list_meta = self.finish_list_meta(Some(rev), None, None, false);
                return Ok((list_meta, items));
            }
            ListPushdown::ScanPrefix(p) => p,
            ListPushdown::Impossible => std::borrow::Cow::Borrowed(prefix.as_str()),
        };
        let mut fresh_retries = 0u8;
        let (pinned, cont, remaining, items) = 'fresh: loop {
            let mut cursor = start_from.clone();
            let mut items: Vec<rk_api_meta::ObjectMeta> = Vec::new();
            let mut pinned = at;
            let mut cont: Option<String> = None;
            let mut remaining: Option<u64> = None;
            let mut fetch_limit = limit;
            loop {
                let opts = list_opts(cursor.as_deref(), fetch_limit, pinned, require_lease);
                let page = match self
                    .list_page_with_lease_fallback(scan_prefix.as_bytes(), opts, &mut require_lease)
                    .await
                {
                    Ok(page) => page,
                    Err(StoreError::Compacted { .. })
                        if at.is_none() && fresh_retries < FRESH_LIST_RETRIES =>
                    {
                        fresh_retries += 1;
                        continue 'fresh;
                    }
                    Err(e) => {
                        return Err(list_page_error_def(
                            ops.def,
                            &e,
                            is_continuation,
                            start_from.as_deref(),
                            &prefix,
                        ));
                    }
                };
                pinned = Some(page.rev);
                let (continue_after, last_key) = collect_list_metadata_page_def(
                    ops.def,
                    page,
                    &prefix,
                    &sel,
                    limit,
                    &mut items,
                    &mut cont,
                    &mut remaining,
                )?;
                if cont.is_some() || continue_after.is_none() || (limit > 0 && items.len() >= limit)
                {
                    break;
                }
                cursor = continue_after
                    .as_deref()
                    .or(last_key.as_deref())
                    .map(advance_cursor);
                fetch_limit = grow_list_fetch_limit(fetch_limit);
            }
            break 'fresh (pinned, cont, remaining, items);
        };
        let meta = self.finish_list_meta(pinned, cont, remaining, sel.is_everything());
        Ok((meta, items))
    }

    pub(crate) fn finish_list_meta(
        &self,
        pinned: Option<Revision>,
        cont: Option<String>,
        remaining: Option<u64>,
        count_remaining: bool,
    ) -> ListMeta {
        let rev = pinned.unwrap_or_else(|| self.store.current_revision());
        let mut meta = ListMeta {
            resource_version: rv_string(rev),
            ..ListMeta::default()
        };
        if let Some(start) = cont {
            if count_remaining {
                meta.remaining_item_count = remaining
                    .filter(|&n| n <= REMAINING_COUNT_BUDGET as u64)
                    .and_then(|n| i64::try_from(n).ok());
            }
            meta.continue_ = encode_continue(rev, &start);
        }
        meta
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_list_page_erased(
        &self,
        page: ListPage,
        prefix: &str,
        sel: &Selectors,
        limit: usize,
        items: &mut ErasedVec,
        cont: &mut Option<String>,
        remaining: &mut Option<u64>,
    ) -> ApiResult<(Option<Bytes>, Option<Bytes>)> {
        let ListPage {
            entries,
            continue_after,
            remaining_item_count,
            ..
        } = page;
        let mut last_key: Option<Bytes> = None;
        let n = entries.len();
        let ip_families = self.service_alloc.ip_families();
        for (i, e) in entries.into_iter().enumerate() {
            let matched = items.decode_and_push_if_matches(&e, ip_families, sel)?;
            let key = e.key;
            drop(e.value);
            last_key = Some(key.clone());
            if matched && limit > 0 && items.len() >= limit {
                if i + 1 < n || continue_after.is_some() {
                    *cont = Some(rel_key(&key, prefix));
                    *remaining = remaining_item_count
                        .map(|rem| rem.saturating_add(n.saturating_sub(i + 1) as u64));
                }
                break;
            }
        }
        Ok((continue_after, last_key))
    }

    #[allow(clippy::too_many_arguments)]
    async fn list_merged_with_legacy_erased(
        &self,
        ops: &'static KindOps,
        prefix: &str,
        legacy_prefix: &str,
        rev: Revision,
        start_rel: Option<&str>,
        legacy_probe: ListPage,
        sel: &Selectors,
        limit: usize,
        require_lease: bool,
    ) -> Result<(ListMeta, ErasedVec), MergedListError> {
        let mut primary_cur = PrefixCursor::new(prefix, rev, start_rel, limit, require_lease);
        let mut legacy_cur =
            PrefixCursor::from_page(legacy_prefix, rev, legacy_probe, limit, require_lease);
        let mut items = ErasedVec::new(ops);
        let mut cont: Option<String> = None;
        let ip_families = self.service_alloc.ip_families();

        loop {
            primary_cur.ensure_buf::<S>(&self.store).await?;
            legacy_cur.ensure_buf::<S>(&self.store).await?;

            let next_entry = match (primary_cur.buf.front(), legacy_cur.buf.front()) {
                (Some((pr, _)), Some((lr, _))) => match pr.cmp(lr) {
                    core::cmp::Ordering::Less => primary_cur.buf.pop_front(),
                    core::cmp::Ordering::Greater => legacy_cur.buf.pop_front(),
                    core::cmp::Ordering::Equal => {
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
            let matched = items
                .decode_and_push_if_matches(&entry, ip_families, sel)
                .map_err(MergedListError::Api)?;
            if matched && limit > 0 && items.len() >= limit {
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

        if !require_lease && cont.is_some() && !primary_cur.saw_more && !legacy_cur.saw_more {
            let common = common_prefix(prefix, legacy_prefix);
            self.store
                .list_page_opts(
                    common.as_bytes(),
                    ListPageOpts {
                        bound: ListBound::Prefix,
                        limit: 1,
                        at: Some(rev),
                        require_lease: false,
                    },
                )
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

    /// Mirrors upstream `CacheDelegator.GetList`
    /// (`staging/src/k8s.io/apiserver/pkg/storage/cacher/delegator.go:157`) and
    /// `etcd3/store.go:885`: when a leased pagination continuation misses its
    /// pin/lease (`StoreError::Compacted`), fall back to a revision-pinned read
    /// of the store at the token's RV (`require_lease: false`) instead of
    /// prematurely returning `410`. Genuine compaction (below the compaction
    /// floor / evicted from delta history) still fails the fallback read with
    /// `StoreError::Compacted` and maps to `410 Expired` with the `rv = -1`
    /// recovery token.
    pub(crate) async fn list_page_with_lease_fallback(
        &self,
        prefix: &[u8],
        opts: ListPageOpts<'_>,
        require_lease: &mut bool,
    ) -> Result<ListPage, StoreError> {
        match self.store.list_page_opts(prefix, opts).await {
            Err(StoreError::Compacted { .. }) if opts.require_lease && opts.at.is_some() => {
                *require_lease = false;
                let mut fallback = opts;
                fallback.require_lease = false;
                self.store.list_page_opts(prefix, fallback).await
            }
            other => other,
        }
    }

    pub(crate) async fn list_start(
        &self,
        p: &ListParams,
        prefix: &str,
    ) -> ApiResult<(Option<Revision>, Option<Vec<u8>>)> {
        self.list_start_with_confirmed(p, prefix, None).await
    }

    pub(crate) async fn list_start_with_confirmed(
        &self,
        p: &ListParams,
        prefix: &str,
        confirmed_read_index: Option<Revision>,
    ) -> ApiResult<(Option<Revision>, Option<Vec<u8>>)> {
        if !p.continue_token.is_empty() {
            if !p.resource_version.is_empty() && p.resource_version != "0" {
                return Err(ApiError::bad_request(
                    "specifying resource version is not allowed when using continue",
                ));
            }
            let (rev, rel) = decode_continue(&p.continue_token)?;
            // A token below the compaction floor is NOT refused here: the store decides
            // (F-075). A `continue` lease holding its own snapshot outlives budget
            // eviction; any other below-floor continuation fails the read (and the
            // lease-miss fallback) with `Compacted`, which `list_page_error` maps to
            // the same `410` + inconsistent continue token.
            if rev.is_none() {
                // `staging/src/k8s.io/apiserver/pkg/storage/interfaces.go:380-384`:
                // continueRV < 0 requests an inconsistent continuation at the latest RV.
                self.read_barrier_with_confirmed("", confirmed_read_index)
                    .await?;
            }
            return Ok((rev, Some(format!("{prefix}{rel}").into_bytes())));
        }
        let at = match (p.resource_version.as_str(), p.resource_version_match) {
            ("", _) => {
                self.read_barrier_with_confirmed("", confirmed_read_index)
                    .await?;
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

enum ListPushdown<'a> {
    Impossible,
    PointKey(String),
    ScanPrefix(std::borrow::Cow<'a, str>),
}

fn resolve_list_pushdown_def<'a>(
    def: &ResourceDef,
    ns: &'a str,
    prefix: &'a str,
    sel: &'a Selectors,
    has_legacy: bool,
    start_from: Option<&[u8]>,
) -> ListPushdown<'a> {
    use crate::selector::ExactField;

    let name_eq = sel.fields.exact_name();
    let ns_eq = sel.fields.exact_namespace();
    if name_eq == ExactField::Impossible || ns_eq == ExactField::Impossible {
        return ListPushdown::Impossible;
    }
    if def.id == ResourceId::Pods && sel.fields.exact_node_name() == ExactField::Impossible {
        return ListPushdown::Impossible;
    }

    let eff_ns: Option<&str> = if !def.namespaced {
        if matches!(ns_eq, ExactField::Exact(s) if !s.is_empty()) {
            return ListPushdown::Impossible;
        }
        Some("")
    } else if !ns.is_empty() {
        if matches!(ns_eq, ExactField::Exact(s) if s != ns) {
            return ListPushdown::Impossible;
        }
        Some(ns)
    } else {
        match ns_eq {
            ExactField::Exact("") | ExactField::Impossible => return ListPushdown::Impossible,
            ExactField::Exact(s) => Some(s),
            ExactField::Any => None,
        }
    };

    if !has_legacy && start_from.is_none() {
        if let (Some(ens), ExactField::Exact(name)) = (eff_ns, name_eq) {
            if name.is_empty()
                || name.contains('/')
                || ApiError::has_dot_segment(name)
                || ens.contains('/')
                || ApiError::has_dot_segment(ens)
            {
                return ListPushdown::Impossible;
            }
            let key = def.key(ens, name);
            if ApiError::validate_storage_key(&key).is_ok() {
                return ListPushdown::PointKey(key);
            }
            return ListPushdown::Impossible;
        }
    }

    if !has_legacy && def.namespaced && ns.is_empty() {
        if let Some(ens) = eff_ns {
            if !ens.contains('/') && !ApiError::has_dot_segment(ens) {
                let narrow = def.collection_prefix(ens);
                if ApiError::validate_storage_key(&narrow).is_ok()
                    && start_from.is_none_or(|s| s.starts_with(narrow.as_bytes()))
                {
                    return ListPushdown::ScanPrefix(std::borrow::Cow::Owned(narrow));
                }
            }
        }
    }

    ListPushdown::ScanPrefix(std::borrow::Cow::Borrowed(prefix))
}

fn decode_stored_metadata_def(
    def: &ResourceDef,
    entry: &KvEntry,
) -> ApiResult<rk_api_meta::ObjectMeta> {
    let mut meta =
        rk_wire::decode_protobuf_metadata_tag(&entry.value, 1, &storage_decode_options())
            .map_err(|e| ApiError::internal(format!("decode {}: {e}", def.resource)))?;
    meta.resource_version = rv_string(entry.mod_rev);
    Ok(meta)
}

#[allow(clippy::too_many_arguments)]
fn collect_list_metadata_page_def(
    def: &ResourceDef,
    page: ListPage,
    prefix: &str,
    sel: &Selectors,
    limit: usize,
    items: &mut Vec<rk_api_meta::ObjectMeta>,
    cont: &mut Option<String>,
    remaining: &mut Option<u64>,
) -> ApiResult<(Option<Bytes>, Option<Bytes>)> {
    let ListPage {
        entries,
        continue_after,
        remaining_item_count,
        ..
    } = page;
    let mut last_key: Option<Bytes> = None;
    let n = entries.len();
    for (i, e) in entries.into_iter().enumerate() {
        let meta = decode_stored_metadata_def(def, &e)?;
        let key = e.key;
        drop(e.value);
        last_key = Some(key.clone());
        if sel.matches_meta(&meta) {
            items.push(meta);
            if limit > 0 && items.len() >= limit {
                if i + 1 < n || continue_after.is_some() {
                    *cont = Some(rel_key(&key, prefix));
                    *remaining = remaining_item_count
                        .map(|rem| rem.saturating_add(n.saturating_sub(i + 1) as u64));
                }
                break;
            }
        }
    }
    Ok((continue_after, last_key))
}

/// `SetListOptionsDefaults` + `ValidateListOptions`: `422 meta.k8s.io ListOptions`.
///
/// Mirrors upstream
/// `staging/src/k8s.io/apimachinery/pkg/apis/meta/internalversion/defaults.go:25-38`
/// and `staging/src/k8s.io/apimachinery/pkg/apis/meta/internalversion/validation/validation.go:28-76`.
pub fn validate_list_params(p: &ListParams) -> ApiResult<()> {
    let mut errs = ErrorList::new();
    let rvm_path = FieldPath::new("resourceVersionMatch");
    let has_match = p.resource_version_match != ResourceVersionMatch::Unset
        || !p.resource_version_match_raw.is_empty();
    if p.watch {
        let legacy = p.resource_version.is_empty() || p.resource_version == "0";
        let (sie, rvm) = if p.send_initial_events.is_none() && !has_match && legacy {
            (Some(true), ResourceVersionMatch::NotOlderThan)
        } else {
            (p.send_initial_events, p.resource_version_match)
        };
        if sie.is_some() && rvm != ResourceVersionMatch::NotOlderThan {
            errs.push(rk_api_meta::validation::FieldError::forbidden(
                &rvm_path,
                "sendInitialEvents requires setting resourceVersionMatch to NotOlderThan",
            ));
        }
        if rvm != ResourceVersionMatch::Unset || !p.resource_version_match_raw.is_empty() {
            if sie.is_none() {
                errs.push(rk_api_meta::validation::FieldError::forbidden(
                    &rvm_path,
                    "resourceVersionMatch is forbidden for watch unless sendInitialEvents is provided",
                ));
            }
            if !p.resource_version_match_raw.is_empty() {
                errs.push(rk_api_meta::validation::FieldError::not_supported(
                    &rvm_path,
                    p.resource_version_match_raw.as_str(),
                    &["NotOlderThan"],
                ));
            } else if rvm != ResourceVersionMatch::NotOlderThan {
                errs.push(rk_api_meta::validation::FieldError::not_supported(
                    &rvm_path,
                    "Exact",
                    &["NotOlderThan"],
                ));
            }
            if !p.continue_token.is_empty() {
                errs.push(rk_api_meta::validation::FieldError::forbidden(
                    &rvm_path,
                    "resourceVersionMatch is forbidden when continue is provided",
                ));
            }
        }
    } else {
        if has_match {
            if p.resource_version.is_empty() {
                errs.push(rk_api_meta::validation::FieldError::forbidden(
                    &rvm_path,
                    "resourceVersionMatch is forbidden unless resourceVersion is provided",
                ));
            }
            if !p.continue_token.is_empty() {
                errs.push(rk_api_meta::validation::FieldError::forbidden(
                    &rvm_path,
                    "resourceVersionMatch is forbidden when continue is provided",
                ));
            }
            if !p.resource_version_match_raw.is_empty() {
                errs.push(rk_api_meta::validation::FieldError::not_supported(
                    &rvm_path,
                    p.resource_version_match_raw.as_str(),
                    &["Exact", "NotOlderThan", ""],
                ));
            }
            if p.resource_version_match == ResourceVersionMatch::Exact && p.resource_version == "0"
            {
                errs.push(rk_api_meta::validation::FieldError::forbidden(
                    &rvm_path,
                    "resourceVersionMatch \"exact\" is forbidden for resourceVersion \"0\"",
                ));
            }
        }
        if p.send_initial_events.is_some() {
            errs.push(rk_api_meta::validation::FieldError::forbidden(
                &FieldPath::new("sendInitialEvents"),
                "sendInitialEvents is forbidden for list",
            ));
        }
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(ApiError::invalid("meta.k8s.io", "ListOptions", "", &errs))
    }
}

/// Rejects a non-empty namespace on a cluster-scoped kind (`404 NotFound`),
/// matching upstream route installation (`endpoints/installer.go:529`), so
/// typed callers never silently widen a namespaced call to cluster scope.
pub(crate) fn check_cluster_scope<K: ApiKind>(ns: &str) -> ApiResult<()> {
    check_cluster_scope_def(K::DEF, ns)
}

pub(crate) fn check_cluster_scope_def(def: &ResourceDef, ns: &str) -> ApiResult<()> {
    if !def.namespaced && !ns.is_empty() {
        return Err(ApiError::route_not_found());
    }
    Ok(())
}

pub(crate) fn check_item_scope_def(def: &ResourceDef, ns: &str) -> ApiResult<()> {
    if def.namespaced == ns.is_empty() {
        return Err(ApiError::route_not_found());
    }
    Ok(())
}

#[cold]
#[inline(never)]
pub(crate) fn unconditional_update_invalid_def(def: &ResourceDef, name: &str) -> ApiError {
    let mut errs = ErrorList::new();
    errs.push(rk_api_meta::validation::FieldError::invalid(
        &FieldPath::new("metadata").child("resourceVersion"),
        0_i64,
        "must be specified for an update",
    ));
    ApiError::invalid(def.group, def.resource, name, &errs)
}

/// Upstream `410 Expired` message for a compacted `continue` token.
pub const CONTINUE_EXPIRED: &str = "The provided continue parameter is too old to display a consistent list result. You can start a new list without the continue parameter, or use the continue token in this response to retrieve the remainder of the results. Continuing with the provided token results in an inconsistent list - objects that were created, modified, or deleted between the time the first chunk was returned and now may show up in the list.";

/// Re-probes a fresh dual-prefix `LIST` whose probe revision was compacted
/// before the primary read could be pinned at it.
pub(crate) const FRESH_LIST_RETRIES: u8 = 3;

/// Maximum internal storage chunk size when doubling refill fetches after
/// selector misses (`staging/src/k8s.io/apiserver/pkg/storage/etcd3/store.go:61`).
///
/// Only caps upward growth during refills: if a caller specifies a larger
/// initial `limit`, the initial chunk size is kept unchanged.
pub(crate) const LIST_REFILL_MAX_LIMIT: usize = 10_000;

/// Doubles an internal storage fetch chunk size after selector misses or
/// shadowed legacy entries, capped at [`LIST_REFILL_MAX_LIMIT`]
/// (`staging/src/k8s.io/apiserver/pkg/storage/etcd3/store.go:909-916`).
///
/// Returns `0` unchanged (unbounded fetch) and leaves values already
/// `>= LIST_REFILL_MAX_LIMIT` unchanged.
#[inline]
pub(crate) fn grow_list_fetch_limit(fetch_limit: usize) -> usize {
    if fetch_limit > 0 && fetch_limit < LIST_REFILL_MAX_LIMIT {
        fetch_limit.saturating_mul(2).min(LIST_REFILL_MAX_LIMIT)
    } else {
        fetch_limit
    }
}

pub(crate) fn list_opts(
    cursor: Option<&[u8]>,
    limit: usize,
    at: Option<Revision>,
    require_lease: bool,
) -> ListPageOpts<'_> {
    ListPageOpts {
        bound: cursor.map_or(ListBound::Prefix, ListBound::From),
        limit,
        at,
        require_lease,
    }
}

pub(crate) fn advance_cursor(key: &[u8]) -> Vec<u8> {
    let mut next = key.to_vec();
    next.push(0);
    next
}

pub(crate) fn list_page_error_def(
    def: &ResourceDef,
    e: &StoreError,
    is_continuation: bool,
    start_after: Option<&[u8]>,
    prefix: &str,
) -> ApiError {
    let rel = is_continuation
        .then(|| start_after.map(|b| rel_key(b, prefix)))
        .flatten();
    list_store_error_def(def, e, rel.as_deref())
}

fn list_store_error_def(def: &ResourceDef, e: &StoreError, continue_rel: Option<&str>) -> ApiError {
    match e {
        StoreError::Compacted {
            requested,
            compacted,
        } => {
            if let Some(rel) = continue_rel {
                ApiError::expired_with_continue(CONTINUE_EXPIRED, encode_inconsistent_continue(rel))
            } else {
                ApiError::expired(format!(
                    "too old resource version: {} ({})",
                    requested.get(),
                    compacted.get()
                ))
            }
        }
        other => ApiError::store(gr(def.group, def.resource), "", other),
    }
}

pub(crate) fn rel_key(key: &[u8], prefix: &str) -> String {
    let rel = key.strip_prefix(prefix.as_bytes()).unwrap_or(key);
    String::from_utf8_lossy(rel).into_owned()
}

fn delete_side_ops_def(
    def: &ResourceDef,
    ns: &str,
    name: &str,
    key: &str,
    extra: &[BatchOp],
) -> Vec<BatchOp> {
    let companion = def.legacy_key(ns, name).map(|legacy| {
        if key == legacy {
            let primary = def.key(ns, name);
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

    fn into_api_def(self, def: &ResourceDef, continue_rel: Option<&str>) -> ApiError {
        match self {
            MergedListError::Store(e) => list_store_error_def(def, &e, continue_rel),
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
    start_from: Option<Vec<u8>>,
    fetch_limit: usize,
    require_lease: bool,
    buf: VecDeque<(String, KvEntry)>,
    exhausted: bool,
    saw_more: bool,
}

impl PrefixCursor {
    fn new(
        prefix: &str,
        rev: Revision,
        start_rel: Option<&str>,
        initial_limit: usize,
        require_lease: bool,
    ) -> Self {
        Self {
            prefix: prefix.to_owned(),
            rev,
            start_from: start_rel.map(|r| format!("{prefix}{r}").into_bytes()),
            fetch_limit: initial_limit,
            require_lease,
            buf: VecDeque::new(),
            exhausted: false,
            saw_more: false,
        }
    }

    fn from_page(
        prefix: &str,
        rev: Revision,
        page: ListPage,
        initial_limit: usize,
        require_lease: bool,
    ) -> Self {
        let saw_more = page.continue_after.is_some();
        let buf = page
            .entries
            .into_iter()
            .map(|e| (rel_key(&e.key, prefix), e))
            .collect();
        let (start_from, exhausted) = match page.continue_after {
            Some(k) => {
                let mut next = k.to_vec();
                next.push(0);
                (Some(next), false)
            }
            None => (None, true),
        };
        Self {
            prefix: prefix.to_owned(),
            rev,
            start_from,
            // `page` already executed the initial `initial_limit` probe fetch;
            // any subsequent refill doubles per `etcd3/store.go:909-916`.
            fetch_limit: grow_list_fetch_limit(initial_limit),
            require_lease,
            buf,
            exhausted,
            saw_more,
        }
    }

    async fn ensure_buf<S: KvStore>(&mut self, store: &S) -> Result<(), StoreError> {
        if !self.buf.is_empty() || self.exhausted {
            return Ok(());
        }
        let opts = ListPageOpts {
            bound: self
                .start_from
                .as_deref()
                .map_or(ListBound::Prefix, ListBound::From),
            limit: self.fetch_limit,
            at: Some(self.rev),
            require_lease: self.require_lease,
        };
        let page = match store.list_page_opts(self.prefix.as_bytes(), opts).await {
            Err(StoreError::Compacted { .. }) if self.require_lease => {
                // Mirror `storage/cacher/delegator.go:157`: fall back to a
                // revision-pinned store read when the pin lease was evicted.
                self.require_lease = false;
                let mut fallback = opts;
                fallback.require_lease = false;
                store
                    .list_page_opts(self.prefix.as_bytes(), fallback)
                    .await?
            }
            res => res?,
        };
        if page.continue_after.is_some() {
            self.saw_more = true;
        }
        for e in page.entries {
            let rel = rel_key(&e.key, &self.prefix);
            self.buf.push_back((rel, e));
        }
        match page.continue_after {
            Some(k) => {
                let mut next = k.to_vec();
                next.push(0);
                self.start_from = Some(next);
                self.fetch_limit = grow_list_fetch_limit(self.fetch_limit);
            }
            None => {
                self.start_from = None;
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

fn encode_continue_raw(rv: impl core::fmt::Display, start_key: &str) -> String {
    let start = serde_json::Value::String(start_key.to_owned()).to_string();
    let json = format!(r#"{{"v":"meta.k8s.io/v1","rv":{rv},"start":{start}}}"#);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json)
}

/// Opaque `continue` token (`storage.PrepareContinueToken` / `storage.EncodeContinue`,
/// `staging/src/k8s.io/apiserver/pkg/storage/continue.go:83-108`).
///
/// Appends a trailing `\u{0000}` to `last_rel_key` so an inclusive seek
/// (`key >= start`) begins strictly after the last returned item.
#[must_use]
pub fn encode_continue(rev: Revision, last_rel_key: &str) -> String {
    let mut start = String::with_capacity(last_rel_key.len() + 1);
    start.push_str(last_rel_key);
    start.push('\u{0}');
    encode_continue_raw(rev.get(), &start)
}

/// Resumable inconsistent `continue` token (`rv = -1`) returned in
/// `Status.metadata.continue` when a paginated continuation is compacted
/// (`staging/src/k8s.io/apiserver/pkg/storage/etcd3/errors.go:77-89`).
///
/// Preserves `start_key` verbatim (including any trailing `\u{0000}`, or its
/// absence for a clean inclusive cursor) — matching upstream
/// `storage.EncodeContinue(continueKey, keyPrefix, -1)`.
#[must_use]
pub fn encode_inconsistent_continue(start_key: &str) -> String {
    let start = if start_key.is_empty() { "/" } else { start_key };
    encode_continue_raw(-1_i64, start)
}

/// Mirrors Go's `path.Clean` path-traversal guard in `storage.DecodeContinue`
/// (`staging/src/k8s.io/apiserver/pkg/storage/continue.go:68-76`), returning
/// `cleaned[1:]` (without leading `/`) when `raw` is already clean.
fn clean_continue_start(raw: &str) -> Option<&str> {
    let rest = raw.strip_prefix('/').unwrap_or(raw);
    if rest.is_empty() {
        return (raw == "/").then_some("");
    }
    if rest.ends_with('/') {
        return None;
    }
    for seg in rest.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return None;
        }
    }
    Some(rest)
}

/// Formats a `continue` JSON syntax error like Go's `encoding/json.Unmarshal`
/// (`staging/src/k8s.io/apiserver/pkg/storage/continue.go:53-55`).
#[cold]
#[inline(never)]
fn continue_json_error(raw: &[u8], err: &serde_json::Error) -> String {
    let trimmed = raw
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .and_then(|i| raw.get(i..))
        .unwrap_or(&[]);
    let Some(&first) = trimmed.first() else {
        return "unexpected end of JSON input".to_owned();
    };
    if !matches!(
        first,
        b'{' | b'[' | b'"' | b't' | b'f' | b'n' | b'-' | b'0'..=b'9'
    ) {
        return match first {
            b'\'' => "invalid character '\\'' looking for beginning of value".to_owned(),
            0x20..=0x7e => format!(
                "invalid character '{}' looking for beginning of value",
                char::from(first)
            ),
            b => format!("invalid character '\\x{b:02x}' looking for beginning of value"),
        };
    }
    err.to_string()
}

/// Inverse of [`encode_continue`] (`storage.DecodeContinue`,
/// `staging/src/k8s.io/apiserver/pkg/storage/continue.go:47-80` and
/// `staging/src/k8s.io/apiserver/pkg/storage/interfaces.go:375-386`).
///
/// Returns `(Some(rev), rel_key)` when `rv > 0` and `(None, rel_key)` when
/// `rv < 0` (inconsistent continuation at the latest revision); `rv == 0` is
/// rejected with `400`.
pub fn decode_continue(token: &str) -> ApiResult<(Option<Revision>, String)> {
    let bad = |why: &str| {
        ApiError::bad_request(format!(
            "invalid continue token: continue key is not valid: {why}"
        ))
    };
    let trimmed = token.trim_end_matches('=');
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(trimmed)
        .map_err(|err| bad(&format!("illegal base64 data: {err}")))?;
    let v: serde_json::Value =
        serde_json::from_slice(&raw).map_err(|err| bad(&continue_json_error(&raw, &err)))?;
    let version = v.get("v").and_then(serde_json::Value::as_str).unwrap_or("");
    if version != "meta.k8s.io/v1" {
        return Err(bad(&format!(
            "server does not recognize this encoded version {version}"
        )));
    }
    let rv = v
        .get("rv")
        .and_then(serde_json::Value::as_i64)
        .filter(|r| *r != 0)
        .ok_or_else(|| bad("incorrect encoded start resourceVersion (version meta.k8s.io/v1)"))?;
    let raw_start = v
        .get("start")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| bad("encoded start key empty (version meta.k8s.io/v1)"))?;
    let cleaned = clean_continue_start(raw_start).ok_or_else(|| bad(raw_start))?;
    // Preserve any trailing `\u{0000}` verbatim so inclusive seek
    // (`cacher/store/store_btree.go:264`) distinguishes a NUL-terminated cursor
    // (strictly after the last item) from a clean cursor (starting at that item).
    let rev = u64::try_from(rv).ok().map(Revision);
    Ok((rev, cleaned.to_owned()))
}

/// `rest.EnsureObjectNamespaceMatchesRequestNamespace`.
#[cfg(test)]
pub(crate) fn ensure_namespace<K: ApiKind>(ns: &str, obj: &mut K) -> ApiResult<()> {
    ensure_namespace_erased(K::DEF, ns, obj)
}

pub(crate) fn ensure_namespace_erased(
    def: &ResourceDef,
    ns: &str,
    obj: &mut dyn DynApiObj,
) -> ApiResult<()> {
    let m = obj.meta_mut();
    if !def.namespaced {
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

pub(crate) fn invalid_def(def: &ResourceDef, name: &str, errs: &ErrorList) -> ApiError {
    ApiError::invalid(def.group, def.kind, name, errs)
}

/// Clears `apiVersion` / `kind` (list items carry none).
pub(crate) fn clear_type_meta<K: ApiKind>(obj: &mut K) {
    let tm = obj.type_meta_mut();
    tm.api_version.clear();
    tm.kind.clear();
}

fn strategy_errors_ops(ops: &KindOps, errs: ErrorList) -> ErrorList {
    if ops.declarative_validation {
        errs.dedup_by_message()
    } else {
        errs
    }
}

fn validate_common_fields_def(
    def: &ResourceDef,
    new: &rk_api_meta::ObjectMeta,
    old: &rk_api_meta::ObjectMeta,
) -> ErrorList {
    let path = FieldPath::new("metadata");
    let mut errs = rk_api_meta::validation::validate_generic_object_meta(
        new,
        def.namespaced,
        rk_api_meta::validation::validate_path_segment_name,
        &path,
    );
    errs.append(rk_api_meta::validation::validate_generic_object_meta_update(new, old, &path));
    errs
}

pub(crate) fn validate_create_with_erased(
    ops: &KindOps,
    obj: &dyn DynApiObj,
    svc_opts: &rk_api_core::validation::ServiceValidationOptions,
    pre: ErrorList,
) -> ApiResult<()> {
    let mut errs = pre;
    errs.append(match obj.service() {
        Some(svc) => rk_api_core::validation::validate_service_with_options(svc, svc_opts),
        None => obj.validate(),
    });
    let errs = strategy_errors_ops(ops, errs);
    if errs.is_empty() {
        Ok(())
    } else {
        Err(invalid_def(ops.def, &obj.meta().name, &errs))
    }
}

#[cfg(test)]
pub(crate) fn before_update<K: ApiKind>(old: &K, new: K, mode: UpdateMode) -> ApiResult<K> {
    let ops = kind_ops_of::<K>();
    let old_e = ErasedObj::new(old.clone());
    let prepared = prepare_for_update_erased(
        ops,
        &old_e,
        ErasedObj::new(new),
        mode,
        rk_api_meta::Time::default(),
    );
    validate_update_with_erased(
        ops,
        &old_e,
        &prepared,
        mode,
        &rk_api_core::validation::ServiceValidationOptions::default(),
        ErrorList::new(),
    )?;
    Ok(prepared.into_typed::<K>())
}

pub(crate) fn prepare_for_update_erased(
    ops: &KindOps,
    old: &ErasedObj,
    new: ErasedObj,
    mode: UpdateMode,
    now: rk_api_meta::Time,
) -> ErasedObj {
    let mut new = match mode {
        UpdateMode::Main | UpdateMode::Scale => {
            let mut n = new;
            let generation = old.meta().generation;
            n.meta_mut().generation = generation;
            (ops.prepare_for_update)(&mut n, old);
            (ops.stamp_update_time)(&mut n, old, now);
            if ops.def.tracks_generation && !(ops.spec_eq)(&n, old) {
                n.meta_mut().generation = generation + 1;
            }
            n
        }
        UpdateMode::Status => status_base_erased(ops, old, new, now),
        UpdateMode::Approval => approval_base_erased(ops, old, new, now),
        UpdateMode::EphemeralContainers => ephemeral_containers_base_erased(ops, old, new),
        UpdateMode::Resize => {
            let mut n = new;
            (ops.prepare_spec_subresource)(&mut n, old, mode);
            let generation = old.meta().generation;
            n.meta_mut().generation = if ops.def.tracks_generation && !(ops.spec_eq)(&n, old) {
                generation + 1
            } else {
                generation
            };
            n
        }
        UpdateMode::Finalize => {
            let mut n = new;
            n.meta_mut().generation = old.meta().generation;
            (ops.adopt_status)(&mut n, old);
            n
        }
    };
    fill_identity(new.meta_mut(), old.meta());
    new
}

pub(crate) fn validate_update_with_erased(
    ops: &KindOps,
    old: &ErasedObj,
    new: &ErasedObj,
    mode: UpdateMode,
    svc_opts: &rk_api_core::validation::ServiceValidationOptions,
    pre: ErrorList,
) -> ApiResult<()> {
    let mut errs = pre;
    let new_meta = new.meta_for_validation();
    let old_meta = old.meta_for_validation();
    errs.append(validate_common_fields_def(ops.def, &new_meta, &old_meta));
    drop((new_meta, old_meta));
    errs.append(match mode {
        UpdateMode::Main | UpdateMode::Scale => match (new.service(), old.service()) {
            (Some(ns), Some(os)) => {
                rk_api_core::validation::validate_service_update_with_options(ns, os, svc_opts)
            }
            _ => (ops.validate_update)(new, old),
        },
        UpdateMode::Status => (ops.validate_status_update)(new, old),
        UpdateMode::Resize => (ops.validate_spec_subresource)(new, old, mode),
        UpdateMode::Finalize => (ops.validate_finalize_update)(new, old),
        UpdateMode::Approval => (ops.validate_approval_update)(new, old),
        UpdateMode::EphemeralContainers => (ops.validate_ephemeral_containers_update)(new, old),
    });
    let errs = strategy_errors_ops(ops, errs);
    if errs.is_empty() {
        Ok(())
    } else {
        Err(invalid_def(ops.def, &new.meta().name, &errs))
    }
}

#[cold]
#[inline(never)]
fn signer_forbidden(verb: &str, signer: &str) -> ApiError {
    if verb == "attest" {
        // Upstream `ClusterTrustBundleAttest`.
        return ApiError::forbidden(
            crate::error::gr("certificates.k8s.io", "clustertrustbundles"),
            "",
            &format!("user not permitted to attest for signerName {signer:?}"),
        );
    }
    let action = if verb == "approve" { "approve" } else { "sign" };
    ApiError::forbidden(
        crate::error::gr("certificates.k8s.io", "certificatesigningrequests"),
        "",
        &format!("user not permitted to {action} requests with signerName {signer:?}"),
    )
}

/// The object an `/approval` write stores: `old` with the request's
/// approval conditions and (under an [`ApiKind::APPROVAL_RESET`] strategy)
/// the request's metadata minus any reset paths (upstream
/// `csrApprovalStrategy.PrepareForUpdate`,
/// `pkg/registry/certificates/certificates/strategy.go:282-293`).
fn approval_base_erased(
    ops: &KindOps,
    old: &ErasedObj,
    mut new: ErasedObj,
    now: rk_api_meta::Time,
) -> ErasedObj {
    let rv = core::mem::take(&mut new.meta_mut().resource_version);
    let mut base = old.clone();
    (ops.adopt_approval_at)(&mut base, &new, now);
    if let Some(reset) = ops.approval_reset {
        *base.meta_mut() = status_reset_meta(core::mem::take(new.meta_mut()), old.meta(), reset);
    }
    base.meta_mut().resource_version = rv;
    base
}

fn ephemeral_containers_base_erased(
    ops: &KindOps,
    old: &ErasedObj,
    mut new: ErasedObj,
) -> ErasedObj {
    const RESET_META: &[&[&str]] = &[
        &["metadata", "deletionTimestamp"],
        &["metadata", "labels"],
        &["metadata", "annotations"],
        &["metadata", "finalizers"],
        &["metadata", "ownerReferences"],
    ];
    let rv = core::mem::take(&mut new.meta_mut().resource_version);
    let meta = status_reset_meta(core::mem::take(new.meta_mut()), old.meta(), RESET_META);
    let mut base = old.clone();
    (ops.adopt_ephemeral_containers)(&mut base, &new, old);
    *base.meta_mut() = meta;
    base.meta_mut().self_link.clone_from(&old.meta().self_link);
    base.meta_mut().resource_version = rv;
    if ops.def.tracks_generation && !(ops.spec_eq)(&base, old) {
        base.meta_mut().generation = old.meta().generation + 1;
    }
    base
}

#[cfg(test)]
fn status_base<K: ApiKind>(old: &K, new: K, now: rk_api_meta::Time) -> K {
    status_base_erased(
        kind_ops_of::<K>(),
        &ErasedObj::new(old.clone()),
        ErasedObj::new(new),
        now,
    )
    .into_typed::<K>()
}

/// Only imported in-tree volumes have a private adoption record. Both
/// kubelets use the class or provisioner to avoid a raw directory mount.
fn adoption_transition(
    old: &rk_api_core::PersistentVolume,
    new: &rk_api_core::PersistentVolume,
) -> bool {
    let src = &old.spec.persistent_volume_source;
    if src.csi.is_some() || (src.host_path.is_none() && src.local.is_none()) {
        return false;
    }
    let provisioner = |pv: &rk_api_core::PersistentVolume| {
        pv.metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get("pv.kubernetes.io/provisioned-by"))
            .is_some_and(|p| p == "rancher.io/local-path")
    };
    let class = &old.spec.storage_class_name;
    (class == "local-path" || provisioner(old))
        && (*class != new.spec.storage_class_name || (class != "local-path" && !provisioner(new)))
}

/// A stale name-keyed record must not constrain a replacement. Verify the
/// embedded original before relying on a different UID in the index.
fn previous_adoption(raw: &[u8], old: &rk_api_core::PersistentVolume) -> Option<bool> {
    let record: serde_json::Value = serde_json::from_slice(raw).ok()?;
    let uid = record.get("uid")?.as_str()?;
    if record.get("format")?.as_str()? != "rustkube.io/adopted-local-path-pv/v1"
        || record.get("name")?.as_str()? != old.metadata.name
        || uid.is_empty()
        || old.metadata.uid.is_empty()
    {
        return None;
    }
    if uid == old.metadata.uid {
        return Some(false);
    }
    let encoded = record.get("value_hex")?.as_str()?;
    if !encoded.is_ascii() || !encoded.as_bytes().chunks_exact(2).remainder().is_empty() {
        return None;
    }
    let value = encoded
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).ok()?, 16).ok())
        .collect::<Option<Vec<_>>>()?;
    let pv = rk_api_core::PersistentVolume::decode_from_storage(&value, &storage_decode_options())
        .ok()?;
    Some(pv.metadata.uid == uid && pv.metadata.name == old.metadata.name)
}

/// The object a `/status` write stores: `old` with the request's status
/// (and, under a [`ApiKind::STATUS_RESET`] strategy, the request's metadata
/// minus the reset paths).
fn status_base_erased(
    ops: &KindOps,
    old: &ErasedObj,
    mut new: ErasedObj,
    now: rk_api_meta::Time,
) -> ErasedObj {
    let rv = core::mem::take(&mut new.meta_mut().resource_version);
    let mut base = old.clone();
    (ops.adopt_status_at)(&mut base, &new, now);
    (ops.stamp_status_update_time)(&mut base, old, now);
    if let Some(reset) = ops.status_reset {
        *base.meta_mut() = status_reset_meta(core::mem::take(new.meta_mut()), old.meta(), reset);
    }
    (ops.finish_status_update)(&mut base, old);
    base.meta_mut().resource_version = rv;
    base
}

/// The status strategy keeps only `spec` (and the listed metadata paths):
/// metadata comes from the request.
///
/// When `reset` includes `["metadata"]`, restores only the exact
/// `metav1.ResetObjectMetaForStatus` field list
/// (`apimachinery/pkg/apis/meta/v1/helpers.go:265-276`), preserving
/// request fields outside that list (such as `generateName` and
/// `managedFields`).
fn status_reset_meta(
    mut meta: rk_api_meta::ObjectMeta,
    old: &rk_api_meta::ObjectMeta,
    reset: &[&[&str]],
) -> rk_api_meta::ObjectMeta {
    meta.generation = old.generation;
    for path in reset {
        match *path {
            ["metadata"] => {
                meta.deletion_timestamp = old.deletion_timestamp;
                meta.generation = old.generation;
                meta.self_link.clone_from(&old.self_link);
                meta.labels.clone_from(&old.labels);
                meta.annotations.clone_from(&old.annotations);
                meta.finalizers.clone_from(&old.finalizers);
                meta.owner_references.clone_from(&old.owner_references);
            }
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
fn keep_managed_timestamps_erased(ops: &KindOps, new: &mut ErasedObj, old: &ErasedObj) {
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
    if (ops.eq)(&probe, new) {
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

pub(crate) fn should_delete_during_update_erased(new: &dyn DynApiObj, old: &dyn DynApiObj) -> bool {
    new.meta().finalizers.is_empty()
        && old.meta().deletion_timestamp.is_some()
        && old
            .meta()
            .deletion_grace_period_seconds
            .is_none_or(|g| g == 0)
        && new.deletable_on_update()
}

const fn enforce_quota_on_update_def(def: &ResourceDef, removing: bool, mode: UpdateMode) -> bool {
    !(removing || (matches!(def.id, ResourceId::Pods) && matches!(mode, UpdateMode::Status)))
}

/// `ValidateDeleteOptions` + `ValidateIgnoreStoreReadError` matching upstream
/// `staging/src/k8s.io/apimachinery/pkg/apis/meta/v1/validation/validation.go:159-174,401-422`.
pub(crate) fn validate_delete_options(opts: &DeleteOptions) -> ApiResult<()> {
    let mut errs = ErrorList::new();
    if opts.orphan_dependents.is_some() && opts.propagation_policy.is_some() {
        errs.push(FieldError::invalid(
            &FieldPath::new("propagationPolicy"),
            opts.propagation_policy.as_deref().unwrap_or_default(),
            "orphanDependents and deletionPropagation cannot be both set",
        ));
    }
    if let Some(p) = opts.propagation_policy.as_deref() {
        if !matches!(p, "Orphan" | "Background" | "Foreground") {
            errs.push(FieldError::not_supported(
                &FieldPath::new("propagationPolicy"),
                p,
                &["Foreground", "Background", "Orphan", "nil"],
            ));
        }
    }
    for d in &opts.dry_run {
        if d != "All" {
            errs.push(FieldError::not_supported(
                &FieldPath::new("dryRun"),
                d,
                &["All"],
            ));
        }
    }
    if opts.ignore_store_read_error_with_cluster_breaking_potential == Some(true) {
        let fld = FieldPath::new("ignoreStoreReadErrorWithClusterBreakingPotential");
        if opts.propagation_policy.is_some() {
            errs.push(FieldError::invalid(
                &fld,
                true,
                "cannot be set together with .propagationPolicy",
            ));
        }
        if opts.orphan_dependents.is_some() {
            errs.push(FieldError::invalid(
                &fld,
                true,
                "cannot be set together with .orphanDependents",
            ));
        }
        if opts.grace_period_seconds.is_some() {
            errs.push(FieldError::invalid(
                &fld,
                true,
                "cannot be set together with .gracePeriodSeconds",
            ));
        }
        if opts.preconditions.is_some() {
            errs.push(FieldError::invalid(
                &fld,
                true,
                "cannot be set together with .preconditions",
            ));
        }
    }
    if !errs.is_empty() {
        return Err(ApiError::invalid("meta.k8s.io", "DeleteOptions", "", &errs));
    }
    Ok(())
}

/// Validates `DeleteOptions` and then rejects
/// `ignoreStoreReadErrorWithClusterBreakingPotential: true` on
/// `DELETECOLLECTION` before listing, matching upstream
/// `staging/src/k8s.io/apiserver/pkg/endpoints/handlers/delete.go:306-321`.
pub(crate) fn check_delete_collection_options(opts: &DeleteOptions) -> ApiResult<()> {
    validate_delete_options(opts)?;
    if opts.ignore_store_read_error_with_cluster_breaking_potential == Some(true) {
        let mut errs = ErrorList::new();
        errs.push(FieldError::invalid(
            &FieldPath::new("ignoreStoreReadErrorWithClusterBreakingPotential"),
            true,
            "is not allowed with DELETECOLLECTION, try again after removing the option",
        ));
        return Err(ApiError::invalid("meta.k8s.io", "DeleteOptions", "", &errs));
    }
    Ok(())
}

/// Formats a DELETE UID precondition conflict for kind `K`:
/// - `namespaces`: `pkg/registry/core/namespace/storage/storage.go:155-162`
/// - `customresourcedefinitions`: `staging/src/k8s.io/apiextensions-apiserver/pkg/registry/customresourcedefinition/etcd.go:101-108`
/// - all other kinds: `staging/src/k8s.io/apiserver/pkg/registry/rest/delete.go:86`
fn precondition_uid_conflict_def(
    def: &ResourceDef,
    name: &str,
    want: &str,
    have: &str,
) -> ApiError {
    match def.id {
        ResourceId::Namespaces => ApiError::conflict(
            gr(def.group, def.resource),
            name,
            &format!(
                "Precondition failed: UID in precondition: {want}, UID in object meta: {have}"
            ),
        ),
        ResourceId::CustomResourceDefinitions => ApiError::conflict(
            gr(def.group, def.resource),
            name,
            &format!(
                "precondition failed: UID in precondition: {want}, UID in object meta: {have}"
            ),
        ),
        _ => ApiError::delete_precondition_uid(def.group, def.kind, name, want, have),
    }
}

fn precondition_rv_conflict_def(def: &ResourceDef, name: &str, want: &str, have: &str) -> ApiError {
    match def.id {
        ResourceId::Namespaces => ApiError::conflict(
            gr(def.group, def.resource),
            name,
            &format!(
                "Precondition failed: ResourceVersion in precondition: {want}, ResourceVersion in object meta: {have}"
            ),
        ),
        ResourceId::CustomResourceDefinitions => ApiError::conflict(
            gr(def.group, def.resource),
            name,
            &format!(
                "precondition failed: ResourceVersion in precondition: {want}, ResourceVersion in object meta: {have}"
            ),
        ),
        _ => ApiError::precondition_rv(def.group, def.kind, name, want, have),
    }
}

pub(crate) fn check_preconditions<K: ApiKind>(obj: &K, opts: &DeleteOptions) -> ApiResult<()> {
    check_preconditions_erased(K::DEF, obj, opts)
}

pub(crate) fn check_preconditions_erased(
    def: &ResourceDef,
    obj: &dyn DynApiObj,
    opts: &DeleteOptions,
) -> ApiResult<()> {
    let Some(p) = opts.preconditions.as_deref() else {
        return Ok(());
    };
    let m = obj.meta();
    if let Some(uid) = p.uid.as_deref() {
        if uid != m.uid {
            return Err(precondition_uid_conflict_def(def, &m.name, uid, &m.uid));
        }
    }
    if let Some(rv) = p.resource_version.as_deref() {
        if rv != m.resource_version {
            return Err(precondition_rv_conflict_def(
                def,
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

/// `rest.BeforeDelete` (graceful deletion bookkeeping) on `obj`, with
/// `grace` the shared options' `gracePeriodSeconds`, updated in place as
/// upstream updates them (`staging/src/k8s.io/apiserver/pkg/registry/rest/delete.go:75-200`):
/// a negative period becomes `1` first ("Negative values will be treated as
/// the value `1s` on the delete path", `delete.go:94-96`), a pending deletion
/// without a period takes the object's (`delete.go:154-155`), and a graceful
/// strategy's chosen period is stored (Pod `CheckGracefulDelete`,
/// `pkg/registry/core/pod/strategy.go:181-205`), so a retry reads the
/// effective period. A shortened deadline already past becomes `now` with a
/// stored period of `1` (`0` stays `0`), and all timestamp arithmetic
/// saturates.
pub(crate) fn before_delete_erased(
    obj: &mut dyn DynApiObj,
    grace: &mut Option<i64>,
    now: Time,
) -> DeletePlan {
    if let Some(g) = grace.as_mut() {
        if *g < 0 {
            *g = 1;
        }
    }
    let requested = *grace;
    if let Some(ts) = obj.meta().deletion_timestamp {
        let Some(cur) = obj.meta().deletion_grace_period_seconds.filter(|g| *g != 0) else {
            return DeletePlan::default();
        };
        return match requested {
            Some(p) if p < cur => {
                let deadline = ts.unix_seconds().saturating_sub(cur).saturating_add(p);
                // `delete.go:124-147`: a deadline already past moves to now,
                // and a graceful period shrinks to 1 so another actor still
                // makes the final delete; the shared options keep `p`. `now`
                // is whole seconds while upstream's is not, so reaching the
                // deadline's second counts as past.
                let (at, period) = if deadline <= now.unix_seconds() {
                    (now.unix_seconds(), p.min(1))
                } else {
                    (deadline, p)
                };
                let m = obj.meta_mut();
                m.deletion_timestamp = Some(Time::from_unix_seconds(at));
                m.deletion_grace_period_seconds = Some(period);
                DeletePlan {
                    graceful: true,
                    pending: false,
                    grace: p,
                }
            }
            _ => {
                if grace.is_none() {
                    *grace = Some(cur);
                }
                DeletePlan {
                    graceful: false,
                    pending: true,
                    grace: cur,
                }
            }
        };
    }
    let Some(period) = obj.graceful_delete_seconds(requested) else {
        return DeletePlan::default();
    };
    *grace = Some(period);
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

#[cfg(test)]
fn before_delete<K: ApiKind>(obj: &mut K, grace: &mut Option<i64>, now: Time) -> DeletePlan {
    before_delete_erased(obj, grace, now)
}

/// The per-request state of a named DELETE across rounds.
struct NamedDelete {
    /// Storage operations of the kind being deleted.
    ops: &'static KindOps,
    /// The storage state machine (a read: storage key and entry).
    flow: DeleteFlow<ErasedObj, (String, KvEntry)>,
    /// The shared options' `gracePeriodSeconds` as `rest.BeforeDelete` left
    /// them (the client's own until then).
    grace: Option<i64>,
    /// The UID pinned from the first read (Namespace / CRD without a UID
    /// precondition).
    pinned_uid: Option<String>,
    pin_first_uid: bool,
}

/// How a round of a named DELETE starts ([`NamedDelete::open_round`]).
enum Round {
    /// Run the chosen step.
    Run,
    /// Read again.
    Again,
    /// The request's result.
    Done(DeleteOutcome<ErasedObj>),
}

impl NamedDelete {
    /// A round's read at `rev`: a refreshed failure decided
    /// ([`DeleteFlow::begin`]), then the preconditions ([`Self::check`]),
    /// whose failure on a suggested state is refreshed too.
    fn open_round(
        &mut self,
        obj: &ErasedObj,
        opts: &DeleteOptions,
        key: &str,
        rev: Revision,
    ) -> ApiResult<Round> {
        match self.flow.begin(rev) {
            Begin::Run => {}
            Begin::Fail(e) => return Err(e),
            Begin::AlreadyDeleting(first) => return Ok(Round::Done(pending_outcome(first))),
        }
        if let Err(e) = self.check(obj, opts, key) {
            self.flow.failed(rev, e)?;
            return Ok(Round::Again);
        }
        Ok(Round::Run)
    }

    /// The round's preconditions on the current object. The first read is
    /// checked as the registry checks it (`rest.BeforeDelete`, namespace
    /// `storage.go:150-169`, CRD `etcd.go:96-116`) and pins the UID; every
    /// later round as storage checks it before each retried callback
    /// (`storage.Preconditions.Check`,
    /// `staging/src/k8s.io/apiserver/pkg/storage/interfaces.go:155-170`):
    /// the request's or pinned UID, and the request's `resourceVersion`, or
    /// the revision a graceful update wrote. `key` is the storage key.
    fn check(&mut self, obj: &ErasedObj, opts: &DeleteOptions, key: &str) -> ApiResult<()> {
        let m = obj.meta();
        let p = opts.preconditions.as_deref();
        if self.flow.is_first() {
            check_preconditions_erased(self.ops.def, &**obj, opts)?;
            if self.pin_first_uid {
                self.pinned_uid = Some(m.uid.clone());
            }
            return Ok(());
        }
        let uid = p
            .and_then(|p| p.uid.as_deref())
            .or(self.pinned_uid.as_deref());
        let rv = self
            .flow
            .storage_rv(p.and_then(|p| p.resource_version.as_deref()));
        match storage_precondition_failure(uid, rv, m) {
            None => Ok(()),
            Some(failed) => Err(ApiError::storage_invalid_obj_conflict(
                self.ops.qr(),
                &m.name,
                key,
                &failed,
            )),
        }
    }

    /// The object is gone: `404`, except after a zero-period graceful update
    /// (`ignoreNotFound`, `generic/registry/store.go:1180-1186,1281-1287`),
    /// which returns the object it wrote as deleted. That is upstream's
    /// `lastExisting`, the callback's input object, whose `resourceVersion`
    /// `PrepareObjectForStorage` cleared before the write
    /// (`etcd3/store.go:1268-1281`, `storage/api_object_versioner.go:63-70`;
    /// only the separate output gets the new revision): the reply has none.
    /// The revision stays in `last` itself, for the storage check and the
    /// removal's `oldObject`.
    fn gone(&self, name: &str) -> ApiResult<DeleteOutcome<ErasedObj>> {
        match self.flow.last_existing() {
            Some(last) => {
                let mut reply = last.clone();
                reply.meta_mut().resource_version.clear();
                Ok(deleted_outcome(reply))
            }
            None => Err(ApiError::not_found(self.ops.qr(), name)),
        }
    }
}

/// `storage.Preconditions.Check`
/// (`staging/src/k8s.io/apiserver/pkg/storage/interfaces.go:155-170`) of
/// `uid` then `rv` against the current object `m`: the failure message, or
/// `None` when both hold.
pub(crate) fn storage_precondition_failure(
    uid: Option<&str>,
    rv: Option<&str>,
    m: &ObjectMeta,
) -> Option<String> {
    match (uid, rv) {
        (Some(uid), _) if uid != m.uid => Some(format!(
            "Precondition failed: UID in precondition: {uid}, UID in object meta: {}",
            m.uid
        )),
        (_, Some(rv)) if rv != m.resource_version => Some(format!(
            "Precondition failed: ResourceVersion in precondition: {rv}, ResourceVersion in object meta: {}",
            m.resource_version
        )),
        _ => None,
    }
}

/// The request-wide arguments of a named DELETE.
#[derive(Clone, Copy)]
struct DeleteReq<'a, 'w> {
    ns: &'a str,
    name: &'a str,
    opts: &'a DeleteOptions,
    w: &'a WriteOpts<'w>,
    admit: bool,
}

fn pending_outcome(mut obj: ErasedObj) -> DeleteOutcome<ErasedObj> {
    obj.stamp_type_meta();
    DeleteOutcome::Pending(obj)
}

/// The never filled output object of a dry-run `errDeleteNow`.
fn unfilled_outcome(ops: &'static KindOps) -> DeleteOutcome<ErasedObj> {
    let mut out = (ops.default_obj)();
    out.stamp_type_meta();
    DeleteOutcome::Unfilled(out)
}

fn deleted_outcome(mut obj: ErasedObj) -> DeleteOutcome<ErasedObj> {
    obj.stamp_type_meta();
    DeleteOutcome::Deleted(obj)
}

/// `opts` with `preconditions.uid` set to `uid` (`resourceVersion` kept).
fn with_uid_precondition(opts: &DeleteOptions, uid: &str) -> DeleteOptions {
    let mut out = opts.clone();
    let mut pre = out.preconditions.take().unwrap_or_default();
    pre.uid = Some(uid.to_owned());
    out.preconditions = Some(pre);
    out
}

/// A named DELETE's `gracePeriodSeconds` as upstream delete admission
/// reads it on a kind whose storage runs `rest.BeforeDelete` once before
/// the admission callback (custom resources): a negative period is `1`,
/// and a graceful strategy (`graceful`) stores its chosen period for an
/// object not yet terminating. `meta` is the stored object's.
pub(crate) fn admitted_delete_grace(
    meta: &rk_api_meta::ObjectMeta,
    requested: Option<i64>,
    graceful: impl FnOnce(Option<i64>) -> Option<i64>,
) -> Option<i64> {
    let requested = requested.map(|g| if g < 0 { 1 } else { g });
    if meta.deletion_timestamp.is_some() {
        return requested;
    }
    graceful(requested).or(requested)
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

/// `deletionFinalizersForGarbageCollection`
/// (`apiserver/pkg/registry/generic/registry/store.go:955-1077`); `true` when
/// the finalizer set changed.
///
/// `default_policy` is the kind's `DefaultGarbageCollectionPolicy`
/// ([`ApiKind::GC_POLICY`]).
pub(crate) fn apply_gc_finalizers(
    m: &mut rk_api_meta::ObjectMeta,
    opts: &DeleteOptions,
    default_policy: GarbageCollectionPolicy,
) -> bool {
    let has = |f: &str| m.finalizers.iter().any(|x| x == f);
    let policy = opts.propagation_policy.as_deref();
    let default_orphan = default_policy == GarbageCollectionPolicy::OrphanDependents;
    let (orphan, foreground) = if default_policy == GarbageCollectionPolicy::Unsupported {
        // `store.go:963-966, 1006-1009`: `rest.Unsupported` short-circuits
        // before explicit options and existing finalizers.
        (false, false)
    } else {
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
        (orphan, foreground)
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

/// Upstream `DuplicateOwnerReferencesWarningFormat`
/// (`apiserver/pkg/endpoints/handlers/rest.go:57`).
const DUP_OWNER_REFS_WARN: &str = ".metadata.ownerReferences contains duplicate entries; API server dedups owner references in 1.20+, and may reject such requests as early as 1.24; please fix your requests; duplicate UID(s) observed: ";
/// Upstream `DuplicateOwnerReferencesAfterMutatingAdmissionWarningFormat`
/// (`apiserver/pkg/endpoints/handlers/rest.go:62`).
const DUP_OWNER_REFS_AFTER_ADMIT_WARN: &str = ".metadata.ownerReferences contains duplicate entries after mutating admission happens; API server dedups owner references in 1.20+, and may reject such requests as early as 1.24; please fix your requests; duplicate UID(s) observed: ";

/// Port of `dedupOwnerReferences` + `dedupOwnerReferencesAndAddWarning`
/// (`apiserver/pkg/endpoints/handlers/rest.go:297-353`): removes semantically
/// identical duplicate `metadata.ownerReferences` entries (preserving first
/// occurrence order; entries sharing a UID but differing in other fields are
/// kept) and returns the upstream warning string when any duplicate was
/// dropped.
pub(crate) fn dedup_owner_references(
    refs: &mut Vec<rk_api_meta::OwnerReference>,
    after_mutating_admission: bool,
) -> Option<String> {
    if refs.len() <= 1 {
        return None;
    }
    let mut result: Vec<rk_api_meta::OwnerReference> = Vec::with_capacity(refs.len());
    let mut duplicates: Vec<String> = Vec::new();
    for rf in refs.drain(..) {
        let dup = result
            .iter()
            .any(|seen| seen.uid == rf.uid && rk_api_meta::semantic_eq(seen, &rf));
        if dup {
            duplicates.push(rf.uid);
        } else {
            result.push(rf);
        }
    }
    *refs = result;
    if duplicates.is_empty() {
        return None;
    }
    let prefix = if after_mutating_admission {
        DUP_OWNER_REFS_AFTER_ADMIT_WARN
    } else {
        DUP_OWNER_REFS_WARN
    };
    Some(format!("{prefix}{}", duplicates.join(", ")))
}

/// Shared helper for subresource handlers: the namespace of `K` in a
/// request (`""` for cluster-scoped kinds).
pub(crate) fn scope_ns<K: ApiKind>(ns: &str) -> &str {
    scope_ns_def(K::DEF, ns)
}

pub(crate) fn scope_ns_def<'a>(def: &ResourceDef, ns: &'a str) -> &'a str {
    if def.namespaced { ns } else { "" }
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
            (Some(Revision(1_000_000_000_042)), "ns/b\0".to_owned())
        );
        assert!(decode_continue("!!").is_err());
        let evil = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(r#"{"v":"meta.k8s.io/v1","rv":5,"start":"../x"}"#);
        assert!(decode_continue(&evil).is_err());

        // LS1: rv = -1 inconsistent continue token + upstream leading-slash start key;
        // NUL-terminated and clean cursors stay distinct.
        let inc = encode_inconsistent_continue("c02\0");
        assert_eq!(decode_continue(&inc).unwrap(), (None, "c02\0".to_owned()));
        let clean_inc = encode_inconsistent_continue("default");
        assert_eq!(
            decode_continue(&clean_inc).unwrap(),
            (None, "default".to_owned())
        );
        let upstream_inc = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode("{\"v\":\"meta.k8s.io/v1\",\"rv\":-1,\"start\":\"/c02\\u0000\"}");
        assert_eq!(
            decode_continue(&upstream_inc).unwrap(),
            (None, "c02\0".to_owned())
        );
        let root = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(r#"{"v":"meta.k8s.io/v1","rv":1,"start":"/"}"#);
        assert_eq!(
            decode_continue(&root).unwrap(),
            (Some(Revision(1)), String::new())
        );
        for bad_json in [
            r#"{"v":"meta.k8s.io/v1","rv":0,"start":"c02"}"#,
            r#"{"v":"meta.k8s.io/v1","rv":1,"start":"./x"}"#,
            r#"{"v":"meta.k8s.io/v1","rv":1,"start":"a//b"}"#,
            r#"{"v":"meta.k8s.io/v1","rv":1,"start":"a/"}"#,
        ] {
            let tok = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bad_json);
            assert!(decode_continue(&tok).is_err(), "{bad_json}");
        }
    }

    #[test]
    fn rv_rendering() {
        assert_eq!(rv_string(Revision(1_000_000_000_001)), "1000000000001");
        assert_eq!(rv_string(Revision(7)), "7");
        assert_eq!(parse_rv("").unwrap(), None);
        assert_eq!(parse_rv("0").unwrap(), None);
        assert_eq!(parse_rv("00").unwrap(), None);
        assert_eq!(parse_rv("7").unwrap(), Some(Revision(7)));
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
    fn admitted_delete_grace_normalizes() {
        let none = |_: Option<i64>| None;
        let mut m = rk_api_meta::ObjectMeta::default();
        assert_eq!(admitted_delete_grace(&m, None, none), None);
        assert_eq!(admitted_delete_grace(&m, Some(-5), none), Some(1));
        assert_eq!(admitted_delete_grace(&m, Some(7), none), Some(7));
        assert_eq!(
            admitted_delete_grace(&m, None, |r| Some(r.unwrap_or(30))),
            Some(30)
        );
        m.deletion_timestamp = Some(Time::from_unix_seconds(100));
        assert_eq!(admitted_delete_grace(&m, Some(-1), none), Some(1));
    }

    /// `rest.BeforeDelete` updates the shared period as upstream does, so a
    /// retry of the same request reads the effective one.
    #[test]
    fn before_delete_updates_the_shared_grace() {
        let now = Time::from_unix_seconds(1_000);
        let mut cm = rk_api_core::ConfigMap::default();
        for (given, want) in [(None, None), (Some(-5), Some(1)), (Some(7), Some(7))] {
            let mut g = given;
            let plan = before_delete(&mut cm, &mut g, now);
            assert!(!plan.graceful && !plan.pending, "{given:?}");
            assert_eq!(g, want, "{given:?}");
        }
        let mut pod = rk_api_core::Pod::default();
        pod.spec.termination_grace_period_seconds = Some(30);
        let mut g = None;
        let plan = before_delete(&mut pod.clone(), &mut g, now);
        assert_eq!(
            (plan.graceful, plan.grace, g),
            (true, 0, Some(0)),
            "unscheduled"
        );
        pod.spec.node_name = "node-a".into();
        let plan = before_delete(&mut pod.clone(), &mut g, now);
        assert_eq!(
            (plan.grace, g),
            (0, Some(0)),
            "a retry after binding keeps 0"
        );
        let mut g = None;
        let plan = before_delete(&mut pod, &mut g, now);
        assert_eq!((plan.grace, g), (30, Some(30)), "scheduled default");
        // Pending: absent (takes the object's period), equal or longer.
        for (given, want) in [(None, Some(30)), (Some(30), Some(30)), (Some(60), Some(60))] {
            let mut g = given;
            let plan = before_delete(&mut pod.clone(), &mut g, now);
            assert!(plan.pending && !plan.graceful, "{given:?}");
            assert_eq!(g, want, "{given:?}");
        }
        // Shortening; -1 is 1.
        let mut g = Some(-1);
        let plan = before_delete(&mut pod.clone(), &mut g, now);
        assert_eq!(
            (plan.graceful, plan.pending, plan.grace, g),
            (true, false, 1, Some(1))
        );
        // A shortened deadline already past moves to now and stores 1 (0
        // stays 0); the shared period is kept (`rest/delete.go:124-147`).
        let mut late = pod;
        late.metadata.deletion_timestamp = Some(Time::from_unix_seconds(1_057));
        late.metadata.deletion_grace_period_seconds = Some(60);
        for (p, at, stored) in [(2, 1_000, 1), (0, 1_000, 0), (3, 1_000, 1), (5, 1_002, 5)] {
            let mut g = Some(p);
            let mut o = late.clone();
            let plan = before_delete(&mut o, &mut g, now);
            assert_eq!((plan.graceful, plan.grace, g), (true, p, Some(p)), "{p}");
            assert_eq!(
                (
                    o.metadata.deletion_timestamp,
                    o.metadata.deletion_grace_period_seconds
                ),
                (Some(Time::from_unix_seconds(at)), Some(stored)),
                "{p}"
            );
        }
    }

    #[test]
    fn gc_finalizers() {
        let mut m = rk_api_meta::ObjectMeta::default();
        let mut o = DeleteOptions {
            propagation_policy: Some("Foreground".into()),
            ..DeleteOptions::default()
        };
        assert!(apply_gc_finalizers(
            &mut m,
            &o,
            GarbageCollectionPolicy::DeleteDependents,
        ));
        assert_eq!(m.finalizers, vec![FINALIZER_FOREGROUND.to_owned()]);
        assert!(!apply_gc_finalizers(
            &mut m,
            &o,
            GarbageCollectionPolicy::DeleteDependents,
        ));
        o.propagation_policy = Some("Orphan".into());
        assert!(apply_gc_finalizers(
            &mut m,
            &o,
            GarbageCollectionPolicy::DeleteDependents,
        ));
        assert_eq!(m.finalizers, vec![FINALIZER_ORPHAN.to_owned()]);
        o.propagation_policy = None;
        assert!(!apply_gc_finalizers(
            &mut m,
            &o,
            GarbageCollectionPolicy::DeleteDependents,
        ));
        o.propagation_policy = Some("Background".into());
        assert!(apply_gc_finalizers(
            &mut m,
            &o,
            GarbageCollectionPolicy::DeleteDependents,
        ));
        assert!(m.finalizers.is_empty());

        // `DefaultGarbageCollectionPolicy() == OrphanDependents` (`batch/v1`
        // Jobs, `core/v1` ReplicationControllers) decides only without a
        // policy and without a GC finalizer.
        o.propagation_policy = None;
        assert!(apply_gc_finalizers(
            &mut m,
            &o,
            GarbageCollectionPolicy::OrphanDependents,
        ));
        assert_eq!(m.finalizers, vec![FINALIZER_ORPHAN.to_owned()]);
        m.finalizers = vec![FINALIZER_FOREGROUND.to_owned()];
        assert!(!apply_gc_finalizers(
            &mut m,
            &o,
            GarbageCollectionPolicy::OrphanDependents,
        ));
        o.propagation_policy = Some("Background".into());
        assert!(apply_gc_finalizers(
            &mut m,
            &o,
            GarbageCollectionPolicy::OrphanDependents,
        ));
        assert!(m.finalizers.is_empty());
        o.propagation_policy = None;
        o.orphan_dependents = Some(false);
        assert!(!apply_gc_finalizers(
            &mut m,
            &o,
            GarbageCollectionPolicy::OrphanDependents,
        ));

        // `DefaultGarbageCollectionPolicy() == Unsupported` (`Event`) ignores
        // explicit propagation options and strips existing GC finalizers.
        m.finalizers = vec![FINALIZER_ORPHAN.to_owned(), "example.com/keep".to_owned()];
        o.orphan_dependents = None;
        o.propagation_policy = Some("Orphan".into());
        assert!(apply_gc_finalizers(
            &mut m,
            &o,
            GarbageCollectionPolicy::Unsupported,
        ));
        assert_eq!(m.finalizers, vec!["example.com/keep".to_owned()]);
        o.propagation_policy = Some("Foreground".into());
        assert!(!apply_gc_finalizers(
            &mut m,
            &o,
            GarbageCollectionPolicy::Unsupported,
        ));
        assert_eq!(m.finalizers, vec!["example.com/keep".to_owned()]);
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

    /// Served-surface R2 finding 2 (`rest.BeforeUpdate` ->
    /// `validateCommonFields`): on every registered kind and every update
    /// mode, a write never changes `metadata.uid` and never adds a finalizer
    /// to an object being deleted. `KNOWN_GAPS` is the explicit ledger of
    /// kinds registered before the served-surface change whose update
    /// validator omits `ValidateObjectMetaUpdate`: an entry must still fail
    /// (ratchet), and no kind outside it may.
    #[test]
    fn every_kind_runs_common_object_meta_update_validation() {
        const KNOWN_GAPS: &[(&str, &str, &str)] = &[];

        fn stored<K: ApiKind>() -> K {
            let mut old = K::default();
            let m = old.meta_mut();
            m.name = "x".to_owned();
            if K::DEF.namespaced {
                m.namespace = "ns".to_owned();
            }
            m.uid = "11111111-1111-4111-8111-111111111111".to_owned();
            m.resource_version = "7".to_owned();
            old
        }

        fn audit<K: ApiKind>(gaps: &mut Vec<(String, String, String)>) {
            let mut modes = vec![(UpdateMode::Main, "")];
            // `/status` of a kind without `STATUS_RESET` is written onto a
            // copy of the stored object ([`status_base`]): its metadata
            // cannot change by construction.
            if K::DEF.sub & crate::registry::SUB_STATUS != 0 && K::STATUS_RESET.is_some() {
                modes.push((UpdateMode::Status, "status"));
            }
            if K::DEF.sub & crate::registry::SUB_FINALIZE != 0 {
                modes.push((UpdateMode::Finalize, "finalize"));
            }
            if K::DEF.sub & crate::registry::SUB_APPROVAL != 0 {
                modes.push((UpdateMode::Approval, "approval"));
            }
            for (mode, sub) in modes {
                // 1. A different, non-empty UID.
                let old = stored::<K>();
                let mut new = old.clone();
                new.meta_mut().uid = "22222222-2222-4222-8222-222222222222".to_owned();
                let kept = match before_update(&old, new, mode) {
                    Ok(n) => n.meta().uid == old.meta().uid,
                    Err(e) => e.message().contains("metadata.uid: Invalid value"),
                };
                if !kept {
                    gaps.push((K::DEF.resource.to_owned(), sub.to_owned(), "uid".to_owned()));
                }
                // 2. A new finalizer while the object is being deleted.
                let mut old = stored::<K>();
                old.meta_mut().deletion_timestamp = Some(Time::default());
                old.meta_mut().finalizers = vec!["example.com/a".to_owned()];
                let mut new = old.clone();
                new.meta_mut().finalizers.push("example.com/b".to_owned());
                let kept = match before_update(&old, new, mode) {
                    Ok(n) => n.meta().finalizers == old.meta().finalizers,
                    Err(e) => e.message().contains("metadata.finalizers: Forbidden"),
                };
                if !kept {
                    gaps.push((
                        K::DEF.resource.to_owned(),
                        sub.to_owned(),
                        "finalizers".to_owned(),
                    ));
                }
            }
        }

        let mut gaps = Vec::new();
        for def in crate::registry::ALL {
            crate::with_kind!(def.id, |K| audit::<K>(&mut gaps));
        }
        let known: Vec<(String, String, String)> = KNOWN_GAPS
            .iter()
            .map(|(r, s, w)| ((*r).to_owned(), (*s).to_owned(), (*w).to_owned()))
            .collect();
        assert_eq!(
            gaps, known,
            "(resource, subresource, check) without ValidateObjectMetaUpdate"
        );
    }

    #[test]
    fn grow_list_fetch_limit_matches_upstream_etcd3_doubling() {
        assert_eq!(grow_list_fetch_limit(0), 0);
        assert_eq!(grow_list_fetch_limit(1), 2);
        assert_eq!(grow_list_fetch_limit(500), 1_000);
        assert_eq!(grow_list_fetch_limit(1_000), 2_000);
        assert_eq!(grow_list_fetch_limit(4_000), 8_000);
        assert_eq!(grow_list_fetch_limit(8_000), LIST_REFILL_MAX_LIMIT);
        assert_eq!(
            grow_list_fetch_limit(LIST_REFILL_MAX_LIMIT),
            LIST_REFILL_MAX_LIMIT
        );
        // Caller-specified limit > maxLimit stays unchanged (`etcd3/store.go:59-61`).
        assert_eq!(grow_list_fetch_limit(25_000), 25_000);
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

        let merged = status_base(
            &old,
            incoming,
            rk_api_meta::Time::from_unix_seconds(1_700_000_000),
        );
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

    #[test]
    fn event_ttl_override_and_zero_disable() {
        let default_p = ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new());
        assert_eq!(default_p.event_ttl(), Duration::from_secs(3600));
        assert!(matches!(
            default_p.put_op::<rk_api_core::Event>(Bytes::new()),
            WriteOp::Put {
                ttl_secs: Some(3600),
                ..
            }
        ));
        assert!(matches!(
            default_p.put_op::<rk_api_events::Event>(Bytes::new()),
            WriteOp::Put {
                ttl_secs: Some(3600),
                ..
            }
        ));
        assert!(matches!(
            default_p.put_op::<ConfigMap>(Bytes::new()),
            WriteOp::Put { ttl_secs: None, .. }
        ));

        let short_p = ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new())
            .with_event_ttl(Duration::from_secs(120));
        assert_eq!(short_p.event_ttl(), Duration::from_secs(120));
        assert!(matches!(
            short_p.put_op::<rk_api_core::Event>(Bytes::new()),
            WriteOp::Put {
                ttl_secs: Some(120),
                ..
            }
        ));
        assert!(matches!(
            short_p.put_op::<rk_api_events::Event>(Bytes::new()),
            WriteOp::Put {
                ttl_secs: Some(120),
                ..
            }
        ));
        assert!(matches!(
            short_p.put_op::<ConfigMap>(Bytes::new()),
            WriteOp::Put { ttl_secs: None, .. }
        ));

        // Upstream semantics: --event-ttl=0 means no TTL (never expire immediately).
        let zero_p =
            ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new()).with_event_ttl(Duration::ZERO);
        assert_eq!(zero_p.event_ttl(), Duration::ZERO);
        assert!(matches!(
            zero_p.put_op::<rk_api_core::Event>(Bytes::new()),
            WriteOp::Put { ttl_secs: None, .. }
        ));
        assert!(matches!(
            zero_p.put_op::<rk_api_events::Event>(Bytes::new()),
            WriteOp::Put { ttl_secs: None, .. }
        ));
    }

    #[tokio::test]
    async fn unsafe_delete_corrupt_enforces_authz_and_pinned_rv_defense_in_depth() {
        struct UnsafeOnlyAdmin;
        impl Authorizer for UnsafeOnlyAdmin {
            fn authorize(&self, attrs: &AuthzAttributes<'_>) -> crate::auth::Decision {
                if attrs.identity.username == "admin"
                    && attrs.verb == "unsafe-delete-ignore-read-errors"
                {
                    crate::auth::Decision::Allow
                } else {
                    crate::auth::Decision::Deny("forbidden".to_owned())
                }
            }
        }

        let p =
            ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new()).with_authorizer(UnsafeOnlyAdmin);
        let key = <ConfigMap as ApiKind>::DEF.key("ns", "bad-direct");
        p.store
            .txn(TxnRequest::put(
                key.clone(),
                b"\xff\xff\xff\xff\x00corrupt".as_slice(),
            ))
            .await
            .unwrap();
        let entry = p
            .store
            .get(key.as_bytes(), None)
            .await
            .unwrap()
            .0
            .expect("corrupt entry stored");
        let rv = rv_string(entry.mod_rev);
        let stale = rv_string(entry.mod_rev.next().expect("next revision"));

        let bob = Identity::new("bob");
        let admin = Identity::new("admin");
        let opts_with_rv = |rv: &str| DeleteOptions {
            ignore_store_read_error_with_cluster_breaking_potential: Some(true),
            preconditions: Some(Box::new(rk_api_meta::Preconditions {
                uid: None,
                resource_version: Some(rv.to_owned()),
            })),
            ..DeleteOptions::default()
        };

        // Unauthorized caller is rejected with 403 before checking preconditions or deleting.
        let err = Box::pin(p.unsafe_delete_corrupt::<ConfigMap>(
            "ns",
            "bad-direct",
            &key,
            &entry,
            &opts_with_rv(&rv),
            &WriteOpts::new(&bob, false),
        ))
        .await
        .unwrap_err();
        assert_eq!(err.code(), 403);

        // Authorized caller with mismatched pinned RV gets 409 Conflict and entry stays.
        let err = Box::pin(p.unsafe_delete_corrupt::<ConfigMap>(
            "ns",
            "bad-direct",
            &key,
            &entry,
            &opts_with_rv(&stale),
            &WriteOpts::new(&admin, false),
        ))
        .await
        .unwrap_err();
        assert_eq!((err.code(), err.reason()), (409, "Conflict"));
        assert!(p.store.get(key.as_bytes(), None).await.unwrap().0.is_some());

        // Authorized caller with matching pinned RV removes the corrupt entry.
        let out = Box::pin(p.unsafe_delete_corrupt::<ConfigMap>(
            "ns",
            "bad-direct",
            &key,
            &entry,
            &opts_with_rv(&rv),
            &WriteOpts::new(&admin, false),
        ))
        .await
        .unwrap();
        assert!(matches!(out, Some(DeleteOutcome::Deleted(_))));
        assert!(p.store.get(key.as_bytes(), None).await.unwrap().0.is_none());
    }

    #[tokio::test]
    async fn direct_pipeline_scale_update_rejects_unsupported_kind_without_mutating() {
        let p = ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new());
        let admin = Identity::new("admin");
        let w = WriteOpts::new(&admin, false);
        let mut ns = rk_api_core::Namespace::default();
        ns.metadata.name = "ns".to_owned();
        let _ = Box::pin(p.create("", ns, &w)).await.unwrap();

        let mut cm = ConfigMap::default();
        cm.metadata.name = "cm-scale-test".to_owned();
        cm.data
            .get_or_insert_default()
            .insert("k".to_owned(), "v1".to_owned());
        let created = Box::pin(p.create("ns", cm, &w)).await.unwrap();
        let key = crate::registry::CONFIGMAPS.key("ns", "cm-scale-test");
        let rev_before = p
            .store
            .get(key.as_bytes(), None)
            .await
            .unwrap()
            .0
            .expect("stored ConfigMap")
            .mod_rev;

        let mut updated = created.clone();
        updated
            .data
            .get_or_insert_default()
            .insert("k".to_owned(), "v2".to_owned());
        for res in [
            Box::pin(p.update(
                "ns",
                "cm-scale-test",
                updated.clone(),
                UpdateMode::Scale,
                &w,
            ))
            .await,
            Box::pin(p.update_put("ns", "cm-scale-test", updated, UpdateMode::Scale, &w)).await,
        ] {
            let err = res.expect_err("ConfigMap does not support /scale");
            assert_eq!(err.code(), 404, "expected 404 NotFound, got {err:?}");
        }
        let after = p
            .store
            .get(key.as_bytes(), None)
            .await
            .unwrap()
            .0
            .expect("ConfigMap still present");
        assert_eq!(
            after.mod_rev, rev_before,
            "rejected /scale update must not mutate storage"
        );
    }

    #[tokio::test]
    async fn with_shared_runtime_shares_catalog_hooks_crds_and_rbac_sync() {
        let store = rk_mvcc_cacher::MvccCacher::new();
        let primary = ApiPipeline::new(store.clone()).with_crds();
        let secondary = ApiPipeline::new(store)
            .with_crds()
            .with_shared_runtime(&primary);
        assert!(Arc::ptr_eq(&primary.catalog, &secondary.catalog));
        assert!(Arc::ptr_eq(&primary.hooks, &secondary.hooks));
        assert!(Arc::ptr_eq(&primary.rbac_sync, &secondary.rbac_sync));
        assert!(Arc::ptr_eq(
            primary.crds.as_ref().unwrap(),
            secondary.crds.as_ref().unwrap()
        ));

        // Establishing a CRD through `primary` must immediately appear in
        // `secondary`'s live discovery catalog (used by namespace/GC controllers).
        let admin = Identity::new("admin");
        let crd_json = br#"{
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": {"name": "widgets.demo.example.com"},
            "spec": {
                "group": "demo.example.com",
                "names": {"plural": "widgets", "singular": "widget", "kind": "Widget"},
                "scope": "Namespaced",
                "versions": [{
                    "name": "v1",
                    "served": true,
                    "storage": true,
                    "schema": {"openAPIV3Schema": {"type": "object"}}
                }]
            }
        }"#;
        let reply = Box::pin(primary.handle(&crate::rest::RestRequest {
            method: rk_wire::Method::Post,
            target: "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
            accept: "application/json",
            content_type: "application/json",
            body: crd_json,
            identity: &admin,
            user_agent: "test/1.0",
            raw_items: false,
            if_none_match: "",
            accept_encoding: "",
        }))
        .await;
        match reply {
            crate::rest::RestReply::Response(resp) => {
                assert_eq!(
                    resp.code,
                    201,
                    "create CRD failed: {}",
                    String::from_utf8_lossy(&resp.body)
                );
            }
            other => panic!("expected RestReply::Response, got {other:?}"),
        }
        assert!(
            secondary
                .catalog()
                .snapshot()
                .resource("demo.example.com", "v1", "widgets")
                .is_some(),
            "secondary pipeline catalog must immediately see established CRD"
        );
    }

    #[tokio::test]
    async fn publication_commits_only_with_the_exact_writer_and_predecessor() {
        use rk_api_core::Namespace;
        use rk_client_api::publication::{Operation, Writer, publish};
        let p = ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new());
        let admin = Identity::new("admin").with_group("system:masters");
        let w = WriteOpts::new(&admin, false);
        let namespace = "test-window";
        let mut ns = Namespace::default();
        namespace.clone_into(&mut ns.metadata.name);
        Box::pin(p.create("", ns, &w)).await.unwrap();
        let mut cm = ConfigMap::default();
        namespace.clone_into(&mut cm.metadata.namespace);
        "kube-root-ca.crt".clone_into(&mut cm.metadata.name);
        cm.data = Some([("ca.crt".to_owned(), "published".to_owned())].into());
        let path = publication::key(&cm);
        let receipt = || async { p.store().get(path.as_bytes(), None).await.unwrap().0 };
        let writer = Writer::NamespaceCa;
        let dry = WriteOpts::new(&admin, true);
        let create = |obj, opts| {
            Box::pin(publish(
                writer,
                Operation::Create,
                &cm,
                p.create(namespace, obj, opts),
            ))
        };
        create(cm.clone(), &dry).await.unwrap();
        assert!(receipt().await.is_none());
        let mut different = cm.clone();
        different.data = None;
        assert!(create(different, &w).await.is_err());
        assert!(receipt().await.is_none());
        let original = create(cm.clone(), &w).await.unwrap();
        let first = receipt().await.unwrap();
        assert_eq!(
            first.mod_rev,
            parse_rv(&original.metadata.resource_version)
                .unwrap()
                .unwrap()
        );
        assert!(publication::proves(None, &original, &first.value));
        assert!(create(cm.clone(), &w).await.is_err());
        let mut independent = original.clone();
        independent.metadata.labels =
            Some([("example.org/team".to_owned(), "test".to_owned())].into());
        let (mut current, _) = Box::pin(p.update(
            namespace,
            &cm.metadata.name,
            independent,
            UpdateMode::Main,
            &w,
        ))
        .await
        .unwrap();
        assert_eq!(receipt().await.unwrap(), first);
        assert!(publication::proves(None, &current, &first.value));
        let mut stale = original.clone();
        stale.data = None;
        assert!(
            Box::pin(publish(
                writer,
                Operation::Update,
                &stale,
                p.update(
                    namespace,
                    &cm.metadata.name,
                    stale.clone(),
                    UpdateMode::Main,
                    &w
                )
            ))
            .await
            .is_err()
        );
        assert_eq!(receipt().await.unwrap(), first);
        current.data = Some([("ca.crt".to_owned(), "operator".to_owned())].into());
        let (mut corrected, _) =
            Box::pin(p.update(namespace, &cm.metadata.name, current, UpdateMode::Main, &w))
                .await
                .unwrap();
        assert!(!publication::proves(
            None,
            &corrected,
            &receipt().await.unwrap().value
        ));
        corrected.data.clone_from(&original.data);
        let (repaired, _) = Box::pin(publish(
            writer,
            Operation::Update,
            &corrected,
            p.update(
                namespace,
                &cm.metadata.name,
                corrected.clone(),
                UpdateMode::Main,
                &w,
            ),
        ))
        .await
        .unwrap();
        assert!(!publication::proves(
            None,
            &repaired,
            &receipt().await.unwrap().value
        ));
        let mut replacement = original;
        replacement.metadata.uid = "changed".to_owned();
        assert!(!publication::proves(None, &replacement, &first.value));
    }

    fn system_node_binding_fixture(
        subjects: Vec<rk_api_rbac::Subject>,
    ) -> rk_api_rbac::ClusterRoleBinding {
        let mut crb = rk_api_rbac::ClusterRoleBinding::default();
        "system:node".clone_into(&mut crb.metadata.name);
        crb.role_ref = rk_api_rbac::RoleRef {
            api_group: "rbac.authorization.k8s.io".to_owned(),
            kind: "ClusterRole".to_owned(),
            name: "system:node".to_owned(),
        };
        crb.subjects = subjects;
        crb
    }

    fn system_node_user(name: &str) -> rk_api_rbac::Subject {
        rk_api_rbac::Subject {
            kind: "User".to_owned(),
            api_group: "rbac.authorization.k8s.io".to_owned(),
            name: format!("system:node:{name}"),
            namespace: String::new(),
        }
    }

    async fn node_binding_receipt(
        p: &ApiPipeline<rk_mvcc_cacher::MvccCacher>,
    ) -> Option<rk_store_api::KvEntry> {
        p.store()
            .get(publication::NODE_BINDING_KEY.as_bytes(), None)
            .await
            .unwrap()
            .0
    }

    #[tokio::test]
    async fn node_binding_publication_commits_only_with_exact_writer_and_predecessor() {
        use rk_client_api::publication::{Operation, Writer, publish};

        let p = ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new());
        let admin = Identity::new("admin").with_group("system:masters");
        let w = WriteOpts::new(&admin, false);
        let dry = WriteOpts::new(&admin, true);
        let crb = system_node_binding_fixture(vec![system_node_user("node-a")]);

        // Dry-run and mismatched intent write no receipt.
        Box::pin(publish(
            Writer::SystemNodeBinding,
            Operation::Create,
            &crb,
            p.create("", crb.clone(), &dry),
        ))
        .await
        .unwrap();
        assert!(node_binding_receipt(&p).await.is_none());
        let different = system_node_binding_fixture(vec![system_node_user("node-b")]);
        assert!(
            Box::pin(publish(
                Writer::SystemNodeBinding,
                Operation::Create,
                &crb,
                p.create("", different, &w),
            ))
            .await
            .is_err()
        );
        assert!(node_binding_receipt(&p).await.is_none());

        // Real writer create commits binding and receipt at the same revision.
        let original = Box::pin(publish(
            Writer::SystemNodeBinding,
            Operation::Create,
            &crb,
            p.create("", crb.clone(), &w),
        ))
        .await
        .unwrap();
        let first = node_binding_receipt(&p).await.unwrap();
        assert_eq!(
            first.mod_rev,
            parse_rv(&original.metadata.resource_version)
                .unwrap()
                .unwrap()
        );
        assert!(publication::proves_node_binding(
            None,
            &original,
            &first.value
        ));

        // Metadata-only update preserves the receipt.
        let mut labelled = original.clone();
        labelled.metadata.labels = Some([("example.org/team".to_owned(), "ops".to_owned())].into());
        let (labelled, _) = Box::pin(p.update("", "system:node", labelled, UpdateMode::Main, &w))
            .await
            .unwrap();
        assert_eq!(node_binding_receipt(&p).await.unwrap(), first);
        assert!(publication::proves_node_binding(
            None,
            &labelled,
            &first.value
        ));

        // Chained writer update (node-a -> node-b) keeps creation origin.
        let mut rotated = labelled;
        rotated.subjects = vec![system_node_user("node-b")];
        let (rotated, _) = Box::pin(publish(
            Writer::SystemNodeBinding,
            Operation::Update,
            &rotated,
            p.update("", "system:node", rotated.clone(), UpdateMode::Main, &w),
        ))
        .await
        .unwrap();
        let second = node_binding_receipt(&p).await.unwrap();
        assert!(publication::proves_node_binding(
            None,
            &rotated,
            &second.value
        ));
        assert!(!publication::proves_node_binding(
            None,
            &original,
            &second.value
        ));

        // Operator subject replacement poisons receipt; later writer repair cannot heal it.
        let mut op_edit = rotated;
        op_edit.subjects = vec![system_node_user("node-c")];
        let (op_edit, _) = Box::pin(p.update("", "system:node", op_edit, UpdateMode::Main, &w))
            .await
            .unwrap();
        let poisoned = node_binding_receipt(&p).await.unwrap().value;
        assert!(!publication::proves_node_binding(None, &op_edit, &poisoned));
        let mut repaired = op_edit;
        repaired.subjects = vec![system_node_user("node-b")];
        let (repaired, _) = Box::pin(publish(
            Writer::SystemNodeBinding,
            Operation::Update,
            &repaired,
            p.update("", "system:node", repaired.clone(), UpdateMode::Main, &w),
        ))
        .await
        .unwrap();
        let after = node_binding_receipt(&p).await.unwrap().value;
        assert!(!publication::proves_node_binding(None, &repaired, &after));
    }

    #[tokio::test]
    async fn node_binding_publication_chains_from_imported_predecessor() {
        use rk_api_rbac::Subject;
        use rk_client_api::publication::{Operation, Writer, publish};

        let p = ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new());
        let admin = Identity::new("admin").with_group("system:masters");
        let w = WriteOpts::new(&admin, false);
        let group = Subject {
            kind: "Group".to_owned(),
            api_group: "rbac.authorization.k8s.io".to_owned(),
            name: "system:nodes".to_owned(),
            namespace: String::new(),
        };
        let imported = system_node_binding_fixture(vec![group.clone()]);
        let base = Box::pin(p.create("", imported, &w)).await.unwrap();
        assert!(node_binding_receipt(&p).await.is_none());

        let mut live_a = base.clone();
        live_a.subjects = vec![group.clone(), system_node_user("node-a")];
        let (live_a, _) = Box::pin(publish(
            Writer::SystemNodeBinding,
            Operation::Update,
            &live_a,
            p.update("", "system:node", live_a.clone(), UpdateMode::Main, &w),
        ))
        .await
        .unwrap();
        let r1 = node_binding_receipt(&p).await.unwrap();
        assert!(publication::proves_node_binding(
            Some(&base),
            &live_a,
            &r1.value
        ));
        assert!(!publication::proves_node_binding(None, &live_a, &r1.value));

        // Stale resourceVersion update fails without mutating the receipt.
        let mut stale = base.clone();
        stale.subjects = vec![group.clone(), system_node_user("node-b")];
        assert!(
            Box::pin(publish(
                Writer::SystemNodeBinding,
                Operation::Update,
                &stale,
                p.update("", "system:node", stale.clone(), UpdateMode::Main, &w),
            ))
            .await
            .is_err()
        );
        assert_eq!(node_binding_receipt(&p).await.unwrap(), r1);

        // Chained writer update (node-a -> node-b) keeps the original base predecessor.
        let mut live_b = live_a.clone();
        live_b.subjects = vec![group, system_node_user("node-b")];
        let (live_b, _) = Box::pin(publish(
            Writer::SystemNodeBinding,
            Operation::Update,
            &live_b,
            p.update("", "system:node", live_b.clone(), UpdateMode::Main, &w),
        ))
        .await
        .unwrap();
        let r2 = node_binding_receipt(&p).await.unwrap();
        assert!(publication::proves_node_binding(
            Some(&base),
            &live_b,
            &r2.value
        ));
        assert!(!publication::proves_node_binding(
            Some(&base),
            &live_a,
            &r2.value
        ));
        let mut wrong_uid = live_b;
        wrong_uid.metadata.uid = "changed".to_owned();
        assert!(!publication::proves_node_binding(
            Some(&base),
            &wrong_uid,
            &r2.value
        ));
    }
}
