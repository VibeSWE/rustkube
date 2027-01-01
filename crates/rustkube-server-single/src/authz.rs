//! RBAC + `system:node` resource-graph + startup-scoped bootstrap
//! [`rk_authz::AuthorizerChain`] bridged to `rk-apiserver`, plus live
//! single-revision [`SnapshotStore`] loading helpers.
//!
//! No internal component uses `system:masters` bypass:
//! * `system:rk-bootstrap` — startup-only narrow authorizer present ONLY in
//!   the INTERNAL bootstrap chain ([`AuthorizerSet::internal_bootstrap`],
//!   never held by any HTTPS listener) and active only while a
//!   [`BootstrapActiveGuard`] is alive, plus narrow persisted `ClusterRole`
//!   (`namespaces`, `serviceaccounts`, `services`).
//! * `system:rk-rbac-syncer` — read-only `get/list/watch` on the four
//!   `rbac.authorization.k8s.io` resources only.
//! * `system:serviceaccount:kube-system:node-controller` (upstream's
//!   `system:controller:node-controller` binding) — `nodes`, `nodes/status`,
//!   `events` only.
//! * `system:serviceaccount:kube-system:service-account-controller` — `get/list/watch` on
//!   `namespaces` and `get/list/watch/create` on `serviceaccounts` only.
//! * `system:node:<node-name>` — unrestricted cluster-wide `secrets` /
//!   `configmaps` / `persistentvolumeclaims` / `persistentvolumes` reads are
//!   stripped from `ClusterRole/system:node` (as is `serviceaccounts`); the
//!   graph-backed Node authorizer permits named `get` ONLY for objects
//!   referenced by a Pod bound to `<node-name>`. `storage.k8s.io`
//!   `volumeattachments` are stripped likewise ([`crate::node_role`]): the
//!   Node authorizer permits a named `get` ONLY of an attachment whose
//!   `spec.nodeName` is `<node-name>`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rk_api_core::{PersistentVolume, PersistentVolumeClaim, Pod};
use rk_api_meta::ObjectMeta;
use rk_api_rbac::{
    ClusterRole, ClusterRoleBinding, PolicyRule, Role, RoleBinding, RoleRef, Subject,
};
use rk_apiserver::{Authorizer as ApiserverAuthorizer, AuthzAttributes, Decision as ApiDecision};
use rk_authz::{
    Attributes, Authorizer as RbacTraitAuthorizer, AuthorizerChain, AuthorizerResult, AuthzRequest,
    Decision as RbacDecision, NodeAuthorizer, NodeGraph, NodeScope, RbacAuthorizer,
    RbacObjectCache, ResourceAttrs, SnapshotStore, Target, UserInfo, bootstrap as rbac_bootstrap,
};
use rk_client_api::{
    GROUP_SYSTEM_AUTHENTICATED, GROUP_SYSTEM_MASTERS, GROUP_SYSTEM_SERVICE_ACCOUNTS, Identity,
    NODE_USER_PREFIX,
};
use rk_store_api::{KvStore, Revision, StoreError, TxnOutcome, TxnRequest};

use crate::error::{ServerError, err_auth, err_storage};
use crate::node_graph::{
    NodeGraphFeed, PREFIX_PCRS, PREFIX_PODS, PREFIX_PVCS, PREFIX_PVS, PREFIX_VOLUME_ATTACHMENTS,
};
use crate::store::ControlPlaneStore;

/// Server-private `RaftStore` key storing the durable 2-state bootstrap
/// marker outside all Kubernetes API resource prefixes so no API caller
/// (including `kube-system` ConfigMap writers) can read, modify, or delete it.
pub const KEY_BOOTSTRAP_MARKER: &[u8] = b"/registry/rustkube.internal/single-node-bootstrap";
/// Marker payload written BEFORE Wave 1 of a genuinely fresh first boot.
pub const MARKER_IN_PROGRESS: &[u8] = b"in-progress";
/// Marker payload of a store whose bootstrap completed under v2 (before the
/// v3 `system:node` ServiceAccount narrowing): planned as
/// [`BootstrapPlan::MigrateV3`].
pub const MARKER_V2_COMPLETE: &[u8] = b"v2-complete";
/// Marker payload written ONLY AFTER Waves 1-3 (or a migration) completed
/// cleanly under the current bootstrap version.
pub const MARKER_V3_COMPLETE: &[u8] = b"v3-complete";
/// Marker payload persisted BEFORE any HTTPS accept whenever startup plans
/// [`BootstrapPlan::UpgradePreMarker`], so a restart after the admin deleted
/// the LAST (e.g. corrupt) RBAC entry but before `"v2-complete"` committed
/// still plans `UpgradePreMarker` (never `Full`, which would recreate every
/// admin-deleted default role/binding).
pub const MARKER_UPGRADE_PENDING: &[u8] = b"v2-upgrade-pending";
/// Server-private `RaftStore` key recording that the one-shot RBAC migration
/// for the DRA `ResourceClaim` and `Disruption` controllers has been applied,
/// so pre-R6 `v2-complete` stores gain those two controller roles once while
/// later restarts never resurrect admin-deleted RBAC.
pub const KEY_DRA_PDB_RBAC_MIGRATED: &[u8] =
    b"/registry/rustkube.internal/single-node-dra-pdb-rbac";
/// Marker payload written to [`KEY_DRA_PDB_RBAC_MIGRATED`] once applied.
pub const MARKER_DRA_PDB_RBAC_V1: &[u8] = b"v1";
/// Key name of the legacy (R3) `bootstrap-version=<v>` marker payload.
pub const BOOTSTRAP_VERSION_KEY: &str = "bootstrap-version";
/// Current durable bootstrap version (v2 adds the private marker + narrowed
/// `system:node` stripping `persistentvolumeclaims/status` and dedicated
/// internal component roles; v3 additionally narrows the R1 default
/// `get serviceaccounts` / `create serviceaccounts/token` grants of
/// `system:node`, now scoped by the Node authorizer graph).
pub const CURRENT_BOOTSTRAP_VERSION: u32 = 3;

/// Parsed server-private bootstrap marker ([`KEY_BOOTSTRAP_MARKER`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootstrapMarker {
    /// `"in-progress"`: a fresh first boot started but never committed completion.
    InProgress,
    /// `"v3-complete"` (or legacy `bootstrap-version=<v >= 3>`): Waves 1-3
    /// completed under the current version.
    Complete,
    /// `"v2-complete"` (or legacy `bootstrap-version=2`): completed under v2,
    /// whose `ClusterRole/system:node` may still carry the R1 default
    /// unrestricted ServiceAccount grants ([`BootstrapPlan::MigrateV3`]).
    CompleteV2,
    /// `"v2-upgrade-pending"`: a pre-marker upgrade was planned but never
    /// committed `"v2-complete"` (always [`BootstrapPlan::UpgradePreMarker`],
    /// even once zero RBAC objects remain persisted).
    UpgradePending,
    /// Legacy `bootstrap-version=<v < 2>` (or unrecognized payload): an older
    /// completed store that must be upgraded conservatively (never resurrecting
    /// admin-deleted RBAC).
    Legacy,
}

/// Startup bootstrap decision taken at ONE consistent MVCC revision from the
/// private marker and the persisted RBAC object count (never from any
/// API-writable object such as a `kube-system` ConfigMap).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootstrapPlan {
    /// Fresh first boot, or a recorded interrupted first boot: write
    /// `"in-progress"` (if not already), run full idempotent Waves 1-3, then
    /// commit `"v2-complete"`.
    Full,
    /// Existing pre-marker (or legacy-marker) store WITH persisted RBAC: never
    /// recreate admin-deleted roles/bindings; only narrow server-managed
    /// `ClusterRole/system:node` (if present), ensure namespaces / default
    /// ServiceAccounts / `default/kubernetes` Service, reconcile the active
    /// `system:node:<node-name>` subject (if the binding exists), then commit
    /// `"v2-complete"`.
    UpgradePreMarker,
    /// Bootstrap already completed: skip recreating any RBAC (preserves all
    /// admin deletions); namespaces / SAs / Service still reconciled, and
    /// the pending one-time [`crate::rbac_migration`] rows still applied (an
    /// HA cluster runs it on the Raft leader whenever the replicated marker
    /// is behind, and every voter waits for it before readiness).
    Steady,
    /// Completed under v2: everything [`BootstrapPlan::Steady`] does, plus
    /// the versioned v3 migration narrowing the R1 default ServiceAccount
    /// rules of the persisted `ClusterRole/system:node` in place (see
    /// [`narrow_r1_service_account_rules`]), then commit `"v3-complete"`.
    MigrateV3,
}

impl BootstrapPlan {
    /// Decides the startup plan from the private marker and whether ANY
    /// `Role`/`RoleBinding`/`ClusterRole`/`ClusterRoleBinding` is persisted.
    #[must_use]
    pub const fn decide(marker: Option<BootstrapMarker>, persisted_rbac_objects: usize) -> Self {
        match marker {
            Some(BootstrapMarker::Complete) => Self::Steady,
            Some(BootstrapMarker::CompleteV2) => Self::MigrateV3,
            Some(BootstrapMarker::InProgress) => Self::Full,
            None if persisted_rbac_objects == 0 => Self::Full,
            Some(BootstrapMarker::UpgradePending | BootstrapMarker::Legacy) | None => {
                Self::UpgradePreMarker
            }
        }
    }
}

/// Encodes a legacy (R3) `bootstrap-version=<v>` marker payload (kept so
/// upgrade paths from such stores can be exercised in tests).
#[must_use]
pub fn encode_legacy_bootstrap_marker(version: u32) -> Vec<u8> {
    format!("{BOOTSTRAP_VERSION_KEY}={version}").into_bytes()
}

/// Parses the server-private bootstrap marker payload.
///
/// `"in-progress"` -> [`BootstrapMarker::InProgress`];
/// `"v2-upgrade-pending"` -> [`BootstrapMarker::UpgradePending`];
/// `"v3-complete"` or a legacy `bootstrap-version=<v>` with `v >= CURRENT_BOOTSTRAP_VERSION` ->
/// [`BootstrapMarker::Complete`]; `"v2-complete"` or `bootstrap-version=2` ->
/// [`BootstrapMarker::CompleteV2`]; anything else -> [`BootstrapMarker::Legacy`].
#[must_use]
pub fn parse_bootstrap_marker(raw: &[u8]) -> BootstrapMarker {
    let trimmed = raw.trim_ascii();
    if trimmed == MARKER_IN_PROGRESS {
        return BootstrapMarker::InProgress;
    }
    if trimmed == MARKER_V3_COMPLETE {
        return BootstrapMarker::Complete;
    }
    if trimmed == MARKER_V2_COMPLETE {
        return BootstrapMarker::CompleteV2;
    }
    if trimmed == MARKER_UPGRADE_PENDING {
        return BootstrapMarker::UpgradePending;
    }
    let legacy = core::str::from_utf8(trimmed)
        .ok()
        .and_then(|t| t.strip_prefix(BOOTSTRAP_VERSION_KEY))
        .and_then(|t| t.strip_prefix('='))
        .and_then(|v| v.parse::<u32>().ok());
    match legacy {
        Some(v) if v >= CURRENT_BOOTSTRAP_VERSION => BootstrapMarker::Complete,
        Some(2) => BootstrapMarker::CompleteV2,
        _ => BootstrapMarker::Legacy,
    }
}

/// Persists `payload` ([`MARKER_IN_PROGRESS`] / [`MARKER_UPGRADE_PENDING`] /
/// [`MARKER_V3_COMPLETE`]) as an unconditional put (so `"v3-complete"`
/// cleanly overwrites `"v2-upgrade-pending"` / `"v2-complete"`)
/// directly in `RaftStore` under [`KEY_BOOTSTRAP_MARKER`] (outside all
/// Kubernetes API resource prefixes).
///
/// # Errors
/// [`ServerError`] on storage write failure.
pub async fn write_bootstrap_marker<S: KvStore>(
    store: &S,
    payload: &[u8],
) -> Result<(), ServerError> {
    let outcome = store
        .txn(TxnRequest::put(KEY_BOOTSTRAP_MARKER, payload.to_vec()))
        .await
        .map_err(|e| err_storage(format!("write internal bootstrap marker: {e}")))?;
    match outcome {
        TxnOutcome::Committed { .. } => Ok(()),
        TxnOutcome::Conflict { .. } => Err(err_storage(
            "unexpected conflict writing internal bootstrap marker",
        )),
    }
}

/// Server-private key recording one-time RBAC migrations applied to clusters
/// bootstrapped by an older server (outside all Kubernetes API prefixes).
pub const KEY_RBAC_MIGRATION_MARKER: &[u8] =
    b"/registry/rustkube.internal/single-node-rbac-migration";
/// Migration marker: `ClusterRole` + `ClusterRoleBinding`
/// `system:rk-controller-manager` were granted once. Present ⇒ never granted
/// again, so an admin who later deletes or narrows them keeps that decision.
pub const MIGRATION_V3_CONTROLLER_MANAGER: &[u8] = b"v3-controller-manager";
/// Migration marker: on top of [`MIGRATION_V3_CONTROLLER_MANAGER`],
/// an **exact** `127db85` R1 controller-manager `ClusterRole` was upgraded in
/// place (`resourceVersion`-guarded). A fresh marker because `12500f7` already
/// wrote `v3-controller-manager` *without* that upgrade, so an R1 -> `12500f7`
/// -> current store must still be checked once; administrator deletions and
/// customisations are preserved either way.
pub const MIGRATION_V4_CONTROLLER_MANAGER: &[u8] = b"v4-controller-manager";
/// Migration marker: on top of [`MIGRATION_V4_CONTROLLER_MANAGER`],
/// an **exact** v4 controller-manager `ClusterRole`
/// ([`crate::rbac_migration::controller_manager_rules_v4`]) was upgraded in place to the
/// role that also covers the Job controller (`batch` `jobs/status`), which
/// the server runs since `batch/v1` Jobs are served. Administrator deletions
/// and customisations are preserved, as before.
pub const MIGRATION_V5_CONTROLLER_MANAGER: &[u8] = b"v5-controller-manager";
/// Migration marker: on top of
/// [`MIGRATION_V5_CONTROLLER_MANAGER`], the garbage collector and the
/// Namespace controller were granted their own upstream-shaped roles
/// ([`garbage_collector_cluster_role`],
/// [`namespace_controller_cluster_role`]) once.
pub const MIGRATION_V6_CONTROLLER_IDENTITIES: &[u8] = b"v6-controller-identities";
/// Migration marker: on top of
/// [`MIGRATION_V6_CONTROLLER_IDENTITIES`], the storage-protection controllers
/// (`pvc-protection`, `pv-protection`, `volumeattributesclass-protection`)
/// were granted their own narrowly scoped, revocable role
/// ([`storage_protection_cluster_role`]) once. The ordered table of all
/// migrations is [`crate::rbac_migration::MIGRATIONS`].
pub const MIGRATION_V7_STORAGE_PROTECTION: &[u8] = b"v7-storage-protection";
/// Migration marker: on top of
/// [`MIGRATION_V7_STORAGE_PROTECTION`], an **exact** v5 controller-manager
/// `ClusterRole` ([`crate::rbac_migration::controller_manager_rules_v5`]) was
/// upgraded in place to the role that also covers the DaemonSet,
/// StatefulSet, Disruption and NodeLifecycle controllers
/// ([`crate::rbac_migration::controller_manager_rules_v8`]: `create` on
/// `controllerrevisions` and `persistentvolumeclaims`, the `daemonsets`,
/// `statefulsets`, `poddisruptionbudgets`, `pods` and `nodes` status
/// subresources, and `get` on `*/scale`). Administrator deletions and
/// customisations are preserved, as before.
pub const MIGRATION_V8_WORKLOAD_CONTROLLERS: &[u8] = b"v8-workload-controllers";
/// Migration marker: on top of
/// [`MIGRATION_V8_WORKLOAD_CONTROLLERS`], the PV / PVC binder and the CSI
/// attach-detach controller ([`crate::volume_controllers`]) were granted
/// their own narrowly scoped, revocable role
/// ([`volume_controllers_cluster_role`]) once — the V7 pattern: a separate
/// identity, so the shared `system:rk-controller-manager` role is never
/// patched for them. Administrator deletions and customisations are
/// preserved, as before.
pub const MIGRATION_V9_VOLUME_CONTROLLERS: &[u8] = b"v9-volume-controllers";
/// Migration marker: on top of [`MIGRATION_V9_VOLUME_CONTROLLERS`], the DRA
/// device taint eviction controller
/// ([`rk_controller_manager::devicetainteviction`], KEP-5055, default-on
/// upstream in v1.37) was granted upstream's
/// `system:controller:device-taint-eviction-controller` role and binding
/// ([`device_taint_eviction_controller_cluster_role`]) once — the V7 / V9
/// pattern: its own identity, never a patch of a shared role.
/// Administrator deletions and customisations are preserved, as before.
pub const MIGRATION_V10_DEVICE_TAINT_EVICTION: &[u8] = b"v10-device-taint-eviction";
/// Migration marker: on top of [`MIGRATION_V10_DEVICE_TAINT_EVICTION`], the
/// `rk-controllers-rest` controllers ([`REST_CONTROLLERS`]) were granted
/// the **additive** [`ROLE_CONTROLLER_MANAGER_REST`] `ClusterRole` +
/// `ClusterRoleBinding` once (the V9 pattern: the shared
/// `system:rk-controller-manager` role is never patched for them). The
/// binding is created through the audited bootstrap API, fenced on the
/// storage revision at which the role was verified to carry exactly its
/// stock rules (no `aggregationRule`); a conflicting pre-existing role or
/// binding fails the start without writing anything. Administrator
/// deletions and customisations are preserved, as before.
pub const MIGRATION_V11_CONTROLLERS_REST: &[u8] = b"v11-controllers-rest";
/// Migration marker: on top of
/// [`MIGRATION_V11_CONTROLLERS_REST`], the revocable CSR auto-approval
/// bindings ([`BINDING_NODE_AUTOAPPROVE_ROTATION`],
/// [`BINDING_NODE_AUTOAPPROVE_BOOTSTRAP`]) were created once, each ONLY
/// while its target bootstrap `ClusterRole` still carries its exact stock
/// rules with no `aggregationRule` (verified in storage and fenced on that
/// `mod_rev` through the audited bootstrap API); a widened, aggregated or
/// deleted target is skipped with a warning. Administrator revocations are
/// preserved, as before.
pub const MIGRATION_V12_CSR_AUTOAPPROVE: &[u8] = b"v12-csr-autoapprove";
/// Migration marker: on top of [`MIGRATION_V12_CSR_AUTOAPPROVE`],
/// the storage version migrator
/// ([`rk_controller_manager::storageversionmigrator`], KEP-4192, GA and
/// default-on upstream in v1.37) was granted upstream's
/// `system:controller:storage-version-migrator-controller` role and binding
/// ([`storage_version_migrator_controller_cluster_role`]) once via upstream
/// additive reconciliation. Administrator `autoupdate: "false"` opt-outs and
/// extra rules/subjects are preserved.
pub const MIGRATION_V13_STORAGE_VERSION_MIGRATOR: &[u8] = b"v13-storage-version-migrator";
/// Migration marker: reconciles all 7 in-process
/// `system:controller:*` `ClusterRole`s and `ClusterRoleBinding`s to upstream's
/// `kube-system` `ServiceAccount` subjects (`RemoveExtraSubjects=false`,
/// preserving legacy `User` subjects on existing RustKube stores for rollback
/// and respecting `rbac.authorization.kubernetes.io/autoupdate: "false"`).
pub const MIGRATION_V14_CONTROLLER_SERVICE_ACCOUNTS: &[u8] = b"v14-controller-service-accounts";
/// Migration marker: on top of
/// [`MIGRATION_V14_CONTROLLER_SERVICE_ACCOUNTS`], the ephemeral volume
/// controller ([`rk_controller_manager::ephemeral`]) is granted upstream's
/// `system:controller:ephemeral-volume-controller` role and its `kube-system`
/// ServiceAccount binding ([`ephemeral_volume_controller_cluster_role`]) via
/// upstream additive reconciliation; every earlier role stays as it was.
pub const MIGRATION_V15_EPHEMERAL_VOLUME_CONTROLLER: &[u8] = b"v15-ephemeral-volume-controller";
/// Migration marker: on top of
/// [`MIGRATION_V15_EPHEMERAL_VOLUME_CONTROLLER`], the ClusterRole
/// aggregation controller ([`rk_controller_manager::clusterroleaggregation`])
/// is granted upstream's `system:controller:clusterrole-aggregation-controller`
/// role and its `kube-system` ServiceAccount binding
/// ([`clusterrole_aggregation_controller_cluster_role`]) via upstream
/// additive reconciliation; every earlier role stays as it was.
pub const MIGRATION_V16_CLUSTERROLE_AGGREGATION: &[u8] = b"v16-clusterrole-aggregation-controller";
/// Migration marker: on top of
/// [`MIGRATION_V16_CLUSTERROLE_AGGREGATION`], the in-process local CSI
/// resizer ([`crate::csi_provisioner::resize`]) is granted `update` on
/// `persistentvolumeclaims/status` through the additive
/// [`ROLE_LOCAL_CSI_RESIZER`] role bound to the provisioner's user
/// ([`local_csi_resizer_cluster_role`]); the provisioner's own one-time role
/// is never patched.
pub const MIGRATION_V17_LOCAL_CSI_RESIZER: &[u8] = b"v17-local-csi-resizer";
/// Migration marker: on top of [`MIGRATION_V17_LOCAL_CSI_RESIZER`],
/// the Service load-balancer controller
/// ([`rk_controller_manager::servicelb`]) is granted
/// [`service_lb_controller_cluster_role`] and its `kube-system`
/// ServiceAccount binding; every earlier role stays as it was.
pub const MIGRATION_V18_SERVICE_LB_CONTROLLER: &[u8] = b"v18-service-lb-controller";
/// Migration marker: on top of
/// [`MIGRATION_V18_SERVICE_LB_CONTROLLER`], the ValidatingAdmissionPolicy
/// status controller ([`rk_controller_manager::vapstatus`]) is granted
/// upstream's `system:controller:validatingadmissionpolicy-status-controller`
/// role and its `kube-system` ServiceAccount binding
/// ([`vap_status_controller_cluster_role`]) via upstream additive
/// reconciliation; every earlier role stays as it was.
pub const MIGRATION_V19_VAP_STATUS: &[u8] = b"v19-validatingadmissionpolicy-status-controller";
/// Migration marker: on top of [`MIGRATION_V19_VAP_STATUS`], the
/// ResourceQuota controller ([`rk_controller_manager::resourcequota`]) is
/// granted upstream's `system:controller:resourcequota-controller` role and
/// its `kube-system` ServiceAccount binding
/// ([`resourcequota_controller_cluster_role`]) via upstream additive
/// reconciliation so it can list/watch every served resource (including
/// `resource.k8s.io/v1` `ResourceClaim`s and CRDs) and update
/// `resourcequotas/status`; every earlier role stays as it was.
pub const MIGRATION_V20_RESOURCEQUOTA_CONTROLLER: &[u8] = b"v20-resourcequota-controller";
/// Migration marker: on top of
/// [`MIGRATION_V20_RESOURCEQUOTA_CONTROLLER`],
/// [`storage_protection_cluster_role`] gains `update` on
/// `persistentvolumeclaims/status` so the PVC protection controller can
/// maintain the `Unused` condition (`PersistentVolumeClaimUnusedSinceTime`);
/// all other (operator) rules are preserved.
pub const MIGRATION_V21_PVC_UNUSED_STATUS: &[u8] = b"v21-pvc-protection-unused-status";
/// Migration marker (current): on top of [`MIGRATION_V21_PVC_UNUSED_STATUS`],
/// [`crate::volume_controllers::VOLUME_CONTROLLERS_USER`] gains the additive
/// [`ROLE_PV_RECYCLER`] role (`create`, `delete` on `pods`) so the PV binder
/// can run upstream NFS recycler pods (`default/recycler-for-<pv>`) without
/// patching the V9 [`ROLE_VOLUME_CONTROLLERS`] grant.
pub const MIGRATION_V22_PV_RECYCLER: &[u8] = b"v22-pv-recycler-pods";
/// Server-private key recording the one-time kubelet-client RBAC binding
/// migration (`ClusterRoleBinding/kubeadm:apiserver-kubelet-client` ->
/// `ClusterRole/system:kubelet-api-admin`, outside all Kubernetes API prefixes).
pub const KEY_KUBELET_CLIENT_RBAC_MIGRATION: &[u8] =
    b"/registry/rustkube.internal/single-node-kubelet-client-rbac-migration";
/// Migration marker payload: `ClusterRoleBinding/kubeadm:apiserver-kubelet-client`
/// was granted once; subsequent restarts preserve admin deletions.
pub const MIGRATION_V1_KUBELET_CLIENT: &[u8] = b"v1-kubelet-client";

/// Reads [`KEY_KUBELET_CLIENT_RBAC_MIGRATION`] (`None` when never written).
///
/// # Errors
/// [`ServerError`] on storage failure.
pub async fn read_kubelet_client_migration_marker<S: KvStore>(
    store: &S,
) -> Result<Option<Vec<u8>>, ServerError> {
    store
        .get(KEY_KUBELET_CLIENT_RBAC_MIGRATION, None)
        .await
        .map(|(entry, _)| entry.map(|e| e.value.to_vec()))
        .map_err(|e| err_storage(format!("read kubelet-client RBAC migration marker: {e}")))
}

/// Persists `payload` under [`KEY_KUBELET_CLIENT_RBAC_MIGRATION`].
///
/// # Errors
/// [`ServerError`] on storage failure.
pub async fn write_kubelet_client_migration_marker<S: KvStore>(
    store: &S,
    payload: &[u8],
) -> Result<(), ServerError> {
    match store
        .txn(TxnRequest::put(
            KEY_KUBELET_CLIENT_RBAC_MIGRATION,
            payload.to_vec(),
        ))
        .await
        .map_err(|e| err_storage(format!("write kubelet-client RBAC migration marker: {e}")))?
    {
        TxnOutcome::Committed { .. } => Ok(()),
        TxnOutcome::Conflict { .. } => Err(err_storage(
            "unexpected conflict writing kubelet-client RBAC migration marker",
        )),
    }
}

/// Returns `true` when the one-shot DRA controller RBAC migration marker
/// ([`KEY_DRA_PDB_RBAC_MIGRATED`]) is already recorded in `store`.
///
/// # Errors
/// [`ServerError`] on storage read failure.
pub async fn has_dra_pdb_rbac_migrated<S: KvStore>(store: &S) -> Result<bool, ServerError> {
    let (entry, _) = store
        .get(KEY_DRA_PDB_RBAC_MIGRATED, None)
        .await
        .map_err(|e| err_storage(format!("read internal DRA/PDB RBAC migration marker: {e}")))?;
    Ok(entry.is_some())
}

/// Persists [`MARKER_DRA_PDB_RBAC_V1`] under [`KEY_DRA_PDB_RBAC_MIGRATED`].
///
/// # Errors
/// [`ServerError`] on storage write failure.
pub async fn write_dra_pdb_rbac_migrated<S: KvStore>(store: &S) -> Result<(), ServerError> {
    let outcome = store
        .txn(TxnRequest::put(
            KEY_DRA_PDB_RBAC_MIGRATED,
            MARKER_DRA_PDB_RBAC_V1.to_vec(),
        ))
        .await
        .map_err(|e| err_storage(format!("write internal DRA/PDB RBAC migration marker: {e}")))?;
    match outcome {
        TxnOutcome::Committed { .. } => Ok(()),
        TxnOutcome::Conflict { .. } => Err(err_storage(
            "unexpected conflict writing internal DRA/PDB RBAC migration marker",
        )),
    }
}

/// Reads [`KEY_RBAC_MIGRATION_MARKER`] (`None` when never written).
///
/// # Errors
/// [`ServerError`] on storage failure.
pub async fn read_rbac_migration_marker<S: KvStore>(
    store: &S,
) -> Result<Option<Vec<u8>>, ServerError> {
    store
        .get(KEY_RBAC_MIGRATION_MARKER, None)
        .await
        .map(|(entry, _)| entry.map(|e| e.value.to_vec()))
        .map_err(|e| err_storage(format!("read RBAC migration marker: {e}")))
}

/// Persists `payload` under [`KEY_RBAC_MIGRATION_MARKER`].
///
/// # Errors
/// [`ServerError`] on storage failure.
pub async fn write_rbac_migration_marker<S: KvStore>(
    store: &S,
    payload: &[u8],
) -> Result<(), ServerError> {
    match store
        .txn(TxnRequest::put(KEY_RBAC_MIGRATION_MARKER, payload.to_vec()))
        .await
        .map_err(|e| err_storage(format!("write RBAC migration marker: {e}")))?
    {
        TxnOutcome::Committed { .. } => Ok(()),
        TxnOutcome::Conflict { .. } => Err(err_storage(
            "unexpected conflict writing RBAC migration marker",
        )),
    }
}

/// Server-private key recording that the in-process `local.csi.rustkube.io`
/// provisioner's `ClusterRole` / `ClusterRoleBinding`
/// ([`local_csi_provisioner_cluster_role`]) were granted once (outside all
/// Kubernetes API prefixes). Present ⇒ never granted again, so an admin who
/// deletes or narrows them keeps that decision.
pub const KEY_LOCAL_CSI_RBAC_MARKER: &[u8] =
    b"/registry/rustkube.internal/single-node-local-csi-provisioner-rbac";
/// Payload of [`KEY_LOCAL_CSI_RBAC_MARKER`].
pub const MIGRATION_V1_LOCAL_CSI_PROVISIONER: &[u8] = b"v1-local-csi-provisioner";

/// Additive source-reader role installed. Earlier roles are never re-granted.
pub const MIGRATION_V2_LOCAL_CSI_SOURCES: &[u8] = b"v2-local-csi-sources";

/// Reads [`KEY_LOCAL_CSI_RBAC_MARKER`] (`None` when never written).
///
/// # Errors
/// [`ServerError`] on storage failure.
pub async fn read_local_csi_rbac_marker<S: KvStore>(
    store: &S,
) -> Result<Option<Vec<u8>>, ServerError> {
    store
        .get(KEY_LOCAL_CSI_RBAC_MARKER, None)
        .await
        .map(|(entry, _)| entry.map(|e| e.value.to_vec()))
        .map_err(|e| err_storage(format!("read local CSI RBAC marker: {e}")))
}

/// Persists [`MIGRATION_V2_LOCAL_CSI_SOURCES`] under
/// [`KEY_LOCAL_CSI_RBAC_MARKER`].
///
/// # Errors
/// [`ServerError`] on storage failure.
pub async fn write_local_csi_rbac_marker<S: KvStore>(store: &S) -> Result<(), ServerError> {
    match store
        .txn(TxnRequest::put(
            KEY_LOCAL_CSI_RBAC_MARKER,
            MIGRATION_V2_LOCAL_CSI_SOURCES.to_vec(),
        ))
        .await
        .map_err(|e| err_storage(format!("write local CSI RBAC marker: {e}")))?
    {
        TxnOutcome::Committed { .. } => Ok(()),
        TxnOutcome::Conflict { .. } => Err(err_storage(
            "unexpected conflict writing local CSI RBAC marker",
        )),
    }
}

/// Server-private key recording one-time upgrade migrations of
/// `ClusterRole/system:rk-bootstrap` (outside all Kubernetes API prefixes).
pub const KEY_BOOTSTRAP_RBAC_MIGRATION_MARKER: &[u8] =
    b"/registry/rustkube.internal/single-node-bootstrap-rbac-migration";
/// Migration marker: R1-era (`711527bc`) `endpoints` and
/// `scheduling.k8s.io/priorityclasses` grants were stripped once from
/// `ClusterRole/system:rk-bootstrap` (while preserving unrelated administrator
/// edits and deletions). Present ⇒ never re-applied on subsequent restarts.
pub const MIGRATION_V1_BOOTSTRAP_ROLE_NARROW: &[u8] = b"v1-narrow-endpoints-priorityclasses";

/// Reads [`KEY_BOOTSTRAP_RBAC_MIGRATION_MARKER`] (`None` when never written).
///
/// # Errors
/// [`ServerError`] on storage failure.
pub async fn read_bootstrap_rbac_migration_marker<S: KvStore>(
    store: &S,
) -> Result<Option<Vec<u8>>, ServerError> {
    store
        .get(KEY_BOOTSTRAP_RBAC_MIGRATION_MARKER, None)
        .await
        .map(|(entry, _)| entry.map(|e| e.value.to_vec()))
        .map_err(|e| err_storage(format!("read bootstrap RBAC migration marker: {e}")))
}

/// Persists `payload` under [`KEY_BOOTSTRAP_RBAC_MIGRATION_MARKER`].
///
/// # Errors
/// [`ServerError`] on storage failure.
pub async fn write_bootstrap_rbac_migration_marker<S: KvStore>(
    store: &S,
    payload: &[u8],
) -> Result<(), ServerError> {
    match store
        .txn(TxnRequest::put(
            KEY_BOOTSTRAP_RBAC_MIGRATION_MARKER,
            payload.to_vec(),
        ))
        .await
        .map_err(|e| err_storage(format!("write bootstrap RBAC migration marker: {e}")))?
    {
        TxnOutcome::Committed { .. } => Ok(()),
        TxnOutcome::Conflict { .. } => Err(err_storage(
            "unexpected conflict writing bootstrap RBAC migration marker",
        )),
    }
}

/// Returns `true` when `store` has at least one persisted `ClusterRole`.
///
/// # Errors
/// [`ServerError`] on storage read failure.
pub async fn has_persisted_cluster_roles<S: KvStore>(store: &S) -> Result<bool, ServerError> {
    let page = store
        .list_page(PREFIX_CLUSTERROLES, None, 1, None)
        .await
        .map_err(|e| err_storage(format!("check persisted ClusterRoles: {e}")))?;
    Ok(!page.entries.is_empty())
}

/// Namespace owning upstream's `system:controller:*` ServiceAccounts.
pub const KUBE_SYSTEM_SA_NAMESPACE: &str = "kube-system";
/// Group carried by every `kube-system` ServiceAccount identity.
const KUBE_SYSTEM_SA_GROUP: &str = "system:serviceaccounts:kube-system";

/// ServiceAccount name of the in-process single-node lifecycle/taint controller.
pub const SA_NODE_CONTROLLER: &str = "node-controller";
/// Username of the in-process single-node lifecycle/taint controller
/// (upstream `kube-controller-manager --use-service-account-credentials`).
pub const USER_NODE_CONTROLLER: &str = "system:serviceaccount:kube-system:node-controller";
/// Legacy pre-V14 plain-`User` username of the node lifecycle controller.
pub const LEGACY_USER_NODE_CONTROLLER: &str = "system:controller:node-controller";
/// ClusterRole / ClusterRoleBinding name for the node lifecycle controller.
pub const ROLE_NODE_CONTROLLER: &str = "system:controller:node-controller";

/// ServiceAccount name of the in-process default ServiceAccount controller
/// (upstream `bootstrappolicy/controller_policy.go`).
pub const SA_SA_CONTROLLER: &str = "service-account-controller";
/// Username of the in-process default ServiceAccount controller.
pub const USER_SA_CONTROLLER: &str = "system:serviceaccount:kube-system:service-account-controller";
/// Legacy pre-V14 plain-`User` username of the default ServiceAccount controller.
pub const LEGACY_USER_SA_CONTROLLER: &str = "system:controller:serviceaccount-controller";
/// Legacy pre-V14 ClusterRole / ClusterRoleBinding name of the default ServiceAccount controller.
pub const LEGACY_ROLE_SA_CONTROLLER: &str = "system:controller:serviceaccount-controller";
/// ClusterRole / ClusterRoleBinding name for the default ServiceAccount controller
/// (upstream `system:controller:service-account-controller`).
pub const ROLE_SA_CONTROLLER: &str = "system:controller:service-account-controller";

/// ServiceAccount name of the in-process DRA ResourceClaim lifecycle controller.
pub const SA_RESOURCE_CLAIM_CONTROLLER: &str = "resource-claim-controller";
/// Username of the in-process DRA ResourceClaim lifecycle controller.
pub const USER_RESOURCE_CLAIM_CONTROLLER: &str =
    "system:serviceaccount:kube-system:resource-claim-controller";
/// Legacy pre-V14 plain-`User` username of the DRA ResourceClaim controller.
pub const LEGACY_USER_RESOURCE_CLAIM_CONTROLLER: &str =
    "system:controller:resource-claim-controller";
/// ClusterRole / ClusterRoleBinding name for the DRA ResourceClaim lifecycle controller.
pub const ROLE_RESOURCE_CLAIM_CONTROLLER: &str = "system:controller:resource-claim-controller";

/// ServiceAccount name of the in-process DRA device taint eviction controller.
pub const SA_DEVICE_TAINT_EVICTION_CONTROLLER: &str = "device-taint-eviction-controller";
/// Username of the in-process DRA device taint eviction controller
/// (upstream `kube-system/device-taint-eviction-controller`).
pub const USER_DEVICE_TAINT_EVICTION_CONTROLLER: &str =
    "system:serviceaccount:kube-system:device-taint-eviction-controller";
/// Legacy pre-V14 plain-`User` username of the DRA device taint eviction controller.
pub const LEGACY_USER_DEVICE_TAINT_EVICTION_CONTROLLER: &str =
    "system:controller:device-taint-eviction-controller";
/// ClusterRole / ClusterRoleBinding name for the DRA device taint eviction
/// controller.
pub const ROLE_DEVICE_TAINT_EVICTION_CONTROLLER: &str =
    "system:controller:device-taint-eviction-controller";

/// ServiceAccount name of the in-process storage version migrator.
pub const SA_STORAGE_VERSION_MIGRATOR_CONTROLLER: &str = "storage-version-migrator-controller";
/// Username of the in-process storage version migrator (upstream
/// `kube-system/storage-version-migrator-controller`; the API server
/// never elides its rewrites as no-ops).
pub const USER_STORAGE_VERSION_MIGRATOR_CONTROLLER: &str =
    rk_apiserver::STORAGE_VERSION_MIGRATOR_USER;
/// Legacy pre-V14 plain-`User` username of the storage version migrator.
pub const LEGACY_USER_STORAGE_VERSION_MIGRATOR_CONTROLLER: &str =
    "system:controller:storage-version-migrator-controller";
/// ClusterRole / ClusterRoleBinding name for the storage version migrator.
pub const ROLE_STORAGE_VERSION_MIGRATOR_CONTROLLER: &str =
    "system:controller:storage-version-migrator-controller";

/// ServiceAccount name of the in-process ephemeral volume controller.
pub const SA_EPHEMERAL_VOLUME_CONTROLLER: &str = "ephemeral-volume-controller";
/// Username of the in-process ephemeral volume controller (upstream
/// `kube-system/ephemeral-volume-controller`).
pub const USER_EPHEMERAL_VOLUME_CONTROLLER: &str =
    "system:serviceaccount:kube-system:ephemeral-volume-controller";
/// ClusterRole / ClusterRoleBinding name for the ephemeral volume controller.
pub const ROLE_EPHEMERAL_VOLUME_CONTROLLER: &str = "system:controller:ephemeral-volume-controller";

/// ServiceAccount name of the in-process ClusterRole aggregation controller.
pub const SA_CLUSTERROLE_AGGREGATION_CONTROLLER: &str = "clusterrole-aggregation-controller";
/// Username of the in-process ClusterRole aggregation controller (upstream
/// `kube-system/clusterrole-aggregation-controller`).
pub const USER_CLUSTERROLE_AGGREGATION_CONTROLLER: &str =
    "system:serviceaccount:kube-system:clusterrole-aggregation-controller";
/// ClusterRole / ClusterRoleBinding name for the ClusterRole aggregation
/// controller.
pub const ROLE_CLUSTERROLE_AGGREGATION_CONTROLLER: &str =
    "system:controller:clusterrole-aggregation-controller";

/// ServiceAccount name of the in-process ValidatingAdmissionPolicy status
/// controller ([`rk_controller_manager::vapstatus`]).
pub const SA_VAP_STATUS_CONTROLLER: &str = "validatingadmissionpolicy-status-controller";
/// Username of the in-process ValidatingAdmissionPolicy status controller
/// (upstream `kube-system/validatingadmissionpolicy-status-controller`).
pub const USER_VAP_STATUS_CONTROLLER: &str =
    "system:serviceaccount:kube-system:validatingadmissionpolicy-status-controller";
/// ClusterRole / ClusterRoleBinding name for the ValidatingAdmissionPolicy
/// status controller.
pub const ROLE_VAP_STATUS_CONTROLLER: &str =
    "system:controller:validatingadmissionpolicy-status-controller";

/// ServiceAccount name of the in-process Service load-balancer controller
/// ([`rk_controller_manager::servicelb`]).
pub const SA_SERVICE_LB_CONTROLLER: &str = "service-lb-controller";
/// Username of the in-process Service load-balancer controller.
pub const USER_SERVICE_LB_CONTROLLER: &str =
    "system:serviceaccount:kube-system:service-lb-controller";
/// ClusterRole / ClusterRoleBinding name for the Service load-balancer
/// controller.
pub const ROLE_SERVICE_LB_CONTROLLER: &str = "system:controller:service-lb-controller";

/// ServiceAccount name of the in-process ResourceQuota controller
/// ([`rk_controller_manager::resourcequota`]).
pub const SA_RESOURCEQUOTA_CONTROLLER: &str = "resourcequota-controller";
/// Username of the in-process ResourceQuota controller (upstream
/// `kube-system/resourcequota-controller`).
pub const USER_RESOURCEQUOTA_CONTROLLER: &str =
    "system:serviceaccount:kube-system:resourcequota-controller";
/// ClusterRole / ClusterRoleBinding name for the ResourceQuota controller.
pub const ROLE_RESOURCEQUOTA_CONTROLLER: &str = "system:controller:resourcequota-controller";

/// Username of the in-process RBAC snapshot syncer.
pub const USER_RBAC_SYNCER: &str = "system:rk-rbac-syncer";
/// ClusterRole / ClusterRoleBinding name for the RBAC snapshot syncer.
pub const ROLE_RBAC_SYNCER: &str = "system:rk-rbac-syncer";

/// Username of the in-process cluster bootstrapper (never in `system:masters`).
pub const USER_BOOTSTRAP: &str = "system:rk-bootstrap";
/// ClusterRole / ClusterRoleBinding name for the cluster bootstrapper.
pub const ROLE_BOOTSTRAP: &str = "system:rk-bootstrap";

/// Username of the in-process Phase-1 core controller manager (never in `system:masters`).
pub const USER_CONTROLLER_MANAGER: &str = "system:rk-controller-manager";
/// ClusterRole / ClusterRoleBinding name for the in-process core controller manager.
pub const ROLE_CONTROLLER_MANAGER: &str = "system:rk-controller-manager";
/// ServiceAccount name of the in-process garbage collector.
pub const SA_GARBAGE_COLLECTOR: &str = "generic-garbage-collector";
/// Username the in-process garbage collector acts as (upstream runs it as
/// the `kube-system/generic-garbage-collector` service account bound to the
/// role of the same name).
pub const USER_GARBAGE_COLLECTOR: &str =
    "system:serviceaccount:kube-system:generic-garbage-collector";
/// Legacy pre-V14 plain-`User` username of the garbage collector.
pub const LEGACY_USER_GARBAGE_COLLECTOR: &str = "system:controller:generic-garbage-collector";
/// `ClusterRole` (and binding) of [`USER_GARBAGE_COLLECTOR`].
pub const ROLE_GARBAGE_COLLECTOR: &str = "system:controller:generic-garbage-collector";
/// ServiceAccount name of the in-process Namespace controller.
pub const SA_NAMESPACE_CONTROLLER: &str = "namespace-controller";
/// Username the in-process Namespace controller acts as.
pub const USER_NAMESPACE_CONTROLLER: &str =
    "system:serviceaccount:kube-system:namespace-controller";
/// Legacy pre-V14 plain-`User` username of the Namespace controller.
pub const LEGACY_USER_NAMESPACE_CONTROLLER: &str = "system:controller:namespace-controller";
/// `ClusterRole` (and binding) of [`USER_NAMESPACE_CONTROLLER`].
pub const ROLE_NAMESPACE_CONTROLLER: &str = "system:controller:namespace-controller";
/// `ClusterRole` (and binding) of
/// [`crate::storage_protection::STORAGE_PROTECTION_USER`].
pub const ROLE_STORAGE_PROTECTION: &str = crate::storage_protection::STORAGE_PROTECTION_USER;
/// `ClusterRole` (and binding) of
/// [`crate::volume_controllers::VOLUME_CONTROLLERS_USER`].
pub const ROLE_VOLUME_CONTROLLERS: &str = crate::volume_controllers::VOLUME_CONTROLLERS_USER;

/// `CN` of the unprivileged client certificate the API server presents to kubelets
/// (upstream kubeadm `certlist.go:320`, never in `system:masters`).
pub const USER_APISERVER_KUBELET_CLIENT: &str = "kube-apiserver-kubelet-client";
/// Built-in upstream ClusterRole granting kubelet API access (`nodes/proxy`, etc.).
pub const ROLE_KUBELET_API_ADMIN: &str = "system:kubelet-api-admin";
/// Upstream kubeadm ClusterRoleBinding (`tlsbootstrap.go:138`) binding
/// [`USER_APISERVER_KUBELET_CLIENT`] to [`ROLE_KUBELET_API_ADMIN`].
pub const BINDING_APISERVER_KUBELET_CLIENT: &str = "kubeadm:apiserver-kubelet-client";
/// Additive `ClusterRole` / `ClusterRoleBinding` carrying what the
/// `rk-controllers-rest` controllers ([`REST_CONTROLLERS`]) need on top of
/// [`ROLE_CONTROLLER_MANAGER`].
pub const ROLE_CONTROLLER_MANAGER_REST: &str = "system:rk-controller-manager:controllers-rest";

pub(crate) const PREFIX_CLUSTERROLES: &[u8] = b"/registry/clusterroles/";
pub(crate) const PREFIX_CLUSTERROLEBINDINGS: &[u8] = b"/registry/clusterrolebindings/";
pub(crate) const PREFIX_ROLES: &[u8] = b"/registry/roles/";
pub(crate) const PREFIX_ROLEBINDINGS: &[u8] = b"/registry/rolebindings/";

const SNAPSHOT_MAX_RETRIES: usize = 8;

/// Least-privilege identity for the startup cluster bootstrapper (NOT `system:masters`).
#[must_use]
pub fn bootstrap_identity() -> Identity {
    Identity::new(USER_BOOTSTRAP).with_group(GROUP_SYSTEM_AUTHENTICATED)
}

/// Least-privilege identity for the live RBAC snapshot syncer (NOT `system:masters`).
#[must_use]
pub fn rbac_syncer_identity() -> Identity {
    Identity::new(USER_RBAC_SYNCER).with_group(GROUP_SYSTEM_AUTHENTICATED)
}

/// Constructs an upstream `kube-system` ServiceAccount identity matching
/// `kube-controller-manager --use-service-account-credentials`.
fn controller_sa_identity(username: &str) -> Identity {
    Identity::new(username)
        .with_group(GROUP_SYSTEM_SERVICE_ACCOUNTS)
        .with_group(KUBE_SYSTEM_SA_GROUP)
        .with_group(GROUP_SYSTEM_AUTHENTICATED)
}

/// Least-privilege identity for the in-process node-lifecycle controller.
#[must_use]
pub fn node_controller_identity() -> Identity {
    controller_sa_identity(USER_NODE_CONTROLLER)
}

/// Least-privilege identity for the in-process default-ServiceAccount controller.
#[must_use]
pub fn serviceaccount_controller_identity() -> Identity {
    controller_sa_identity(USER_SA_CONTROLLER)
}

/// Least-privilege identity for the in-process core controller manager.
#[must_use]
pub fn controller_manager_identity() -> Identity {
    Identity::new(USER_CONTROLLER_MANAGER).with_group(GROUP_SYSTEM_AUTHENTICATED)
}

/// Identity of the in-process garbage collector
/// ([`garbage_collector_cluster_role`]).
#[must_use]
pub fn garbage_collector_identity() -> Identity {
    controller_sa_identity(USER_GARBAGE_COLLECTOR)
}

/// Identity of the in-process Namespace controller
/// ([`namespace_controller_cluster_role`]).
#[must_use]
pub fn namespace_controller_identity() -> Identity {
    controller_sa_identity(USER_NAMESPACE_CONTROLLER)
}

/// Least-privilege identity for the in-process DRA ResourceClaim lifecycle controller.
#[must_use]
pub fn resourceclaim_controller_identity() -> Identity {
    controller_sa_identity(USER_RESOURCE_CLAIM_CONTROLLER)
}

/// Least-privilege identity for the in-process DRA device taint eviction
/// controller.
#[must_use]
pub fn device_taint_eviction_controller_identity() -> Identity {
    controller_sa_identity(USER_DEVICE_TAINT_EVICTION_CONTROLLER)
}

/// Least-privilege identity for the in-process storage version migrator
/// ([`storage_version_migrator_controller_cluster_role`]).
#[must_use]
pub fn storage_version_migrator_controller_identity() -> Identity {
    controller_sa_identity(USER_STORAGE_VERSION_MIGRATOR_CONTROLLER)
}

/// Least-privilege identity for the in-process ephemeral volume controller
/// ([`ephemeral_volume_controller_cluster_role`]).
#[must_use]
pub fn ephemeral_volume_controller_identity() -> Identity {
    controller_sa_identity(USER_EPHEMERAL_VOLUME_CONTROLLER)
}

/// Least-privilege identity for the in-process Service load-balancer
/// controller ([`service_lb_controller_cluster_role`]).
#[must_use]
pub fn service_lb_controller_identity() -> Identity {
    controller_sa_identity(USER_SERVICE_LB_CONTROLLER)
}

/// Least-privilege identity for the in-process ValidatingAdmissionPolicy
/// status controller ([`vap_status_controller_cluster_role`]).
#[must_use]
pub fn vap_status_controller_identity() -> Identity {
    controller_sa_identity(USER_VAP_STATUS_CONTROLLER)
}

/// Upstream identity for the in-process ResourceQuota controller
/// ([`resourcequota_controller_cluster_role`]).
#[must_use]
pub fn resourcequota_controller_identity() -> Identity {
    controller_sa_identity(USER_RESOURCEQUOTA_CONTROLLER)
}

/// Least-privilege identity for the in-process ClusterRole aggregation
/// controller ([`clusterrole_aggregation_controller_cluster_role`]).
#[must_use]
pub fn clusterrole_aggregation_controller_identity() -> Identity {
    controller_sa_identity(USER_CLUSTERROLE_AGGREGATION_CONTROLLER)
}

fn rbac_meta(name: &str) -> ObjectMeta {
    let mut labels = BTreeMap::new();
    labels.insert(
        rbac_bootstrap::BOOTSTRAPPING_LABEL.to_owned(),
        "rbac-defaults".to_owned(),
    );
    let mut annotations = BTreeMap::new();
    annotations.insert(
        rbac_bootstrap::AUTOUPDATE_ANNOTATION.to_owned(),
        "true".to_owned(),
    );
    ObjectMeta {
        name: name.to_owned(),
        labels: Some(labels),
        annotations: Some(annotations),
        ..ObjectMeta::default()
    }
}

fn single_user_binding(name: &str, username: &str) -> ClusterRoleBinding {
    ClusterRoleBinding {
        type_meta: ClusterRoleBinding::type_meta(),
        metadata: rbac_meta(name),
        subjects: vec![rbac_bootstrap::user(username)],
        role_ref: RoleRef {
            api_group: "rbac.authorization.k8s.io".to_owned(),
            kind: "ClusterRole".to_owned(),
            name: name.to_owned(),
        },
    }
}

fn single_sa_binding(name: &str, sa_name: &str) -> ClusterRoleBinding {
    ClusterRoleBinding {
        type_meta: ClusterRoleBinding::type_meta(),
        metadata: rbac_meta(name),
        subjects: vec![rbac_bootstrap::service_account(
            KUBE_SYSTEM_SA_NAMESPACE,
            sa_name,
        )],
        role_ref: RoleRef {
            api_group: "rbac.authorization.k8s.io".to_owned(),
            kind: "ClusterRole".to_owned(),
            name: name.to_owned(),
        },
    }
}

/// Returns the `ClusterRole` granting the in-process node-lifecycle controller
/// permission to reconcile Node taints and `spec.podCIDR` (never bypassing RBAC).
#[must_use]
pub fn node_controller_cluster_role() -> ClusterRole {
    ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: rbac_meta(ROLE_NODE_CONTROLLER),
        rules: Some(vec![
            PolicyRule {
                verbs: Some(vec![
                    "get".to_owned(),
                    "list".to_owned(),
                    "patch".to_owned(),
                    "update".to_owned(),
                    "watch".to_owned(),
                ]),
                api_groups: vec![String::new()],
                resources: vec!["nodes".to_owned(), "nodes/status".to_owned()],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
            PolicyRule {
                verbs: Some(vec![
                    "create".to_owned(),
                    "patch".to_owned(),
                    "update".to_owned(),
                ]),
                api_groups: vec![String::new(), "events.k8s.io".to_owned()],
                resources: vec!["events".to_owned()],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
        ]),
        aggregation_rule: None,
    }
}

/// Returns the `ClusterRoleBinding` binding `ServiceAccount("kube-system/node-controller")`.
#[must_use]
pub fn node_controller_cluster_role_binding() -> ClusterRoleBinding {
    single_sa_binding(ROLE_NODE_CONTROLLER, SA_NODE_CONTROLLER)
}

/// Returns the narrow `ClusterRole` for the default-ServiceAccount controller:
/// `get/list/watch` on `namespaces` and `get/list/watch/create` on `serviceaccounts` ONLY.
#[must_use]
pub fn sa_controller_cluster_role() -> ClusterRole {
    ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: rbac_meta(ROLE_SA_CONTROLLER),
        rules: Some(vec![
            PolicyRule {
                verbs: Some(vec![
                    "get".to_owned(),
                    "list".to_owned(),
                    "watch".to_owned(),
                ]),
                api_groups: vec![String::new()],
                resources: vec!["namespaces".to_owned()],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
            PolicyRule {
                verbs: Some(vec![
                    "create".to_owned(),
                    "get".to_owned(),
                    "list".to_owned(),
                    "watch".to_owned(),
                ]),
                api_groups: vec![String::new()],
                resources: vec!["serviceaccounts".to_owned()],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
        ]),
        aggregation_rule: None,
    }
}

/// Returns the `ClusterRoleBinding` binding `ServiceAccount("kube-system/service-account-controller")`.
#[must_use]
pub fn sa_controller_cluster_role_binding() -> ClusterRoleBinding {
    single_sa_binding(ROLE_SA_CONTROLLER, SA_SA_CONTROLLER)
}

/// Returns the narrow `ClusterRole` for the in-process DRA ResourceClaim
/// lifecycle controller (upstream `system:controller:resource-claim-controller`
/// plus read-only watch of `resourceclaimtemplates`).
#[must_use]
pub fn resourceclaim_controller_cluster_role() -> ClusterRole {
    ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: rbac_meta(ROLE_RESOURCE_CLAIM_CONTROLLER),
        rules: Some(vec![
            PolicyRule {
                verbs: Some(vec![
                    "get".to_owned(),
                    "list".to_owned(),
                    "watch".to_owned(),
                ]),
                api_groups: vec![String::new()],
                resources: vec!["pods".to_owned()],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
            PolicyRule {
                verbs: Some(vec!["update".to_owned()]),
                api_groups: vec![String::new()],
                resources: vec!["pods/finalizers".to_owned()],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
            PolicyRule {
                verbs: Some(vec!["patch".to_owned(), "update".to_owned()]),
                api_groups: vec![String::new()],
                resources: vec!["pods/status".to_owned()],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
            PolicyRule {
                verbs: Some(vec![
                    "create".to_owned(),
                    "delete".to_owned(),
                    "get".to_owned(),
                    "list".to_owned(),
                    "patch".to_owned(),
                    "update".to_owned(),
                    "watch".to_owned(),
                ]),
                api_groups: vec!["resource.k8s.io".to_owned()],
                resources: vec!["resourceclaims".to_owned()],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
            PolicyRule {
                verbs: Some(vec!["patch".to_owned(), "update".to_owned()]),
                api_groups: vec!["resource.k8s.io".to_owned()],
                resources: vec![
                    "resourceclaims/binding".to_owned(),
                    "resourceclaims/status".to_owned(),
                ],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
            PolicyRule {
                verbs: Some(vec![
                    "get".to_owned(),
                    "list".to_owned(),
                    "watch".to_owned(),
                ]),
                api_groups: vec!["resource.k8s.io".to_owned()],
                resources: vec!["resourceclaimtemplates".to_owned()],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
            PolicyRule {
                verbs: Some(vec![
                    "create".to_owned(),
                    "patch".to_owned(),
                    "update".to_owned(),
                ]),
                api_groups: vec![String::new(), "events.k8s.io".to_owned()],
                resources: vec!["events".to_owned()],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
        ]),
        aggregation_rule: None,
    }
}

/// Returns the `ClusterRoleBinding` binding `ServiceAccount("kube-system/resource-claim-controller")`.
#[must_use]
pub fn resourceclaim_controller_cluster_role_binding() -> ClusterRoleBinding {
    single_sa_binding(ROLE_RESOURCE_CLAIM_CONTROLLER, SA_RESOURCE_CLAIM_CONTROLLER)
}

/// Returns the read-only `ClusterRole` for the live RBAC snapshot syncer:
/// `get/list/watch` on the four `rbac.authorization.k8s.io` resources ONLY.
#[must_use]
pub fn rbac_syncer_cluster_role() -> ClusterRole {
    ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: rbac_meta(ROLE_RBAC_SYNCER),
        rules: Some(vec![PolicyRule {
            verbs: Some(vec![
                "get".to_owned(),
                "list".to_owned(),
                "watch".to_owned(),
            ]),
            api_groups: vec!["rbac.authorization.k8s.io".to_owned()],
            resources: vec![
                "clusterroles".to_owned(),
                "clusterrolebindings".to_owned(),
                "roles".to_owned(),
                "rolebindings".to_owned(),
            ],
            resource_names: Vec::new(),
            non_resource_urls: Vec::new(),
        }]),
        aggregation_rule: None,
    }
}

/// Returns the `ClusterRoleBinding` binding `User("system:rk-rbac-syncer")`.
#[must_use]
pub fn rbac_syncer_cluster_role_binding() -> ClusterRoleBinding {
    single_user_binding(ROLE_RBAC_SYNCER, USER_RBAC_SYNCER)
}

/// `ClusterRole` + `Group("system:nodes")` binding letting every node agent
/// read what native NetworkPolicy enforcement (`--network-policy=native`,
/// `rk_proxy::netpol`) compiles from: NetworkPolicies, Namespaces and Pods
/// (read-only). Nodes are deliberately not granted: `system:node` is bound per
/// node name, so a stale node identity must keep getting 403 on Nodes.
pub const ROLE_NETWORK_POLICY_AGENT: &str = "system:rk-network-policy-agent";

/// See [`ROLE_NETWORK_POLICY_AGENT`].
#[must_use]
pub fn network_policy_agent_cluster_role() -> ClusterRole {
    let read = || {
        Some(vec![
            "get".to_owned(),
            "list".to_owned(),
            "watch".to_owned(),
        ])
    };
    ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: rbac_meta(ROLE_NETWORK_POLICY_AGENT),
        rules: Some(vec![
            PolicyRule {
                verbs: read(),
                api_groups: vec!["networking.k8s.io".to_owned()],
                resources: vec!["networkpolicies".to_owned()],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
            PolicyRule {
                verbs: read(),
                api_groups: vec![String::new()],
                resources: vec!["namespaces".to_owned(), "pods".to_owned()],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
        ]),
        aggregation_rule: None,
    }
}

/// See [`ROLE_NETWORK_POLICY_AGENT`]. Bound to every node identity, which is a
/// deliberate widening of the NodeRestriction model (cluster-wide read of
/// Pods and Namespaces, as K3s grants its embedded kube-router; F-085). Under
/// `--network-policy=native` (the default) bootstrap reconciles it with
/// upstream `autoupdate` semantics; `off` (the supported opt-out) deletes it;
/// an administrator's `autoupdate: "false"` leaves it untouched either way. A
/// dedicated netpol identity or server-side per-node rule sets would remove
/// the widening.
#[must_use]
pub fn network_policy_agent_cluster_role_binding() -> ClusterRoleBinding {
    ClusterRoleBinding {
        type_meta: ClusterRoleBinding::type_meta(),
        metadata: rbac_meta(ROLE_NETWORK_POLICY_AGENT),
        subjects: vec![rbac_bootstrap::group("system:nodes")],
        role_ref: RoleRef {
            api_group: "rbac.authorization.k8s.io".to_owned(),
            kind: "ClusterRole".to_owned(),
            name: ROLE_NETWORK_POLICY_AGENT.to_owned(),
        },
    }
}

/// Returns the narrow persisted `ClusterRole` for `system:rk-bootstrap`
/// (no Secrets, no Pods, no Nodes, no `escalate`/`bind` after startup).
#[must_use]
pub fn bootstrap_cluster_role() -> ClusterRole {
    ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: rbac_meta(ROLE_BOOTSTRAP),
        rules: Some(vec![
            PolicyRule {
                verbs: Some(vec!["create".to_owned(), "get".to_owned()]),
                api_groups: vec![String::new()],
                resources: vec!["namespaces".to_owned(), "serviceaccounts".to_owned()],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
            PolicyRule {
                verbs: Some(vec![
                    "create".to_owned(),
                    "get".to_owned(),
                    "update".to_owned(),
                ]),
                api_groups: vec![String::new()],
                resources: vec!["services".to_owned()],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
            PolicyRule {
                verbs: Some(vec![
                    "create".to_owned(),
                    "get".to_owned(),
                    "update".to_owned(),
                ]),
                api_groups: vec!["discovery.k8s.io".to_owned()],
                resources: vec!["endpointslices".to_owned()],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
        ]),
        aggregation_rule: None,
    }
}

/// Least-privilege `ClusterRole` of the in-process `local.csi.rustkube.io` /
/// `rancher.io/local-path` provisioner (upstream `external-provisioner-runner`
/// narrowed to what [`crate::csi_provisioner`] does): PVs
/// `get/list/watch/create/update/delete` (provision, finalizer, reclaim),
/// PVCs and StorageClasses read-only, its node's `CSINode`
/// `get/create/update`, Nodes `get/list` (the `CSINode` owner reference and
/// immediate-binding topology selection), and Events `create`. No Secrets,
/// no Pods, no PVC writes, no `patch` (the
/// resizer's claim `/status` writes come from the additive
/// [`local_csi_resizer_cluster_role`], V17).
#[must_use]
pub fn local_csi_provisioner_cluster_role() -> ClusterRole {
    let rule = |verbs: &[&str], group: &str, resources: &[&str]| PolicyRule {
        verbs: Some(strs(verbs)),
        api_groups: vec![group.to_owned()],
        resources: strs(resources),
        resource_names: Vec::new(),
        non_resource_urls: Vec::new(),
    };
    ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: rbac_meta(crate::csi_provisioner::ROLE_LOCAL_CSI_PROVISIONER),
        rules: Some(vec![
            rule(
                &["create", "delete", "get", "list", "update", "watch"],
                "",
                &["persistentvolumes"],
            ),
            rule(&["get", "list", "watch"], "", &["persistentvolumeclaims"]),
            rule(&["get", "list"], "", &["nodes"]),
            rule(&["create"], "", &["events"]),
            rule(
                &["get", "list", "watch"],
                "storage.k8s.io",
                &["storageclasses"],
            ),
            rule(
                &["create", "get", "update"],
                "storage.k8s.io",
                &["csinodes"],
            ),
        ]),
        aggregation_rule: None,
    }
}

/// Bind read access for local clones from snapshots and class changes
/// separately so upgrades leave the original provisioner role untouched.
pub(crate) fn local_csi_source_reader() -> (ClusterRole, ClusterRoleBinding) {
    const NAME: &str = "system:rk-local-csi-provisioner:source-reader";
    let role = ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: rbac_meta(NAME),
        rules: Some(vec![
            wildcard_rule(&["get"], &["storage.k8s.io"], &["volumeattributesclasses"]),
            wildcard_rule(
                &["get"],
                &["snapshot.storage.k8s.io"],
                &["volumesnapshots", "volumesnapshotcontents"],
            ),
        ]),
        aggregation_rule: None,
    };
    (
        role,
        single_user_binding(NAME, crate::csi_provisioner::USER_LOCAL_CSI_PROVISIONER),
    )
}

/// Additive `ClusterRole` of the in-process local CSI resizer.
pub const ROLE_LOCAL_CSI_RESIZER: &str = "system:rk-local-csi-provisioner:resizer";

/// What the in-process resizer ([`crate::csi_provisioner::resize`]) needs
/// on top of [`local_csi_provisioner_cluster_role`] (upstream
/// `external-resizer-runner`'s `persistentvolumeclaims/status` rule, `update`
/// only: every write is an RV-guarded replace). Claims, PVs and Events are
/// already granted.
#[must_use]
pub fn local_csi_resizer_cluster_role() -> ClusterRole {
    ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: rbac_meta(ROLE_LOCAL_CSI_RESIZER),
        rules: Some(vec![PolicyRule {
            verbs: Some(strs(&["update"])),
            api_groups: vec![String::new()],
            resources: strs(&["persistentvolumeclaims/status"]),
            resource_names: Vec::new(),
            non_resource_urls: Vec::new(),
        }]),
        aggregation_rule: None,
    }
}

/// Binds `User("system:rk-local-csi-provisioner")` to
/// [`local_csi_resizer_cluster_role`].
#[must_use]
pub fn local_csi_resizer_cluster_role_binding() -> ClusterRoleBinding {
    single_user_binding(
        ROLE_LOCAL_CSI_RESIZER,
        crate::csi_provisioner::USER_LOCAL_CSI_PROVISIONER,
    )
}

/// Binds `User("system:rk-local-csi-provisioner")` to
/// [`local_csi_provisioner_cluster_role`].
#[must_use]
pub fn local_csi_provisioner_cluster_role_binding() -> ClusterRoleBinding {
    single_user_binding(
        crate::csi_provisioner::ROLE_LOCAL_CSI_PROVISIONER,
        crate::csi_provisioner::USER_LOCAL_CSI_PROVISIONER,
    )
}

/// Returns the `ClusterRoleBinding` binding `User("system:rk-bootstrap")`.
#[must_use]
pub fn bootstrap_cluster_role_binding() -> ClusterRoleBinding {
    single_user_binding(ROLE_BOOTSTRAP, USER_BOOTSTRAP)
}

/// The `rk-controller-manager` controllers `rustkube-server-single` runs
/// in-process. `ServiceAccount` is deliberately absent: the server's own
/// default-ServiceAccount controller is the single owner of `default`
/// ServiceAccounts (it applies `--no-automount-default-sa-token`
/// consistently; two racing creators would not).
///
/// When this list runs, the in-process NodeLifecycle controller owns node
/// health (condition taints, `Unknown` marking, taint eviction) and the
/// server's own node reconciler only assigns `spec.podCIDR` and cordons
/// abandoned Nodes ([`crate::controllers::NodeHealthOwner`]).
pub const CORE_CONTROLLERS: [rk_controller_manager::ControllerName; 11] = [
    rk_controller_manager::ControllerName::ReplicaSet,
    rk_controller_manager::ControllerName::Deployment,
    rk_controller_manager::ControllerName::EndpointSlice,
    rk_controller_manager::ControllerName::Namespace,
    rk_controller_manager::ControllerName::RootCaPublisher,
    rk_controller_manager::ControllerName::GarbageCollector,
    rk_controller_manager::ControllerName::Job,
    rk_controller_manager::ControllerName::DaemonSet,
    rk_controller_manager::ControllerName::StatefulSet,
    rk_controller_manager::ControllerName::Disruption,
    rk_controller_manager::ControllerName::NodeLifecycle,
];

/// The `rk-controllers-rest` controllers `rustkube-server-single` runs
/// in-process next to [`CORE_CONTROLLERS`], authorised by the additive
/// [`controller_manager_rest_cluster_role`] (the Job controller is already a
/// [`CORE_CONTROLLERS`] member, and the PVC / PV protection controllers run
/// under their own identity, [`crate::storage_protection`]):
///
/// * `CronJob` (`batch/v1`; a CronJob's Jobs run, finish and age out of the
///   history limits with the core Job controller);
/// * `HorizontalPodAutoscaler` (`autoscaling/v2`): reads the metrics APIs
///   through [`crate::config::ServerConfig::hpa_metrics`] (default:
///   authenticated mTLS HTTPS against the server's own API listener,
///   reaching aggregated `metrics.k8s.io`, `custom.metrics.k8s.io` and
///   `external.metrics.k8s.io` `APIService`s);
/// * `ResourceQuota`: recalculates `ResourceQuota.status`, as its own
///   upstream identity ([`resourcequota_controller_identity`], V20 grant);
/// * `ReplicationController`: reconciles `core/v1` ReplicationControllers;
/// * `Endpoints`: reconciles selector-backed legacy `core/v1` Endpoints;
/// * `EndpointSliceMirroring`: mirrors selector-less `core/v1` Endpoints into
///   `discovery.k8s.io/v1` `EndpointSlice`s;
/// * `PodGarbageCollector`: force deletes orphaned, unscheduled-terminating,
///   out-of-service and excess terminated pods. It needs nothing beyond
///   [`controller_manager_cluster_role`] (`get list watch delete` on `pods`
///   and `nodes`, `update` on `pods/status`), so no RBAC migration row;
/// * `EphemeralVolume`: creates the PVCs of generic ephemeral volumes, as
///   its own upstream identity ([`ephemeral_volume_controller_identity`],
///   V15 grant);
/// * `ClusterRoleAggregation`: writes aggregated `ClusterRole` rules, as its
///   own upstream identity ([`clusterrole_aggregation_controller_identity`],
///   V16 grant);
/// * `PersistentVolumeExpander`: hands grown claims to their volume's
///   resizer (an `ExternalExpanding` Event, and the
///   `volume.kubernetes.io/storage-resizer` annotation for CSI-migrated
///   in-tree volumes) as the controller manager: it reads claims and PVs and
///   updates claims, all already granted by
///   [`controller_manager_cluster_role`], so no RBAC migration row.
/// * `ServiceAccountToken`: fills and cleans up legacy ServiceAccount token
///   Secrets as the controller manager (upstream runs it with the
///   kube-controller-manager's own credentials, not a per-controller
///   ServiceAccount). [`controller_manager_cluster_role`] already grants
///   `get list watch update delete` on `secrets` and `get update` on
///   `serviceaccounts` (a deleted token Secret's reference is removed), so
///   no RBAC migration row.
/// * `ServiceLb`: gives `type: LoadBalancer` Services their addresses
///   (`--lb-mode`; in `off` it only releases what it served), as its own
///   identity ([`service_lb_controller_identity`], V18 grant).
/// * `ValidatingAdmissionPolicyStatus`: writes
///   `validatingadmissionpolicies/status` (`observedGeneration`), as its
///   own upstream identity
///   ([`vap_status_controller_identity`], V19 grant).
pub const REST_CONTROLLERS: [rk_controller_manager::ControllerName; 13] = [
    rk_controller_manager::ControllerName::CronJob,
    rk_controller_manager::ControllerName::HorizontalPodAutoscaler,
    rk_controller_manager::ControllerName::ResourceQuota,
    rk_controller_manager::ControllerName::ReplicationController,
    rk_controller_manager::ControllerName::Endpoints,
    rk_controller_manager::ControllerName::EndpointSliceMirroring,
    rk_controller_manager::ControllerName::PodGarbageCollector,
    rk_controller_manager::ControllerName::EphemeralVolume,
    rk_controller_manager::ControllerName::ClusterRoleAggregation,
    rk_controller_manager::ControllerName::PersistentVolumeExpander,
    rk_controller_manager::ControllerName::ServiceAccountToken,
    rk_controller_manager::ControllerName::ServiceLb,
    rk_controller_manager::ControllerName::ValidatingAdmissionPolicyStatus,
];

/// Returns the additive `ClusterRole` of [`REST_CONTROLLERS`] (bound to the
/// same `User("system:rk-controller-manager")`). Everything it lists is
/// something [`controller_manager_cluster_role`] does not already grant
/// (that role carries `get list watch patch update delete` on every
/// registry kind):
///
/// * CronJob creates `jobs` and writes `cronjobs/status`; Job writes
///   `jobs/status` (upstream `system:controller:cronjob-controller` /
///   `job-controller`);
/// * PVC / PV protection only `update` claims and volumes (already
///   granted), so they add nothing here;
/// * HPA (upstream `system:controller:horizontal-pod-autoscaler`) writes
///   `horizontalpodautoscalers/status`, reads and writes `*/scale` of any
///   group, lists `metrics.k8s.io` `pods` and reads every
///   `custom.metrics.k8s.io` / `external.metrics.k8s.io` resource;
/// * ResourceQuota historically used `update resourcequotas/status` here
///   (frozen at V11 for backward compatibility; since V20 it runs under its
///   own upstream [`resourcequota_controller_cluster_role`]).
#[must_use]
pub fn controller_manager_rest_cluster_role() -> ClusterRole {
    let rule = |verbs: &[&str], group: &str, resources: &[&str]| PolicyRule {
        verbs: Some(strs(verbs)),
        api_groups: vec![group.to_owned()],
        resources: strs(resources),
        resource_names: Vec::new(),
        non_resource_urls: Vec::new(),
    };
    ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: rbac_meta(ROLE_CONTROLLER_MANAGER_REST),
        rules: Some(vec![
            rule(&["create"], "batch", &["jobs"]),
            rule(
                &["patch", "update"],
                "batch",
                &["cronjobs/status", "jobs/status"],
            ),
            rule(
                &["patch", "update"],
                "autoscaling",
                &["horizontalpodautoscalers/status"],
            ),
            rule(&["get", "update"], "*", &["*/scale"]),
            rule(&["list"], "metrics.k8s.io", &["pods"]),
            rule(&["get", "list"], "custom.metrics.k8s.io", &["*"]),
            rule(&["get", "list"], "external.metrics.k8s.io", &["*"]),
            rule(&["update"], "", &["resourcequotas/status"]),
            rule(&["create"], "", &["endpoints"]),
            rule(&["patch", "update"], "", &["replicationcontrollers/status"]),
        ]),
        aggregation_rule: None,
    }
}

/// Returns the expected stock bootstrap `ClusterRole` referenced by a CSR
/// auto-approval `ClusterRoleBinding` (`selfnodeclient` / `nodeclient`), or
/// `None` if `name` is not one of those stock roles.
#[must_use]
pub fn expected_csr_autoapprove_target_role(name: &str) -> Option<ClusterRole> {
    rbac_bootstrap::cluster_roles()
        .into_iter()
        .find(|cr| cr.metadata.name == name)
}

/// Name of the revocable RBAC `ClusterRoleBinding` granting `system:nodes`
/// `create certificatesigningrequests/selfnodeclient` (kubelet client
/// certificate rotation).
pub const BINDING_NODE_AUTOAPPROVE_ROTATION: &str =
    "system:rk-node-autoapprove-certificate-rotation";
/// Name of the revocable RBAC `ClusterRoleBinding` granting
/// `system:bootstrappers` `create certificatesigningrequests/nodeclient`
/// (kubelet TLS bootstrap).
pub const BINDING_NODE_AUTOAPPROVE_BOOTSTRAP: &str = "system:rk-node-autoapprove-bootstrap";

/// Returns the revocable `ClusterRoleBinding` allowing `system:nodes` to pass
/// the CSR approver's `selfnodeclient` `SubjectAccessReview`.
#[must_use]
pub fn node_autoapprove_rotation_cluster_role_binding() -> ClusterRoleBinding {
    ClusterRoleBinding {
        type_meta: ClusterRoleBinding::type_meta(),
        metadata: rbac_meta(BINDING_NODE_AUTOAPPROVE_ROTATION),
        subjects: vec![Subject {
            kind: "Group".to_owned(),
            api_group: "rbac.authorization.k8s.io".to_owned(),
            name: "system:nodes".to_owned(),
            namespace: String::new(),
        }],
        role_ref: RoleRef {
            api_group: "rbac.authorization.k8s.io".to_owned(),
            kind: "ClusterRole".to_owned(),
            name: "system:certificates.k8s.io:certificatesigningrequests:selfnodeclient".to_owned(),
        },
    }
}

/// Returns the revocable `ClusterRoleBinding` allowing `system:bootstrappers`
/// to pass the CSR approver's `nodeclient` `SubjectAccessReview`.
#[must_use]
pub fn node_autoapprove_bootstrap_cluster_role_binding() -> ClusterRoleBinding {
    ClusterRoleBinding {
        type_meta: ClusterRoleBinding::type_meta(),
        metadata: rbac_meta(BINDING_NODE_AUTOAPPROVE_BOOTSTRAP),
        subjects: vec![Subject {
            kind: "Group".to_owned(),
            api_group: "rbac.authorization.k8s.io".to_owned(),
            name: rk_authn::GROUP_SYSTEM_BOOTSTRAPPERS.to_owned(),
            namespace: String::new(),
        }],
        role_ref: RoleRef {
            api_group: "rbac.authorization.k8s.io".to_owned(),
            kind: "ClusterRole".to_owned(),
            name: "system:certificates.k8s.io:certificatesigningrequests:nodeclient".to_owned(),
        },
    }
}

/// Returns the `ClusterRoleBinding` of [`controller_manager_rest_cluster_role`].
#[must_use]
pub fn controller_manager_rest_cluster_role_binding() -> ClusterRoleBinding {
    single_user_binding(ROLE_CONTROLLER_MANAGER_REST, USER_CONTROLLER_MANAGER)
}

/// `(group, resource)` objects some [`CORE_CONTROLLERS`] member **creates**
/// (the only `create` grants): ReplicaSet / Job / DaemonSet / StatefulSet →
/// pods, Deployment → replicasets, DaemonSet / StatefulSet →
/// controllerrevisions, StatefulSet → `volumeClaimTemplates`
/// persistentvolumeclaims, EndpointSlice → endpointslices, RootCaPublisher →
/// `kube-root-ca.crt` configmaps, every controller → events.
pub const CONTROLLER_MANAGER_CREATES: &[(&str, &str)] = &[
    ("", "configmaps"),
    ("", "events"),
    ("", "persistentvolumeclaims"),
    ("", "pods"),
    ("apps", "controllerrevisions"),
    ("apps", "replicasets"),
    ("discovery.k8s.io", "endpointslices"),
    ("events.k8s.io", "events"),
];

/// Status / finalize subresources [`CORE_CONTROLLERS`] write: NodeLifecycle
/// marks `nodes/status` conditions `Unknown` and, with Disruption, writes
/// pod conditions (`Ready=False`, `DisruptionTarget`) through `pods/status`.
pub const CONTROLLER_MANAGER_SUBRESOURCES: &[(&str, &str)] = &[
    ("", "namespaces/finalize"),
    ("", "namespaces/status"),
    ("", "nodes/status"),
    ("", "pods/status"),
    ("apps", "daemonsets/status"),
    ("apps", "deployments/status"),
    ("apps", "replicasets/status"),
    ("apps", "statefulsets/status"),
    ("batch", "jobs/status"),
    ("policy", "poddisruptionbudgets/status"),
];

/// Read-only `get` on every `/scale` subresource: the Disruption controller
/// resolves the expected pod count of a budget whose pods belong to a kind
/// it has no informer for (a custom resource serving `/scale`), exactly as
/// upstream's `disruption-controller` role
/// (`NewRule("get").Groups("*").Resources("*/scale")`).
pub const CONTROLLER_MANAGER_SCALE_READ: (&str, &str) = ("*", "*/scale");

fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

/// Returns the least-privilege `ClusterRole` for the in-process core
/// controller manager, derived from exactly what [`CORE_CONTROLLERS`] do:
///
/// * **GarbageCollector** watches *every* registry kind
///   ([`rk_controller_manager::registry::BUILTIN_RESOURCES`]: typed informers
///   plus metadata monitors) and patches/updates/deletes dependents and
///   owners: `get list watch patch update delete` on each.
/// * **Namespace** empties a terminating namespace by `deletecollection`
///   (then `list`) of every namespaced registry kind — including
///   `podtemplates`, `secrets`, `roles` and `rolebindings` — and writes
///   `namespaces/finalize` + `namespaces/status`.
/// * RBAC objects are never created, updated or patched (no escalation
///   surface): `roles`/`rolebindings` only add `delete`/`deletecollection`
///   (namespace cleanup); cluster-scoped RBAC stays read-only.
/// * `create` is granted only for [`CONTROLLER_MANAGER_CREATES`] (no
///   cluster-wide `create` on jobs, networkpolicies, ...).
/// * **Job** creates and deletes pods (covered above) and writes
///   `jobs/status`.
/// * **DaemonSet** / **StatefulSet** create pods and `ControllerRevision`s
///   (StatefulSet also claim-template PVCs) and write their `/status`.
/// * **Disruption** writes `poddisruptionbudgets/status` (and stale
///   `DisruptionTarget` pod conditions) and reads [`CONTROLLER_MANAGER_SCALE_READ`].
/// * **NodeLifecycle** reads `kube-node-lease` Leases, updates node taints,
///   `nodes/status` and `pods/status`, and deletes evicted pods.
#[must_use]
pub fn controller_manager_cluster_role() -> ClusterRole {
    derive_controller_manager_cluster_role(CONTROLLER_MANAGER_SUBRESOURCES)
}

fn derive_controller_manager_cluster_role(subresources: &[(&str, &str)]) -> ClusterRole {
    const RBAC: &str = "rbac.authorization.k8s.io";
    const STORAGE: &str = "storage.k8s.io";
    let mut by_group: BTreeMap<&str, (Vec<&str>, Vec<&str>)> = BTreeMap::new();
    let mut rbac_ns = Vec::new();
    let mut rbac_cluster = Vec::new();
    for &(group, _version, resource, _kind, namespaced) in
        rk_controller_manager::registry::BUILTIN_RESOURCES
    {
        // `storage.k8s.io` is covered by dedicated roles: V6 GC / Namespace
        // (`*/*`), V7 storage-protection, and V9 volume-controllers — keep
        // `system:rk-controller-manager` at its frozen V8 rule set.
        if group == STORAGE {
            continue;
        }
        if group == RBAC {
            if namespaced {
                rbac_ns.push(resource);
            } else {
                rbac_cluster.push(resource);
            }
            continue;
        }
        let e = by_group.entry(group).or_default();
        if namespaced {
            e.0.push(resource);
        } else {
            e.1.push(resource);
        }
    }
    let rule = |verbs: &[&str], group: &str, resources: Vec<&str>| PolicyRule {
        verbs: Some(strs(verbs)),
        api_groups: vec![group.to_owned()],
        resources: {
            let mut r = strs(&resources);
            r.sort();
            r.dedup();
            r
        },
        resource_names: Vec::new(),
        non_resource_urls: Vec::new(),
    };
    const GC: &[&str] = &["delete", "get", "list", "patch", "update", "watch"];
    const GC_NS: &[&str] = &[
        "delete",
        "deletecollection",
        "get",
        "list",
        "patch",
        "update",
        "watch",
    ];
    let mut rules = Vec::new();
    for (group, (namespaced, cluster)) in by_group {
        if !namespaced.is_empty() {
            rules.push(rule(GC_NS, group, namespaced));
        }
        if !cluster.is_empty() {
            rules.push(rule(GC, group, cluster));
        }
    }
    rules.push(rule(
        &["delete", "deletecollection", "get", "list", "watch"],
        RBAC,
        rbac_ns,
    ));
    rules.push(rule(&["get", "list", "watch"], RBAC, rbac_cluster));
    let mut creates: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for &(g, r) in CONTROLLER_MANAGER_CREATES {
        creates.entry(g).or_default().push(r);
    }
    for (g, rs) in creates {
        rules.push(rule(&["create"], g, rs));
    }
    let mut subs: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for &(g, r) in subresources {
        subs.entry(g).or_default().push(r);
    }
    for (g, rs) in subs {
        rules.push(rule(&["patch", "update"], g, rs));
    }
    let (scale_group, scale_resource) = CONTROLLER_MANAGER_SCALE_READ;
    rules.push(rule(&["get"], scale_group, vec![scale_resource]));
    ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: rbac_meta(ROLE_CONTROLLER_MANAGER),
        rules: Some(rules),
        aggregation_rule: None,
    }
}

/// The **exact** `ClusterRole/system:rk-controller-manager` the first
/// coredns-stock release (`127db85`, "R1") created: broad `create`/`delete`
/// grants on every resource it touched and none of the namespace-cleanup
/// grants the least-privilege [`controller_manager_cluster_role`] carries.
/// Frozen here only so the one-time migration can recognise an untouched R1
/// role (rules equal **exactly**) and replace it in place; any other rule
/// set is an administrator's decision and is preserved.
#[must_use]
pub fn controller_manager_cluster_role_r1() -> ClusterRole {
    let all_verbs = || {
        Some(vec![
            "create".to_owned(),
            "delete".to_owned(),
            "get".to_owned(),
            "list".to_owned(),
            "patch".to_owned(),
            "update".to_owned(),
            "watch".to_owned(),
        ])
    };
    let read_verbs = || {
        Some(vec![
            "get".to_owned(),
            "list".to_owned(),
            "watch".to_owned(),
        ])
    };
    ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: rbac_meta(ROLE_CONTROLLER_MANAGER),
        rules: Some(vec![
            PolicyRule {
                verbs: all_verbs(),
                api_groups: vec![String::new()],
                resources: vec![
                    "configmaps".to_owned(),
                    "endpoints".to_owned(),
                    "events".to_owned(),
                    "namespaces".to_owned(),
                    "namespaces/finalize".to_owned(),
                    "namespaces/status".to_owned(),
                    "persistentvolumeclaims".to_owned(),
                    "pods".to_owned(),
                    "pods/status".to_owned(),
                    "replicationcontrollers".to_owned(),
                    "serviceaccounts".to_owned(),
                    "services".to_owned(),
                ],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
            PolicyRule {
                verbs: read_verbs(),
                api_groups: vec![String::new()],
                resources: vec![
                    "limitranges".to_owned(),
                    "nodes".to_owned(),
                    "persistentvolumes".to_owned(),
                    "resourcequotas".to_owned(),
                    "secrets".to_owned(),
                ],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
            PolicyRule {
                verbs: all_verbs(),
                api_groups: vec!["apps".to_owned()],
                resources: vec![
                    "controllerrevisions".to_owned(),
                    "daemonsets".to_owned(),
                    "deployments".to_owned(),
                    "deployments/status".to_owned(),
                    "replicasets".to_owned(),
                    "replicasets/status".to_owned(),
                    "statefulsets".to_owned(),
                ],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
            PolicyRule {
                verbs: all_verbs(),
                api_groups: vec!["discovery.k8s.io".to_owned()],
                resources: vec!["endpointslices".to_owned()],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
            PolicyRule {
                verbs: all_verbs(),
                api_groups: vec![
                    "batch".to_owned(),
                    "coordination.k8s.io".to_owned(),
                    "events.k8s.io".to_owned(),
                    "networking.k8s.io".to_owned(),
                    "policy".to_owned(),
                ],
                resources: vec![
                    "cronjobs".to_owned(),
                    "events".to_owned(),
                    "ingresses".to_owned(),
                    "jobs".to_owned(),
                    "leases".to_owned(),
                    "networkpolicies".to_owned(),
                    "poddisruptionbudgets".to_owned(),
                ],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
            PolicyRule {
                verbs: read_verbs(),
                api_groups: vec!["rbac.authorization.k8s.io".to_owned()],
                resources: vec![
                    "clusterrolebindings".to_owned(),
                    "clusterroles".to_owned(),
                    "rolebindings".to_owned(),
                    "roles".to_owned(),
                ],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
        ]),
        aggregation_rule: None,
    }
}

/// Returns the `ClusterRoleBinding` binding `User("system:rk-controller-manager")`.
#[must_use]
pub fn controller_manager_cluster_role_binding() -> ClusterRoleBinding {
    single_user_binding(ROLE_CONTROLLER_MANAGER, USER_CONTROLLER_MANAGER)
}

fn wildcard_rule(verbs: &[&str], groups: &[&str], resources: &[&str]) -> PolicyRule {
    PolicyRule {
        verbs: Some(strs(verbs)),
        api_groups: strs(groups),
        resources: strs(resources),
        resource_names: Vec::new(),
        non_resource_urls: Vec::new(),
    }
}

/// `ClusterRole/system:controller:generic-garbage-collector`, rule for rule
/// upstream v1.37.3 `bootstrappolicy/controller_policy.go`:
///
/// ```text
/// NewRule("get", "list", "watch", "patch", "update", "delete").Groups("*").Resources("*")
/// eventsRule() = NewRule("create", "update", "patch").Groups("", "events.k8s.io").Resources("events")
/// ```
///
/// (stored with sorted verbs, as `RuleOrDie` does — byte for byte upstream's
/// `testdata/controller-roles.yaml`).
///
/// The collector lists and watches EVERY served resource (custom resources
/// included), reads owners and patches or deletes dependents; a narrower
/// role would leave dependents of kinds it cannot see behind.
#[must_use]
pub fn garbage_collector_cluster_role() -> ClusterRole {
    ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: rbac_meta(ROLE_GARBAGE_COLLECTOR),
        rules: Some(vec![
            wildcard_rule(
                &["delete", "get", "list", "patch", "update", "watch"],
                &["*"],
                &["*"],
            ),
            wildcard_rule(
                &["create", "patch", "update"],
                &["", "events.k8s.io"],
                &["events"],
            ),
        ]),
        aggregation_rule: None,
    }
}

/// Binds [`garbage_collector_cluster_role`] to
/// `ServiceAccount("kube-system/generic-garbage-collector")`.
#[must_use]
pub fn garbage_collector_cluster_role_binding() -> ClusterRoleBinding {
    single_sa_binding(ROLE_GARBAGE_COLLECTOR, SA_GARBAGE_COLLECTOR)
}

/// `ClusterRole/system:controller:namespace-controller`, rule for rule
/// upstream v1.37.3 `bootstrappolicy/controller_policy.go`:
///
/// ```text
/// NewRule("get", "list", "watch", "delete").Groups("").Resources("namespaces")
/// NewRule("update").Groups("").Resources("namespaces/finalize", "namespaces/status")
/// NewRule("get", "list", "watch", "delete", "deletecollection").Groups("*").Resources("*")
/// ```
///
/// The controller empties a terminating namespace of EVERY namespaced
/// resource the server serves, custom resources included.
#[must_use]
pub fn namespace_controller_cluster_role() -> ClusterRole {
    ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: rbac_meta(ROLE_NAMESPACE_CONTROLLER),
        rules: Some(vec![
            wildcard_rule(&["delete", "get", "list", "watch"], &[""], &["namespaces"]),
            wildcard_rule(
                &["update"],
                &[""],
                &["namespaces/finalize", "namespaces/status"],
            ),
            wildcard_rule(
                &["delete", "deletecollection", "get", "list", "watch"],
                &["*"],
                &["*"],
            ),
        ]),
        aggregation_rule: None,
    }
}

/// Binds [`namespace_controller_cluster_role`] to
/// `ServiceAccount("kube-system/namespace-controller")`.
#[must_use]
pub fn namespace_controller_cluster_role_binding() -> ClusterRoleBinding {
    single_sa_binding(ROLE_NAMESPACE_CONTROLLER, SA_NAMESPACE_CONTROLLER)
}

/// Narrowly scoped, revocable `ClusterRole` for the in-process
/// `update` on `persistentvolumeclaims/status` for the PVC protection
/// controller's `Unused` condition.
pub(crate) fn storage_protection_pvc_status_rule() -> PolicyRule {
    wildcard_rule(&["update"], &[""], &["persistentvolumeclaims/status"])
}

/// storage-object-in-use protection controllers (`pvc-protection`,
/// `pv-protection`, `volumeattributesclass-protection`): grants ONLY the verbs
/// required by upstream's storage protection controllers.
#[must_use]
pub fn storage_protection_cluster_role() -> ClusterRole {
    ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: rbac_meta(ROLE_STORAGE_PROTECTION),
        rules: Some(vec![
            wildcard_rule(&["get", "list", "watch"], &[""], &["pods"]),
            wildcard_rule(
                &["get", "list", "watch", "update"],
                &[""],
                &["persistentvolumeclaims", "persistentvolumes"],
            ),
            storage_protection_pvc_status_rule(),
            wildcard_rule(
                &["get", "list", "watch", "update"],
                &["storage.k8s.io"],
                &["volumeattributesclasses"],
            ),
            wildcard_rule(
                &["create", "patch", "update"],
                &["", "events.k8s.io"],
                &["events"],
            ),
        ]),
        aggregation_rule: None,
    }
}

/// Binds [`storage_protection_cluster_role`] to
/// [`crate::storage_protection::STORAGE_PROTECTION_USER`].
#[must_use]
pub fn storage_protection_cluster_role_binding() -> ClusterRoleBinding {
    single_user_binding(
        ROLE_STORAGE_PROTECTION,
        crate::storage_protection::STORAGE_PROTECTION_USER,
    )
}

/// Narrowly scoped, revocable `ClusterRole` of the in-process PV / PVC
/// binder and CSI attach-detach controller
/// ([`crate::volume_controllers::VOLUME_CONTROLLERS_USER`]): exactly what
/// the two controllers read and write, the shape of upstream's
/// `persistent-volume-binder` / `attachdetach-controller` roles narrowed to
/// what this server runs (no provisioning, recycling, events or secrets).
///
/// * PVs / PVCs: `get`, `list`, `watch`, `update` (bind, `claimRef`,
///   annotations); their `status`: `update` (phases).
/// * Pods, Nodes: `get`, `list`, `watch`; `nodes/status`: `patch`, `update`
///   (`volumesAttached`).
/// * `storage.k8s.io` StorageClasses, CSIDrivers, CSINodes: read-only;
///   VolumeAttachments: read, `create`, `delete` (never `update`: the
///   external attacher owns the status).
///
/// Nothing the storage-protection controllers' own role
/// ([`storage_protection_cluster_role`]) holds for its finalizers
/// (VolumeAttributesClasses, events) is granted here.
#[must_use]
pub fn volume_controllers_cluster_role() -> ClusterRole {
    ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: rbac_meta(ROLE_VOLUME_CONTROLLERS),
        rules: Some(vec![
            wildcard_rule(
                &["get", "list", "update", "watch"],
                &[""],
                &["persistentvolumeclaims", "persistentvolumes"],
            ),
            wildcard_rule(
                &["update"],
                &[""],
                &["persistentvolumeclaims/status", "persistentvolumes/status"],
            ),
            wildcard_rule(&["get", "list", "watch"], &[""], &["nodes", "pods"]),
            wildcard_rule(&["patch", "update"], &[""], &["nodes/status"]),
            wildcard_rule(
                &["get", "list", "watch"],
                &["storage.k8s.io"],
                &["csidrivers", "csinodes", "storageclasses"],
            ),
            wildcard_rule(
                &["create", "delete", "get", "list", "watch"],
                &["storage.k8s.io"],
                &["volumeattachments"],
            ),
        ]),
        aggregation_rule: None,
    }
}

/// Binds [`volume_controllers_cluster_role`] to
/// [`crate::volume_controllers::VOLUME_CONTROLLERS_USER`].
#[must_use]
pub fn volume_controllers_cluster_role_binding() -> ClusterRoleBinding {
    single_user_binding(
        ROLE_VOLUME_CONTROLLERS,
        crate::volume_controllers::VOLUME_CONTROLLERS_USER,
    )
}

/// Additive role granting [`crate::volume_controllers::VOLUME_CONTROLLERS_USER`]
/// `create`/`delete` on `pods` for upstream NFS PV recycler pods
/// (`default/recycler-for-<pv>`).
pub const ROLE_PV_RECYCLER: &str = "system:rk-volume-controllers:pv-recycler";

/// Additive `ClusterRole` for [`ROLE_PV_RECYCLER`]: only `create` and `delete`
/// on `pods` (`get`/`list`/`watch` are already granted by V9).
#[must_use]
pub fn pv_recycler_cluster_role() -> ClusterRole {
    ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: rbac_meta(ROLE_PV_RECYCLER),
        rules: Some(vec![wildcard_rule(&["create", "delete"], &[""], &["pods"])]),
        aggregation_rule: None,
    }
}

/// Binds [`pv_recycler_cluster_role`] to
/// [`crate::volume_controllers::VOLUME_CONTROLLERS_USER`].
#[must_use]
pub fn pv_recycler_cluster_role_binding() -> ClusterRoleBinding {
    single_user_binding(
        ROLE_PV_RECYCLER,
        crate::volume_controllers::VOLUME_CONTROLLERS_USER,
    )
}

/// Upstream `system:controller:device-taint-eviction-controller`
/// (`bootstrappolicy/controller_policy.go`, `DRADeviceTaints` +
/// `DRADeviceTaintRules`, both default-on in v1.37): evicts pods (`delete`,
/// `pods/status` for the `DisruptionTarget` condition), reads claims,
/// slices, classes and rules, writes `devicetaintrules/status` and events.
#[must_use]
pub fn device_taint_eviction_controller_cluster_role() -> ClusterRole {
    ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: rbac_meta(ROLE_DEVICE_TAINT_EVICTION_CONTROLLER),
        rules: Some(vec![
            wildcard_rule(&["delete", "get", "list", "watch"], &[""], &["pods"]),
            wildcard_rule(&["patch", "update"], &[""], &["pods/status"]),
            wildcard_rule(
                &["get", "list", "watch"],
                &["resource.k8s.io"],
                &["resourceclaims"],
            ),
            wildcard_rule(
                &["get", "list", "watch"],
                &["resource.k8s.io"],
                &["resourceslices"],
            ),
            wildcard_rule(
                &["get", "list", "watch"],
                &["resource.k8s.io"],
                &["deviceclasses"],
            ),
            wildcard_rule(
                &["create", "patch", "update"],
                &["", "events.k8s.io"],
                &["events"],
            ),
            wildcard_rule(
                &["patch", "update"],
                &["resource.k8s.io"],
                &["devicetaintrules/status"],
            ),
            wildcard_rule(
                &["get", "list", "watch"],
                &["resource.k8s.io"],
                &["devicetaintrules"],
            ),
        ]),
        aggregation_rule: None,
    }
}

/// Binds [`device_taint_eviction_controller_cluster_role`] to
/// `ServiceAccount("kube-system/device-taint-eviction-controller")`.
#[must_use]
pub fn device_taint_eviction_controller_cluster_role_binding() -> ClusterRoleBinding {
    single_sa_binding(
        ROLE_DEVICE_TAINT_EVICTION_CONTROLLER,
        SA_DEVICE_TAINT_EVICTION_CONTROLLER,
    )
}

/// `ClusterRole/system:controller:storage-version-migrator-controller`,
/// rule for rule upstream v1.37.3 `bootstrappolicy/controller_policy.go`:
///
/// ```text
/// NewRule("list", "patch").Groups("*").Resources("*")
/// NewRule("get").Groups("apiextensions.k8s.io").Resources("customresourcedefinitions")
/// NewRule("patch").Groups("apiextensions.k8s.io").Resources("customresourcedefinitions/status")
/// NewRule("update").Groups("storagemigration.k8s.io").Resources("storageversionmigrations/status")
/// ```
///
/// plus `get` / `list` / `watch` on `storageversionmigrations`: upstream
/// reads them through the kube-controller-manager's shared informers, this
/// server lists and watches them as the controller itself.
#[must_use]
pub fn storage_version_migrator_controller_cluster_role() -> ClusterRole {
    ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: rbac_meta(ROLE_STORAGE_VERSION_MIGRATOR_CONTROLLER),
        rules: Some(vec![
            wildcard_rule(&["list", "patch"], &["*"], &["*"]),
            wildcard_rule(
                &["get"],
                &["apiextensions.k8s.io"],
                &["customresourcedefinitions"],
            ),
            wildcard_rule(
                &["patch"],
                &["apiextensions.k8s.io"],
                &["customresourcedefinitions/status"],
            ),
            wildcard_rule(
                &["update"],
                &["storagemigration.k8s.io"],
                &["storageversionmigrations/status"],
            ),
            wildcard_rule(
                &["get", "list", "watch"],
                &["storagemigration.k8s.io"],
                &["storageversionmigrations"],
            ),
        ]),
        aggregation_rule: None,
    }
}

/// Binds [`storage_version_migrator_controller_cluster_role`] to
/// `ServiceAccount("kube-system/storage-version-migrator-controller")`.
#[must_use]
pub fn storage_version_migrator_controller_cluster_role_binding() -> ClusterRoleBinding {
    single_sa_binding(
        ROLE_STORAGE_VERSION_MIGRATOR_CONTROLLER,
        SA_STORAGE_VERSION_MIGRATOR_CONTROLLER,
    )
}

/// Upstream `system:controller:ephemeral-volume-controller`
/// (`plugin/pkg/auth/authorizer/rbac/bootstrappolicy/controller_policy.go`):
///
/// ```text
/// NewRule("get", "list", "watch").Groups(legacyGroup).Resources("pods")
/// NewRule("update").Groups(legacyGroup).Resources("pods/finalizers")
/// NewRule("get", "list", "watch", "create").Groups(legacyGroup).Resources("persistentvolumeclaims")
/// eventsRule()
/// ```
#[must_use]
pub fn ephemeral_volume_controller_cluster_role() -> ClusterRole {
    ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: rbac_meta(ROLE_EPHEMERAL_VOLUME_CONTROLLER),
        rules: Some(vec![
            wildcard_rule(&["get", "list", "watch"], &[""], &["pods"]),
            wildcard_rule(&["update"], &[""], &["pods/finalizers"]),
            wildcard_rule(
                &["get", "list", "watch", "create"],
                &[""],
                &["persistentvolumeclaims"],
            ),
            wildcard_rule(
                &["create", "update", "patch"],
                &["", "events.k8s.io"],
                &["events"],
            ),
        ]),
        aggregation_rule: None,
    }
}

/// Binds [`ephemeral_volume_controller_cluster_role`] to
/// `ServiceAccount("kube-system/ephemeral-volume-controller")`.
#[must_use]
pub fn ephemeral_volume_controller_cluster_role_binding() -> ClusterRoleBinding {
    single_sa_binding(
        ROLE_EPHEMERAL_VOLUME_CONTROLLER,
        SA_EPHEMERAL_VOLUME_CONTROLLER,
    )
}

/// `system:controller:service-lb-controller`: upstream's
/// `system:controller:service-controller` (cloud-controller-manager:
/// read Services and Nodes, write `services/status`, events) plus what this
/// in-cluster implementation needs on top: `update` on `services` (its
/// finalizer and the `lb.rustkube.io/announced-by` annotation), read-only
/// EndpointSlices (`externalTrafficPolicy: Local` announcers) and read-only
/// Leases (node liveness in `kube-node-lease`).
#[must_use]
pub fn service_lb_controller_cluster_role() -> ClusterRole {
    ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: rbac_meta(ROLE_SERVICE_LB_CONTROLLER),
        rules: Some(vec![
            wildcard_rule(&["get", "list", "watch", "update"], &[""], &["services"]),
            wildcard_rule(&["update", "patch"], &[""], &["services/status"]),
            wildcard_rule(&["get", "list", "watch"], &[""], &["nodes"]),
            wildcard_rule(
                &["get", "list", "watch"],
                &["discovery.k8s.io"],
                &["endpointslices"],
            ),
            wildcard_rule(
                &["get", "list", "watch"],
                &["coordination.k8s.io"],
                &["leases"],
            ),
            wildcard_rule(
                &["create", "update", "patch"],
                &["", "events.k8s.io"],
                &["events"],
            ),
        ]),
        aggregation_rule: None,
    }
}

/// Binds [`service_lb_controller_cluster_role`] to
/// `ServiceAccount("kube-system/service-lb-controller")`.
#[must_use]
pub fn service_lb_controller_cluster_role_binding() -> ClusterRoleBinding {
    single_sa_binding(ROLE_SERVICE_LB_CONTROLLER, SA_SERVICE_LB_CONTROLLER)
}

/// Upstream `system:controller:validatingadmissionpolicy-status-controller`
/// (`plugin/pkg/auth/authorizer/rbac/bootstrappolicy/controller_policy.go`):
///
/// ```text
/// NewRule("get", "list", "watch").Groups(admissionRegistrationGroup).Resources("validatingadmissionpolicies")
/// NewRule("get", "patch", "update").Groups(admissionRegistrationGroup).Resources("validatingadmissionpolicies/status")
/// eventsRule()
/// ```
#[must_use]
pub fn vap_status_controller_cluster_role() -> ClusterRole {
    const GROUP: &str = "admissionregistration.k8s.io";
    ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: rbac_meta(ROLE_VAP_STATUS_CONTROLLER),
        rules: Some(vec![
            wildcard_rule(
                &["get", "list", "watch"],
                &[GROUP],
                &["validatingadmissionpolicies"],
            ),
            wildcard_rule(
                &["get", "patch", "update"],
                &[GROUP],
                &["validatingadmissionpolicies/status"],
            ),
            wildcard_rule(
                &["create", "update", "patch"],
                &["", "events.k8s.io"],
                &["events"],
            ),
        ]),
        aggregation_rule: None,
    }
}

/// Binds [`vap_status_controller_cluster_role`] to
/// `ServiceAccount("kube-system/validatingadmissionpolicy-status-controller")`.
#[must_use]
pub fn vap_status_controller_cluster_role_binding() -> ClusterRoleBinding {
    single_sa_binding(ROLE_VAP_STATUS_CONTROLLER, SA_VAP_STATUS_CONTROLLER)
}

/// Upstream `system:controller:resourcequota-controller`
/// (`plugin/pkg/auth/authorizer/rbac/bootstrappolicy/controller_policy.go`):
///
/// ```text
/// NewRule("list", "watch").Groups("*").Resources("*")
/// NewRule("update").Groups(legacyGroup).Resources("resourcequotas/status")
/// eventsRule()
/// ```
#[must_use]
pub fn resourcequota_controller_cluster_role() -> ClusterRole {
    ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: rbac_meta(ROLE_RESOURCEQUOTA_CONTROLLER),
        rules: Some(vec![
            wildcard_rule(&["list", "watch"], &["*"], &["*"]),
            wildcard_rule(&["update"], &[""], &["resourcequotas/status"]),
            wildcard_rule(
                &["create", "patch", "update"],
                &["", "events.k8s.io"],
                &["events"],
            ),
        ]),
        aggregation_rule: None,
    }
}

/// Binds [`resourcequota_controller_cluster_role`] to
/// `ServiceAccount("kube-system/resourcequota-controller")`.
#[must_use]
pub fn resourcequota_controller_cluster_role_binding() -> ClusterRoleBinding {
    single_sa_binding(ROLE_RESOURCEQUOTA_CONTROLLER, SA_RESOURCEQUOTA_CONTROLLER)
}

/// Upstream `system:controller:clusterrole-aggregation-controller`
/// (`plugin/pkg/auth/authorizer/rbac/bootstrappolicy/controller_policy.go`):
///
/// ```text
/// NewRule("escalate", "get", "list", "watch", "update", "patch").Groups(rbacGroup).Resources("clusterroles")
/// ```
///
/// `escalate` lets it write rules it does not itself hold (an aggregated
/// role's rules are those of the roles it selects).
#[must_use]
pub fn clusterrole_aggregation_controller_cluster_role() -> ClusterRole {
    ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: rbac_meta(ROLE_CLUSTERROLE_AGGREGATION_CONTROLLER),
        rules: Some(vec![wildcard_rule(
            &["escalate", "get", "list", "watch", "update", "patch"],
            &["rbac.authorization.k8s.io"],
            &["clusterroles"],
        )]),
        aggregation_rule: None,
    }
}

/// Binds [`clusterrole_aggregation_controller_cluster_role`] to
/// `ServiceAccount("kube-system/clusterrole-aggregation-controller")`.
#[must_use]
pub fn clusterrole_aggregation_controller_cluster_role_binding() -> ClusterRoleBinding {
    single_sa_binding(
        ROLE_CLUSTERROLE_AGGREGATION_CONTROLLER,
        SA_CLUSTERROLE_AGGREGATION_CONTROLLER,
    )
}

fn is_node_graph_scoped_resource(resource: &str) -> bool {
    let base = resource.split_once('/').map_or(resource, |(b, _)| b);
    matches!(
        base,
        "secrets"
            | "configmaps"
            | "persistentvolumeclaims"
            | "persistentvolumes"
            | "serviceaccounts"
    )
}

/// Strips unrestricted core-group `secrets`, `configmaps`,
/// `persistentvolumeclaims`, `persistentvolumes`, `serviceaccounts` (and every `<resource>/*`
/// subresource) and `storage.k8s.io` `volumeattachments` (see
/// [`crate::node_role`]) from `rules` IN PLACE, dropping rules left with neither
/// `resources` nor `nonResourceURLs`. Every other (possibly admin-edited) rule
/// is preserved verbatim, so narrowing a persisted `ClusterRole/system:node`
/// never restores an admin-revoked grant.
pub fn strip_node_scoped_resources(rules: &mut Vec<PolicyRule>) {
    for rule in rules.iter_mut() {
        if rule.api_groups.iter().any(String::is_empty) {
            rule.resources
                .retain(|r| !is_node_graph_scoped_resource(r.as_str()));
        }
        if rule
            .api_groups
            .iter()
            .any(|g| g == crate::node_role::STORAGE_GROUP)
        {
            rule.resources
                .retain(|r| !crate::node_role::is_volume_attachment_resource(r.as_str()));
        }
    }
    rules.retain(|r| !r.resources.is_empty() || !r.non_resource_urls.is_empty());
}

/// The R1 (`v2-complete`) default `ClusterRole/system:node` rules granting
/// ServiceAccount access to EVERY ServiceAccount: `get serviceaccounts`
/// (`KubeletServiceAccountTokenForCredentialProviders`) and `create
/// serviceaccounts/token`. Both are now scoped by the Node authorizer graph.
#[must_use]
pub fn r1_service_account_rules() -> [PolicyRule; 2] {
    let rule = |verb: &str, resource: &str| PolicyRule {
        verbs: Some(vec![verb.to_owned()]),
        api_groups: vec![String::new()],
        resources: vec![resource.to_owned()],
        resource_names: Vec::new(),
        non_resource_urls: Vec::new(),
    };
    [
        rule("get", "serviceaccounts"),
        rule("create", "serviceaccounts/token"),
    ]
}

/// v3 migration: removes from `rules` IN PLACE every rule EXACTLY equal to
/// one of the R1 defaults ([`r1_service_account_rules`]); every other
/// (possibly admin-edited, including an admin-widened ServiceAccount) rule
/// is kept verbatim. Returns `true` when anything was removed.
pub fn narrow_r1_service_account_rules(rules: &mut Vec<PolicyRule>) -> bool {
    let r1 = r1_service_account_rules();
    let before = rules.len();
    rules.retain(|r| !r1.contains(r));
    rules.len() != before
}

/// Verbs granted by R1 (`711527bc`) on `endpoints` / `priorityclasses` that the
/// one-shot upgrade migration strips while preserving any admin-added verbs.
const R1_BOOTSTRAP_STRIPPED_VERBS: &[&str] = &["create", "get", "update"];

fn strip_r1_rule_target(
    rules: &mut Vec<PolicyRule>,
    target_group: &str,
    target_resource: &str,
    stripped_verbs: &[&str],
) -> bool {
    let mut changed = false;
    let mut out = Vec::with_capacity(rules.len());
    for rule in rules.drain(..) {
        let matches = rule.resource_names.is_empty()
            && rule.non_resource_urls.is_empty()
            && rule.api_groups.iter().any(|g| g == target_group)
            && rule.resources.iter().any(|r| r == target_resource)
            && rule
                .verbs
                .as_deref()
                .is_some_and(|vs| vs.iter().any(|v| stripped_verbs.contains(&v.as_str())));
        if !matches {
            out.push(rule);
            continue;
        }
        changed = true;
        let other_groups: Vec<String> = rule
            .api_groups
            .iter()
            .filter(|g| g.as_str() != target_group)
            .cloned()
            .collect();
        let other_resources: Vec<String> = rule
            .resources
            .iter()
            .filter(|r| r.as_str() != target_resource)
            .cloned()
            .collect();
        let extra_verbs: Vec<String> = rule
            .verbs
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .filter(|v| !stripped_verbs.contains(&v.as_str()))
            .cloned()
            .collect();
        if !other_groups.is_empty() {
            out.push(PolicyRule {
                verbs: rule.verbs.clone(),
                api_groups: other_groups,
                resources: rule.resources.clone(),
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            });
        }
        if !other_resources.is_empty() {
            out.push(PolicyRule {
                verbs: rule.verbs,
                api_groups: vec![target_group.to_owned()],
                resources: other_resources,
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            });
        }
        if !extra_verbs.is_empty() {
            out.push(PolicyRule {
                verbs: Some(extra_verbs),
                api_groups: vec![target_group.to_owned()],
                resources: vec![target_resource.to_owned()],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            });
        }
    }
    *rules = out;
    changed
}

/// One-shot R1-to-R2 upgrade migration for `ClusterRole/system:rk-bootstrap`:
/// strips ONLY `create`/`get`/`update` on core `endpoints` and
/// `scheduling.k8s.io/priorityclasses` (splitting any mixed rule so unrelated
/// `apiGroups`, other `resources` such as `services`, and extra admin-added
/// verbs such as `list` are preserved verbatim, and leaving `resourceNames`-
/// or `nonResourceURLs`-scoped rules untouched).
///
/// Returns `true` if `rules` was modified.
pub fn strip_r1_bootstrap_role_grants(rules: &mut Vec<PolicyRule>) -> bool {
    let ep_changed = strip_r1_rule_target(rules, "", "endpoints", R1_BOOTSTRAP_STRIPPED_VERBS);
    let pc_changed = strip_r1_rule_target(
        rules,
        "scheduling.k8s.io",
        "priorityclasses",
        R1_BOOTSTRAP_STRIPPED_VERBS,
    );
    ep_changed || pc_changed
}

/// Returns the bootstrap `ClusterRole`s with:
/// * unrestricted `secrets`, `configmaps`, `persistentvolumeclaims`, and
///   `persistentvolumes` rules (including all `<resource>/*` subresources such
///   as `persistentvolumeclaims/status`) stripped from `system:node` (enforced
///   instead by the graph-backed Node authorizer per Pod binding);
/// * dedicated least-privilege roles for `system:controller:node-controller`,
///   `system:controller:serviceaccount-controller`, `system:rk-rbac-syncer`,
///   and `system:rk-bootstrap`.
#[must_use]
pub fn bootstrap_cluster_roles() -> Vec<ClusterRole> {
    let mut roles = rbac_bootstrap::cluster_roles();
    for cr in &mut roles {
        if cr.metadata.name == "system:node" {
            if let Some(rules) = &mut cr.rules {
                strip_node_scoped_resources(rules);
            }
        }
    }
    roles.push(node_controller_cluster_role());
    roles.push(sa_controller_cluster_role());
    roles.push(resourceclaim_controller_cluster_role());
    roles.push(rbac_syncer_cluster_role());
    roles.push(bootstrap_cluster_role());
    roles.push(network_policy_agent_cluster_role());
    roles
}

/// Upstream kubeadm `ClusterRoleBinding/kubeadm:apiserver-kubelet-client`
/// granting `User("kube-apiserver-kubelet-client")` the built-in
/// `ClusterRole/system:kubelet-api-admin` (including `get nodes/proxy`).
#[must_use]
pub fn apiserver_kubelet_client_cluster_role_binding() -> ClusterRoleBinding {
    ClusterRoleBinding {
        type_meta: ClusterRoleBinding::type_meta(),
        // ROLLBACK-RBAC-RESIDUE: labelled like every other control-plane
        // grant, so a rollback export recognises it as RustKube's own.
        metadata: rbac_meta(BINDING_APISERVER_KUBELET_CLIENT),
        subjects: vec![Subject {
            kind: "User".to_owned(),
            api_group: "rbac.authorization.k8s.io".to_owned(),
            name: USER_APISERVER_KUBELET_CLIENT.to_owned(),
            namespace: String::new(),
        }],
        role_ref: RoleRef {
            api_group: "rbac.authorization.k8s.io".to_owned(),
            kind: "ClusterRole".to_owned(),
            name: ROLE_KUBELET_API_ADMIN.to_owned(),
        },
    }
}

/// Returns the bootstrap `ClusterRoleBinding`s with `system:node` scoped to
/// `User("system:node:<node_name>")` (never the whole `system:nodes` group)
/// plus the dedicated least-privilege internal controller bindings.
#[must_use]
pub fn bootstrap_cluster_role_bindings(node_name: &str) -> Vec<ClusterRoleBinding> {
    bootstrap_cluster_role_bindings_for_mode(node_name, false)
}

/// Same as [`bootstrap_cluster_role_bindings`], omitting the local-node
/// `system:node:<node_name>` subject when `disable_agent` is `true` (control-plane-only
/// mode with no local kubelet).
#[must_use]
pub fn bootstrap_cluster_role_bindings_for_mode(
    node_name: &str,
    disable_agent: bool,
) -> Vec<ClusterRoleBinding> {
    let node_user = format!("{NODE_USER_PREFIX}{node_name}");
    let mut bindings = rbac_bootstrap::cluster_role_bindings();
    for b in &mut bindings {
        if b.metadata.name == "system:node" {
            b.subjects = if disable_agent {
                Vec::new()
            } else {
                vec![Subject {
                    kind: "User".to_owned(),
                    api_group: "rbac.authorization.k8s.io".to_owned(),
                    name: node_user.clone(),
                    namespace: String::new(),
                }]
            };
        }
    }
    bindings.push(node_controller_cluster_role_binding());
    bindings.push(sa_controller_cluster_role_binding());
    bindings.push(resourceclaim_controller_cluster_role_binding());
    bindings.push(rbac_syncer_cluster_role_binding());
    bindings.push(bootstrap_cluster_role_binding());
    bindings.push(apiserver_kubelet_client_cluster_role_binding());
    bindings
}

/// Shared on/off switch of the startup-only `BootstrapPhaseAuthorizer`
/// (inactive by default). It can only be raised through
/// [`Self::activate`], whose [`BootstrapActiveGuard`] lowers it again on
/// EVERY exit path (normal return, `?`, future cancellation/drop, panic unwind).
#[derive(Clone, Debug, Default)]
pub struct BootstrapPhaseGate(Arc<AtomicBool>);

impl BootstrapPhaseGate {
    /// New, inactive gate.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `true` while some [`BootstrapActiveGuard`] is alive.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    /// Raises the gate for the lifetime of the returned guard.
    #[must_use = "the bootstrap authorizer is lowered again as soon as the guard drops"]
    pub fn activate(&self) -> BootstrapActiveGuard<'_> {
        self.0.store(true, Ordering::Release);
        BootstrapActiveGuard(&self.0)
    }
}

/// RAII guard returned by [`BootstrapPhaseGate::activate`]: its `Drop`
/// UNCONDITIONALLY stores `false`, so cancellation, drop, or a panic between
/// activation and the end of a bootstrap attempt can never leave the
/// bootstrap authorizer stuck active.
#[derive(Debug)]
pub struct BootstrapActiveGuard<'a>(&'a AtomicBool);

impl Drop for BootstrapActiveGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Startup-only narrow authorizer for `system:rk-bootstrap`.
///
/// Wired ONLY into the internal bootstrap chain
/// ([`AuthorizerSet::internal_bootstrap`]) used by the in-process bootstrap
/// `Loopback`; the HTTPS listeners and every other in-process component use
/// [`AuthorizerSet::external`], which never contains it. Even there it is
/// active ONLY while a [`BootstrapActiveGuard`] is alive. Never grants
/// `system:masters` or access to Pods, Secrets, or Nodes; ConfigMaps,
/// Services and Deployments only by name for the CoreDNS add-on, plus
/// `update` of the worker settings ConfigMap (F-156). EndpointSlices only in
/// `default`: `kubernetes`, plus (F-220) `delete` of the canonical per-port
/// `kubernetes-<port>` names and a `list` with exactly
/// [`crate::bootstrap::KUBERNETES_OWNED_SLICES_SELECTOR`]. Core `events`:
/// collection `create` in `default` (F-234: the `EndpointSliceConflict`
/// Warning about a foreign `kubernetes` slice) and `kube-system` (F-250: the
/// CoreDNS add-on's `CorefileRoutingUnchecked` Warning) only; no other verb,
/// no `events.k8s.io`.
struct BootstrapPhaseAuthorizer {
    gate: BootstrapPhaseGate,
}

impl BootstrapPhaseAuthorizer {
    fn allowed(&self, attrs: &Attributes<'_>) -> bool {
        if !self.gate.is_active() {
            return false;
        }
        if attrs.request.user.name != USER_BOOTSTRAP {
            return false;
        }
        let Target::Resource(res) = attrs.request.target else {
            return false;
        };
        // The built-in CoreDNS add-on (`crate::coredns`): create-if-absent
        // of its named `kube-system` objects only.
        let verb = attrs.request.verb;
        if attrs.request.namespace == "kube-system"
            && res.subresource.is_empty()
            && matches!(
                (res.group, res.resource),
                ("", "configmaps" | "services" | "serviceaccounts") | ("apps", "deployments")
            )
            && ((verb == "create" && res.name.is_empty())
                || (matches!(verb, "create" | "get")
                    && crate::coredns::is_addon_object(res.resource, res.name))
                // F-250: read (only) the ConfigMap a K3s-style Corefile
                // imports server blocks from.
                || (verb == "get" && crate::coredns::is_addon_read_only(res.resource, res.name))
                // F-156: the worker settings are this server's (F-139):
                // `node_config::ensure` rewrites a differing or legacy object
                // at startup. Update of that one object only.
                || (verb == "update"
                    && res.resource == "configmaps"
                    && res.name == crate::node_config::NAME))
        {
            return true;
        }
        match (res.group, res.resource, res.subresource, attrs.request.verb) {
            ("", "services" | "endpoints", "", "create")
            | ("discovery.k8s.io", "endpointslices", "", "create") => {
                attrs.request.namespace == "default"
                    && (res.name.is_empty() || res.name == "kubernetes")
            }
            ("", "services" | "endpoints", "", "get" | "update")
            | ("discovery.k8s.io", "endpointslices", "", "get" | "update") => {
                attrs.request.namespace == "default" && res.name == "kubernetes"
            }
            // F-220: a single-node start deletes the per-port slices an
            // earlier HA voter set left (`publish_boot_endpoints`): delete of
            // canonical `kubernetes-<port>` names and a `list` with exactly
            // the owned-slice selector, in `default` only.
            ("discovery.k8s.io", "endpointslices", "", "delete") => {
                attrs.request.namespace == "default"
                    && (res.name == "kubernetes"
                        || crate::bootstrap::kubernetes_port_slice_port(res.name).is_some())
            }
            ("discovery.k8s.io", "endpointslices", "", "list") => {
                attrs.request.namespace == "default"
                    && res.name.is_empty()
                    && attrs.label_selector.is_some_and(|l| {
                        l.raw_selector == crate::bootstrap::KUBERNETES_OWNED_SLICES_SELECTOR
                    })
            }
            // Collection POST of core Events in two namespaces only: F-234's
            // `EndpointSliceConflict` Warning in `default`, and F-250's
            // CoreDNS add-on `CorefileRoutingUnchecked` Warning in
            // `kube-system`.
            ("", "events", "", "create") => {
                (attrs.request.namespace == "default" || attrs.request.namespace == "kube-system")
                    && res.name.is_empty()
            }
            // Read-only: start-up validation of persisted ClusterIPs against
            // `--service-cidr` (`bootstrap::validate_persisted_service_ips`).
            ("", "services", "", "list") => res.name.is_empty(),
            ("networking.k8s.io", "servicecidrs", "", "create") => {
                attrs.request.namespace.is_empty()
                    && (res.name.is_empty() || res.name == "kubernetes")
            }
            ("networking.k8s.io", "servicecidrs", "", "get" | "update")
            | ("networking.k8s.io", "servicecidrs", "status", "get" | "update" | "patch") => {
                attrs.request.namespace.is_empty() && res.name == "kubernetes"
            }
            // The two system PriorityClasses (created when absent).
            ("scheduling.k8s.io", "priorityclasses", "", "create") => {
                attrs.request.namespace.is_empty()
                    && (res.name.is_empty()
                        || rk_api_scheduling::validation::SYSTEM_PRIORITY_CLASSES
                            .iter()
                            .any(|(n, _)| *n == res.name))
            }
            ("scheduling.k8s.io", "priorityclasses", "", "get") => {
                attrs.request.namespace.is_empty()
                    && rk_api_scheduling::validation::SYSTEM_PRIORITY_CLASSES
                        .iter()
                        .any(|(n, _)| *n == res.name)
            }
            // The built-in `local.csi.rustkube.io` StorageClasses and CSIDriver
            // (`crate::csi_provisioner`), by name only.
            ("storage.k8s.io", "storageclasses", "", "create") => {
                res.name.is_empty() || is_local_csi_class(res.name)
            }
            ("storage.k8s.io", "storageclasses", "", "get") => is_local_csi_class(res.name),
            ("storage.k8s.io", "csidrivers", "", "create") => {
                res.name.is_empty() || res.name == rk_csi_local::DRIVER_NAME
            }
            ("storage.k8s.io", "csidrivers", "", "get") => res.name == rk_csi_local::DRIVER_NAME,
            ("", "namespaces" | "serviceaccounts", "", "create" | "get")
            | (
                "rbac.authorization.k8s.io",
                "clusterroles" | "clusterrolebindings" | "roles" | "rolebindings",
                "",
                "create" | "get" | "list" | "update",
            )
            // Upstream RBAC binding reconciliation recreates a binding with a
            // differing immutable `roleRef` via UID-preconditioned delete + create
            // (`pkg/registry/rbac/reconciliation/reconcile_rolebindings.go`).
            | ("rbac.authorization.k8s.io", "clusterrolebindings", "", "delete")
            | ("rbac.authorization.k8s.io", "clusterroles" | "roles", "", "bind" | "escalate") => {
                true
            }
            _ => false,
        }
    }
}

fn is_local_csi_class(name: &str) -> bool {
    name == crate::csi_provisioner::STORAGE_CLASS_LOCAL_PATH
        || name == crate::csi_provisioner::STORAGE_CLASS_LOCAL_CSI
}

impl RbacTraitAuthorizer for BootstrapPhaseAuthorizer {
    fn decide(&self, attrs: &Attributes<'_>) -> RbacDecision {
        if self.allowed(attrs) {
            RbacDecision::Allow
        } else {
            RbacDecision::NoOpinion
        }
    }

    fn explain(&self, attrs: &Attributes<'_>) -> AuthorizerResult {
        if self.allowed(attrs) {
            AuthorizerResult {
                decision: RbacDecision::Allow,
                reason: "allowed by startup-only bootstrap authorizer".to_owned(),
                error: String::new(),
            }
        } else {
            AuthorizerResult::bare(RbacDecision::NoOpinion)
        }
    }
}

/// Authoritative single-snapshot Node-graph evaluation (the lag fallback of
/// [`GraphNodeAuthorizer`]): ONE MVCC snapshot of the store is read, the
/// Pods bound to the caller's node (plus every PVC / PV when the request can
/// reach a PV or a PV's CSI secret) are fed into a throw-away [`NodeGraph`],
/// and the very same [`NodeAuthorizer`] rules are evaluated over it. Edge
/// parity with the live graph is therefore by construction: Secrets,
/// ConfigMaps, PVCs, generic ephemeral PVCs, reciprocally bound PVs, the PVs'
/// node-side CSI Secrets and ServiceAccounts (`get` and `token`). A
/// `volumeattachments` request reads only the VolumeAttachments
/// (`attachments`): their edge to a node does not depend on Pods. A
/// `podcertificaterequests` request (`pcrs`) instead loads only the
/// namespace's `PodCertificateRequest` owners.
fn snapshot_graph<S: ControlPlaneStore>(
    store: &S,
    node: &str,
    namespace: &str,
    all_ns: bool,
    attachments: bool,
    pcrs: bool,
) -> NodeGraph
where
    S::Watch: 'static,
{
    let snap = store.mvcc_snapshot();
    let graph = NodeGraph::new();
    let opts = rk_wire::DecodeOptions::default();
    if pcrs {
        let prefix = [PREFIX_PCRS, namespace.as_bytes(), b"/".as_slice()].concat();
        for e in snap.iter_prefix(&prefix) {
            if let Ok(pcr) = rk_wire::decode_protobuf::<rk_api_certificates::PodCertificateRequest>(
                &e.value, &opts,
            ) {
                crate::node_graph::upsert_pcr(&graph, &pcr);
            }
        }
        return graph;
    }
    if attachments {
        for e in snap.iter_prefix(PREFIX_VOLUME_ATTACHMENTS) {
            if let Ok(va) =
                rk_wire::decode_protobuf::<rk_api_storage::VolumeAttachment>(&e.value, &opts)
            {
                crate::node_graph::apply_volume_attachment(&graph, &va);
            }
        }
        return graph;
    }
    let ns_prefix;
    let pods_prefix: &[u8] = if all_ns {
        PREFIX_PODS
    } else {
        ns_prefix = [PREFIX_PODS, namespace.as_bytes(), b"/".as_slice()].concat();
        &ns_prefix
    };
    for e in snap.iter_prefix(pods_prefix) {
        if let Ok(pod) = rk_wire::decode_protobuf::<Pod>(&e.value, &opts) {
            if pod.spec.node_name == node {
                graph.upsert_pod(&pod);
            }
        }
    }
    if all_ns {
        for e in snap.iter_prefix(PREFIX_PVCS) {
            if let Ok(pvc) = rk_wire::decode_protobuf::<PersistentVolumeClaim>(&e.value, &opts) {
                graph.upsert_pvc(&pvc);
            }
        }
        for e in snap.iter_prefix(PREFIX_PVS) {
            if let Ok(pv) = rk_wire::decode_protobuf::<PersistentVolume>(&e.value, &opts) {
                graph.upsert_pv(&pv);
            }
        }
    }
    graph
}

/// The graph-backed Node authorizer ([`rk_authz::NodeAuthorizer`] over the
/// store-fed [`NodeGraph`], see [`crate::node_graph`]).
///
/// A graph decision on a graph-gated object (Secrets, ConfigMaps, PVCs,
/// PVs, ServiceAccounts, `serviceaccounts/token`,
/// `persistentvolumeclaims/status`, VolumeAttachments) — **Allow as well as deny** — is used
/// ONLY while the graph is provably current: it has applied every
/// acknowledged Pod / PVC / PV write ([`NodeGraphFeed::is_current`], measured
/// against the feeder's own watch, so unrelated writes such as Lease
/// heartbeats never make it look stale). Otherwise (lag, relist, startup)
/// the request is decided by [`snapshot_graph`] over one store snapshot, so
/// deleting or re-binding a Pod revokes its node's access at the very next
/// request and a freshly bound Pod's kubelet never sees a spurious `403`.
struct GraphNodeAuthorizer<S: ControlPlaneStore>
where
    S::Watch: 'static,
{
    node: NodeAuthorizer,
    feed: Arc<NodeGraphFeed>,
    store: S,
}

impl<S: ControlPlaneStore> GraphNodeAuthorizer<S>
where
    S::Watch: 'static,
{
    fn evaluate(&self, attrs: &Attributes<'_>) -> AuthorizerResult {
        let res = if self.node.is_graph_gated(attrs) && !self.feed.is_current() {
            let Target::Resource(r) = attrs.request.target else {
                return AuthorizerResult::bare(RbacDecision::NoOpinion);
            };
            let node = attrs
                .request
                .user
                .name
                .strip_prefix(NODE_USER_PREFIX)
                .unwrap_or_default();
            let all_ns = matches!(r.resource, "secrets" | "persistentvolumes");
            let attachments = r.resource == "volumeattachments";
            let pcrs = r.resource == "podcertificaterequests";
            let graph = snapshot_graph(
                &self.store,
                node,
                attrs.request.namespace,
                all_ns,
                attachments,
                pcrs,
            );
            let mut res =
                RbacTraitAuthorizer::explain(&self.node.with_graph(Arc::new(graph)), attrs);
            if res.decision == RbacDecision::Allow {
                "allowed by node resource graph authorizer".clone_into(&mut res.reason);
            }
            res
        } else {
            RbacTraitAuthorizer::explain(&self.node, attrs)
        };
        if res.decision == RbacDecision::Allow {
            return AuthorizerResult {
                decision: RbacDecision::Allow,
                reason: if res.reason.is_empty() {
                    "allowed by node authorizer".to_owned()
                } else {
                    res.reason
                },
                error: String::new(),
            };
        }
        res
    }
}

impl<S: ControlPlaneStore> RbacTraitAuthorizer for GraphNodeAuthorizer<S>
where
    S::Watch: 'static,
{
    fn decide(&self, attrs: &Attributes<'_>) -> RbacDecision {
        if self.node.is_graph_gated(attrs) && !self.feed.is_current() {
            return self.evaluate(attrs).decision;
        }
        if RbacTraitAuthorizer::decide(&self.node, attrs) == RbacDecision::Allow {
            RbacDecision::Allow
        } else {
            RbacDecision::NoOpinion
        }
    }

    fn explain(&self, attrs: &Attributes<'_>) -> AuthorizerResult {
        self.evaluate(attrs)
    }

    fn rules_for(
        &self,
        _user: &rk_authz::Subject<'_>,
        _namespace: &str,
    ) -> rk_authz::RuleResolution {
        // Upstream never registers the Node authorizer as a `RuleResolver`.
        rk_authz::RuleResolution::default()
    }
}

/// Username of the in-process CSR approver/signer.
pub use rk_controller_manager::csr::CSR_CONTROLLER_USER;
/// Username of the in-process agent-join EndpointSlice controller.
pub use rk_controller_manager::endpointslice::ENDPOINTSLICE_CONTROLLER_USER;

/// Code-defined (never persisted, so never admin-deletable) grants of
/// agent-join mode, mirroring upstream's `system:node-bootstrapper` and
/// `system:controller:certificate-controller` bootstrap roles:
/// * group `system:bootstrappers` may `create` `certificatesigningrequests`
///   and `get` / `watch` them **by name** only (no cluster-wide `list` or
///   unnamed `watch`: a bootstrap token never sees other nodes' requests);
/// * `system:controller:certificate-controller` may read / list / watch /
///   delete (garbage collection) CSRs, update their `approval` and `status`
///   subresources, `approve`/`sign` the kubelet signers, `sign` (never
///   `approve`) `kubernetes.io/kube-apiserver-client`, `get` Nodes
///   (to refuse bootstrap requests for an existing node's identity), and
///   `create` / `get` / `update` its durable node-identity claim
///   `ConfigMap`s (`kube-system/rk-node-claim-*`, never any other);
/// * `system:serviceaccount:kube-system:node-controller` may read the `kube-node-lease`
///   Leases (Lease-age readiness of joined workers);
/// * `system:controller:endpointslice-controller` holds upstream's
///   `system:controller:endpointslice-controller` role: read / list / watch
///   Services, Pods and Nodes, `update services/finalizers`, read / list /
///   watch / create / update / delete EndpointSlices, and record Events.
struct AgentJoinAuthorizer;

impl AgentJoinAuthorizer {
    fn allowed(attrs: &Attributes<'_>) -> bool {
        let Target::Resource(res) = attrs.request.target else {
            return false;
        };
        let user = &attrs.request.user;
        let verb = attrs.request.verb;
        match (res.group, res.resource, res.subresource) {
            ("certificates.k8s.io", "certificatesigningrequests", "") => {
                let bootstrapper = user
                    .groups
                    .iter()
                    .any(|g| g == rk_authn::GROUP_SYSTEM_BOOTSTRAPPERS);
                (bootstrapper
                    && (verb == "create"
                        || (matches!(verb, "get" | "watch") && !res.name.is_empty())))
                    || (user.name == CSR_CONTROLLER_USER
                        && matches!(verb, "get" | "list" | "watch" | "delete"))
            }
            ("", "services" | "pods" | "nodes", "")
                if user.name == ENDPOINTSLICE_CONTROLLER_USER =>
            {
                matches!(verb, "get" | "list" | "watch")
            }
            ("", "services", "finalizers") => {
                user.name == ENDPOINTSLICE_CONTROLLER_USER && verb == "update"
            }
            ("discovery.k8s.io", "endpointslices", "") => {
                user.name == ENDPOINTSLICE_CONTROLLER_USER
                    && matches!(
                        verb,
                        "get" | "list" | "watch" | "create" | "update" | "patch" | "delete"
                    )
            }
            ("" | "events.k8s.io", "events", "") => {
                user.name == ENDPOINTSLICE_CONTROLLER_USER
                    && matches!(verb, "create" | "update" | "patch")
            }
            ("", "nodes", "") => user.name == CSR_CONTROLLER_USER && verb == "get",
            // A joined node runs its node-local CSI provisioner with its own
            // node client certificate and impersonates exactly the in-process
            // local CSI provisioner identity; the persisted least-privilege
            // provisioner role then scopes every request. No other user may be
            // impersonated by a node.
            ("", "users", "")
                if verb == "impersonate"
                    && res.name == crate::csi_provisioner::USER_LOCAL_CSI_PROVISIONER
                    && user.name.starts_with(NODE_USER_PREFIX)
                    && user
                        .groups
                        .iter()
                        .any(|g| g == rk_client_api::GROUP_SYSTEM_NODES) =>
            {
                true
            }
            // Every joined node reads the published worker settings
            // (`crate::node_config`, F-124): `get` of that one object only.
            ("", "configmaps", "")
                if verb == "get"
                    && attrs.request.namespace == crate::node_config::NAMESPACE
                    && res.name == crate::node_config::NAME
                    && user.name.starts_with(NODE_USER_PREFIX)
                    && user
                        .groups
                        .iter()
                        .any(|g| g == rk_client_api::GROUP_SYSTEM_NODES) =>
            {
                true
            }
            ("", "configmaps", "") => {
                user.name == CSR_CONTROLLER_USER
                    && attrs.request.namespace == rk_controller_manager::csr::CLAIM_NAMESPACE
                    && match verb {
                        // A create's name comes from the body (admission
                        // has not run); claims are only ever created by name.
                        "create" => {
                            res.name.is_empty()
                                || res
                                    .name
                                    .starts_with(rk_controller_manager::csr::CLAIM_NAME_PREFIX)
                        }
                        "get" | "update" => res
                            .name
                            .starts_with(rk_controller_manager::csr::CLAIM_NAME_PREFIX),
                        _ => false,
                    }
            }
            ("coordination.k8s.io", "leases", "") => {
                user.name == USER_NODE_CONTROLLER
                    && attrs.request.namespace == rk_authz::NODE_LEASE_NAMESPACE
                    && matches!(verb, "get" | "list" | "watch")
            }
            ("certificates.k8s.io", "certificatesigningrequests", "approval" | "status") => {
                user.name == CSR_CONTROLLER_USER && matches!(verb, "get" | "update" | "patch")
            }
            ("authorization.k8s.io", "subjectaccessreviews", "") => {
                user.name == CSR_CONTROLLER_USER && verb == "create"
            }
            // Upstream's certificate-controller role: `approve` only the
            // kubelet signers it auto-approves, `sign` those plus
            // kube-apiserver-client (issued only after an explicit
            // `/approval` by someone else, RC16FB-01).
            ("certificates.k8s.io", "signers", "") => {
                user.name == CSR_CONTROLLER_USER
                    && match verb {
                        "approve" => matches!(
                            res.name,
                            rk_authn::SIGNER_KUBE_APISERVER_CLIENT_KUBELET
                                | rk_authn::SIGNER_KUBELET_SERVING
                        ),
                        "sign" => matches!(
                            res.name,
                            rk_authn::SIGNER_KUBE_APISERVER_CLIENT_KUBELET
                                | rk_authn::SIGNER_KUBELET_SERVING
                                | rk_authn::SIGNER_KUBE_APISERVER_CLIENT
                        ),
                        _ => false,
                    }
            }
            _ => false,
        }
    }
}

impl RbacTraitAuthorizer for AgentJoinAuthorizer {
    fn decide(&self, attrs: &Attributes<'_>) -> RbacDecision {
        if Self::allowed(attrs) {
            RbacDecision::Allow
        } else {
            RbacDecision::NoOpinion
        }
    }

    fn explain(&self, attrs: &Attributes<'_>) -> AuthorizerResult {
        if Self::allowed(attrs) {
            AuthorizerResult {
                decision: RbacDecision::Allow,
                reason: "allowed by agent-join authorizer".to_owned(),
                error: String::new(),
            }
        } else {
            AuthorizerResult::bare(RbacDecision::NoOpinion)
        }
    }

    fn rules_for(
        &self,
        _user: &rk_authz::Subject<'_>,
        _namespace: &str,
    ) -> rk_authz::RuleResolution {
        rk_authz::RuleResolution::default()
    }
}

/// The `system:controller:certificate-controller` half of
/// [`AgentJoinAuthorizer`] alone, for a server that runs the in-process CSR
/// approver / signer without agent-join (`rk-controllers-rest`): exactly the
/// grants keyed on [`CSR_CONTROLLER_USER`], nothing for bootstrap tokens,
/// worker nodes or the agent-join EndpointSlice controller.
struct CsrControllerAuthorizer;

impl CsrControllerAuthorizer {
    fn allowed(attrs: &Attributes<'_>) -> bool {
        attrs.request.user.name == CSR_CONTROLLER_USER && AgentJoinAuthorizer::allowed(attrs)
    }
}

impl RbacTraitAuthorizer for CsrControllerAuthorizer {
    fn decide(&self, attrs: &Attributes<'_>) -> RbacDecision {
        if Self::allowed(attrs) {
            RbacDecision::Allow
        } else {
            RbacDecision::NoOpinion
        }
    }

    fn explain(&self, attrs: &Attributes<'_>) -> AuthorizerResult {
        if Self::allowed(attrs) {
            AuthorizerResult {
                decision: RbacDecision::Allow,
                reason: "allowed by certificate-controller authorizer".to_owned(),
                error: String::new(),
            }
        } else {
            AuthorizerResult::bare(RbacDecision::NoOpinion)
        }
    }

    fn rules_for(
        &self,
        _user: &rk_authz::Subject<'_>,
        _namespace: &str,
    ) -> rk_authz::RuleResolution {
        rk_authz::RuleResolution::default()
    }
}

enum SnapshotLoadError {
    Store(StoreError),
    Decode(String),
}

impl From<StoreError> for SnapshotLoadError {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}

async fn list_prefix_at<S, T>(
    store: &S,
    prefix: &[u8],
    at: Revision,
) -> Result<Vec<T>, SnapshotLoadError>
where
    S: KvStore,
    T: rk_api_meta::schema::Message + Default,
{
    let mut out = Vec::new();
    let mut start_after: Option<Vec<u8>> = None;
    let opts = rk_wire::DecodeOptions::default();
    loop {
        let page = store
            .list_page(prefix, start_after.as_deref(), 256, Some(at))
            .await?;
        for entry in &page.entries {
            let obj = rk_wire::decode_protobuf::<T>(&entry.value, &opts).map_err(|e| {
                SnapshotLoadError::Decode(format!(
                    "decode RBAC key {:?} at rev {at}: {e}",
                    String::from_utf8_lossy(&entry.key)
                ))
            })?;
            out.push(obj);
        }
        let Some(next) = page.continue_after else {
            break;
        };
        start_after = Some(next.to_vec());
    }
    Ok(out)
}

/// Loads all four RBAC collections directly from `RaftStore` at **one single
/// consistent MVCC revision** starting from an **empty** [`RbacObjectCache`].
///
/// Returns `(cache, revision)` for the live RBAC policy syncer.
///
/// # Errors
/// [`ServerError`] on storage or protobuf decode failure (an incomplete snapshot
/// is never returned).
pub async fn load_rbac_snapshot_from_store<S: KvStore>(
    store: &S,
) -> Result<(RbacObjectCache, Revision), ServerError> {
    let mut last_err: Option<StoreError> = None;
    for _ in 0..SNAPSHOT_MAX_RETRIES {
        let rev = store
            .read_index()
            .await
            .map_err(|e| err_storage(format!("RBAC read_index: {e}")))?;
        let pass = async {
            let crs = list_prefix_at::<S, ClusterRole>(store, PREFIX_CLUSTERROLES, rev).await?;
            let crbs =
                list_prefix_at::<S, ClusterRoleBinding>(store, PREFIX_CLUSTERROLEBINDINGS, rev)
                    .await?;
            let roles = list_prefix_at::<S, Role>(store, PREFIX_ROLES, rev).await?;
            let rbs = list_prefix_at::<S, RoleBinding>(store, PREFIX_ROLEBINDINGS, rev).await?;
            Ok::<_, SnapshotLoadError>((crs, crbs, roles, rbs))
        }
        .await;

        match pass {
            Ok((crs, crbs, roles, rbs)) => {
                let mut cache = RbacObjectCache::new();
                for cr in crs {
                    cache.upsert_cluster_role(cr);
                }
                for crb in crbs {
                    cache.upsert_cluster_role_binding(crb);
                }
                for r in roles {
                    cache.upsert_role(r);
                }
                for rb in rbs {
                    cache.upsert_role_binding(rb);
                }
                return Ok((cache, rev));
            }
            Err(SnapshotLoadError::Store(e @ StoreError::Compacted { .. })) => {
                last_err = Some(e);
            }
            Err(SnapshotLoadError::Store(e)) => {
                return Err(err_storage(format!(
                    "load persisted RBAC at rev {rev}: {e}"
                )));
            }
            Err(SnapshotLoadError::Decode(msg)) => {
                return Err(err_storage(msg));
            }
        }
    }
    Err(err_storage(format!(
        "load persisted RBAC: compaction retries exhausted: {:?}",
        last_err
    )))
}

/// Loads all four RBAC collections and the server-private bootstrap marker
/// ([`KEY_BOOTSTRAP_MARKER`]) directly from `RaftStore` at **one single
/// consistent MVCC revision** starting from an **empty** [`RbacObjectCache`].
///
/// Returns `(cache, plan)` where `plan` is [`BootstrapPlan::decide`] applied to
/// the marker and the persisted RBAC object count read at that SAME revision
/// (never consulting API-writable objects such as `kube-system` ConfigMaps).
///
/// # Errors
/// [`ServerError`] on storage or protobuf decode failure.
pub async fn load_rbac_from_store_consistent<S: KvStore>(
    store: &S,
) -> Result<(RbacObjectCache, BootstrapPlan), ServerError> {
    match load_rbac_consistent_inner(store, false).await? {
        StartupRbac::Loaded(cache, plan, _rev) => Ok((cache, plan)),
        StartupRbac::Corrupt { detail, .. } => Err(err_storage(detail)),
    }
}

/// Outcome of [`load_rbac_for_startup`].
#[derive(Debug)]
pub enum StartupRbac {
    /// Authoritative RBAC snapshot + plan read at ONE consistent revision — the
    /// exact pinned revision the loader read at (publish under it, never a later
    /// one).
    Loaded(RbacObjectCache, BootstrapPlan, Revision),
    /// A persisted RBAC entry is undecodable: the server boots DEGRADED (empty
    /// snapshot, RBAC fail-closed, `/readyz` `503`) with HTTPS bound so a
    /// `system:masters` admin can break-glass delete it.
    Corrupt {
        /// Plan decided from the marker + RAW (undecoded) RBAC key count at the
        /// same revision.
        plan: BootstrapPlan,
        /// Decode failure detail.
        detail: String,
    },
}

/// Like [`load_rbac_from_store_consistent`] but reports an undecodable RBAC
/// entry as [`StartupRbac::Corrupt`] instead of aborting startup.
///
/// # Errors
/// [`ServerError`] on storage failure.
pub async fn load_rbac_for_startup<S: KvStore>(store: &S) -> Result<StartupRbac, ServerError> {
    load_rbac_consistent_inner(store, true).await
}

async fn count_prefix_at<S: KvStore>(
    store: &S,
    prefix: &[u8],
    at: Revision,
) -> Result<usize, StoreError> {
    let (mut n, mut start_after) = (0usize, None::<Vec<u8>>);
    loop {
        let page = store
            .list_page(prefix, start_after.as_deref(), 256, Some(at))
            .await?;
        n += page.entries.len();
        let Some(next) = page.continue_after else {
            return Ok(n);
        };
        start_after = Some(next.to_vec());
    }
}

async fn raw_plan_at<S: KvStore>(store: &S, at: Revision) -> Result<BootstrapPlan, StoreError> {
    let (marker_entry, _) = store.get(KEY_BOOTSTRAP_MARKER, Some(at)).await?;
    let mut persisted = 0;
    for prefix in [
        PREFIX_CLUSTERROLES,
        PREFIX_CLUSTERROLEBINDINGS,
        PREFIX_ROLES,
        PREFIX_ROLEBINDINGS,
    ] {
        persisted += count_prefix_at(store, prefix, at).await?;
    }
    let marker = marker_entry.map(|entry| parse_bootstrap_marker(&entry.value));
    Ok(BootstrapPlan::decide(marker, persisted))
}

async fn load_rbac_consistent_inner<S: KvStore>(
    store: &S,
    tolerate_decode: bool,
) -> Result<StartupRbac, ServerError> {
    let mut last_err: Option<StoreError> = None;
    for _ in 0..SNAPSHOT_MAX_RETRIES {
        let rev = store
            .read_index()
            .await
            .map_err(|e| err_storage(format!("RBAC initial read_index: {e}")))?;
        let pass = async {
            let (marker_entry, _) = store.get(KEY_BOOTSTRAP_MARKER, Some(rev)).await?;
            let crs = list_prefix_at::<S, ClusterRole>(store, PREFIX_CLUSTERROLES, rev).await?;
            let crbs =
                list_prefix_at::<S, ClusterRoleBinding>(store, PREFIX_CLUSTERROLEBINDINGS, rev)
                    .await?;
            let roles = list_prefix_at::<S, Role>(store, PREFIX_ROLES, rev).await?;
            let rbs = list_prefix_at::<S, RoleBinding>(store, PREFIX_ROLEBINDINGS, rev).await?;
            Ok::<_, SnapshotLoadError>((marker_entry, crs, crbs, roles, rbs))
        }
        .await;

        match pass {
            Ok((marker_entry, crs, crbs, roles, rbs)) => {
                let marker = marker_entry.map(|entry| parse_bootstrap_marker(&entry.value));
                let persisted = crs.len() + crbs.len() + roles.len() + rbs.len();
                let plan = BootstrapPlan::decide(marker, persisted);
                let mut cache = RbacObjectCache::new();
                for cr in crs {
                    cache.upsert_cluster_role(cr);
                }
                for crb in crbs {
                    cache.upsert_cluster_role_binding(crb);
                }
                for r in roles {
                    cache.upsert_role(r);
                }
                for rb in rbs {
                    cache.upsert_role_binding(rb);
                }
                return Ok(StartupRbac::Loaded(cache, plan, rev));
            }
            Err(SnapshotLoadError::Store(e @ StoreError::Compacted { .. })) => {
                last_err = Some(e);
            }
            Err(SnapshotLoadError::Store(e)) => {
                return Err(err_storage(format!(
                    "load persisted RBAC at rev {rev}: {e}"
                )));
            }
            Err(SnapshotLoadError::Decode(detail)) if tolerate_decode => {
                match raw_plan_at(store, rev).await {
                    Ok(plan) => return Ok(StartupRbac::Corrupt { plan, detail }),
                    Err(e @ StoreError::Compacted { .. }) => last_err = Some(e),
                    Err(e) => {
                        return Err(err_storage(format!(
                            "count persisted RBAC at rev {rev}: {e}"
                        )));
                    }
                }
            }
            Err(SnapshotLoadError::Decode(msg)) => {
                return Err(err_storage(msg));
            }
        }
    }
    Err(err_storage(format!(
        "load persisted RBAC: compaction retries exhausted: {:?}",
        last_err
    )))
}

/// Deny reason returned for every non-superuser request evaluated against
/// RBAC while the live RBAC snapshot syncer is unhealthy.
pub const RBAC_UNHEALTHY_DENY_REASON: &str =
    "RBAC policy syncer unhealthy; refusing stale authorization";

fn is_health_probe_target(target: &Target<'_>) -> bool {
    let Target::NonResource { path } = target else {
        return false;
    };
    ["/healthz", "/livez", "/readyz"].iter().any(|p| {
        path.strip_prefix(p)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

/// Deny reason returned for every non-superuser request evaluated against
/// RBAC while a degraded boot's deferred bootstrap has not yet reconciled
/// server-managed RBAC (e.g. stripped a renamed node's stale
/// `ClusterRoleBinding/system:node` subject) and published the resulting
/// snapshot.
pub const RBAC_AWAITING_BOOTSTRAP_DENY_REASON: &str =
    "RBAC awaiting deferred bootstrap reconciliation; refusing pre-bootstrap authorization";

/// Live RBAC authorizer that FAILS CLOSED while the RBAC snapshot syncer is
/// unhealthy (`healthy == false`, e.g. a corrupt RBAC object or a failing
/// refresh) OR while a degraded boot's deferred bootstrap has not yet
/// reconciled and published post-bootstrap RBAC (`reconciled == false`):
/// every request reaching it — except the `/healthz`, `/livez`, `/readyz`
/// probe paths — is DENIED instead of being evaluated against the possibly
/// stale snapshot (so a revoked user or a renamed node's stale binding can
/// never retain access during the fault). `system:masters` break-glass is
/// decided earlier in the chain and is unaffected, letting an admin inspect
/// and repair the fault.
struct HealthGatedRbacAuthorizer {
    inner: RbacAuthorizer,
    healthy: Arc<AtomicBool>,
    reconciled: Arc<AtomicBool>,
}

impl HealthGatedRbacAuthorizer {
    /// `Some(reason)` while RBAC must fail closed (independent of the target).
    fn gate_reason(&self) -> Option<&'static str> {
        if !self.healthy.load(Ordering::Acquire) {
            Some(RBAC_UNHEALTHY_DENY_REASON)
        } else if !self.reconciled.load(Ordering::Acquire) {
            Some(RBAC_AWAITING_BOOTSTRAP_DENY_REASON)
        } else {
            None
        }
    }

    fn fail_closed(&self, attrs: &Attributes<'_>) -> Option<&'static str> {
        if is_health_probe_target(&attrs.request.target) {
            return None;
        }
        self.gate_reason()
    }
}

impl RbacTraitAuthorizer for HealthGatedRbacAuthorizer {
    fn decide(&self, attrs: &Attributes<'_>) -> RbacDecision {
        if self.fail_closed(attrs).is_some() {
            return RbacDecision::Deny;
        }
        self.inner.decide(attrs)
    }

    fn explain(&self, attrs: &Attributes<'_>) -> AuthorizerResult {
        if let Some(reason) = self.fail_closed(attrs) {
            return AuthorizerResult {
                decision: RbacDecision::Deny,
                reason: reason.to_owned(),
                error: String::new(),
            };
        }
        self.inner.explain(attrs)
    }

    fn rules_for(&self, user: &rk_authz::Subject<'_>, namespace: &str) -> rk_authz::RuleResolution {
        if let Some(reason) = self.gate_reason() {
            return rk_authz::RuleResolution {
                incomplete: true,
                error: reason.to_owned(),
                ..rk_authz::RuleResolution::default()
            };
        }
        self.inner.rules_for(user, namespace)
    }
}

/// Chain name of [`NodeConfigGuard`].
const NODE_CONFIG_GUARD: &str = "node-config-guard";

/// Deny reason of [`NodeConfigGuard`].
pub const NODE_CONFIG_GUARD_DENY_REASON: &str =
    "kube-system/rustkube-node-config is written only by the RustKube control plane";

/// F-157: the worker settings ConfigMap ([`crate::node_config`]), which
/// workers trust for their host network, is written only by this server:
/// its `system:rk-bootstrap` publisher (the startup bootstrap loopback, or
/// the Lease-fenced add-on loopback of an HA term, which has its own
/// authorizer; never an HTTPS caller) and `system:masters` break-glass
/// (decided before this guard; the next start or term rewrites the object
/// from the flags). Every other `create` / `update` / `patch` / `delete` of
/// that object, and a `deletecollection` of `kube-system` ConfigMaps (which
/// would include it), is denied, whatever RBAC grants. A collection `POST`
/// is authorized with an empty name: [`NodeConfigCreateGuard`] rejects it in
/// admission on the decoded name (rc6).
#[derive(Clone, Copy, Debug)]
struct NodeConfigGuard {
    /// `system:rk-bootstrap` passes (the internal bootstrap chain only).
    allow_bootstrap: bool,
}

impl NodeConfigGuard {
    fn denies(self, attrs: &Attributes<'_>) -> bool {
        let Target::Resource(res) = attrs.request.target else {
            return false;
        };
        if !res.group.is_empty()
            || res.resource != "configmaps"
            || attrs.request.namespace != crate::node_config::NAMESPACE
            || (self.allow_bootstrap && attrs.request.user.name == USER_BOOTSTRAP)
        {
            return false;
        }
        match attrs.request.verb {
            "deletecollection" => true,
            "create" | "update" | "patch" | "delete" => res.name == crate::node_config::NAME,
            _ => false,
        }
    }
}

impl RbacTraitAuthorizer for NodeConfigGuard {
    fn decide(&self, attrs: &Attributes<'_>) -> RbacDecision {
        if self.denies(attrs) {
            RbacDecision::Deny
        } else {
            RbacDecision::NoOpinion
        }
    }

    fn explain(&self, attrs: &Attributes<'_>) -> AuthorizerResult {
        if self.denies(attrs) {
            AuthorizerResult {
                decision: RbacDecision::Deny,
                reason: NODE_CONFIG_GUARD_DENY_REASON.to_owned(),
                error: String::new(),
            }
        } else {
            AuthorizerResult::bare(RbacDecision::NoOpinion)
        }
    }

    fn rules_for(&self, _user: &rk_authz::Subject<'_>, _ns: &str) -> rk_authz::RuleResolution {
        rk_authz::RuleResolution::default()
    }
}

/// Admission plugin name of [`NodeConfigCreateGuard`].
pub(crate) const NODE_CONFIG_CREATE_GUARD: &str = "RustKubeNodeConfigGuard";

/// F-157 (rc6): [`NodeConfigGuard`] on the decoded object, for the one write
/// authorization cannot see: an HTTP collection `POST` is authorized on its
/// URL, whose object name is empty (upstream
/// `apiserver/pkg/endpoints/filters/authorization.go`); the body's name is
/// known only after decoding. Validating admission of every external (HTTPS)
/// pipeline therefore rejects a `create` of `kube-system/`
/// [`crate::node_config::NAME`] by anyone but `system:masters` break-glass.
/// The server's own publishers write through private loopbacks
/// (bootstrap, HA add-on term) that never carry this plugin, so — as with
/// [`NodeConfigGuard`]`{ allow_bootstrap: false }` — no HTTPS caller creates
/// it, even one presenting or impersonating `system:rk-bootstrap`.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct NodeConfigCreateGuard;

impl NodeConfigCreateGuard {
    fn denies(attrs: &rk_admission::AdmissionAttributes, name: &str) -> bool {
        attrs.operation == rk_admission::AdmissionOperation::Create
            && attrs.subresource.is_none()
            && attrs.gvr.group.is_empty()
            && attrs.gvr.resource == "configmaps"
            && attrs.namespace == crate::node_config::NAMESPACE
            && (attrs.name == crate::node_config::NAME || name == crate::node_config::NAME)
            && !attrs.identity.in_group(GROUP_SYSTEM_MASTERS)
    }
}

impl rk_apiserver::AdmissionPlugin for NodeConfigCreateGuard {
    fn name(&self) -> Option<&str> {
        Some(NODE_CONFIG_CREATE_GUARD)
    }

    fn validate(
        &self,
        attrs: &rk_admission::AdmissionAttributes,
        obj: &rk_admission::AdmissionObject,
        _old: Option<&rk_admission::AdmissionObject>,
    ) -> Result<(), rk_admission::AdmissionError> {
        if Self::denies(attrs, &obj.metadata().name) {
            return Err(node_config_create_denied());
        }
        Ok(())
    }
}

#[cold]
#[inline(never)]
fn node_config_create_denied() -> rk_admission::AdmissionError {
    rk_admission::AdmissionError::forbidden(
        NODE_CONFIG_CREATE_GUARD,
        rk_api_meta::GroupResource::new("", "configmaps"),
        crate::node_config::NAME,
        NODE_CONFIG_GUARD_DENY_REASON,
    )
}

/// Authorizer chains built by [`build_authorizer`].
#[derive(Debug)]
pub struct AuthorizerSet {
    /// Live RBAC snapshot (starts **empty**, never pre-seeded with compiled
    /// bootstrap defaults).
    pub snapshot_store: Arc<SnapshotStore>,
    /// Switch of the startup-only bootstrap authorizer (inactive).
    pub bootstrap_gate: BootstrapPhaseGate,
    /// External authorizer chain configured by `--authorization-mode`
    /// (default: `system:masters` -> `NODE_CONFIG_GUARD` -> node-scoped -> live
    /// gated RBAC). Used by the HTTPS listeners (requests AND impersonation
    /// checks) and `ServerHandle::loopback()`. It NEVER contains the bootstrap
    /// authorizer, so no HTTPS caller can ever receive startup bootstrap grants.
    pub external: ChainAuthorizerAdapter,
    /// `system:masters` -> `NODE_CONFIG_GUARD` -> node-scoped -> live gated
    /// RBAC (NO startup bootstrap gate, unaffected by external
    /// `--authorization-mode`). Used by long-running in-process controllers
    /// and scheduler so `--authorization-mode=AlwaysDeny` never breaks
    /// controller startup or readiness.
    pub internal_controllers: ChainAuthorizerAdapter,
    /// `system:masters` -> startup-only bootstrap -> node-scoped -> live
    /// gated RBAC. Used ONLY by the internal bootstrap `Loopback`.
    pub internal_bootstrap: ChainAuthorizerAdapter,
    /// The Node authorizer's graph + freshness probe, fed by
    /// [`crate::node_graph::run_node_graph_feeder`].
    pub node_graph: Arc<NodeGraphFeed>,
}

/// Builds the [`AuthorizerSet`]: the [`SnapshotStore`] (starting **empty**,
/// never pre-seeded with compiled bootstrap defaults!), the startup-only
/// [`BootstrapPhaseGate`] (inactive), and two [`AuthorizerChain`]s sharing
/// the same node-scoped and live RBAC authorizers. The live RBAC authorizer
/// fails closed while `rbac_healthy` (the syncer's health) or
/// `bootstrap_reconciled` (deferred-bootstrap completion on a degraded boot)
/// is `false`; default-deny for everything else.
///
/// # Errors
/// [`ServerError`] if authorizer chain construction fails.
pub fn build_authorizer<S>(
    store: S,
    local_node_name: String,
    rbac_healthy: Arc<AtomicBool>,
    bootstrap_reconciled: Arc<AtomicBool>,
) -> Result<AuthorizerSet, ServerError>
where
    S: ControlPlaneStore,
    S::Watch: 'static,
{
    build_authorizer_with(
        store,
        local_node_name,
        rbac_healthy,
        bootstrap_reconciled,
        false,
    )
}

/// [`build_authorizer`] with agent-join mode selectable.
///
/// * `agent_join == false` (single node): the Node authorizer serves ONLY
///   `system:node:<local_node_name>` and decides ONLY graph-scoped objects
///   (`NodeRules()` stay with the admin-editable RBAC binding).
/// * `agent_join == true`: it serves EVERY `system:node:<name>` identity with
///   the full upstream `NodeRules()` + own-Node/Lease/CSINode scoping, and a
///   code-defined [`AgentJoinAuthorizer`] grants the TLS-bootstrap and
///   certificate-controller permissions.
///
/// # Errors
/// [`ServerError`] if authorizer chain construction fails.
pub fn build_authorizer_with<S>(
    store: S,
    local_node_name: String,
    rbac_healthy: Arc<AtomicBool>,
    bootstrap_reconciled: Arc<AtomicBool>,
    agent_join: bool,
) -> Result<AuthorizerSet, ServerError>
where
    S: ControlPlaneStore,
    S::Watch: 'static,
{
    build_authorizer_full(
        store,
        local_node_name,
        rbac_healthy,
        bootstrap_reconciled,
        agent_join,
        false,
    )
}

/// [`build_authorizer_with`], additionally granting the in-process CSR
/// approver / signer its code-defined permissions when `csr_controller` is
/// set without agent-join ([`CsrControllerAuthorizer`]; agent-join mode
/// already carries them).
///
/// # Errors
/// [`ServerError`] if authorizer chain construction fails.
pub fn build_authorizer_full<S>(
    store: S,
    local_node_name: String,
    rbac_healthy: Arc<AtomicBool>,
    bootstrap_reconciled: Arc<AtomicBool>,
    agent_join: bool,
    csr_controller: bool,
) -> Result<AuthorizerSet, ServerError>
where
    S: ControlPlaneStore,
    S::Watch: 'static,
{
    build_authorizer_with_modes(
        store,
        local_node_name,
        rbac_healthy,
        bootstrap_reconciled,
        agent_join,
        csr_controller,
        &crate::config::DEFAULT_AUTHORIZATION_MODES,
    )
}

/// [`build_authorizer_full`] with configurable external `--authorization-mode`
/// chain (`Node`, `RBAC`, `AlwaysAllow`, `AlwaysDeny`).
///
/// The internal bootstrap authorizer always retains the full `Node` + `RBAC`
/// chain so startup bootstrap and in-process controllers never lose access.
///
/// # Errors
/// [`ServerError`] if `modes` is empty or authorizer chain construction fails.
pub fn build_authorizer_with_modes<S>(
    store: S,
    local_node_name: String,
    rbac_healthy: Arc<AtomicBool>,
    bootstrap_reconciled: Arc<AtomicBool>,
    agent_join: bool,
    csr_controller: bool,
    modes: &[crate::config::AuthorizationMode],
) -> Result<AuthorizerSet, ServerError>
where
    S: ControlPlaneStore,
    S::Watch: 'static,
{
    build_authorizer_with_options(
        store,
        local_node_name,
        rbac_healthy,
        bootstrap_reconciled,
        agent_join,
        csr_controller,
        modes,
        None,
        None,
    )
}

/// Builds the full authorizer set supporting `--authorization-mode`,
/// `--authorization-webhook-config-file`, and `--authorization-config`
/// (`apiserver.config.k8s.io/v1` `AuthorizationConfiguration`).
///
/// # Errors
/// [`ServerError`] on invalid configuration or unreadable webhook kubeconfigs.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn build_authorizer_with_options<S>(
    store: S,
    local_node_name: String,
    rbac_healthy: Arc<AtomicBool>,
    bootstrap_reconciled: Arc<AtomicBool>,
    agent_join: bool,
    csr_controller: bool,
    modes: &[crate::config::AuthorizationMode],
    authorization_config: Option<&std::path::Path>,
    webhook_config_file: Option<&std::path::Path>,
) -> Result<AuthorizerSet, ServerError>
where
    S: ControlPlaneStore,
    S::Watch: 'static,
{
    use crate::config::AuthorizationMode;

    if authorization_config.is_none() && modes.is_empty() {
        return Err(err_auth(
            "--authorization-mode must contain at least one mode",
        ));
    }
    let empty_snapshot = RbacObjectCache::new().compile();
    let snapshot_store = Arc::new(SnapshotStore::new(empty_snapshot));
    let bootstrap_gate = BootstrapPhaseGate::new();

    let bootstrap_authz = Arc::new(BootstrapPhaseAuthorizer {
        gate: bootstrap_gate.clone(),
    });
    let node_graph = Arc::new(NodeGraphFeed::new(Arc::new(NodeGraph::new())));
    let scope = if agent_join {
        NodeScope::AnyNode
    } else {
        NodeScope::Only(vec![local_node_name])
    };
    let node_authz = Arc::new(GraphNodeAuthorizer {
        node: NodeAuthorizer::new(Arc::clone(node_graph.graph()))
            .with_scope(scope)
            .graph_only(!agent_join),
        feed: Arc::clone(&node_graph),
        store,
    });
    let rbac_authz = Arc::new(HealthGatedRbacAuthorizer {
        inner: RbacAuthorizer::new(Arc::clone(&snapshot_store)),
        healthy: rbac_healthy,
        reconciled: bootstrap_reconciled,
    });

    // F-157: right after `system:masters`, before any grant.
    let mut external: Vec<(String, Arc<dyn RbacTraitAuthorizer>)> = vec![(
        NODE_CONFIG_GUARD.to_owned(),
        Arc::new(NodeConfigGuard {
            allow_bootstrap: false,
        }) as _,
    )];
    let mut controllers: Vec<(String, Arc<dyn RbacTraitAuthorizer>)> = vec![
        (
            NODE_CONFIG_GUARD.to_owned(),
            Arc::new(NodeConfigGuard {
                allow_bootstrap: false,
            }) as _,
        ),
        ("node".to_owned(), Arc::clone(&node_authz) as _),
    ];
    let mut internal: Vec<(String, Arc<dyn RbacTraitAuthorizer>)> = vec![
        (
            NODE_CONFIG_GUARD.to_owned(),
            Arc::new(NodeConfigGuard {
                allow_bootstrap: true,
            }) as _,
        ),
        ("bootstrap".to_owned(), bootstrap_authz as _),
        ("node".to_owned(), Arc::clone(&node_authz) as _),
    ];
    let mut extra_node_authorizer: Option<(&'static str, Arc<dyn RbacTraitAuthorizer>)> = None;
    if agent_join {
        let join: Arc<dyn RbacTraitAuthorizer> = Arc::new(AgentJoinAuthorizer);
        controllers.push(("agent-join".to_owned(), Arc::clone(&join)));
        internal.push(("agent-join".to_owned(), Arc::clone(&join)));
        extra_node_authorizer = Some(("agent-join", join));
    } else if csr_controller {
        let csr: Arc<dyn RbacTraitAuthorizer> = Arc::new(CsrControllerAuthorizer);
        controllers.push(("certificate-controller".to_owned(), Arc::clone(&csr)));
        internal.push(("certificate-controller".to_owned(), Arc::clone(&csr)));
        extra_node_authorizer = Some(("certificate-controller", csr));
    }
    controllers.push(("rbac".to_owned(), Arc::clone(&rbac_authz) as _));
    internal.push(("rbac".to_owned(), Arc::clone(&rbac_authz) as _));

    if let Some(cfg_path) = authorization_config {
        let authz_cfg = crate::webhook_auth::AuthorizationConfiguration::from_file(cfg_path)?;
        for entry in authz_cfg.authorizers {
            match entry.kind {
                crate::webhook_auth::AuthorizerType::Node => {
                    external.push(("node".to_owned(), Arc::clone(&node_authz) as _));
                    if let Some((name, ref authz)) = extra_node_authorizer {
                        external.push((name.to_owned(), Arc::clone(authz)));
                    }
                }
                crate::webhook_auth::AuthorizerType::Rbac => {
                    external.push(("rbac".to_owned(), Arc::clone(&rbac_authz) as _));
                }
                crate::webhook_auth::AuthorizerType::Webhook => {
                    if let Some(wh) = entry.webhook {
                        let auth = crate::webhook_auth::WebhookAuthorizer::from_config(&wh)?;
                        external.push((entry.name, Arc::new(auth) as _));
                    }
                }
            }
        }
    } else {
        for &mode in modes {
            match mode {
                AuthorizationMode::Node => {
                    external.push(("node".to_owned(), Arc::clone(&node_authz) as _));
                    if let Some((name, ref authz)) = extra_node_authorizer {
                        external.push((name.to_owned(), Arc::clone(authz)));
                    }
                }
                AuthorizationMode::Rbac => {
                    external.push(("rbac".to_owned(), Arc::clone(&rbac_authz) as _));
                }
                AuthorizationMode::Webhook => {
                    let Some(kc_path) = webhook_config_file else {
                        return Err(err_auth(
                            "--authorization-mode=Webhook requires --authorization-webhook-config-file",
                        ));
                    };
                    let ep = crate::webhook_auth::WebhookEndpoint::from_kubeconfig_file(kc_path)?;
                    let wh = crate::webhook_auth::WebhookAuthorizer::new(
                        "webhook",
                        ep,
                        crate::webhook_auth::DEFAULT_WEBHOOK_TIMEOUT,
                        crate::webhook_auth::WebhookFailurePolicy::NoOpinion,
                    );
                    external.push(("webhook".to_owned(), Arc::new(wh) as _));
                }
                AuthorizationMode::AlwaysAllow => {
                    external.push((
                        "AlwaysAllow".to_owned(),
                        Arc::new(rk_authz::AlwaysAllow) as _,
                    ));
                }
                AuthorizationMode::AlwaysDeny => {
                    external.push(("AlwaysDeny".to_owned(), Arc::new(rk_authz::AlwaysDeny) as _));
                }
            }
        }
    }
    let external = AuthorizerChain::with_privileged_group(external)
        .map_err(|e| err_auth(format!("build external AuthorizerChain: {e}")))?;
    let internal_controllers = AuthorizerChain::with_privileged_group(controllers)
        .map_err(|e| err_auth(format!("build internal controllers AuthorizerChain: {e}")))?;
    let internal_bootstrap = AuthorizerChain::with_privileged_group(internal)
        .map_err(|e| err_auth(format!("build internal bootstrap AuthorizerChain: {e}")))?;

    Ok(AuthorizerSet {
        snapshot_store,
        bootstrap_gate,
        external: ChainAuthorizerAdapter { chain: external },
        internal_controllers: ChainAuthorizerAdapter {
            chain: internal_controllers,
        },
        internal_bootstrap: ChainAuthorizerAdapter {
            chain: internal_bootstrap,
        },
        node_graph,
    })
}

/// Narrowly scoped internal authorizer for the post-startup deferred
/// `EndpointSlice/default/kubernetes` reconciler
/// ([`crate::bootstrap::run_kubernetes_endpoint_slice_reconciler`]).
///
/// Wired ONLY into the private in-process loopback handed to that background
/// task — never into [`AuthorizerSet::external`], any HTTPS listener, or
/// [`crate::ServerHandle`]. Grants `system:rk-bootstrap` EXCLUSIVELY
/// `get`/`create`/`update`/`delete` on `discovery.k8s.io/endpointslices`
/// `default/kubernetes` (no subresources, no other namespaces or names, no
/// RBAC, and no `system:masters`), so deferred finalizer recovery completes
/// even if an administrator deleted `ClusterRole/system:rk-bootstrap` or its
/// binding without ever recreating them.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct KubernetesSliceReconcilerAuthorizer;

impl KubernetesSliceReconcilerAuthorizer {
    fn allowed(attrs: &AuthzAttributes<'_>) -> bool {
        if !attrs.resource_request
            || attrs.identity.username != USER_BOOTSTRAP
            || attrs.api_group != "discovery.k8s.io"
            || attrs.resource != "endpointslices"
            || !attrs.subresource.is_empty()
            || attrs.namespace != "default"
        {
            return false;
        }
        match attrs.verb {
            "create" => attrs.name.is_empty() || attrs.name == "kubernetes",
            "get" | "update" | "delete" => attrs.name == "kubernetes",
            _ => false,
        }
    }
}

impl ApiserverAuthorizer for KubernetesSliceReconcilerAuthorizer {
    fn authorize(&self, attrs: &AuthzAttributes<'_>) -> ApiDecision {
        if Self::allowed(attrs) {
            ApiDecision::Allow
        } else {
            ApiDecision::Deny("denied by kubernetes EndpointSlice reconciler authorizer".to_owned())
        }
    }

    fn explain_authz(&self, attrs: &AuthzAttributes<'_>) -> AuthorizerResult {
        if Self::allowed(attrs) {
            AuthorizerResult {
                decision: RbacDecision::Allow,
                reason: "allowed by kubernetes EndpointSlice reconciler authorizer".to_owned(),
                error: String::new(),
            }
        } else {
            AuthorizerResult {
                decision: RbacDecision::Deny,
                reason: "denied by kubernetes EndpointSlice reconciler authorizer".to_owned(),
                error: String::new(),
            }
        }
    }

    fn rules_for(&self, _identity: &Identity, _namespace: &str) -> rk_authz::RuleResolution {
        rk_authz::RuleResolution::default()
    }
}

/// Strictly scoped internal authorizer for the background
/// `ServiceCIDR/kubernetes` reconciler (upstream
/// `pkg/controlplane/controller/defaultservicecidr`): grants `USER_BOOTSTRAP`
/// ONLY `get`/`create`/`update` on cluster-scoped `networking.k8s.io/servicecidrs`
/// name `kubernetes` and `get`/`update`/`patch` on its `/status` subresource.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct DefaultServiceCidrReconcilerAuthorizer;

impl DefaultServiceCidrReconcilerAuthorizer {
    fn allowed(attrs: &AuthzAttributes<'_>) -> bool {
        if !attrs.resource_request
            || attrs.identity.username != USER_BOOTSTRAP
            || attrs.api_group != "networking.k8s.io"
            || attrs.resource != "servicecidrs"
            || !attrs.namespace.is_empty()
        {
            return false;
        }
        match (attrs.subresource, attrs.verb) {
            ("", "create") => attrs.name.is_empty() || attrs.name == "kubernetes",
            ("", "get" | "update") | ("status", "get" | "update" | "patch") => {
                attrs.name == "kubernetes"
            }
            _ => false,
        }
    }
}

impl ApiserverAuthorizer for DefaultServiceCidrReconcilerAuthorizer {
    fn authorize(&self, attrs: &AuthzAttributes<'_>) -> ApiDecision {
        if Self::allowed(attrs) {
            ApiDecision::Allow
        } else {
            ApiDecision::Deny("denied by default ServiceCIDR reconciler authorizer".to_owned())
        }
    }

    fn explain_authz(&self, attrs: &AuthzAttributes<'_>) -> AuthorizerResult {
        if Self::allowed(attrs) {
            AuthorizerResult {
                decision: RbacDecision::Allow,
                reason: "allowed by default ServiceCIDR reconciler authorizer".to_owned(),
                error: String::new(),
            }
        } else {
            AuthorizerResult {
                decision: RbacDecision::Deny,
                reason: "denied by default ServiceCIDR reconciler authorizer".to_owned(),
                error: String::new(),
            }
        }
    }

    fn rules_for(&self, _identity: &Identity, _namespace: &str) -> rk_authz::RuleResolution {
        rk_authz::RuleResolution::default()
    }
}

/// Narrowly scoped internal authorizer for the apiserver's own
/// `default/kubernetes` Service and backends: the HA Lease-term Service
/// reconciler ([`crate::bootstrap::reconcile_kubernetes_service`]) and every
/// HA voter's lease endpoint reconciler ([`crate::apiserver_leases`]).
///
/// Wired ONLY into those private in-process loopbacks (the term's is wrapped
/// in a Lease-term fence) — never into [`AuthorizerSet::external`], any HTTPS listener, or
/// [`crate::ServerHandle`]. Grants `system:rk-bootstrap` EXCLUSIVELY:
/// `get`/`create`/`update` on core `services` and `endpoints` named
/// `default/kubernetes`, `get`/`create`/`update`/`delete` on
/// `discovery.k8s.io/endpointslices` `default/kubernetes` and on the HA
/// voters' per-port slices `default/kubernetes-<port>`
/// ([`crate::bootstrap::kubernetes_port_slice_name`]), and `list` of
/// `default` endpointslices with exactly
/// [`crate::bootstrap::KUBERNETES_OWNED_SLICES_SELECTOR`], and `create` of
/// core `events` in `default` (F-221's `EndpointSliceConflict` Warning; no
/// get/list/update/delete of Events, no `events.k8s.io`) — no subresources,
/// other names, selectors or namespaces, RBAC, or `system:masters`.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct KubernetesServiceEndpointsAuthorizer;

impl KubernetesServiceEndpointsAuthorizer {
    fn allowed(attrs: &AuthzAttributes<'_>) -> bool {
        if !attrs.resource_request
            || attrs.identity.username != USER_BOOTSTRAP
            || !attrs.subresource.is_empty()
            || attrs.namespace != "default"
        {
            return false;
        }
        let named = |create_collection: bool| {
            attrs.name == "kubernetes" || (create_collection && attrs.name.is_empty())
        };
        let port_slice = || crate::bootstrap::kubernetes_port_slice_port(attrs.name).is_some();
        match (attrs.api_group, attrs.resource, attrs.verb) {
            ("", "services" | "endpoints", "get" | "update") => named(false),
            ("discovery.k8s.io", "endpointslices", "get" | "update" | "delete") => {
                named(false) || port_slice()
            }
            ("", "services" | "endpoints", "create") => named(true),
            ("discovery.k8s.io", "endpointslices", "create") => named(true) || port_slice(),
            // Stale per-port slice discovery (`delete_stale_kubernetes_port_slices`).
            ("discovery.k8s.io", "endpointslices", "list") => {
                attrs.name.is_empty()
                    && attrs.label_selector == crate::bootstrap::KUBERNETES_OWNED_SLICES_SELECTOR
            }
            // F-221: the `EndpointSliceConflict` Warning Event (collection
            // POST of core Events in `default` only).
            ("", "events", "create") => attrs.name.is_empty(),
            _ => false,
        }
    }
}

impl ApiserverAuthorizer for KubernetesServiceEndpointsAuthorizer {
    fn authorize(&self, attrs: &AuthzAttributes<'_>) -> ApiDecision {
        if Self::allowed(attrs) {
            ApiDecision::Allow
        } else {
            ApiDecision::Deny(
                "denied by kubernetes Service endpoints takeover authorizer".to_owned(),
            )
        }
    }

    fn explain_authz(&self, attrs: &AuthzAttributes<'_>) -> AuthorizerResult {
        let (decision, reason) = if Self::allowed(attrs) {
            (
                RbacDecision::Allow,
                "allowed by kubernetes Service endpoints takeover authorizer",
            )
        } else {
            (
                RbacDecision::Deny,
                "denied by kubernetes Service endpoints takeover authorizer",
            )
        };
        AuthorizerResult {
            decision,
            reason: reason.to_owned(),
            error: String::new(),
        }
    }

    fn rules_for(&self, _identity: &Identity, _namespace: &str) -> rk_authz::RuleResolution {
        rk_authz::RuleResolution::default()
    }
}

/// Narrowly scoped internal authorizer for the HA controller-manager term's
/// CoreDNS add-on reconcile ([`crate::coredns::reconcile_for_term`]).
///
/// Wired ONLY into the private in-process loopback the active
/// `kube-controller-manager` Lease holder uses (wrapped in a Lease-term fence)
/// — never into [`AuthorizerSet::external`], any HTTPS listener, or
/// [`crate::ServerHandle`]. Grants `system:rk-bootstrap` EXCLUSIVELY:
///
/// * `kube-system` [`crate::coredns::NAMESPACED_OBJECTS`]: `get` by name, and
///   collection `create` of those four resources (a `POST` is authorized
///   without a name, as upstream);
/// * [`crate::coredns::CLUSTER_OBJECTS`] (`system:coredns`): `get`, and the
///   named create-on-update `PUT` (`update` + `create`) the reconciler uses
///   for them, plus `escalate` / `bind` on `ClusterRole/system:coredns` — all
///   by exact name, so no other RBAC object can be written or bound.
///
/// No `delete`, `patch`, `list`, subresource, other namespace, or
/// `system:masters`.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct CorednsAddonAuthorizer;

impl CorednsAddonAuthorizer {
    fn allowed(attrs: &AuthzAttributes<'_>) -> bool {
        if !attrs.resource_request
            || attrs.identity.username != USER_BOOTSTRAP
            || !attrs.subresource.is_empty()
        {
            return false;
        }
        match (attrs.api_group, attrs.resource) {
            ("", "configmaps" | "services" | "serviceaccounts") | ("apps", "deployments") => {
                let named = crate::coredns::is_addon_object(attrs.resource, attrs.name);
                attrs.namespace == "kube-system"
                    && match attrs.verb {
                        // F-250: also read (only) the ConfigMap a K3s-style
                        // Corefile imports server blocks from.
                        "get" => {
                            named || crate::coredns::is_addon_read_only(attrs.resource, attrs.name)
                        }
                        "create" => named || attrs.name.is_empty(),
                        // F-139: the worker settings are this server's,
                        // not user-owned like the CoreDNS objects.
                        "update" => {
                            attrs.resource == "configmaps" && attrs.name == crate::node_config::NAME
                        }
                        _ => false,
                    }
            }
            // F-250: the `CorefileRoutingUnchecked` Warning Event
            // (collection POST of core Events in `kube-system` only).
            ("", "events") => {
                attrs.namespace == "kube-system" && attrs.verb == "create" && attrs.name.is_empty()
            }
            ("rbac.authorization.k8s.io", "clusterroles" | "clusterrolebindings") => {
                attrs.namespace.is_empty()
                    && crate::coredns::is_addon_cluster_object(attrs.resource, attrs.name)
                    && match attrs.verb {
                        "get" | "update" | "create" => true,
                        "escalate" | "bind" => attrs.resource == "clusterroles",
                        _ => false,
                    }
            }
            _ => false,
        }
    }
}

impl ApiserverAuthorizer for CorednsAddonAuthorizer {
    fn authorize(&self, attrs: &AuthzAttributes<'_>) -> ApiDecision {
        if Self::allowed(attrs) {
            ApiDecision::Allow
        } else {
            ApiDecision::Deny("denied by CoreDNS add-on term authorizer".to_owned())
        }
    }

    fn explain_authz(&self, attrs: &AuthzAttributes<'_>) -> AuthorizerResult {
        let (decision, reason) = if Self::allowed(attrs) {
            (
                RbacDecision::Allow,
                "allowed by CoreDNS add-on term authorizer",
            )
        } else {
            (
                RbacDecision::Deny,
                "denied by CoreDNS add-on term authorizer",
            )
        };
        AuthorizerResult {
            decision,
            reason: reason.to_owned(),
            error: String::new(),
        }
    }

    fn rules_for(&self, _identity: &Identity, _namespace: &str) -> rk_authz::RuleResolution {
        rk_authz::RuleResolution::default()
    }
}

/// Bridges [`rk_authz::AuthorizerChain`] to [`rk_apiserver::Authorizer`].
#[derive(Clone, Debug)]
pub struct ChainAuthorizerAdapter {
    chain: AuthorizerChain,
}

#[cfg(test)]
impl ChainAuthorizerAdapter {
    /// Tests: `system:masters` -> live (ungated) RBAC over `store`.
    pub(crate) fn rbac_only_for_tests(store: Arc<SnapshotStore>) -> Self {
        let rbac: Arc<dyn RbacTraitAuthorizer> = Arc::new(RbacAuthorizer::new(store));
        Self {
            chain: AuthorizerChain::with_privileged_group(vec![("rbac".to_owned(), rbac)])
                .expect("RBAC-only chain"),
        }
    }
}

impl ChainAuthorizerAdapter {
    fn full_attrs<'a>(
        attrs: &'a AuthzAttributes<'a>,
        field_sel: Option<&'a rk_authz::selectors::FieldSelectorAttributes>,
        label_sel: Option<&'a rk_authz::selectors::LabelSelectorAttributes>,
    ) -> Attributes<'a> {
        let user = UserInfo::new(&attrs.identity.username, &attrs.identity.groups);
        let target = if attrs.resource_request {
            Target::Resource(ResourceAttrs {
                group: attrs.api_group,
                resource: attrs.resource,
                subresource: attrs.subresource,
                name: attrs.name,
            })
        } else {
            Target::NonResource { path: attrs.path }
        };
        let req = AuthzRequest {
            user,
            verb: attrs.verb,
            namespace: attrs.namespace,
            target,
        };
        let mut full = Attributes::new(req);
        full.uid = &attrs.identity.uid;
        full.extra = rk_authz::sar::Extra::Identity(&attrs.identity.extra);
        full.api_version = attrs.api_version;
        if let Some(fs) = field_sel {
            full.field_selector = Some(fs);
            full.field_selector_status = rk_authz::selectors::field_selector_status(Some(fs));
        }
        if let Some(ls) = label_sel {
            full.label_selector = Some(ls);
            full.label_selector_status = rk_authz::selectors::label_selector_status(Some(ls));
        }
        full
    }

    fn selector_attrs(
        attrs: &AuthzAttributes<'_>,
    ) -> (
        Option<rk_authz::selectors::FieldSelectorAttributes>,
        Option<rk_authz::selectors::LabelSelectorAttributes>,
    ) {
        let fs = (!attrs.field_selector.is_empty()).then(|| {
            rk_authz::selectors::FieldSelectorAttributes {
                raw_selector: attrs.field_selector.to_owned(),
                requirements: Vec::new(),
            }
        });
        let ls = (!attrs.label_selector.is_empty()).then(|| {
            rk_authz::selectors::LabelSelectorAttributes {
                raw_selector: attrs.label_selector.to_owned(),
                requirements: Vec::new(),
            }
        });
        (fs, ls)
    }

    /// Evaluates `attrs` directly (also usable by the HTTPS `/metrics` handler).
    #[must_use]
    pub fn evaluate(&self, attrs: &AuthzAttributes<'_>) -> ApiDecision {
        self.evaluate_inner(attrs, None)
    }

    fn evaluate_inner(
        &self,
        attrs: &AuthzAttributes<'_>,
        raw_subresource: Option<&[u8]>,
    ) -> ApiDecision {
        let (fs, ls) = Self::selector_attrs(attrs);
        let mut full = Self::full_attrs(attrs, fs.as_ref(), ls.as_ref());
        full.raw_subresource = raw_subresource;
        match self.chain.decide(&full) {
            RbacDecision::Allow => ApiDecision::Allow,
            RbacDecision::Deny | RbacDecision::NoOpinion => {
                let res = self.chain.explain(&full);
                // Upstream `mode.go:559-580`: preserve authorizer evaluation
                // errors even when `reason` is empty.
                ApiDecision::Deny(rk_apiserver::auth::format_authz_denial_reason(
                    &res.reason,
                    &res.error,
                ))
            }
        }
    }
}

impl ApiserverAuthorizer for ChainAuthorizerAdapter {
    fn authorize(&self, attrs: &AuthzAttributes<'_>) -> ApiDecision {
        self.evaluate(attrs)
    }

    fn authorize_raw_subresource(
        &self,
        attrs: &AuthzAttributes<'_>,
        subresource_bytes: &[u8],
    ) -> ApiDecision {
        self.evaluate_inner(attrs, Some(subresource_bytes))
    }

    fn explain_authz(&self, attrs: &AuthzAttributes<'_>) -> AuthorizerResult {
        let (fs, ls) = Self::selector_attrs(attrs);
        self.chain
            .explain(&Self::full_attrs(attrs, fs.as_ref(), ls.as_ref()))
    }

    fn rules_for(&self, identity: &Identity, namespace: &str) -> rk_authz::RuleResolution {
        self.chain
            .rules_for(&rk_authz::Subject::from_identity(identity), namespace)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn role_allows(role: &ClusterRole, group: &str, resource: &str, verb: &str) -> bool {
        role.rules.iter().flatten().any(|r| {
            r.api_groups.iter().any(|g| g == "*" || g == group)
                && r.resources.iter().any(|x| x == "*" || x == resource)
                && r.verbs.iter().flatten().any(|v| v == "*" || v == verb)
        })
    }

    /// coredns-stock R1 P1-5: the controller-manager role is exactly what the
    /// enabled controllers do — Namespace cleanup can list/watch/delete
    /// podtemplates and delete secrets; nothing gets a cluster-wide `create`
    /// it never needs (jobs, networkpolicies, serviceaccounts, ...).
    #[test]
    fn controller_manager_role_is_derived_least_privilege() {
        let role = controller_manager_cluster_role();
        for verb in ["list", "watch", "delete", "deletecollection"] {
            assert!(
                role_allows(&role, "", "podtemplates", verb),
                "podtemplates {verb}"
            );
        }
        for verb in ["delete", "deletecollection", "list"] {
            assert!(role_allows(&role, "", "secrets", verb), "secrets {verb}");
        }
        for (g, r) in [
            ("batch", "jobs"),
            ("batch", "cronjobs"),
            ("networking.k8s.io", "networkpolicies"),
            ("networking.k8s.io", "ingresses"),
            ("", "serviceaccounts"),
            ("", "secrets"),
            ("", "namespaces"),
            ("apps", "deployments"),
            ("rbac.authorization.k8s.io", "roles"),
            ("rbac.authorization.k8s.io", "clusterroles"),
        ] {
            assert!(
                !role_allows(&role, g, r, "create"),
                "unexpected create on {g}/{r}"
            );
        }
        for &(g, r) in CONTROLLER_MANAGER_CREATES {
            assert!(
                role_allows(&role, g, r, "create"),
                "missing create on {g}/{r}"
            );
        }
        // RBAC: no write that could escalate; namespaced cleanup only.
        for verb in ["update", "patch", "create", "escalate", "bind"] {
            for r in [
                "roles",
                "rolebindings",
                "clusterroles",
                "clusterrolebindings",
            ] {
                assert!(
                    !role_allows(&role, "rbac.authorization.k8s.io", r, verb),
                    "{r} {verb}"
                );
            }
        }
        assert!(role_allows(
            &role,
            "rbac.authorization.k8s.io",
            "roles",
            "deletecollection"
        ));
        assert!(!role_allows(
            &role,
            "rbac.authorization.k8s.io",
            "clusterroles",
            "delete"
        ));
        // Every non-storage registry kind is watchable on the controller-manager
        // role; `storage.k8s.io` is covered by dedicated V6/V7/V9 roles.
        let ns_role = namespace_controller_cluster_role();
        let gc_role = garbage_collector_cluster_role();
        for &(g, _, r, _, ns) in rk_controller_manager::registry::BUILTIN_RESOURCES {
            if g == "storage.k8s.io" {
                assert!(role_allows(&gc_role, g, r, "watch"), "gc watch {g}/{r}");
                assert!(role_allows(&gc_role, g, r, "list"), "gc list {g}/{r}");
                if ns {
                    assert!(
                        role_allows(&ns_role, g, r, "deletecollection"),
                        "ns deletecollection {g}/{r}"
                    );
                }
                continue;
            }
            assert!(role_allows(&role, g, r, "watch"), "watch {g}/{r}");
            assert!(role_allows(&role, g, r, "list"), "list {g}/{r}");
        }
        for &(g, r) in CONTROLLER_MANAGER_SUBRESOURCES {
            assert!(role_allows(&role, g, r, "update"), "{g}/{r}");
        }
        assert!(
            !CORE_CONTROLLERS.contains(&rk_controller_manager::ControllerName::ServiceAccount),
            "the server's own default-SA controller is the single owner"
        );
    }

    /// The pod GC runs under the existing controller-manager role (no
    /// migration row): every request it makes is already granted.
    #[test]
    fn controller_manager_role_covers_pod_gc() {
        let role = controller_manager_cluster_role();
        for (r, verb) in [
            ("pods", "list"),
            ("pods", "watch"),
            ("pods", "delete"),
            ("pods/status", "update"),
            ("nodes", "list"),
            ("nodes", "watch"),
            ("nodes", "get"),
        ] {
            assert!(role_allows(&role, "", r, verb), "{verb} {r}");
        }
        assert!(
            REST_CONTROLLERS.contains(&rk_controller_manager::ControllerName::PodGarbageCollector)
        );
    }

    /// The expand controller runs as `system:rk-controller-manager`: every
    /// request it makes is already granted, so no RBAC migration row.
    #[test]
    fn controller_manager_role_covers_expand_controller() {
        let role = controller_manager_cluster_role();
        for (r, verb) in [
            ("persistentvolumeclaims", "list"),
            ("persistentvolumeclaims", "watch"),
            ("persistentvolumeclaims", "update"),
            ("persistentvolumes", "get"),
            ("events", "create"),
        ] {
            assert!(role_allows(&role, "", r, verb), "{verb} {r}");
        }
        assert!(
            REST_CONTROLLERS
                .contains(&rk_controller_manager::ControllerName::PersistentVolumeExpander)
        );
    }

    /// The tokens controller runs as `system:rk-controller-manager`
    /// (upstream: the controller manager's own client): every request it
    /// makes is already granted, so it needs no RBAC migration row.
    #[test]
    fn controller_manager_role_covers_sa_token_controller() {
        let role = controller_manager_cluster_role();
        for (r, verb) in [
            ("secrets", "list"),
            ("secrets", "watch"),
            ("secrets", "get"),
            ("secrets", "update"),
            ("secrets", "delete"),
            ("serviceaccounts", "list"),
            ("serviceaccounts", "watch"),
            ("serviceaccounts", "get"),
        ] {
            assert!(role_allows(&role, "", r, verb), "{verb} {r}");
        }
        assert!(
            REST_CONTROLLERS.contains(&rk_controller_manager::ControllerName::ServiceAccountToken)
        );
    }

    #[test]
    fn chain_authorizer_adapter_forwards_explain_authz_and_rules_for() {
        let mut cache = RbacObjectCache::with_bootstrap_policy();
        cache.upsert_role(Role {
            metadata: ObjectMeta {
                name: "cm-reader".to_owned(),
                namespace: "demo".to_owned(),
                ..ObjectMeta::default()
            },
            rules: Some(vec![PolicyRule {
                verbs: Some(vec!["get".to_owned(), "list".to_owned()]),
                api_groups: vec![String::new()],
                resources: vec!["configmaps".to_owned()],
                ..PolicyRule::default()
            }]),
            ..Role::default()
        });
        cache.upsert_role_binding(RoleBinding {
            metadata: ObjectMeta {
                name: "reader-cm".to_owned(),
                namespace: "demo".to_owned(),
                ..ObjectMeta::default()
            },
            subjects: vec![Subject {
                kind: "ServiceAccount".to_owned(),
                name: "reader".to_owned(),
                namespace: "demo".to_owned(),
                api_group: String::new(),
            }],
            role_ref: RoleRef {
                api_group: "rbac.authorization.k8s.io".to_owned(),
                kind: "Role".to_owned(),
                name: "cm-reader".to_owned(),
            },
            ..RoleBinding::default()
        });
        let store = Arc::new(SnapshotStore::new(cache.compile()));
        let rbac = Arc::new(RbacAuthorizer::new(store));
        let chain =
            AuthorizerChain::with_privileged_group(vec![("rbac".to_owned(), rbac)]).expect("chain");
        let adapter = ChainAuthorizerAdapter { chain };

        let sa = Identity::new("system:serviceaccount:demo:reader")
            .with_group("system:serviceaccounts")
            .with_group("system:serviceaccounts:demo")
            .with_group("system:authenticated");
        let allow_attrs = AuthzAttributes {
            identity: &sa,
            verb: "list",
            resource_request: true,
            api_group: "",
            api_version: "v1",
            resource: "configmaps",
            subresource: "",
            namespace: "demo",
            name: "",
            path: "/api/v1/namespaces/demo/configmaps",
            field_selector: "",
            label_selector: "",
        };
        assert_eq!(
            adapter.explain_authz(&allow_attrs).decision,
            RbacDecision::Allow
        );

        let deny_attrs = AuthzAttributes {
            verb: "delete",
            ..allow_attrs
        };
        assert_ne!(
            adapter.explain_authz(&deny_attrs).decision,
            RbacDecision::Allow
        );

        let rules = adapter.rules_for(&sa, "demo");
        assert!(
            !rules.incomplete,
            "expected complete rule resolution: {rules:?}"
        );
        assert!(
            rules
                .resource_rules
                .iter()
                .any(|r| r.resources.iter().any(|res| res == "configmaps")),
            "expected configmaps rule in rules_for output: {rules:?}"
        );
    }

    /// F-157: only the server writes the worker settings ConfigMap.
    #[test]
    fn node_config_guard_denies_every_other_writer() {
        let mk = |user: &'static str,
                  verb: &'static str,
                  namespace: &'static str,
                  name: &'static str| {
            let user = UserInfo::new(user, &[]);
            NodeConfigGuard {
                allow_bootstrap: true,
            }
            .decide(&Attributes::new(AuthzRequest {
                user,
                verb,
                namespace,
                target: Target::Resource(ResourceAttrs {
                    group: "",
                    resource: "configmaps",
                    subresource: "",
                    name,
                }),
            }))
        };
        let name = crate::node_config::NAME;
        for verb in ["create", "update", "patch", "delete"] {
            assert_eq!(
                mk("alice", verb, "kube-system", name),
                RbacDecision::Deny,
                "{verb}"
            );
            assert_eq!(
                mk(USER_BOOTSTRAP, verb, "kube-system", name),
                RbacDecision::NoOpinion,
                "the internal publisher may {verb}"
            );
            assert_eq!(
                mk("alice", verb, "kube-system", "other"),
                RbacDecision::NoOpinion
            );
            assert_eq!(mk("alice", verb, "default", name), RbacDecision::NoOpinion);
        }
        assert_eq!(
            mk("alice", "deletecollection", "kube-system", ""),
            RbacDecision::Deny
        );
        for verb in ["get", "list", "watch"] {
            assert_eq!(
                mk("alice", verb, "kube-system", name),
                RbacDecision::NoOpinion
            );
        }
        let external = NodeConfigGuard {
            allow_bootstrap: false,
        };
        let attrs = Attributes::new(AuthzRequest {
            user: UserInfo::new(USER_BOOTSTRAP, &[]),
            verb: "update",
            namespace: "kube-system",
            target: Target::Resource(ResourceAttrs {
                group: "",
                resource: "configmaps",
                subresource: "",
                name,
            }),
        });
        assert_eq!(
            external.decide(&attrs),
            RbacDecision::Deny,
            "no HTTPS caller writes it, even as system:rk-bootstrap"
        );
    }

    /// F-157 (rc6): the decoded-name half of the reservation. A collection
    /// `POST` is authorized with an empty name, so admission rejects a
    /// create whose body (or `generateName` result) is the reserved object.
    #[test]
    fn node_config_create_guard_checks_the_decoded_name() {
        use rk_admission::{AdmissionAttributes, AdmissionObject, AdmissionOperation};
        use rk_apiserver::AdmissionPlugin as _;
        use rk_client_api::GroupVersionResource;

        let check = |op: AdmissionOperation,
                     resource: &str,
                     namespace: &str,
                     url_name: &str,
                     body_name: &str,
                     identity: Identity| {
            let mut attrs =
                AdmissionAttributes::new(GroupVersionResource::core_v1(resource), op, identity);
            namespace.clone_into(&mut attrs.namespace);
            url_name.clone_into(&mut attrs.name);
            let obj = AdmissionObject::other(ObjectMeta {
                name: body_name.to_owned(),
                namespace: namespace.to_owned(),
                ..ObjectMeta::default()
            });
            NodeConfigCreateGuard.validate(&attrs, &obj, None).is_ok()
        };
        let ns = crate::node_config::NAMESPACE;
        let name = crate::node_config::NAME;
        let alice = || Identity::new("alice").with_group(GROUP_SYSTEM_AUTHENTICATED);
        let create = AdmissionOperation::Create;
        assert!(
            !check(create, "configmaps", ns, "", name, alice()),
            "collection POST: the body names the reserved object"
        );
        assert!(!check(create, "configmaps", ns, name, name, alice()));
        assert!(
            !check(
                create,
                "configmaps",
                ns,
                "",
                name,
                Identity::new(USER_BOOTSTRAP)
            ),
            "no HTTPS caller creates it, even as system:rk-bootstrap"
        );
        assert!(
            check(
                create,
                "configmaps",
                ns,
                "",
                name,
                alice().with_group(GROUP_SYSTEM_MASTERS)
            ),
            "system:masters break-glass"
        );
        assert!(check(create, "configmaps", ns, "", "other", alice()));
        assert!(check(create, "configmaps", "default", "", name, alice()));
        assert!(check(create, "secrets", ns, "", name, alice()));
        assert!(
            check(
                AdmissionOperation::Update,
                "configmaps",
                ns,
                name,
                name,
                alice()
            ),
            "named writes are the authorization guard's"
        );
    }

    /// F-220: the single-node start's per-port slice clean-up grants are
    /// exactly `list` with the owned-slice selector and `delete` of canonical
    /// `kubernetes-<port>` names, in `default`, while the gate is active.
    #[test]
    fn bootstrap_phase_scopes_the_per_port_slice_cleanup_grants() {
        let gate = BootstrapPhaseGate::new();
        let authz = BootstrapPhaseAuthorizer { gate: gate.clone() };
        let user = UserInfo::new(USER_BOOTSTRAP, &[]);
        let owned = rk_authz::selectors::LabelSelectorAttributes {
            raw_selector: crate::bootstrap::KUBERNETES_OWNED_SLICES_SELECTOR.to_owned(),
            requirements: Vec::new(),
        };
        let other = rk_authz::selectors::LabelSelectorAttributes {
            raw_selector: "kubernetes.io/service-name=kubernetes".to_owned(),
            requirements: Vec::new(),
        };
        let decide =
            |verb: &'static str,
             resource: &'static str,
             ns: &'static str,
             name: &'static str,
             sel: Option<&rk_authz::selectors::LabelSelectorAttributes>| {
                let group = if resource == "endpointslices" {
                    "discovery.k8s.io"
                } else {
                    ""
                };
                let mut attrs = Attributes::new(AuthzRequest {
                    user,
                    verb,
                    namespace: ns,
                    target: Target::Resource(ResourceAttrs {
                        group,
                        resource,
                        subresource: "",
                        name,
                    }),
                });
                attrs.label_selector = sel;
                authz.decide(&attrs) == RbacDecision::Allow
            };
        let es = "endpointslices";
        assert!(!decide("list", es, "default", "", Some(&owned)), "gated");
        assert!(!decide("delete", es, "default", "kubernetes-7443", None));
        let _active = gate.activate();
        assert!(decide("list", es, "default", "", Some(&owned)));
        assert!(decide("delete", es, "default", "kubernetes-7443", None));
        // Other selectors, namespaces, resources and verbs stay denied.
        assert!(!decide("list", es, "default", "", None));
        assert!(!decide("list", es, "default", "", Some(&other)));
        assert!(!decide("list", es, "kube-system", "", Some(&owned)));
        assert!(!decide("list", es, "", "", Some(&owned)));
        assert!(!decide("list", "endpoints", "default", "", Some(&owned)));
        for verb in ["watch", "deletecollection"] {
            assert!(!decide(verb, es, "default", "", Some(&owned)), "{verb}");
        }
        // Other names and namespaces stay denied for delete.
        for name in [
            "kubernetes-07443",
            "kubernetes-x",
            "kubernetes-",
            "kube-7443",
            "other",
        ] {
            assert!(!decide("delete", es, "default", name, None), "{name}");
        }
        assert!(!decide(
            "delete",
            es,
            "kube-system",
            "kubernetes-7443",
            None
        ));
        assert!(!decide(
            "delete",
            "endpoints",
            "default",
            "kubernetes-7443",
            None
        ));
        assert!(!decide(
            "delete",
            "services",
            "default",
            "kubernetes-7443",
            None
        ));
        // The per-port names get nothing but delete.
        for verb in ["get", "create", "update", "patch"] {
            assert!(
                !decide(verb, es, "default", "kubernetes-7443", None),
                "{verb}"
            );
        }
    }

    /// F-234: the single-node start may create core Events in `default`
    /// (the `EndpointSliceConflict` Warning) and, F-250, in `kube-system`
    /// (the CoreDNS add-on's `CorefileRoutingUnchecked` Warning), and nothing
    /// else on Events, only while the gate is active.
    #[test]
    fn bootstrap_phase_grants_only_event_create_in_default_and_kube_system() {
        let gate = BootstrapPhaseGate::new();
        let authz = BootstrapPhaseAuthorizer { gate: gate.clone() };
        let decide_res = |resource: &'static str, ns: &'static str| {
            let attrs = Attributes::new(AuthzRequest {
                user: UserInfo::new(USER_BOOTSTRAP, &[]),
                verb: "create",
                namespace: ns,
                target: Target::Resource(ResourceAttrs {
                    group: "",
                    resource,
                    subresource: "",
                    name: "",
                }),
            });
            authz.decide(&attrs) == RbacDecision::Allow
        };
        let decide = |user: &'static str,
                      verb: &'static str,
                      group: &'static str,
                      ns: &'static str,
                      name: &'static str| {
            let attrs = Attributes::new(AuthzRequest {
                user: UserInfo::new(user, &[]),
                verb,
                namespace: ns,
                target: Target::Resource(ResourceAttrs {
                    group,
                    resource: "events",
                    subresource: "",
                    name,
                }),
            });
            authz.decide(&attrs) == RbacDecision::Allow
        };
        assert!(
            !decide(USER_BOOTSTRAP, "create", "", "default", ""),
            "gated"
        );
        let _active = gate.activate();
        assert!(decide(USER_BOOTSTRAP, "create", "", "default", ""));
        assert!(!decide("someone", "create", "", "default", ""));
        assert!(decide(USER_BOOTSTRAP, "create", "", "kube-system", ""));
        assert!(!decide("someone", "create", "", "kube-system", ""));
        assert!(!decide(USER_BOOTSTRAP, "create", "", "kube-system", "x"));
        for ns in ["default", "kube-system"] {
            assert!(!decide(USER_BOOTSTRAP, "create", "events.k8s.io", ns, ""));
        }
        for verb in ["get", "list", "watch", "update", "patch", "delete"] {
            for ns in ["default", "kube-system"] {
                assert!(!decide(USER_BOOTSTRAP, verb, "", ns, ""), "{verb} {ns}");
                assert!(
                    !decide(USER_BOOTSTRAP, verb, "", ns, "kubernetes.x"),
                    "{verb} {ns}"
                );
            }
        }
        // Never outside those two (cluster scope included), and the grant
        // adds no other resource there.
        for ns in ["", "kube-public", "other"] {
            assert!(
                !decide(USER_BOOTSTRAP, "create", "", ns, ""),
                "events in {ns:?}"
            );
        }
        for resource in ["pods", "secrets", "configmaps", "nodes", "leases"] {
            assert!(
                !decide_res(resource, "default"),
                "create {resource} in default"
            );
        }
    }

    #[test]
    fn bootstrap_phase_allows_only_the_named_coredns_addon_objects() {
        let gate = BootstrapPhaseGate::new();
        let authz = BootstrapPhaseAuthorizer { gate: gate.clone() };
        let user = UserInfo::new(USER_BOOTSTRAP, &[]);
        let mk = |verb: &'static str,
                  group: &'static str,
                  resource: &'static str,
                  namespace: &'static str,
                  name: &'static str| {
            Attributes::new(AuthzRequest {
                user,
                verb,
                namespace,
                target: Target::Resource(ResourceAttrs {
                    group,
                    resource,
                    subresource: "",
                    name,
                }),
            })
        };
        let inactive = mk("create", "", "configmaps", "kube-system", "");
        assert_eq!(authz.decide(&inactive), RbacDecision::NoOpinion);
        let _active = gate.activate();
        for (verb, group, resource, name) in [
            ("create", "", "configmaps", ""),
            ("get", "", "configmaps", "coredns"),
            ("create", "apps", "deployments", ""),
            ("get", "apps", "deployments", "coredns"),
            ("create", "", "services", ""),
            ("get", "", "services", "kube-dns"),
            // F-156: a standalone restart rewrites the worker settings.
            ("get", "", "configmaps", crate::node_config::NAME),
            ("update", "", "configmaps", crate::node_config::NAME),
        ] {
            assert_eq!(
                authz.decide(&mk(verb, group, resource, "kube-system", name)),
                RbacDecision::Allow,
                "{verb} {resource}/{name}"
            );
        }
        for denied in [
            mk("create", "", "configmaps", "default", ""),
            mk("get", "", "configmaps", "kube-system", "other"),
            mk("get", "", "configmaps", "kube-system", ""),
            mk("update", "", "configmaps", "kube-system", "coredns"),
            mk("update", "apps", "deployments", "kube-system", "coredns"),
            mk("update", "", "configmaps", "kube-system", "other"),
            mk(
                "update",
                "",
                "configmaps",
                "default",
                crate::node_config::NAME,
            ),
            mk(
                "patch",
                "",
                "configmaps",
                "kube-system",
                crate::node_config::NAME,
            ),
            mk(
                "delete",
                "",
                "configmaps",
                "kube-system",
                crate::node_config::NAME,
            ),
            mk("create", "", "secrets", "kube-system", ""),
            mk("create", "", "pods", "kube-system", ""),
        ] {
            assert_eq!(
                authz.decide(&denied),
                RbacDecision::NoOpinion,
                "unexpected allow for {denied:?}"
            );
        }
    }

    #[test]
    fn agent_join_lets_nodes_get_only_the_published_node_config() {
        let nodes = vec!["system:nodes".to_owned(), "system:authenticated".to_owned()];
        let authenticated = vec!["system:authenticated".to_owned()];
        let bootstrappers = vec![rk_authn::GROUP_SYSTEM_BOOTSTRAPPERS.to_owned()];
        let node = UserInfo::new("system:node:w1", &nodes);
        let not_node = UserInfo::new("system:node:w1", &authenticated);
        let bootstrapper = UserInfo::new("system:bootstrap:abcdef", &bootstrappers);
        fn mk<'a>(
            user: UserInfo<'a>,
            verb: &'static str,
            namespace: &'static str,
            name: &'static str,
        ) -> Attributes<'a> {
            Attributes::new(AuthzRequest {
                user,
                verb,
                namespace,
                target: Target::Resource(ResourceAttrs {
                    group: "",
                    resource: "configmaps",
                    subresource: "",
                    name,
                }),
            })
        }
        let ns = crate::node_config::NAMESPACE;
        let name = crate::node_config::NAME;
        assert_eq!(
            AgentJoinAuthorizer.decide(&mk(node, "get", ns, name)),
            RbacDecision::Allow
        );
        for denied in [
            mk(node, "list", ns, ""),
            mk(node, "watch", ns, name),
            mk(node, "update", ns, name),
            mk(node, "get", ns, "coredns"),
            mk(node, "get", "default", name),
            mk(not_node, "get", ns, name),
            mk(bootstrapper, "get", ns, name),
        ] {
            assert_eq!(
                AgentJoinAuthorizer.decide(&denied),
                RbacDecision::NoOpinion,
                "unexpected allow for {denied:?}"
            );
        }
    }

    #[test]
    fn agent_join_lets_nodes_impersonate_only_the_local_csi_provisioner() {
        let nodes = vec!["system:nodes".to_owned(), "system:authenticated".to_owned()];
        let authenticated = vec!["system:authenticated".to_owned()];
        let node = UserInfo::new("system:node:w1", &nodes);
        let not_node = UserInfo::new("system:node:w1", &authenticated);
        let human = UserInfo::new("alice", &nodes);
        fn mk<'a>(user: UserInfo<'a>, name: &'a str) -> Attributes<'a> {
            Attributes::new(AuthzRequest {
                user,
                verb: "impersonate",
                namespace: "",
                target: Target::Resource(ResourceAttrs {
                    group: "",
                    resource: "users",
                    subresource: "",
                    name,
                }),
            })
        }
        let target = crate::csi_provisioner::USER_LOCAL_CSI_PROVISIONER;
        assert_eq!(
            AgentJoinAuthorizer.decide(&mk(node, target)),
            RbacDecision::Allow
        );
        for denied in [
            mk(node, "admin"),
            mk(node, "system:serviceaccount:kube-system:default"),
            mk(not_node, target),
            mk(human, target),
        ] {
            assert_eq!(
                AgentJoinAuthorizer.decide(&denied),
                RbacDecision::NoOpinion,
                "unexpected allow for {denied:?}"
            );
        }
    }

    #[test]
    fn rc16fb_01_csr_controller_signs_but_never_approves_apiserver_client() {
        let groups = vec!["system:authenticated".to_owned()];
        let ctrl = UserInfo::new(CSR_CONTROLLER_USER, &groups);
        let other = UserInfo::new("alice", &groups);
        fn mk<'a>(user: UserInfo<'a>, verb: &'static str, name: &'static str) -> Attributes<'a> {
            Attributes::new(AuthzRequest {
                user,
                verb,
                namespace: "",
                target: Target::Resource(ResourceAttrs {
                    group: "certificates.k8s.io",
                    resource: "signers",
                    subresource: "",
                    name,
                }),
            })
        }
        let client = rk_authn::SIGNER_KUBE_APISERVER_CLIENT;
        let kubelet = rk_authn::SIGNER_KUBE_APISERVER_CLIENT_KUBELET;
        let serving = rk_authn::SIGNER_KUBELET_SERVING;
        for allowed in [
            mk(ctrl, "sign", client),
            mk(ctrl, "sign", kubelet),
            mk(ctrl, "sign", serving),
            mk(ctrl, "approve", kubelet),
            mk(ctrl, "approve", serving),
        ] {
            assert_eq!(
                AgentJoinAuthorizer.decide(&allowed),
                RbacDecision::Allow,
                "unexpected deny for {allowed:?}"
            );
        }
        for denied in [
            mk(ctrl, "approve", client),
            mk(ctrl, "sign", "kubernetes.io/legacy-unknown"),
            mk(ctrl, "sign", "example.com/custom"),
            mk(ctrl, "attest", client),
            mk(other, "sign", client),
        ] {
            assert_eq!(
                AgentJoinAuthorizer.decide(&denied),
                RbacDecision::NoOpinion,
                "unexpected allow for {denied:?}"
            );
        }
    }

    #[test]
    fn bootstrap_cluster_role_has_no_persisted_endpoints_or_priorityclasses() {
        let role = bootstrap_cluster_role();
        for verb in [
            "create", "get", "update", "patch", "delete", "list", "watch",
        ] {
            assert!(
                !role_allows(&role, "", "endpoints", verb),
                "persisted system:rk-bootstrap must not grant {verb} on endpoints"
            );
            assert!(
                !role_allows(&role, "scheduling.k8s.io", "priorityclasses", verb),
                "persisted system:rk-bootstrap must not grant {verb} on priorityclasses"
            );
        }

        let gate = BootstrapPhaseGate::new();
        let authz = BootstrapPhaseAuthorizer { gate: gate.clone() };
        let user = UserInfo::new(USER_BOOTSTRAP, &[]);
        let mk = |verb: &'static str,
                  group: &'static str,
                  resource: &'static str,
                  namespace: &'static str,
                  name: &'static str| {
            Attributes::new(AuthzRequest {
                user,
                verb,
                namespace,
                target: Target::Resource(ResourceAttrs {
                    group,
                    resource,
                    subresource: "",
                    name,
                }),
            })
        };

        // Inactive gate denies everything.
        assert_eq!(
            authz.decide(&mk("create", "", "endpoints", "default", "")),
            RbacDecision::NoOpinion
        );

        let _active = gate.activate();
        // Allowed exact bootstrap targets during active phase.
        assert_eq!(
            authz.decide(&mk("create", "", "endpoints", "default", "")),
            RbacDecision::Allow
        );
        assert_eq!(
            authz.decide(&mk("get", "", "endpoints", "default", "kubernetes")),
            RbacDecision::Allow
        );
        assert_eq!(
            authz.decide(&mk("update", "", "endpoints", "default", "kubernetes")),
            RbacDecision::Allow
        );
        assert_eq!(
            authz.decide(&mk(
                "delete",
                "discovery.k8s.io",
                "endpointslices",
                "default",
                "kubernetes"
            )),
            RbacDecision::Allow
        );
        assert_eq!(
            authz.decide(&mk(
                "create",
                "scheduling.k8s.io",
                "priorityclasses",
                "",
                ""
            )),
            RbacDecision::Allow
        );
        assert_eq!(
            authz.decide(&mk(
                "get",
                "scheduling.k8s.io",
                "priorityclasses",
                "",
                "system-cluster-critical"
            )),
            RbacDecision::Allow
        );
        // Unrelated names, namespaces, or empty names on get/update/delete are denied.
        for denied in [
            mk("get", "", "endpoints", "default", ""),
            mk("update", "", "endpoints", "default", ""),
            mk("get", "", "endpoints", "default", "other"),
            mk("create", "", "endpoints", "kube-public", ""),
            mk(
                "delete",
                "discovery.k8s.io",
                "endpointslices",
                "default",
                "",
            ),
            mk(
                "delete",
                "discovery.k8s.io",
                "endpointslices",
                "default",
                "other",
            ),
            mk("get", "scheduling.k8s.io", "priorityclasses", "", ""),
            mk("get", "scheduling.k8s.io", "priorityclasses", "", "custom"),
        ] {
            assert_eq!(
                authz.decide(&denied),
                RbacDecision::NoOpinion,
                "unexpected allow for {denied:?}"
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn strip_r1_bootstrap_role_grants_narrows_r1_and_preserves_admin_edits() {
        let mut r1_rules = vec![
            PolicyRule {
                verbs: Some(vec!["create".to_owned(), "get".to_owned()]),
                api_groups: vec![String::new()],
                resources: vec!["namespaces".to_owned(), "serviceaccounts".to_owned()],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
            PolicyRule {
                verbs: Some(vec![
                    "create".to_owned(),
                    "get".to_owned(),
                    "update".to_owned(),
                ]),
                api_groups: vec![String::new()],
                resources: vec!["endpoints".to_owned(), "services".to_owned()],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
            PolicyRule {
                verbs: Some(vec![
                    "create".to_owned(),
                    "get".to_owned(),
                    "update".to_owned(),
                ]),
                api_groups: vec!["discovery.k8s.io".to_owned()],
                resources: vec!["endpointslices".to_owned()],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
            PolicyRule {
                verbs: Some(vec!["create".to_owned(), "get".to_owned()]),
                api_groups: vec!["scheduling.k8s.io".to_owned()],
                resources: vec!["priorityclasses".to_owned()],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
        ];
        assert!(strip_r1_bootstrap_role_grants(&mut r1_rules));
        assert_eq!(Some(r1_rules.clone()), bootstrap_cluster_role().rules);
        assert!(
            !strip_r1_bootstrap_role_grants(&mut r1_rules),
            "second pass must be a no-op"
        );

        // Admin-added custom rule, extra resource in R1 rule, and named/custom-verb rules
        // are all preserved while ONLY R1 endpoints & priorityclasses are stripped.
        let custom_cm = PolicyRule {
            verbs: Some(vec!["get".to_owned()]),
            api_groups: vec![String::new()],
            resources: vec!["configmaps".to_owned()],
            resource_names: Vec::new(),
            non_resource_urls: Vec::new(),
        };
        let custom_named_ep = PolicyRule {
            verbs: Some(vec!["get".to_owned()]),
            api_groups: vec![String::new()],
            resources: vec!["endpoints".to_owned()],
            resource_names: vec!["custom-ep".to_owned()],
            non_resource_urls: Vec::new(),
        };
        let custom_pc_list = PolicyRule {
            verbs: Some(vec!["list".to_owned(), "watch".to_owned()]),
            api_groups: vec!["scheduling.k8s.io".to_owned()],
            resources: vec!["priorityclasses".to_owned()],
            resource_names: Vec::new(),
            non_resource_urls: Vec::new(),
        };
        // Mixed admin-edited rules: adding an extra verb (`list`) to the R1
        // `services`/`endpoints` rule or to `scheduling.k8s.io/priorityclasses`
        // MUST split the rule so `create`/`get`/`update` on `endpoints` and
        // `priorityclasses` are stripped while `list` on both, all verbs on
        // `services`/`events` and other apiGroups, and unrelated rules stay intact.
        let mut mixed = vec![
            PolicyRule {
                verbs: Some(vec![
                    "create".to_owned(),
                    "get".to_owned(),
                    "update".to_owned(),
                    "list".to_owned(),
                ]),
                api_groups: vec![String::new()],
                resources: vec![
                    "endpoints".to_owned(),
                    "services".to_owned(),
                    "events".to_owned(),
                ],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
            PolicyRule {
                verbs: Some(vec![
                    "create".to_owned(),
                    "get".to_owned(),
                    "update".to_owned(),
                    "list".to_owned(),
                ]),
                api_groups: vec!["scheduling.k8s.io".to_owned(), "policy".to_owned()],
                resources: vec![
                    "priorityclasses".to_owned(),
                    "poddisruptionbudgets".to_owned(),
                ],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
            custom_cm.clone(),
            custom_named_ep.clone(),
            custom_pc_list.clone(),
        ];
        assert!(strip_r1_bootstrap_role_grants(&mut mixed));
        assert!(
            !strip_r1_bootstrap_role_grants(&mut mixed),
            "second pass on split mixed rules must be a no-op"
        );
        let allows = |rules: &[PolicyRule], group: &str, resource: &str, verb: &str| {
            rules.iter().any(|r| {
                r.resource_names.is_empty()
                    && r.non_resource_urls.is_empty()
                    && r.api_groups.iter().any(|g| g == group)
                    && r.resources.iter().any(|res| res == resource)
                    && r.verbs.iter().flatten().any(|v| v == verb)
            })
        };
        for verb in ["create", "get", "update"] {
            assert!(
                !allows(&mixed, "", "endpoints", verb),
                "R1 {verb} on endpoints must be stripped even when admin added list: {mixed:?}"
            );
            assert!(
                !allows(&mixed, "scheduling.k8s.io", "priorityclasses", verb),
                "R1 {verb} on priorityclasses must be stripped even when admin added list: {mixed:?}"
            );
        }
        assert!(allows(&mixed, "", "endpoints", "list"));
        assert!(allows(
            &mixed,
            "scheduling.k8s.io",
            "priorityclasses",
            "list"
        ));
        assert!(allows(
            &mixed,
            "scheduling.k8s.io",
            "priorityclasses",
            "watch"
        ));
        for verb in ["create", "get", "update", "list"] {
            assert!(allows(&mixed, "", "services", verb));
            assert!(allows(&mixed, "", "events", verb));
            assert!(allows(
                &mixed,
                "scheduling.k8s.io",
                "poddisruptionbudgets",
                verb
            ));
            assert!(allows(&mixed, "policy", "priorityclasses", verb));
            assert!(allows(&mixed, "policy", "poddisruptionbudgets", verb));
        }
        assert!(mixed.contains(&custom_cm));
        assert!(mixed.contains(&custom_named_ep));
        assert!(mixed.contains(&custom_pc_list));
    }

    /// `(verb, api_group, resource, subresource, namespace, name)`.
    type CorednsReq = (
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
    );

    fn coredns_allows(identity: &Identity, req: CorednsReq) -> bool {
        let (verb, api_group, resource, subresource, namespace, name) = req;
        CorednsAddonAuthorizer.authorize(&AuthzAttributes {
            identity,
            verb,
            resource_request: true,
            api_group,
            api_version: "",
            resource,
            subresource,
            namespace,
            name,
            path: "",
            field_selector: "",
            label_selector: "",
        }) == ApiDecision::Allow
    }

    /// Each case is `(as_admin, expected_allow, request)`; `as_admin: false`
    /// is the bootstrap identity.
    fn assert_coredns_cases(cases: &[(bool, bool, CorednsReq)]) {
        let boot = bootstrap_identity();
        let admin = Identity::default();
        for &(as_admin, want, req) in cases {
            let who = if as_admin { &admin } else { &boot };
            assert_eq!(coredns_allows(who, req), want, "admin={as_admin} {req:?}");
        }
    }

    #[test]
    fn coredns_addon_authorizer_allows_only_the_named_kube_system_objects() {
        let mut cases = Vec::new();
        for (g, r, n) in [
            ("", "serviceaccounts", "coredns"),
            ("", "configmaps", "coredns"),
            ("apps", "deployments", "coredns"),
            ("", "services", "kube-dns"),
        ] {
            for verb in ["get", "create"] {
                cases.extend([
                    (false, true, (verb, g, r, "", "kube-system", n)),
                    (true, false, (verb, g, r, "", "kube-system", n)),
                    (false, false, (verb, g, r, "", "default", n)),
                    (false, false, (verb, g, r, "", "kube-system", "other")),
                    (false, false, (verb, g, r, "status", "kube-system", n)),
                ]);
            }
            cases.push((false, true, ("create", g, r, "", "kube-system", "")));
            cases.push((false, false, ("create", g, r, "", "default", "")));
            for verb in ["update", "patch", "delete", "list", "watch", "escalate"] {
                cases.push((false, false, (verb, g, r, "", "kube-system", n)));
            }
        }
        // `deployments` only in `apps`; no other kube-system resource.
        cases.extend([
            (
                false,
                false,
                ("create", "", "deployments", "", "kube-system", "coredns"),
            ),
            (
                false,
                false,
                ("get", "", "secrets", "", "kube-system", "coredns"),
            ),
            (
                false,
                false,
                ("get", "", "pods", "", "kube-system", "coredns"),
            ),
        ]);
        // F-250: the K3s `coredns-custom` ConfigMap is read only, and the
        // `CorefileRoutingUnchecked` Event is a kube-system collection POST.
        let custom = crate::coredns::IMPORT_CONFIG_MAP;
        cases.push((
            false,
            true,
            ("get", "", "configmaps", "", "kube-system", custom),
        ));
        cases.push((
            true,
            false,
            ("get", "", "configmaps", "", "kube-system", custom),
        ));
        cases.push((
            false,
            false,
            ("get", "", "configmaps", "", "default", custom),
        ));
        for verb in ["create", "update", "patch", "delete", "list", "watch"] {
            cases.push((
                false,
                false,
                (verb, "", "configmaps", "", "kube-system", custom),
            ));
        }
        cases.push((false, true, ("create", "", "events", "", "kube-system", "")));
        cases.push((true, false, ("create", "", "events", "", "kube-system", "")));
        cases.push((false, false, ("create", "", "events", "", "default", "")));
        cases.push((
            false,
            false,
            ("create", "", "events", "", "kube-system", "x"),
        ));
        for verb in ["get", "update", "patch", "delete", "list"] {
            cases.push((false, false, (verb, "", "events", "", "kube-system", "x")));
        }
        assert_coredns_cases(&cases);
    }

    #[test]
    fn coredns_addon_authorizer_allows_only_the_named_cluster_rbac() {
        const RBAC: &str = "rbac.authorization.k8s.io";
        let mut cases = Vec::new();
        for r in ["clusterroles", "clusterrolebindings"] {
            for verb in ["get", "create", "update"] {
                cases.extend([
                    (false, true, (verb, RBAC, r, "", "", "system:coredns")),
                    (false, false, (verb, RBAC, r, "", "", "cluster-admin")),
                    (true, false, (verb, RBAC, r, "", "", "system:coredns")),
                    (
                        false,
                        false,
                        (verb, RBAC, r, "", "kube-system", "system:coredns"),
                    ),
                ]);
            }
            // Never an unnamed (collection POST) RBAC create.
            cases.push((false, false, ("create", RBAC, r, "", "", "")));
            for verb in ["patch", "delete", "list", "watch"] {
                cases.push((false, false, (verb, RBAC, r, "", "", "system:coredns")));
            }
        }
        for verb in ["bind", "escalate"] {
            cases.extend([
                (
                    false,
                    true,
                    (verb, RBAC, "clusterroles", "", "", "system:coredns"),
                ),
                (false, false, (verb, RBAC, "clusterroles", "", "", "")),
                (
                    false,
                    false,
                    (verb, RBAC, "clusterroles", "", "", "cluster-admin"),
                ),
                (
                    false,
                    false,
                    (verb, RBAC, "roles", "", "kube-system", "system:coredns"),
                ),
                (
                    false,
                    false,
                    (verb, RBAC, "clusterrolebindings", "", "", "system:coredns"),
                ),
            ]);
        }
        cases.extend([
            (
                false,
                false,
                ("create", RBAC, "roles", "", "kube-system", ""),
            ),
            (
                false,
                false,
                ("create", RBAC, "rolebindings", "", "kube-system", ""),
            ),
        ]);
        assert_coredns_cases(&cases);
    }

    #[test]
    fn kubernetes_service_endpoints_authorizer_scopes_the_per_port_slices() {
        let authz = KubernetesServiceEndpointsAuthorizer;
        let boot = bootstrap_identity();
        let allowed = |verb: &str, resource: &str, ns: &str, name: &str, selector: &str| {
            authz.authorize(&AuthzAttributes {
                identity: &boot,
                verb,
                resource_request: true,
                api_group: if resource == "endpointslices" {
                    "discovery.k8s.io"
                } else {
                    ""
                },
                api_version: "",
                resource,
                subresource: "",
                namespace: ns,
                name,
                path: "",
                field_selector: "",
                label_selector: selector,
            }) == ApiDecision::Allow
        };
        let sel = crate::bootstrap::KUBERNETES_OWNED_SLICES_SELECTOR;
        for verb in ["get", "create", "update", "delete"] {
            assert!(allowed(
                verb,
                "endpointslices",
                "default",
                "kubernetes-7443",
                ""
            ));
            for name in [
                "kubernetes-07443",
                "kubernetes-x",
                "kubernetes-",
                "kube-7443",
            ] {
                assert!(
                    !allowed(verb, "endpointslices", "default", name, ""),
                    "{verb} {name}"
                );
            }
            assert!(!allowed(
                verb,
                "endpointslices",
                "kube-system",
                "kubernetes-7443",
                ""
            ));
            assert!(!allowed(
                verb,
                "endpoints",
                "default",
                "kubernetes-7443",
                ""
            ));
            assert!(!allowed(verb, "services", "default", "kubernetes-7443", ""));
        }
        assert!(allowed("list", "endpointslices", "default", "", sel));
        assert!(!allowed("list", "endpointslices", "default", "", ""));
        assert!(!allowed(
            "list",
            "endpointslices",
            "default",
            "",
            "kubernetes.io/service-name=kubernetes"
        ));
        assert!(!allowed("list", "endpointslices", "kube-system", "", sel));
        assert!(!allowed("list", "endpointslices", "", "", sel));
        assert!(!allowed("list", "endpoints", "default", "", sel));
        assert!(!allowed("watch", "endpointslices", "default", "", sel));
        assert!(!allowed(
            "deletecollection",
            "endpointslices",
            "default",
            "",
            sel
        ));
    }

    /// F-221: the loopback may only create core Events in `default` (the
    /// `EndpointSliceConflict` Warning), nothing else on Events.
    #[test]
    fn kubernetes_service_endpoints_authorizer_scopes_the_conflict_event() {
        let boot = bootstrap_identity();
        let allowed = |verb: &str, group: &str, resource: &str, ns: &str, name: &str| {
            KubernetesServiceEndpointsAuthorizer.authorize(&AuthzAttributes {
                identity: &boot,
                verb,
                resource_request: true,
                api_group: group,
                api_version: "",
                resource,
                subresource: "",
                namespace: ns,
                name,
                path: "",
                field_selector: "",
                label_selector: "",
            }) == ApiDecision::Allow
        };
        assert!(allowed("create", "", "events", "default", ""));
        for verb in ["get", "list", "watch", "update", "patch", "delete"] {
            assert!(!allowed(verb, "", "events", "default", ""), "{verb}");
            assert!(
                !allowed(verb, "", "events", "default", "kubernetes.x"),
                "{verb}"
            );
        }
        assert!(!allowed("create", "", "events", "default", "kubernetes.x"));
        assert!(!allowed("create", "", "events", "kube-system", ""));
        assert!(!allowed("create", "", "events", "", ""));
        assert!(!allowed("create", "events.k8s.io", "events", "default", ""));
        let anon = Identity::new("system:anonymous");
        let other = KubernetesServiceEndpointsAuthorizer.authorize(&AuthzAttributes {
            identity: &anon,
            verb: "create",
            resource_request: true,
            api_group: "",
            api_version: "",
            resource: "events",
            subresource: "",
            namespace: "default",
            name: "",
            path: "",
            field_selector: "",
            label_selector: "",
        });
        assert!(other != ApiDecision::Allow, "only system:rk-bootstrap");
    }

    #[test]
    fn kubernetes_service_endpoints_authorizer_is_strictly_scoped() {
        let authz = KubernetesServiceEndpointsAuthorizer;
        let boot = bootstrap_identity();
        let admin = Identity::default();
        let allowed = |identity: &Identity,
                       verb: &str,
                       api_group: &str,
                       resource: &str,
                       subresource: &str,
                       namespace: &str,
                       name: &str| {
            authz.authorize(&AuthzAttributes {
                identity,
                verb,
                resource_request: true,
                api_group,
                api_version: "",
                resource,
                subresource,
                namespace,
                name,
                path: "",
                field_selector: "",
                label_selector: "",
            }) == ApiDecision::Allow
        };
        for (group, resource) in [
            ("", "services"),
            ("", "endpoints"),
            ("discovery.k8s.io", "endpointslices"),
        ] {
            for verb in ["get", "create", "update"] {
                assert!(
                    allowed(&boot, verb, group, resource, "", "default", "kubernetes"),
                    "{verb} {resource}"
                );
                // Never for other identities, names, namespaces, or subresources.
                assert!(!allowed(
                    &admin,
                    verb,
                    group,
                    resource,
                    "",
                    "default",
                    "kubernetes"
                ));
                assert!(!allowed(
                    &boot, verb, group, resource, "", "default", "other"
                ));
                assert!(!allowed(
                    &boot,
                    verb,
                    group,
                    resource,
                    "",
                    "kube-system",
                    "kubernetes"
                ));
                assert!(!allowed(
                    &boot,
                    verb,
                    group,
                    resource,
                    "status",
                    "default",
                    "kubernetes"
                ));
            }
            assert!(allowed(&boot, "create", group, resource, "", "default", ""));
            for verb in ["list", "watch", "patch", "deletecollection"] {
                assert!(
                    !allowed(&boot, verb, group, resource, "", "default", "kubernetes"),
                    "{verb}"
                );
            }
        }
        assert!(allowed(
            &boot,
            "delete",
            "discovery.k8s.io",
            "endpointslices",
            "",
            "default",
            "kubernetes"
        ));
        assert!(!allowed(
            &boot,
            "delete",
            "",
            "services",
            "",
            "default",
            "kubernetes"
        ));
        assert!(!allowed(
            &boot,
            "delete",
            "",
            "endpoints",
            "",
            "default",
            "kubernetes"
        ));
        assert!(!allowed(
            &boot,
            "get",
            "",
            "secrets",
            "",
            "default",
            "kubernetes"
        ));
        assert!(!allowed(
            &boot,
            "update",
            "rbac.authorization.k8s.io",
            "clusterroles",
            "",
            "",
            "kubernetes"
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn kubernetes_slice_reconciler_authorizer_is_strictly_scoped() {
        let authz = KubernetesSliceReconcilerAuthorizer;
        let boot = bootstrap_identity();
        let admin = Identity::default();
        let check = |identity: &Identity,
                     verb: &str,
                     api_group: &str,
                     resource: &str,
                     subresource: &str,
                     namespace: &str,
                     name: &str| {
            authz.authorize(&AuthzAttributes {
                identity,
                verb,
                resource_request: true,
                api_group,
                api_version: "v1",
                resource,
                subresource,
                namespace,
                name,
                path: "",
                field_selector: "",
                label_selector: "",
            })
        };

        for verb in ["get", "create", "update", "delete"] {
            assert_eq!(
                check(
                    &boot,
                    verb,
                    "discovery.k8s.io",
                    "endpointslices",
                    "",
                    "default",
                    "kubernetes"
                ),
                ApiDecision::Allow,
                "boot {verb} default/kubernetes EndpointSlice must be allowed"
            );
        }
        assert_eq!(
            check(
                &boot,
                "create",
                "discovery.k8s.io",
                "endpointslices",
                "",
                "default",
                ""
            ),
            ApiDecision::Allow,
            "REST create on collection (empty name) must be allowed"
        );

        let denied_cases = [
            (
                &boot,
                "list",
                "discovery.k8s.io",
                "endpointslices",
                "",
                "default",
                "",
            ),
            (
                &boot,
                "watch",
                "discovery.k8s.io",
                "endpointslices",
                "",
                "default",
                "kubernetes",
            ),
            (
                &boot,
                "patch",
                "discovery.k8s.io",
                "endpointslices",
                "",
                "default",
                "kubernetes",
            ),
            (
                &boot,
                "get",
                "discovery.k8s.io",
                "endpointslices",
                "",
                "default",
                "other",
            ),
            (
                &boot,
                "get",
                "discovery.k8s.io",
                "endpointslices",
                "",
                "kube-system",
                "kubernetes",
            ),
            (
                &boot,
                "get",
                "discovery.k8s.io",
                "endpointslices",
                "status",
                "default",
                "kubernetes",
            ),
            (&boot, "get", "", "endpoints", "", "default", "kubernetes"),
            (
                &boot,
                "create",
                "rbac.authorization.k8s.io",
                "clusterroles",
                "",
                "",
                "system:rk-bootstrap",
            ),
            (
                &admin,
                "get",
                "discovery.k8s.io",
                "endpointslices",
                "",
                "default",
                "kubernetes",
            ),
        ];
        for (id, verb, grp, res, sub, ns, name) in denied_cases {
            assert!(
                matches!(
                    check(id, verb, grp, res, sub, ns, name),
                    ApiDecision::Deny(_)
                ),
                "unexpected allow for ({verb}, {grp}/{res}/{sub}, {ns}/{name})"
            );
        }
        let non_resource = AuthzAttributes {
            identity: &boot,
            verb: "get",
            resource_request: false,
            api_group: "",
            api_version: "",
            resource: "",
            subresource: "",
            namespace: "",
            name: "",
            path: "/readyz",
            field_selector: "",
            label_selector: "",
        };
        assert!(matches!(
            authz.authorize(&non_resource),
            ApiDecision::Deny(_)
        ));
    }

    #[test]
    fn default_service_cidr_authorizers_are_strictly_scoped() {
        let role = bootstrap_cluster_role();
        for verb in [
            "create", "get", "update", "patch", "delete", "list", "watch",
        ] {
            assert!(
                !role_allows(&role, "networking.k8s.io", "servicecidrs", verb),
                "persisted system:rk-bootstrap must not grant {verb} on servicecidrs"
            );
        }

        // Startup-only BootstrapPhaseAuthorizer: gated and scoped to `kubernetes`.
        let gate = BootstrapPhaseGate::new();
        let phase = BootstrapPhaseAuthorizer { gate: gate.clone() };
        let user = UserInfo::new(USER_BOOTSTRAP, &[]);
        let mk_phase = |verb: &'static str,
                        subresource: &'static str,
                        namespace: &'static str,
                        name: &'static str| {
            Attributes::new(AuthzRequest {
                user,
                verb,
                namespace,
                target: Target::Resource(ResourceAttrs {
                    group: "networking.k8s.io",
                    resource: "servicecidrs",
                    subresource,
                    name,
                }),
            })
        };
        assert_eq!(
            phase.decide(&mk_phase("create", "", "", "")),
            RbacDecision::NoOpinion
        );
        {
            let _active = gate.activate();
            assert_eq!(
                phase.decide(&mk_phase("create", "", "", "")),
                RbacDecision::Allow
            );
            assert_eq!(
                phase.decide(&mk_phase("create", "", "", "kubernetes")),
                RbacDecision::Allow
            );
            assert_eq!(
                phase.decide(&mk_phase("get", "", "", "kubernetes")),
                RbacDecision::Allow
            );
            assert_eq!(
                phase.decide(&mk_phase("update", "", "", "kubernetes")),
                RbacDecision::Allow
            );
            assert_eq!(
                phase.decide(&mk_phase("update", "status", "", "kubernetes")),
                RbacDecision::Allow
            );
            assert_eq!(
                phase.decide(&mk_phase("patch", "status", "", "kubernetes")),
                RbacDecision::Allow
            );
            assert_eq!(
                phase.decide(&mk_phase("delete", "", "", "kubernetes")),
                RbacDecision::NoOpinion
            );
            assert_eq!(
                phase.decide(&mk_phase("create", "", "", "other")),
                RbacDecision::NoOpinion
            );
            assert_eq!(
                phase.decide(&mk_phase("update", "status", "default", "kubernetes")),
                RbacDecision::NoOpinion
            );
        }

        // Background DefaultServiceCidrReconcilerAuthorizer is tested below.
    }

    #[test]
    fn default_service_cidr_reconciler_authorizer_is_strictly_scoped() {
        let rec = DefaultServiceCidrReconcilerAuthorizer;
        let boot = bootstrap_identity();
        let admin = Identity::new("system:admin").with_group("system:masters");
        let check = |identity: &Identity,
                     verb: &'static str,
                     subresource: &'static str,
                     namespace: &'static str,
                     name: &'static str| {
            rec.authorize(&AuthzAttributes {
                identity,
                verb,
                resource_request: true,
                api_group: "networking.k8s.io",
                api_version: "v1",
                resource: "servicecidrs",
                subresource,
                namespace,
                name,
                path: "",
                field_selector: "",
                label_selector: "",
            })
        };
        assert_eq!(check(&boot, "create", "", "", ""), ApiDecision::Allow);
        assert_eq!(
            check(&boot, "create", "", "", "kubernetes"),
            ApiDecision::Allow
        );
        assert_eq!(
            check(&boot, "get", "", "", "kubernetes"),
            ApiDecision::Allow
        );
        assert_eq!(
            check(&boot, "update", "", "", "kubernetes"),
            ApiDecision::Allow
        );
        assert_eq!(
            check(&boot, "get", "status", "", "kubernetes"),
            ApiDecision::Allow
        );
        assert_eq!(
            check(&boot, "update", "status", "", "kubernetes"),
            ApiDecision::Allow
        );
        assert_eq!(
            check(&boot, "patch", "status", "", "kubernetes"),
            ApiDecision::Allow
        );
        for (id, verb, sub, ns, name) in [
            (&boot, "delete", "", "", "kubernetes"),
            (&boot, "list", "", "", ""),
            (&boot, "get", "", "", "other"),
            (&boot, "update", "status", "", "other"),
            (&boot, "get", "", "default", "kubernetes"),
            (&admin, "get", "", "", "kubernetes"),
        ] {
            assert!(
                matches!(check(id, verb, sub, ns, name), ApiDecision::Deny(_)),
                "unexpected allow for ({verb}, sub={sub}, ns={ns}, name={name})"
            );
        }
    }

    /// P2-3 + P0-3: `ChainAuthorizerAdapter::evaluate` preserves evaluation
    /// errors when `reason` is empty (`mode.go:559-580`) and forwards
    /// `apiVersion`, `fieldSelector`, and `labelSelector` into `Attributes`.
    #[test]
    fn p2_3_chain_adapter_preserves_eval_error_and_p0_3_forwards_selectors() {
        struct ErrorOnlyAuthorizer;
        impl rk_authz::Authorizer for ErrorOnlyAuthorizer {
            fn decide(&self, _attrs: &Attributes<'_>) -> RbacDecision {
                RbacDecision::Deny
            }

            fn explain(&self, attrs: &Attributes<'_>) -> AuthorizerResult {
                assert_eq!(attrs.api_version, "v1");
                assert_eq!(
                    attrs.field_selector.map(|f| f.raw_selector.as_str()),
                    Some("spec.nodeName=n1")
                );
                assert_eq!(
                    attrs.label_selector.map(|l| l.raw_selector.as_str()),
                    Some("app=web")
                );
                AuthorizerResult {
                    decision: RbacDecision::Deny,
                    reason: String::new(),
                    error: "upstream webhook failed".to_owned(),
                }
            }
        }
        let chain = AuthorizerChain::new(vec![Arc::new(ErrorOnlyAuthorizer)]);
        let adapter = ChainAuthorizerAdapter { chain };
        let id = Identity::new("alice");
        let attrs = AuthzAttributes {
            identity: &id,
            verb: "list",
            resource_request: true,
            api_group: "",
            api_version: "v1",
            resource: "pods",
            subresource: "",
            namespace: "default",
            name: "",
            path: "/api/v1/namespaces/default/pods",
            field_selector: "spec.nodeName=n1",
            label_selector: "app=web",
        };
        let ApiDecision::Deny(msg) = adapter.evaluate(&attrs) else {
            panic!("expected deny");
        };
        assert!(
            msg.contains("upstream webhook failed"),
            "evaluation error with empty reason must surface: {msg}"
        );
    }

    #[test]
    fn authorization_modes_support_rbac_always_allow_and_always_deny() {
        use crate::config::AuthorizationMode;

        let geo = rk_wal::Geometry {
            segment_len: 4 << 20,
            slots: 4,
        };
        let mem_wal = rk_wal::MemStore::new(geo).expect("mem wal");
        let (store, _) = rk_raft_store::RaftStore::open(
            mem_wal,
            rk_raft_store::MemCheckpointStore::default(),
            rk_raft_store::RaftConfig::default(),
        )
        .expect("open ephemeral store");
        let healthy = Arc::new(AtomicBool::new(true));
        let reconciled = Arc::new(AtomicBool::new(true));

        let allow_set = build_authorizer_with_modes(
            store.clone(),
            "n1".to_owned(),
            Arc::clone(&healthy),
            Arc::clone(&reconciled),
            false,
            false,
            &[AuthorizationMode::Rbac, AuthorizationMode::AlwaysAllow],
        )
        .expect("RBAC,AlwaysAllow");
        let deny_set = build_authorizer_with_modes(
            store.clone(),
            "n1".to_owned(),
            healthy,
            reconciled,
            false,
            false,
            &[AuthorizationMode::AlwaysDeny],
        )
        .expect("AlwaysDeny");

        let alice = Identity::new("alice").with_group("system:authenticated");
        let attrs = AuthzAttributes {
            identity: &alice,
            verb: "get",
            resource_request: true,
            api_group: "",
            api_version: "v1",
            resource: "pods",
            subresource: "",
            namespace: "default",
            name: "p1",
            path: "/api/v1/namespaces/default/pods/p1",
            field_selector: "",
            label_selector: "",
        };
        assert_eq!(allow_set.external.evaluate(&attrs), ApiDecision::Allow);
        assert!(matches!(
            deny_set.external.evaluate(&attrs),
            ApiDecision::Deny(_)
        ));
        // Even under external AlwaysDeny, internal_controllers retains Node+RBAC
        // (and rejects ungranted ordinary users while still allowing RBAC/Node grants).
        assert!(matches!(
            deny_set.internal_controllers.evaluate(&attrs),
            ApiDecision::Deny(_)
        ));
        // Under external AlwaysAllow, internal_controllers does NOT grant AlwaysAllow.
        assert!(matches!(
            allow_set.internal_controllers.evaluate(&attrs),
            ApiDecision::Deny(_)
        ));
        store.shutdown();
    }
}
