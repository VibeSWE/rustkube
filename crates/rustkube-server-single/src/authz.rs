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
//! * `system:controller:node-controller` — `nodes`, `nodes/status`, `events` only.
//! * `system:controller:serviceaccount-controller` — `get/list/watch` on
//!   `namespaces` and `get/list/watch/create` on `serviceaccounts` only.
//! * `system:node:<node-name>` — unrestricted cluster-wide `secrets` /
//!   `configmaps` / `persistentvolumeclaims` / `persistentvolumes` reads are
//!   stripped from `ClusterRole/system:node` (as is `serviceaccounts`); the
//!   graph-backed Node authorizer permits named `get` ONLY for objects
//!   referenced by a Pod bound to `<node-name>`.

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
use rk_client_api::{GROUP_SYSTEM_AUTHENTICATED, Identity, NODE_USER_PREFIX};
use rk_raft_store::RaftStore;
use rk_store_api::{KvStore, Revision, StoreError, TxnOutcome, TxnRequest};

use crate::error::{ServerError, err_auth, err_storage};
use crate::node_graph::{NodeGraphFeed, PREFIX_PODS, PREFIX_PVCS, PREFIX_PVS};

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
    /// admin deletions); namespaces / SAs / Service still reconciled.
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
pub async fn write_bootstrap_marker(store: &RaftStore, payload: &[u8]) -> Result<(), ServerError> {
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
/// Migration marker (current): on top of [`MIGRATION_V3_CONTROLLER_MANAGER`],
/// an **exact** `127db85` R1 controller-manager `ClusterRole` was upgraded in
/// place (`resourceVersion`-guarded). A fresh marker because `12500f7` already
/// wrote `v3-controller-manager` *without* that upgrade, so an R1 -> `12500f7`
/// -> current store must still be checked once; administrator deletions and
/// customisations are preserved either way.
pub const MIGRATION_V4_CONTROLLER_MANAGER: &[u8] = b"v4-controller-manager";
/// Migration marker (R1): on top of
/// [`MIGRATION_V4_CONTROLLER_MANAGER`], the **additive**
/// [`ROLE_CONTROLLER_MANAGER_REST`] `ClusterRole` + `ClusterRoleBinding`
/// (grants of the R1 `rk-controllers-rest` controllers) were created once on a
/// store bootstrapped before they existed.
pub const MIGRATION_V5_CONTROLLER_MANAGER: &[u8] = b"v5-controller-manager-rest";
/// Migration marker (current): on top of [`MIGRATION_V5_CONTROLLER_MANAGER`],
/// upgrades an **exact** R1 [`ROLE_CONTROLLER_MANAGER_REST`] role in place
/// (`resourceVersion`-guarded) to add R2's `endpoints` +
/// `replicationcontrollers/status` grants (and recovers an interrupted R1
/// migration), and — ONLY on durably pre-`v5` stores — creates the revocable
/// CSR auto-approval bindings after atomically verifying (`mod_rev`-fenced)
/// each referenced target `ClusterRole` still carries its exact stock rules
/// with no `aggregationRule`. Administrator deletions and customizations
/// (including revoked CSR auto-approval bindings on `v5` stores without
/// durable pre-grant history) are strictly preserved across upgrades and
/// restarts.
pub const MIGRATION_V6_CONTROLLER_MANAGER: &[u8] = b"v6-controllers-rest-rbac";
/// Migration marker (current): on top of [`MIGRATION_V6_CONTROLLER_MANAGER`],
/// upgrades an **exact** stock `v6`-era `ClusterRole/system:rk-controller-manager`
/// ([`controller_manager_cluster_role_r6`], every `rk-controllers-rest`
/// R3a..R6 release, or [`controller_manager_cluster_role_r7`]) in place
/// (`resourceVersion`-guarded) to the current
/// [`controller_manager_cluster_role`]: the GC-only RBAC `patch` grant and
/// garbage-collector monitor permissions on every served deletable kind
/// (`IngressClass`, `IPAddress`, `ServiceCIDR`, `PriorityClass`,
/// `CertificateSigningRequest`, `APIService`). An absent (admin-deleted) or
/// customized role (any other rules, or an `aggregationRule`) is preserved
/// untouched across upgrades and restarts.
pub const MIGRATION_V7_CONTROLLER_MANAGER: &[u8] = b"v7-controller-manager-gc";

/// Reads [`KEY_RBAC_MIGRATION_MARKER`] (`None` when never written).
///
/// # Errors
/// [`ServerError`] on storage failure.
pub async fn read_rbac_migration_marker(store: &RaftStore) -> Result<Option<Vec<u8>>, ServerError> {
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
pub async fn write_rbac_migration_marker(
    store: &RaftStore,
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

/// Username of the in-process single-node lifecycle/taint controller.
pub const USER_NODE_CONTROLLER: &str = "system:controller:node-controller";
/// ClusterRole / ClusterRoleBinding name for the node lifecycle controller.
pub const ROLE_NODE_CONTROLLER: &str = "system:controller:node-controller";

/// Username of the in-process default ServiceAccount controller.
pub const USER_SA_CONTROLLER: &str = "system:controller:serviceaccount-controller";
/// ClusterRole / ClusterRoleBinding name for the default ServiceAccount controller.
pub const ROLE_SA_CONTROLLER: &str = "system:controller:serviceaccount-controller";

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

/// Least-privilege identity for the in-process node-lifecycle controller.
#[must_use]
pub fn node_controller_identity() -> Identity {
    Identity::new(USER_NODE_CONTROLLER).with_group(GROUP_SYSTEM_AUTHENTICATED)
}

/// Least-privilege identity for the in-process default-ServiceAccount controller.
#[must_use]
pub fn serviceaccount_controller_identity() -> Identity {
    Identity::new(USER_SA_CONTROLLER).with_group(GROUP_SYSTEM_AUTHENTICATED)
}

/// Least-privilege identity for the in-process core controller manager.
#[must_use]
pub fn controller_manager_identity() -> Identity {
    Identity::new(USER_CONTROLLER_MANAGER).with_group(GROUP_SYSTEM_AUTHENTICATED)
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

/// Returns the `ClusterRoleBinding` binding `User("system:controller:node-controller")`.
#[must_use]
pub fn node_controller_cluster_role_binding() -> ClusterRoleBinding {
    single_user_binding(ROLE_NODE_CONTROLLER, USER_NODE_CONTROLLER)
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

/// Returns the `ClusterRoleBinding` binding `User("system:controller:serviceaccount-controller")`.
#[must_use]
pub fn sa_controller_cluster_role_binding() -> ClusterRoleBinding {
    single_user_binding(ROLE_SA_CONTROLLER, USER_SA_CONTROLLER)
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
pub const CORE_CONTROLLERS: [rk_controller_manager::ControllerName; 6] = [
    rk_controller_manager::ControllerName::ReplicaSet,
    rk_controller_manager::ControllerName::Deployment,
    rk_controller_manager::ControllerName::EndpointSlice,
    rk_controller_manager::ControllerName::Namespace,
    rk_controller_manager::ControllerName::RootCaPublisher,
    rk_controller_manager::ControllerName::GarbageCollector,
];

/// The `rk-controllers-rest` controllers `rustkube-server-single` runs
/// in-process next to [`CORE_CONTROLLERS`], authorised by the additive
/// [`controller_manager_rest_cluster_role`]:
///
/// * `Job` + `CronJob` (`batch/v1`; a CronJob's Jobs only run, finish and
///   age out of the history limits with the Job controller);
/// * `PvcProtection` + `PvProtection` — the only components that ever
///   remove the `kubernetes.io/pvc-protection` / `kubernetes.io/pv-protection`
///   finalizers the `StorageObjectInUseProtection` admission plugin adds
///   (the plugin is enabled exactly when these run, see
///   [`crate::config::ServerConfig::enable_controllers`]);
/// * `HorizontalPodAutoscaler` (`autoscaling/v2`): reads the metrics APIs
///   through [`crate::config::ServerConfig::hpa_metrics`] (default:
///   authenticated mTLS HTTPS against the server's own API listener,
///   reaching aggregated `metrics.k8s.io`, `custom.metrics.k8s.io` and
///   `external.metrics.k8s.io` `APIService`s);
/// * `ResourceQuota`: recalculates `ResourceQuota.status` (usage only —
///   no admission plugin enforces `hard`);
/// * `ReplicationController`: reconciles `core/v1` ReplicationControllers;
/// * `Endpoints`: reconciles selector-backed legacy `core/v1` Endpoints;
/// * `EndpointSliceMirroring`: mirrors selector-less `core/v1` Endpoints into
///   `discovery.k8s.io/v1` `EndpointSlice`s.
pub const REST_CONTROLLERS: [rk_controller_manager::ControllerName; 9] = [
    rk_controller_manager::ControllerName::Job,
    rk_controller_manager::ControllerName::CronJob,
    rk_controller_manager::ControllerName::HorizontalPodAutoscaler,
    rk_controller_manager::ControllerName::ResourceQuota,
    rk_controller_manager::ControllerName::PvcProtection,
    rk_controller_manager::ControllerName::PvProtection,
    rk_controller_manager::ControllerName::ReplicationController,
    rk_controller_manager::ControllerName::Endpoints,
    rk_controller_manager::ControllerName::EndpointSliceMirroring,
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
/// * ResourceQuota (upstream `system:controller:resourcequota-controller`)
///   writes `resourcequotas/status`; listing what it counts is already
///   granted.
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

/// The **exact** `ClusterRole/system:rk-controller-manager:controllers-rest`
/// that R1 (`f28ebc48`) created under [`MIGRATION_V5_CONTROLLER_MANAGER`],
/// before R2 added `create endpoints` and `patch/update
/// replicationcontrollers/status`. Frozen here solely so the v6 upgrade can
/// recognize an untouched R1 role (and an interrupted R1 migration) and add
/// the two R2 rules in place with a `resourceVersion` precondition while
/// leaving any administrator-customized role untouched.
#[must_use]
pub fn controller_manager_rest_cluster_role_r1() -> ClusterRole {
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
/// (the only `create` grants): ReplicaSet → pods, Deployment → replicasets,
/// EndpointSlice → endpointslices, RootCaPublisher → `kube-root-ca.crt`
/// configmaps, every controller → events.
pub const CONTROLLER_MANAGER_CREATES: &[(&str, &str)] = &[
    ("", "configmaps"),
    ("", "events"),
    ("", "pods"),
    ("apps", "replicasets"),
    ("discovery.k8s.io", "endpointslices"),
    ("events.k8s.io", "events"),
];

/// Status / finalize subresources [`CORE_CONTROLLERS`] write.
pub const CONTROLLER_MANAGER_SUBRESOURCES: &[(&str, &str)] = &[
    ("", "namespaces/finalize"),
    ("", "namespaces/status"),
    ("apps", "deployments/status"),
    ("apps", "replicasets/status"),
];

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
/// * RBAC objects are never created or updated (no escalation surface):
///   `roles`/`rolebindings` add `delete`/`deletecollection` (namespace
///   cleanup), and all four RBAC kinds add ONLY `patch`, which the shipped
///   pipeline restricts for this identity to removing garbage-collection
///   metadata (`foregroundDeletion` / `orphan` finalizers, dangling
///   `ownerReferences`; see `ApiPipeline::with_gc_only_rbac_writer`):
///   `rules`, `aggregationRule`, `subjects` and `roleRef` can never change,
///   yet a foreground-deleted RBAC object (and its namespace) always
///   finishes deleting.
/// * `apiservices.apiregistration.k8s.io` gets the GC verbs like every
///   monitored kind, but the shipped pipeline confines this identity's
///   `patch` / `update` on them to the same garbage-collection metadata
///   removal (`ApiPipeline::with_gc_only_rbac_writer`): any `spec` change
///   (backend `service`, `caBundle`, ...) is `403`, so the controller
///   manager can never redirect an aggregated API.
/// * `create` is granted only for [`CONTROLLER_MANAGER_CREATES`] (no
///   cluster-wide `create` on jobs, networkpolicies, ...).
#[must_use]
pub fn controller_manager_cluster_role() -> ClusterRole {
    controller_manager_role_from(
        rk_controller_manager::registry::BUILTIN_RESOURCES
            .iter()
            .map(|&(g, _, r, _, ns)| (g, r, ns)),
        true,
        CONTROLLER_MANAGER_CREATES,
        CONTROLLER_MANAGER_SUBRESOURCES,
    )
}

/// The garbage-collector monitor set `(group, resource, namespaced)` of every
/// `v6`-era release (`rk-controllers-rest` R3a..R6): frozen so the `v7`
/// migration recognises an untouched [`controller_manager_cluster_role_r6`].
const GC_RESOURCES_R6: &[(&str, &str, bool)] = &[
    ("", "pods", true),
    ("", "configmaps", true),
    ("", "secrets", true),
    ("", "services", true),
    ("", "serviceaccounts", true),
    ("", "endpoints", true),
    ("", "events", true),
    ("", "persistentvolumeclaims", true),
    ("", "podtemplates", true),
    ("", "replicationcontrollers", true),
    ("", "resourcequotas", true),
    ("", "limitranges", true),
    ("", "namespaces", false),
    ("", "nodes", false),
    ("", "persistentvolumes", false),
    ("apps", "deployments", true),
    ("apps", "replicasets", true),
    ("apps", "statefulsets", true),
    ("apps", "daemonsets", true),
    ("apps", "controllerrevisions", true),
    ("batch", "jobs", true),
    ("batch", "cronjobs", true),
    ("autoscaling", "horizontalpodautoscalers", true),
    ("coordination.k8s.io", "leases", true),
    ("discovery.k8s.io", "endpointslices", true),
    ("events.k8s.io", "events", true),
    ("networking.k8s.io", "ingresses", true),
    ("networking.k8s.io", "networkpolicies", true),
    ("policy", "poddisruptionbudgets", true),
    ("rbac.authorization.k8s.io", "roles", true),
    ("rbac.authorization.k8s.io", "rolebindings", true),
    ("rbac.authorization.k8s.io", "clusterroles", false),
    ("rbac.authorization.k8s.io", "clusterrolebindings", false),
];

/// The monitors `rk-controllers-rest` R7 added on top of [`GC_RESOURCES_R6`].
const GC_RESOURCES_R7_ADDED: &[(&str, &str, bool)] = &[
    ("networking.k8s.io", "ingressclasses", false),
    ("networking.k8s.io", "ipaddresses", false),
    ("networking.k8s.io", "servicecidrs", false),
    ("scheduling.k8s.io", "priorityclasses", false),
    ("certificates.k8s.io", "certificatesigningrequests", false),
];

/// Frozen [`CONTROLLER_MANAGER_CREATES`] of the `v6` / R7 releases.
const CONTROLLER_MANAGER_CREATES_R6: &[(&str, &str)] = &[
    ("", "configmaps"),
    ("", "events"),
    ("", "pods"),
    ("apps", "replicasets"),
    ("discovery.k8s.io", "endpointslices"),
    ("events.k8s.io", "events"),
];

/// Frozen [`CONTROLLER_MANAGER_SUBRESOURCES`] of the `v6` / R7 releases.
const CONTROLLER_MANAGER_SUBRESOURCES_R6: &[(&str, &str)] = &[
    ("", "namespaces/finalize"),
    ("", "namespaces/status"),
    ("apps", "deployments/status"),
    ("apps", "replicasets/status"),
];

/// The **exact** stock `ClusterRole/system:rk-controller-manager` every
/// `v6`-era release (`rk-controllers-rest` R3a..R6, marker
/// [`MIGRATION_V6_CONTROLLER_MANAGER`]) created: no RBAC `patch`, and no GC
/// monitor permissions on `IngressClass`, `IPAddress`, `ServiceCIDR`,
/// `PriorityClass`, `CertificateSigningRequest` or `APIService`. Frozen only
/// so the `v7` migration can recognise an untouched role (rules equal
/// **exactly**) and upgrade it in place.
#[must_use]
pub fn controller_manager_cluster_role_r6() -> ClusterRole {
    controller_manager_role_from(
        GC_RESOURCES_R6.iter().copied(),
        false,
        CONTROLLER_MANAGER_CREATES_R6,
        CONTROLLER_MANAGER_SUBRESOURCES_R6,
    )
}

/// The **exact** stock role `rk-controllers-rest` R7 created (still marker
/// [`MIGRATION_V6_CONTROLLER_MANAGER`]): R6 plus the GC-only RBAC `patch`
/// and five new monitors, but no `APIService` monitor permissions. Frozen
/// for the `v7` migration like [`controller_manager_cluster_role_r6`].
#[must_use]
pub fn controller_manager_cluster_role_r7() -> ClusterRole {
    controller_manager_role_from(
        GC_RESOURCES_R6.iter().chain(GC_RESOURCES_R7_ADDED).copied(),
        true,
        CONTROLLER_MANAGER_CREATES_R6,
        CONTROLLER_MANAGER_SUBRESOURCES_R6,
    )
}

/// Builds the controller-manager role (see
/// [`controller_manager_cluster_role`]) from its GC monitor set
/// `(group, resource, namespaced)`, whether RBAC kinds get the GC-only
/// `patch`, and its `create` / subresource grants.
fn controller_manager_role_from<'a>(
    gc_resources: impl IntoIterator<Item = (&'a str, &'a str, bool)>,
    rbac_patch: bool,
    creates_list: &[(&'a str, &'a str)],
    subresources: &[(&'a str, &'a str)],
) -> ClusterRole {
    const RBAC: &str = "rbac.authorization.k8s.io";
    let mut by_group: BTreeMap<&str, (Vec<&str>, Vec<&str>)> = BTreeMap::new();
    let mut rbac_ns = Vec::new();
    let mut rbac_cluster = Vec::new();
    for (group, resource, namespaced) in gc_resources {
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
    if rbac_patch {
        rules.push(rule(
            &[
                "delete",
                "deletecollection",
                "get",
                "list",
                "patch",
                "watch",
            ],
            RBAC,
            rbac_ns,
        ));
        rules.push(rule(&["get", "list", "patch", "watch"], RBAC, rbac_cluster));
    } else {
        rules.push(rule(
            &["delete", "deletecollection", "get", "list", "watch"],
            RBAC,
            rbac_ns,
        ));
        rules.push(rule(&["get", "list", "watch"], RBAC, rbac_cluster));
    }
    let mut creates: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for &(g, r) in creates_list {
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
/// subresource) from `rules` IN PLACE, dropping rules left with neither
/// `resources` nor `nonResourceURLs`. Every other (possibly admin-edited) rule
/// is preserved verbatim, so narrowing a persisted `ClusterRole/system:node`
/// never restores an admin-revoked grant.
pub fn strip_node_scoped_resources(rules: &mut Vec<PolicyRule>) {
    for rule in rules.iter_mut() {
        if rule.api_groups.iter().any(String::is_empty) {
            rule.resources
                .retain(|r| !is_node_graph_scoped_resource(r.as_str()));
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
    roles.push(rbac_syncer_cluster_role());
    roles.push(bootstrap_cluster_role());
    roles.push(controller_manager_cluster_role());
    roles.push(controller_manager_rest_cluster_role());
    roles
}

/// Returns the bootstrap `ClusterRoleBinding`s with `system:node` scoped to
/// `User("system:node:<node_name>")` (never the whole `system:nodes` group)
/// plus the dedicated least-privilege internal controller bindings.
#[must_use]
pub fn bootstrap_cluster_role_bindings(node_name: &str) -> Vec<ClusterRoleBinding> {
    let node_user = format!("{NODE_USER_PREFIX}{node_name}");
    let mut bindings = rbac_bootstrap::cluster_role_bindings();
    for b in &mut bindings {
        if b.metadata.name == "system:node" {
            b.subjects = vec![Subject {
                kind: "User".to_owned(),
                api_group: "rbac.authorization.k8s.io".to_owned(),
                name: node_user.clone(),
                namespace: String::new(),
            }];
        }
    }
    bindings.push(node_controller_cluster_role_binding());
    bindings.push(sa_controller_cluster_role_binding());
    bindings.push(rbac_syncer_cluster_role_binding());
    bindings.push(bootstrap_cluster_role_binding());
    bindings.push(controller_manager_cluster_role_binding());
    bindings.push(controller_manager_rest_cluster_role_binding());
    bindings.push(node_autoapprove_rotation_cluster_role_binding());
    bindings.push(node_autoapprove_bootstrap_cluster_role_binding());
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
/// `system:masters` or access to Pods, Secrets, ConfigMaps, or Nodes.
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
        if !res.subresource.is_empty() {
            return false;
        }
        match (res.group, res.resource, attrs.request.verb) {
            ("", "services", "create" | "get" | "update")
            | ("discovery.k8s.io", "endpointslices", "create" | "get" | "update") => {
                attrs.request.namespace == "default"
                    && (res.name.is_empty() || res.name == "kubernetes")
            }
            // Removal of the stale apiserver-managed slice on a loopback-only
            // restart: exactly `default/kubernetes`, never a collection.
            ("discovery.k8s.io", "endpointslices", "delete") => {
                attrs.request.namespace == "default" && res.name == "kubernetes"
            }
            ("", "namespaces" | "serviceaccounts", "create" | "get")
            | (
                "rbac.authorization.k8s.io",
                "clusterroles" | "clusterrolebindings" | "roles" | "rolebindings",
                "create" | "get" | "list" | "update",
            )
            | ("rbac.authorization.k8s.io", "clusterroles" | "roles", "bind" | "escalate") => true,
            _ => false,
        }
    }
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
/// node-side CSI Secrets and ServiceAccounts (`get` and `token`).
fn snapshot_graph(store: &RaftStore, node: &str, namespace: &str, all_ns: bool) -> NodeGraph {
    let snap = store.mvcc().snapshot();
    let graph = NodeGraph::new();
    let opts = rk_wire::DecodeOptions::default();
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
/// `persistentvolumeclaims/status`) — **Allow as well as deny** — is used
/// ONLY while the graph is provably current: it has applied every
/// acknowledged Pod / PVC / PV write ([`NodeGraphFeed::is_current`], measured
/// against the feeder's own watch, so unrelated writes such as Lease
/// heartbeats never make it look stale). Otherwise (lag, relist, startup)
/// the request is decided by [`snapshot_graph`] over one store snapshot, so
/// deleting or re-binding a Pod revokes its node's access at the very next
/// request and a freshly bound Pod's kubelet never sees a spurious `403`.
struct GraphNodeAuthorizer {
    node: NodeAuthorizer,
    feed: Arc<NodeGraphFeed>,
    store: RaftStore,
}

impl GraphNodeAuthorizer {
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
            let graph = snapshot_graph(&self.store, node, attrs.request.namespace, all_ns);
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

impl RbacTraitAuthorizer for GraphNodeAuthorizer {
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
///   subresources, `approve`/`sign` the kubelet signers, `get` Nodes
///   (to refuse bootstrap requests for an existing node's identity), and
///   `create` / `get` / `update` its durable node-identity claim
///   `ConfigMap`s (`kube-system/rk-node-claim-*`, never any other);
/// * `system:controller:node-controller` may read the `kube-node-lease`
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
            ("certificates.k8s.io", "signers", "") => {
                user.name == CSR_CONTROLLER_USER
                    && matches!(verb, "approve" | "sign")
                    && matches!(
                        res.name,
                        rk_authn::SIGNER_KUBE_APISERVER_CLIENT_KUBELET
                            | rk_authn::SIGNER_KUBELET_SERVING
                    )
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

async fn list_prefix_at<T>(
    store: &RaftStore,
    prefix: &[u8],
    at: Revision,
) -> Result<Vec<T>, SnapshotLoadError>
where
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
pub async fn load_rbac_snapshot_from_store(
    store: &RaftStore,
) -> Result<(RbacObjectCache, Revision), ServerError> {
    let mut last_err: Option<StoreError> = None;
    for _ in 0..SNAPSHOT_MAX_RETRIES {
        let rev = store
            .read_index()
            .await
            .map_err(|e| err_storage(format!("RBAC read_index: {e}")))?;
        let pass = async {
            let crs = list_prefix_at::<ClusterRole>(store, PREFIX_CLUSTERROLES, rev).await?;
            let crbs = list_prefix_at::<ClusterRoleBinding>(store, PREFIX_CLUSTERROLEBINDINGS, rev)
                .await?;
            let roles = list_prefix_at::<Role>(store, PREFIX_ROLES, rev).await?;
            let rbs = list_prefix_at::<RoleBinding>(store, PREFIX_ROLEBINDINGS, rev).await?;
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
pub async fn load_rbac_from_store_consistent(
    store: &RaftStore,
) -> Result<(RbacObjectCache, BootstrapPlan), ServerError> {
    match load_rbac_consistent_inner(store, false).await? {
        StartupRbac::Loaded(cache, plan) => Ok((cache, plan)),
        StartupRbac::Corrupt { detail, .. } => Err(err_storage(detail)),
    }
}

/// Outcome of [`load_rbac_for_startup`].
#[derive(Debug)]
pub enum StartupRbac {
    /// Authoritative RBAC snapshot + plan read at ONE consistent revision.
    Loaded(RbacObjectCache, BootstrapPlan),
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
pub async fn load_rbac_for_startup(store: &RaftStore) -> Result<StartupRbac, ServerError> {
    load_rbac_consistent_inner(store, true).await
}

async fn count_prefix_at(
    store: &RaftStore,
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

async fn raw_plan_at(store: &RaftStore, at: Revision) -> Result<BootstrapPlan, StoreError> {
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

async fn load_rbac_consistent_inner(
    store: &RaftStore,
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
            let crs = list_prefix_at::<ClusterRole>(store, PREFIX_CLUSTERROLES, rev).await?;
            let crbs = list_prefix_at::<ClusterRoleBinding>(store, PREFIX_CLUSTERROLEBINDINGS, rev)
                .await?;
            let roles = list_prefix_at::<Role>(store, PREFIX_ROLES, rev).await?;
            let rbs = list_prefix_at::<RoleBinding>(store, PREFIX_ROLEBINDINGS, rev).await?;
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
                return Ok(StartupRbac::Loaded(cache, plan));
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

/// Authorizer chains built by [`build_authorizer`].
#[derive(Debug)]
pub struct AuthorizerSet {
    /// Live RBAC snapshot (starts **empty**, never pre-seeded with compiled
    /// bootstrap defaults).
    pub snapshot_store: Arc<SnapshotStore>,
    /// Switch of the startup-only bootstrap authorizer (inactive).
    pub bootstrap_gate: BootstrapPhaseGate,
    /// `system:masters` -> node-scoped resource graph -> live gated RBAC.
    /// Used by the HTTPS listeners (requests AND impersonation checks) and
    /// by every long-running in-process component. It NEVER contains the
    /// bootstrap authorizer, so no HTTPS caller (even one presenting or
    /// impersonating `system:rk-bootstrap`) can ever receive its grants.
    pub external: ChainAuthorizerAdapter,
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
pub fn build_authorizer(
    store: RaftStore,
    local_node_name: String,
    rbac_healthy: Arc<AtomicBool>,
    bootstrap_reconciled: Arc<AtomicBool>,
) -> Result<AuthorizerSet, ServerError> {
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
pub fn build_authorizer_with(
    store: RaftStore,
    local_node_name: String,
    rbac_healthy: Arc<AtomicBool>,
    bootstrap_reconciled: Arc<AtomicBool>,
    agent_join: bool,
) -> Result<AuthorizerSet, ServerError> {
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
pub fn build_authorizer_full(
    store: RaftStore,
    local_node_name: String,
    rbac_healthy: Arc<AtomicBool>,
    bootstrap_reconciled: Arc<AtomicBool>,
    agent_join: bool,
    csr_controller: bool,
) -> Result<AuthorizerSet, ServerError> {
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

    let mut external: Vec<(String, Arc<dyn RbacTraitAuthorizer>)> =
        vec![("node".to_owned(), Arc::clone(&node_authz) as _)];
    let mut internal: Vec<(String, Arc<dyn RbacTraitAuthorizer>)> = vec![
        ("bootstrap".to_owned(), bootstrap_authz as _),
        ("node".to_owned(), node_authz as _),
    ];
    if agent_join {
        let join: Arc<dyn RbacTraitAuthorizer> = Arc::new(AgentJoinAuthorizer);
        external.push(("agent-join".to_owned(), Arc::clone(&join)));
        internal.push(("agent-join".to_owned(), join));
    } else if csr_controller {
        let csr: Arc<dyn RbacTraitAuthorizer> = Arc::new(CsrControllerAuthorizer);
        external.push(("certificate-controller".to_owned(), Arc::clone(&csr)));
        internal.push(("certificate-controller".to_owned(), csr));
    }
    external.push(("rbac".to_owned(), Arc::clone(&rbac_authz) as _));
    internal.push(("rbac".to_owned(), rbac_authz as _));
    let external = AuthorizerChain::with_privileged_group(external)
        .map_err(|e| err_auth(format!("build external AuthorizerChain: {e}")))?;
    let internal_bootstrap = AuthorizerChain::with_privileged_group(internal)
        .map_err(|e| err_auth(format!("build internal bootstrap AuthorizerChain: {e}")))?;

    Ok(AuthorizerSet {
        snapshot_store,
        bootstrap_gate,
        external: ChainAuthorizerAdapter { chain: external },
        internal_bootstrap: ChainAuthorizerAdapter {
            chain: internal_bootstrap,
        },
        node_graph,
    })
}

/// Bridges [`rk_authz::AuthorizerChain`] to [`rk_apiserver::Authorizer`].
#[derive(Clone, Debug)]
pub struct ChainAuthorizerAdapter {
    chain: AuthorizerChain,
}

impl ChainAuthorizerAdapter {
    fn full_attrs<'a>(attrs: &'a AuthzAttributes<'a>) -> Attributes<'a> {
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
        full
    }

    /// Evaluates `attrs` directly (also usable by the HTTPS `/metrics` handler).
    #[must_use]
    pub fn evaluate(&self, attrs: &AuthzAttributes<'_>) -> ApiDecision {
        let full = Self::full_attrs(attrs);
        match self.chain.decide(&full) {
            RbacDecision::Allow => ApiDecision::Allow,
            RbacDecision::Deny | RbacDecision::NoOpinion => {
                let res = self.chain.explain(&full);
                ApiDecision::Deny(res.reason)
            }
        }
    }
}

impl ApiserverAuthorizer for ChainAuthorizerAdapter {
    fn authorize(&self, attrs: &AuthzAttributes<'_>) -> ApiDecision {
        self.evaluate(attrs)
    }

    fn explain_authz(&self, attrs: &AuthzAttributes<'_>) -> AuthorizerResult {
        self.chain.explain(&Self::full_attrs(attrs))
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
            r.api_groups.iter().any(|g| g == group)
                && r.resources.iter().any(|x| x == resource)
                && r.verbs.iter().flatten().any(|v| v == verb)
        })
    }

    /// Astra R6 P1-8 (drift prevention): the garbage collector monitors
    /// EXACTLY the API server's served built-in resources (keyed by group +
    /// resource, same scope) — every served kind can be DELETEd with
    /// `propagationPolicy=Foreground|Orphan`, which installs a finalizer only
    /// a GC monitoring that kind removes — and the controller manager's
    /// derived role can list/watch/patch (and update for non-RBAC kinds)
    /// every one of them.
    #[test]
    fn r7_p1_8_gc_monitor_coverage_matches_served_resources() {
        use std::collections::BTreeSet;
        const RBAC: &str = "rbac.authorization.k8s.io";

        // Built-ins plus the deletable kinds the shipped server's extensions
        // install (`ApiPipeline::with_aggregation`: `apiservices`); the
        // server-single suite (`regress_rest_r8`) re-checks this against the
        // LIVE shipped discovery catalog.
        let served: BTreeSet<(&str, &str, bool)> = rk_apiserver::registry::ALL
            .iter()
            .copied()
            .chain([&rk_apiserver::registry::APISERVICES])
            .map(|d| (d.group, d.resource, d.namespaced))
            .collect();
        let monitored: BTreeSet<(&str, &str, bool)> =
            rk_controller_manager::registry::BUILTIN_RESOURCES
                .iter()
                .map(|&(g, _, r, _, ns)| (g, r, ns))
                .collect();
        let unmonitored: Vec<_> = served.difference(&monitored).collect();
        assert!(
            unmonitored.is_empty(),
            "served but not GC-monitored (foreground/orphan deletes would hang): {unmonitored:?}"
        );
        let unserved: Vec<_> = monitored.difference(&served).collect();
        assert!(
            unserved.is_empty(),
            "GC-monitored but not served: {unserved:?}"
        );
        assert!(served.contains(&("scheduling.k8s.io", "priorityclasses", false)));

        let role = controller_manager_cluster_role();
        for &(g, r, _) in &served {
            for verb in ["get", "list", "watch", "patch"] {
                assert!(role_allows(&role, g, r, verb), "{g}/{r} {verb}");
            }
            if g != RBAC {
                assert!(role_allows(&role, g, r, "update"), "{g}/{r} update");
            }
        }
    }

    /// Astra R7 P1-7 / P1-8: the frozen stock roles the `v7` migration
    /// recognises (`v6`-era R3a..R6 and R7) differ from the current role
    /// exactly by the grants this release added.
    #[test]
    fn r8_frozen_v6_and_r7_controller_manager_roles() {
        const RBAC: &str = "rbac.authorization.k8s.io";
        let r6 = controller_manager_cluster_role_r6();
        let r7 = controller_manager_cluster_role_r7();
        let cur = controller_manager_cluster_role();
        assert_ne!(r6.rules, r7.rules);
        assert_ne!(r6.rules, cur.rules);
        assert_ne!(r7.rules, cur.rules);
        for r in [
            "roles",
            "rolebindings",
            "clusterroles",
            "clusterrolebindings",
        ] {
            assert!(!role_allows(&r6, RBAC, r, "patch"), "r6 {r} patch");
            assert!(role_allows(&r7, RBAC, r, "patch"), "r7 {r} patch");
            assert!(role_allows(&cur, RBAC, r, "patch"), "current {r} patch");
        }
        for (g, r) in [
            ("networking.k8s.io", "ingressclasses"),
            ("networking.k8s.io", "ipaddresses"),
            ("networking.k8s.io", "servicecidrs"),
            ("scheduling.k8s.io", "priorityclasses"),
            ("certificates.k8s.io", "certificatesigningrequests"),
        ] {
            assert!(!role_allows(&r6, g, r, "list"), "r6 {g}/{r}");
            assert!(role_allows(&r7, g, r, "list"), "r7 {g}/{r}");
            assert!(role_allows(&cur, g, r, "list"), "current {g}/{r}");
        }
        for role in [&r6, &r7] {
            assert!(!role_allows(
                role,
                "apiregistration.k8s.io",
                "apiservices",
                "list"
            ));
        }
        for verb in ["get", "list", "watch", "patch", "update", "delete"] {
            assert!(role_allows(
                &cur,
                "apiregistration.k8s.io",
                "apiservices",
                verb
            ));
        }
        // Current = R7 + exactly the `APIService` monitor rule.
        let r7_rules = r7.rules.unwrap_or_default();
        let added: Vec<_> = cur
            .rules
            .unwrap_or_default()
            .into_iter()
            .filter(|r| !r7_rules.contains(r))
            .collect();
        assert_eq!(added.len(), 1, "{added:?}");
        assert!(
            added
                .iter()
                .all(|r| r.api_groups == ["apiregistration.k8s.io"]
                    && r.resources == ["apiservices"]),
            "{added:?}"
        );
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
        // RBAC: no write that could escalate; namespaced cleanup plus the
        // GC-only `patch` (restricted by the pipeline to removing
        // garbage-collection metadata).
        for r in [
            "roles",
            "rolebindings",
            "clusterroles",
            "clusterrolebindings",
        ] {
            assert!(
                role_allows(&role, "rbac.authorization.k8s.io", r, "patch"),
                "{r} patch (GC finalizer removal)"
            );
        }
        for verb in ["update", "create", "escalate", "bind"] {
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
        // Every registry kind is watchable (GC monitors + typed informers).
        for &(g, _, r, _, _) in rk_controller_manager::registry::BUILTIN_RESOURCES {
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
            resource: "configmaps",
            subresource: "",
            namespace: "demo",
            name: "",
            path: "/api/v1/namespaces/demo/configmaps",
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
}
