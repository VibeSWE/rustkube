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
//!   stripped from `ClusterRole/system:node`; `NodeScopedAuthorizer` permits
//!   named `get` ONLY for objects referenced by a Pod bound to `<node-name>`.

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rk_api_core::{PersistentVolumeClaim, Pod};
use rk_api_meta::ObjectMeta;
use rk_api_rbac::{
    ClusterRole, ClusterRoleBinding, PolicyRule, Role, RoleBinding, RoleRef, Subject,
};
use rk_apiserver::{Authorizer as ApiserverAuthorizer, AuthzAttributes, Decision as ApiDecision};
use rk_authz::{
    Attributes, Authorizer as RbacTraitAuthorizer, AuthorizerChain, AuthorizerResult, AuthzRequest,
    Decision as RbacDecision, RbacAuthorizer, RbacObjectCache, ResourceAttrs, SnapshotStore,
    Target, UserInfo, bootstrap as rbac_bootstrap,
};
use rk_client_api::{GROUP_SYSTEM_AUTHENTICATED, GROUP_SYSTEM_NODES, Identity, NODE_USER_PREFIX};
use rk_raft_store::RaftStore;
use rk_store_api::{KvStore, Revision, StoreError, TxnOutcome, TxnRequest};

use crate::error::{ServerError, err_auth, err_storage};

/// Server-private `RaftStore` key storing the durable 2-state bootstrap
/// marker outside all Kubernetes API resource prefixes so no API caller
/// (including `kube-system` ConfigMap writers) can read, modify, or delete it.
pub const KEY_BOOTSTRAP_MARKER: &[u8] = b"/registry/rustkube.internal/single-node-bootstrap";
/// Marker payload written BEFORE Wave 1 of a genuinely fresh first boot.
pub const MARKER_IN_PROGRESS: &[u8] = b"in-progress";
/// Marker payload written ONLY AFTER Waves 1-3 completed cleanly.
pub const MARKER_V2_COMPLETE: &[u8] = b"v2-complete";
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
/// internal component roles).
pub const CURRENT_BOOTSTRAP_VERSION: u32 = 2;

/// Parsed server-private bootstrap marker ([`KEY_BOOTSTRAP_MARKER`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootstrapMarker {
    /// `"in-progress"`: a fresh first boot started but never committed completion.
    InProgress,
    /// `"v2-complete"` (or legacy `bootstrap-version=<v >= 2>`): Waves 1-3 completed.
    Complete,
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
}

impl BootstrapPlan {
    /// Decides the startup plan from the private marker and whether ANY
    /// `Role`/`RoleBinding`/`ClusterRole`/`ClusterRoleBinding` is persisted.
    #[must_use]
    pub const fn decide(marker: Option<BootstrapMarker>, persisted_rbac_objects: usize) -> Self {
        match marker {
            Some(BootstrapMarker::Complete) => Self::Steady,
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
/// `"v2-complete"` or a legacy `bootstrap-version=<v>` with `v >= CURRENT_BOOTSTRAP_VERSION` ->
/// [`BootstrapMarker::Complete`]; anything else -> [`BootstrapMarker::Legacy`].
#[must_use]
pub fn parse_bootstrap_marker(raw: &[u8]) -> BootstrapMarker {
    let trimmed = raw.trim_ascii();
    if trimmed == MARKER_IN_PROGRESS {
        return BootstrapMarker::InProgress;
    }
    if trimmed == MARKER_V2_COMPLETE {
        return BootstrapMarker::Complete;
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
        _ => BootstrapMarker::Legacy,
    }
}

/// Persists `payload` ([`MARKER_IN_PROGRESS`] / [`MARKER_UPGRADE_PENDING`] /
/// [`MARKER_V2_COMPLETE`]) as an unconditional put (so `"v2-complete"`
/// cleanly overwrites `"v2-upgrade-pending"`)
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

pub(crate) const PREFIX_CLUSTERROLES: &[u8] = b"/registry/clusterroles/";
pub(crate) const PREFIX_CLUSTERROLEBINDINGS: &[u8] = b"/registry/clusterrolebindings/";
pub(crate) const PREFIX_ROLES: &[u8] = b"/registry/roles/";
pub(crate) const PREFIX_ROLEBINDINGS: &[u8] = b"/registry/rolebindings/";
const PREFIX_PODS: &str = "/registry/pods/";
const PREFIX_PVCS: &str = "/registry/persistentvolumeclaims/";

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
/// * RBAC objects are never created, updated or patched (no escalation
///   surface): `roles`/`rolebindings` only add `delete`/`deletecollection`
///   (namespace cleanup); cluster-scoped RBAC stays read-only.
/// * `create` is granted only for [`CONTROLLER_MANAGER_CREATES`] (no
///   cluster-wide `create` on jobs, networkpolicies, ...).
#[must_use]
pub fn controller_manager_cluster_role() -> ClusterRole {
    const RBAC: &str = "rbac.authorization.k8s.io";
    let mut by_group: BTreeMap<&str, (Vec<&str>, Vec<&str>)> = BTreeMap::new();
    let mut rbac_ns = Vec::new();
    let mut rbac_cluster = Vec::new();
    for &(group, _version, resource, _kind, namespaced) in
        rk_controller_manager::registry::BUILTIN_RESOURCES
    {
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
    for &(g, r) in CONTROLLER_MANAGER_SUBRESOURCES {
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
        "secrets" | "configmaps" | "persistentvolumeclaims" | "persistentvolumes"
    )
}

/// Strips unrestricted core-group `secrets`, `configmaps`,
/// `persistentvolumeclaims`, `persistentvolumes` (and every `<resource>/*`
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

/// Returns the bootstrap `ClusterRole`s with:
/// * unrestricted `secrets`, `configmaps`, `persistentvolumeclaims`, and
///   `persistentvolumes` rules (including all `<resource>/*` subresources such
///   as `persistentvolumeclaims/status`) stripped from `system:node` (enforced
///   instead by [`NodeScopedAuthorizer`] per Pod binding);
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

/// Node-scoped authorizer (upstream `Node` authorizer graph semantics):
/// allows ONLY the active configured node (`system:node:<local_node_name>`
/// carrying group `system:nodes`) to:
/// * `get` a named `Secret`, `ConfigMap`, `PersistentVolumeClaim`, or bound
///   `PersistentVolume` ONLY when a live `Pod` scheduled on `<local_node_name>`
///   (`spec.nodeName == <local_node_name>`) references it;
/// * `get` / `update` / `patch` `persistentvolumeclaims/status` ONLY for a PVC
///   referenced by a live `Pod` scheduled on `<local_node_name>`.
///
/// Never allows `list` or `watch` on Secrets/ConfigMaps/PVCs/PVs, never allows
/// stale/renamed node identities or callers missing group `system:nodes`, and
/// never allows reading objects unreferenced by Pods on `<local_node_name>`.
struct NodeScopedAuthorizer {
    store: RaftStore,
    local_node_name: String,
}

fn poll_ready_sync<F: Future>(fut: F) -> Option<F::Output> {
    let mut fut = core::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    match Pin::as_mut(&mut fut).poll(&mut cx) {
        Poll::Ready(out) => Some(out),
        Poll::Pending => None,
    }
}

fn pod_references_secret(pod: &Pod, name: &str) -> bool {
    if pod.spec.image_pull_secrets.iter().any(|s| s.name == name) {
        return true;
    }
    for vol in &pod.spec.volumes {
        let src = &vol.volume_source;
        if src.secret.as_ref().is_some_and(|s| s.secret_name == name) {
            return true;
        }
        if let Some(proj) = &src.projected {
            if proj.sources.iter().flatten().any(|p| {
                p.secret
                    .as_ref()
                    .is_some_and(|s| s.local_object_reference.name == name)
            }) {
                return true;
            }
        }
    }
    let containers = pod
        .spec
        .init_containers
        .iter()
        .chain(pod.spec.containers.iter().flatten());
    for c in containers {
        if c.env.iter().any(|e| {
            e.value_from
                .as_ref()
                .and_then(|vf| vf.secret_key_ref.as_ref())
                .is_some_and(|r| r.local_object_reference.name == name)
        }) {
            return true;
        }
        if c.env_from.iter().any(|ef| {
            ef.secret_ref
                .as_ref()
                .is_some_and(|r| r.local_object_reference.name == name)
        }) {
            return true;
        }
    }
    for ec in &pod.spec.ephemeral_containers {
        let common = &ec.ephemeral_container_common;
        if common.env.iter().any(|e| {
            e.value_from
                .as_ref()
                .and_then(|vf| vf.secret_key_ref.as_ref())
                .is_some_and(|r| r.local_object_reference.name == name)
        }) {
            return true;
        }
        if common.env_from.iter().any(|ef| {
            ef.secret_ref
                .as_ref()
                .is_some_and(|r| r.local_object_reference.name == name)
        }) {
            return true;
        }
    }
    false
}

fn pod_references_configmap(pod: &Pod, name: &str) -> bool {
    for vol in &pod.spec.volumes {
        let src = &vol.volume_source;
        if src
            .config_map
            .as_ref()
            .is_some_and(|cm| cm.local_object_reference.name == name)
        {
            return true;
        }
        if let Some(proj) = &src.projected {
            if proj.sources.iter().flatten().any(|p| {
                p.config_map
                    .as_ref()
                    .is_some_and(|cm| cm.local_object_reference.name == name)
            }) {
                return true;
            }
        }
    }
    let containers = pod
        .spec
        .init_containers
        .iter()
        .chain(pod.spec.containers.iter().flatten());
    for c in containers {
        if c.env.iter().any(|e| {
            e.value_from
                .as_ref()
                .and_then(|vf| vf.config_map_key_ref.as_ref())
                .is_some_and(|r| r.local_object_reference.name == name)
        }) {
            return true;
        }
        if c.env_from.iter().any(|ef| {
            ef.config_map_ref
                .as_ref()
                .is_some_and(|r| r.local_object_reference.name == name)
        }) {
            return true;
        }
    }
    for ec in &pod.spec.ephemeral_containers {
        let common = &ec.ephemeral_container_common;
        if common.env.iter().any(|e| {
            e.value_from
                .as_ref()
                .and_then(|vf| vf.config_map_key_ref.as_ref())
                .is_some_and(|r| r.local_object_reference.name == name)
        }) {
            return true;
        }
        if common.env_from.iter().any(|ef| {
            ef.config_map_ref
                .as_ref()
                .is_some_and(|r| r.local_object_reference.name == name)
        }) {
            return true;
        }
    }
    false
}

fn pod_references_pvc(pod: &Pod, claim_name: &str) -> bool {
    pod.spec.volumes.iter().any(|v| {
        v.volume_source
            .persistent_volume_claim
            .as_ref()
            .is_some_and(|pvc| pvc.claim_name == claim_name)
    })
}

fn pod_is_terminal(pod: &Pod) -> bool {
    matches!(pod.status.phase.as_str(), "Succeeded" | "Failed")
}

fn list_all_sync<T>(store: &RaftStore, prefix: &[u8]) -> Vec<T>
where
    T: rk_api_meta::schema::Message + Default,
{
    let mut out = Vec::new();
    let mut start_after: Option<Vec<u8>> = None;
    let opts = rk_wire::DecodeOptions::default();
    loop {
        let Some(Ok(page)) =
            poll_ready_sync(store.list_page(prefix, start_after.as_deref(), 256, None))
        else {
            return out;
        };
        for entry in &page.entries {
            if let Ok(obj) = rk_wire::decode_protobuf::<T>(&entry.value, &opts) {
                out.push(obj);
            }
        }
        let Some(next) = page.continue_after else {
            break;
        };
        start_after = Some(next.to_vec());
    }
    out
}

impl NodeScopedAuthorizer {
    fn check(&self, attrs: &Attributes<'_>) -> bool {
        let Some(node_name) = attrs.request.user.name.strip_prefix(NODE_USER_PREFIX) else {
            return false;
        };
        if node_name.is_empty()
            || node_name != self.local_node_name
            || !attrs
                .request
                .user
                .groups
                .iter()
                .any(|g| g == GROUP_SYSTEM_NODES)
        {
            return false;
        }
        let Target::Resource(res) = attrs.request.target else {
            return false;
        };
        if !res.group.is_empty() || res.name.is_empty() {
            return false;
        }
        match (res.resource, res.subresource, attrs.request.verb) {
            ("secrets" | "configmaps" | "persistentvolumeclaims", "", "get")
            | ("persistentvolumeclaims", "status", "get" | "update" | "patch") => {
                if attrs.request.namespace.is_empty() {
                    return false;
                }
                let require_non_terminal =
                    res.resource == "persistentvolumeclaims" && res.subresource == "status";
                let prefix = format!("{PREFIX_PODS}{}/", attrs.request.namespace);
                let pods: Vec<Pod> = list_all_sync(&self.store, prefix.as_bytes());
                pods.iter().any(|pod| {
                    pod.spec.node_name == self.local_node_name
                        && (!require_non_terminal || !pod_is_terminal(pod))
                        && match res.resource {
                            "secrets" => pod_references_secret(pod, res.name),
                            "configmaps" => pod_references_configmap(pod, res.name),
                            "persistentvolumeclaims" => pod_references_pvc(pod, res.name),
                            _ => false,
                        }
                })
            }
            ("persistentvolumes", "", "get") => {
                let pods: Vec<Pod> = list_all_sync(&self.store, PREFIX_PODS.as_bytes());
                let mut claims: BTreeSet<(String, String)> = BTreeSet::new();
                for pod in &pods {
                    if pod.spec.node_name != self.local_node_name {
                        continue;
                    }
                    for v in &pod.spec.volumes {
                        if let Some(pvc) = &v.volume_source.persistent_volume_claim {
                            claims.insert((pod.metadata.namespace.clone(), pvc.claim_name.clone()));
                        }
                    }
                }
                let opts = rk_wire::DecodeOptions::default();
                for (ns, claim) in claims {
                    let key = format!("{PREFIX_PVCS}{ns}/{claim}");
                    if let Some(Ok((Some(entry), _))) =
                        poll_ready_sync(self.store.get(key.as_bytes(), None))
                    {
                        if let Ok(pvc) =
                            rk_wire::decode_protobuf::<PersistentVolumeClaim>(&entry.value, &opts)
                        {
                            if pvc.spec.volume_name == res.name {
                                return true;
                            }
                        }
                    }
                }
                false
            }
            _ => false,
        }
    }
}

impl RbacTraitAuthorizer for NodeScopedAuthorizer {
    fn decide(&self, attrs: &Attributes<'_>) -> RbacDecision {
        if self.check(attrs) {
            RbacDecision::Allow
        } else {
            RbacDecision::NoOpinion
        }
    }

    fn explain(&self, attrs: &Attributes<'_>) -> AuthorizerResult {
        if self.check(attrs) {
            AuthorizerResult {
                decision: RbacDecision::Allow,
                reason: "allowed by node resource graph authorizer".to_owned(),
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
        // Upstream `kubeapiserver/authorizer` does not register the Node
        // authorizer as an incomplete `RuleResolver`; it contributes no static
        // rules to `SelfSubjectRulesReview` and does not mark RBAC resolution
        // incomplete.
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
    let empty_snapshot = RbacObjectCache::new().compile();
    let snapshot_store = Arc::new(SnapshotStore::new(empty_snapshot));
    let bootstrap_gate = BootstrapPhaseGate::new();

    let bootstrap_authz = Arc::new(BootstrapPhaseAuthorizer {
        gate: bootstrap_gate.clone(),
    });
    let node_authz = Arc::new(NodeScopedAuthorizer {
        store,
        local_node_name,
    });
    let rbac_authz = Arc::new(HealthGatedRbacAuthorizer {
        inner: RbacAuthorizer::new(Arc::clone(&snapshot_store)),
        healthy: rbac_healthy,
        reconciled: bootstrap_reconciled,
    });

    let external = AuthorizerChain::with_privileged_group(vec![
        ("node".to_owned(), Arc::clone(&node_authz) as _),
        ("rbac".to_owned(), Arc::clone(&rbac_authz) as _),
    ])
    .map_err(|e| err_auth(format!("build external AuthorizerChain: {e}")))?;
    let internal_bootstrap = AuthorizerChain::with_privileged_group(vec![
        ("bootstrap".to_owned(), bootstrap_authz as _),
        ("node".to_owned(), node_authz as _),
        ("rbac".to_owned(), rbac_authz as _),
    ])
    .map_err(|e| err_auth(format!("build internal bootstrap AuthorizerChain: {e}")))?;

    Ok(AuthorizerSet {
        snapshot_store,
        bootstrap_gate,
        external: ChainAuthorizerAdapter { chain: external },
        internal_bootstrap: ChainAuthorizerAdapter {
            chain: internal_bootstrap,
        },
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
