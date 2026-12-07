//! Ordered, one-time RBAC migrations of the objects this server grants to
//! its own in-process components.
//!
//! # The table
//!
//! [`MIGRATIONS`] is an ordered list of [`Row`]s. The store records the
//! marker of the LAST row applied to it
//! ([`crate::authz::KEY_RBAC_MIGRATION_MARKER`]); a start applies every row
//! after that one, in order, committing each row's marker after its steps.
//!
//! **Row format** — to change a built-in role or grant a new one, append ONE
//! row (never edit or reorder an existing row, never reuse a marker).
//!
//! **Reserve the marker first** (collision-free IDs, see
//! `crates/xtask/src/migration_ledger.rs`): append
//! `<next id> = "v<next id>-<slug>"` to the `[rbac]` table of
//! `migrations/ledger.toml` in a one-line commit that lands before the code;
//! the row's constant is then `MIGRATION_V<id>_*` with exactly that marker.
//! The table's markers must be a prefix of the ledger's non-withdrawn
//! entries, in order (`cargo xtask migration-ledger`, part of `ci-fast`, and
//! `tests::migrations_follow_the_reserved_ledger`), so two branches can
//! never both claim `v<N>` and a row can never land BEHIND a marker a store
//! may already have recorded (which the single "last applied" marker below
//! would skip forever). The stored marker format is unchanged.
//!
//! ```ignore
//! Row {
//!     // Unique, never reused; recorded once the steps below succeeded.
//!     marker: b"v7-<what-changes>",
//!     steps: &[
//!         // A NEW built-in role + binding: each created only when absent.
//!         Step::Grant { role: my_cluster_role, binding: my_cluster_role_binding },
//!         // A built-in role whose default rules changed: replaced in place
//!         // only while its rules equal the FROZEN previous default exactly.
//!         Step::Replace { role: "system:x", from: frozen_x_v1, to: frozen_x_v2 },
//!         // A rule-wise edit that keeps every other (operator) rule: the
//!         // function narrows/extends `rules` in place and returns whether
//!         // it changed anything; it MUST be idempotent.
//!         Step::Edit { role: "system:node", edit: narrow_volume_attachment_reads },
//!         // A NEW role + binding whose binding may only ever bind the role's
//!         // exact default (fail closed on a conflicting existing object).
//!         Step::FencedGrant { role: my_cluster_role, binding: my_cluster_role_binding },
//!         // A binding to an EXISTING stock bootstrap role, created only while
//!         // that role is exactly stock (skipped with a warning otherwise).
//!         Step::VerifiedBinding { binding: my_node_binding },
//!     ],
//! },
//! ```
//!
//! `from` / `to` are frozen literals: a historical default is data, never
//! derived from today's code (a role "reconstructed" from the current
//! resource registry silently stops matching what old servers wrote).
//!
//! # Guarantees
//!
//! * A historical default is only matched by the row that follows the
//!   marker under which that default was current: an R1 role in a store
//!   already marked `v4` is an operator's choice and stays.
//! * Rules that equal no frozen default (an operator edit), a role with an
//!   `aggregationRule`, and an absent role or binding after its grant row
//!   was recorded (an operator deletion) are never touched or recreated.
//! * Every write is a compare-and-swap on the `resourceVersion` that was
//!   inspected (409 ⇒ re-read and re-decide).
//! * An UNKNOWN marker (a newer server wrote it, or it is not ours) stops
//!   everything: no step runs and the marker is not rewritten, so a
//!   downgrade never claims migrations it does not know.
//! * A full (first or interrupted) bootstrap goes through the same table
//!   from the store's marker: it creates what is absent and upgrades only
//!   exact historical defaults, so it cannot overwrite an existing role
//!   either.
//! * A crash between a row's steps and its marker re-runs that row; every
//!   step is idempotent.

use std::collections::BTreeSet;

use rk_api_rbac::{ClusterRole, ClusterRoleBinding, PolicyRule};
use rk_client_api::{
    CreateOptions, GetOptions, NamespaceScope, RequestContext, RkClient, UpdateOptions,
};
use rk_store_api::{KvStore, Revision};

use crate::audit::AuditingLoopback;
use crate::authz::{
    LEGACY_ROLE_DEVICE_TAINT_EVICTION_CONTROLLER, LEGACY_ROLE_GARBAGE_COLLECTOR,
    LEGACY_ROLE_NAMESPACE_CONTROLLER, LEGACY_ROLE_RESOURCE_CLAIM_CONTROLLER,
    LEGACY_ROLE_STORAGE_VERSION_MIGRATOR_CONTROLLER, MIGRATION_V3_CONTROLLER_MANAGER,
    MIGRATION_V4_CONTROLLER_MANAGER, MIGRATION_V5_CONTROLLER_MANAGER,
    MIGRATION_V6_CONTROLLER_IDENTITIES, MIGRATION_V7_STORAGE_PROTECTION,
    MIGRATION_V8_WORKLOAD_CONTROLLERS, MIGRATION_V9_VOLUME_CONTROLLERS,
    MIGRATION_V10_DEVICE_TAINT_EVICTION, MIGRATION_V11_CONTROLLERS_REST,
    MIGRATION_V12_CSR_AUTOAPPROVE, MIGRATION_V13_STORAGE_VERSION_MIGRATOR,
    MIGRATION_V14_PRIVATE_CONTROLLER_IDENTITIES, ROLE_CONTROLLER_MANAGER,
    cas_private_id_preserved_legacy_roles_with_marker_check, cas_rbac_migration_marker,
    cas_rbac_migration_marker_with_private_id_preserved, controller_manager_cluster_role,
    controller_manager_cluster_role_binding, controller_manager_cluster_role_r1,
    controller_manager_rest_cluster_role, controller_manager_rest_cluster_role_binding,
    device_taint_eviction_controller_cluster_role,
    device_taint_eviction_controller_cluster_role_binding, garbage_collector_cluster_role,
    garbage_collector_cluster_role_binding, legacy_resourceclaim_controller_cluster_role,
    legacy_resourceclaim_controller_cluster_role_binding, legacy_v6_garbage_collector_cluster_role,
    legacy_v6_garbage_collector_cluster_role_binding, legacy_v6_namespace_controller_cluster_role,
    legacy_v6_namespace_controller_cluster_role_binding,
    legacy_v10_device_taint_eviction_cluster_role,
    legacy_v10_device_taint_eviction_cluster_role_binding,
    legacy_v13_storage_version_migrator_cluster_role,
    legacy_v13_storage_version_migrator_cluster_role_binding, namespace_controller_cluster_role,
    namespace_controller_cluster_role_binding, node_autoapprove_bootstrap_cluster_role_binding,
    node_autoapprove_rotation_cluster_role_binding, read_private_id_preserved_legacy_roles,
    read_private_id_preserved_legacy_roles_with_rev, read_rbac_migration_marker_with_rev,
    resourceclaim_controller_cluster_role, resourceclaim_controller_cluster_role_binding,
    storage_protection_cluster_role, storage_protection_cluster_role_binding,
    storage_version_migrator_controller_cluster_role,
    storage_version_migrator_controller_cluster_role_binding, volume_controllers_cluster_role,
    volume_controllers_cluster_role_binding,
};
use crate::bootstrap::{
    ClusterRoleBindingObj, ClusterRoleObj, ExactInstallOutcome, LegacyPairDecision,
    delete_observed_legacy_pair_atomic, ensure_exact_role_and_binding_pair,
    ensure_fenced_role_grant, ensure_verified_csr_autoapprove_binding, get_cluster_role,
    get_cluster_role_binding, is_exact_shipped_legacy_binding, is_exact_shipped_legacy_role,
    is_exact_upstream_controller_binding, is_exact_upstream_controller_role,
};
use crate::error::{ServerError, err_bootstrap};

/// One step of a [`Row`] (see the module documentation).
#[derive(Clone, Copy, Debug)]
pub enum Step {
    /// First grant of a built-in `ClusterRole` and its `ClusterRoleBinding`:
    /// each is created only when absent, an existing one is left as it is.
    Grant {
        /// The role's current default.
        role: fn() -> ClusterRole,
        /// The binding's default.
        binding: fn() -> ClusterRoleBinding,
    },
    /// Replaces the rules of `ClusterRole/<role>` by `to` only while they
    /// equal `from` exactly (and the role has no aggregation rule).
    Replace {
        /// Role name.
        role: &'static str,
        /// The frozen previous default.
        from: fn() -> Vec<PolicyRule>,
        /// The frozen next default.
        to: fn() -> Vec<PolicyRule>,
    },
    /// Edits the rules of `ClusterRole/<role>` in place, keeping every rule
    /// the function does not touch. Returns whether anything changed.
    Edit {
        /// Role name.
        role: &'static str,
        /// Idempotent rule-wise edit.
        edit: fn(&mut Vec<PolicyRule>) -> bool,
    },
    /// First grant of a built-in `ClusterRole` whose binding may only bind
    /// the role's EXACT default: an absent role is created; the binding is
    /// created through the audited bootstrap API fenced on the storage
    /// revision at which the role was verified to carry exactly `role`'s
    /// rules (no `aggregationRule`). An existing role or binding that
    /// differs from its default fails the start closed (nothing written,
    /// marker not recorded): see [`crate::bootstrap::ensure_fenced_role_grant`].
    FencedGrant {
        /// The role's current default.
        role: fn() -> ClusterRole,
        /// The binding's default.
        binding: fn() -> ClusterRoleBinding,
    },
    /// A binding to an EXISTING stock bootstrap `ClusterRole`, created
    /// (audited, fenced on the target role's verified storage revision) only
    /// while that role carries exactly its stock rules with no
    /// `aggregationRule`; a widened, aggregated or absent target is skipped
    /// with a warning and an existing binding is left as it is: see
    /// [`crate::bootstrap::ensure_verified_csr_autoapprove_binding`].
    VerifiedBinding {
        /// The binding's default.
        binding: fn() -> ClusterRoleBinding,
    },
    /// Migrates a wave5 V6 `User`-bound `system:controller:*` identity to its
    /// private `system:rk-*` counterpart using exact-match classification,
    /// `PreservedCustom` persistence (while still ensuring the private pair so
    /// the in-process controller keeps working), and atomic `BatchTxnRequest`
    /// deletion with commit-only audit events.
    MigratePrivateControllerIdentity {
        /// Legacy `system:controller:*` object name.
        legacy: &'static str,
        /// Frozen wave5 legacy `ClusterRole`.
        legacy_role: fn() -> ClusterRole,
        /// Frozen wave5 legacy `User`-bound `ClusterRoleBinding`.
        legacy_binding: fn() -> ClusterRoleBinding,
        /// Target private `system:rk-*` `ClusterRole`.
        desired_role: fn() -> ClusterRole,
        /// Target private `system:rk-*` `ClusterRoleBinding`.
        desired_binding: fn() -> ClusterRoleBinding,
    },
}

/// One migration: `steps`, then `marker` is recorded.
#[derive(Clone, Copy, Debug)]
pub struct Row {
    /// Recorded in [`crate::authz::KEY_RBAC_MIGRATION_MARKER`] once `steps`
    /// succeeded.
    pub marker: &'static [u8],
    /// Applied in order.
    pub steps: &'static [Step],
}

/// The migration table, oldest first. APPEND ONLY.
pub const MIGRATIONS: &[Row] = &[
    // `12500f7`: the controller manager's own role and binding, granted
    // once. (A `127db85` store already has the R1 role: left for the next
    // row.)
    Row {
        marker: MIGRATION_V3_CONTROLLER_MANAGER,
        steps: &[Step::Grant {
            role: controller_manager_cluster_role,
            binding: controller_manager_cluster_role_binding,
        }],
    },
    // `381ebd1`: the untouched `127db85` R1 role becomes least-privilege.
    Row {
        marker: MIGRATION_V4_CONTROLLER_MANAGER,
        steps: &[Step::Replace {
            role: ROLE_CONTROLLER_MANAGER,
            from: controller_manager_rules_r1,
            to: controller_manager_rules_v4,
        }],
    },
    // `bbdcad8`: the Job controller runs in the server (`jobs/status`).
    Row {
        marker: MIGRATION_V5_CONTROLLER_MANAGER,
        steps: &[Step::Replace {
            role: ROLE_CONTROLLER_MANAGER,
            from: controller_manager_rules_v4,
            to: controller_manager_rules_v5,
        }],
    },
    // The garbage collector and the Namespace controller originally acted under
    // wave5 V6 `User`-bound `system:controller:*` identities (frozen historical
    // grant; migrated to private `system:rk-*` identities by V9 below).
    Row {
        marker: MIGRATION_V6_CONTROLLER_IDENTITIES,
        steps: &[
            Step::Grant {
                role: legacy_v6_garbage_collector_cluster_role,
                binding: legacy_v6_garbage_collector_cluster_role_binding,
            },
            Step::Grant {
                role: legacy_v6_namespace_controller_cluster_role,
                binding: legacy_v6_namespace_controller_cluster_role_binding,
            },
        ],
    },
    // Narrowly scoped, revocable RBAC grant for the in-process
    // storage-object-in-use protection controllers (replaces the unrevocable
    // external authorizer bypass).
    Row {
        marker: MIGRATION_V7_STORAGE_PROTECTION,
        steps: &[Step::Grant {
            role: storage_protection_cluster_role,
            binding: storage_protection_cluster_role_binding,
        }],
    },
    // The DaemonSet, StatefulSet, Disruption and NodeLifecycle controllers
    // run in the server (`controllerrevisions` / PVC creates, their status
    // subresources, `*/scale` reads).
    Row {
        marker: MIGRATION_V8_WORKLOAD_CONTROLLERS,
        steps: &[Step::Replace {
            role: ROLE_CONTROLLER_MANAGER,
            from: controller_manager_rules_v5,
            to: controller_manager_rules_v8,
        }],
    },
    // The PV / PVC binder and the CSI attach-detach controller run in the
    // server under their own identity: a separate, narrowly scoped,
    // revocable grant (the V7 pattern) — the controller-manager role is not
    // patched.
    Row {
        marker: MIGRATION_V9_VOLUME_CONTROLLERS,
        steps: &[Step::Grant {
            role: volume_controllers_cluster_role,
            binding: volume_controllers_cluster_role_binding,
        }],
    },
    // Historical V10 row: granted the DRA device taint eviction controller
    // (KEP-5055, default-on upstream in v1.37) under upstream's
    // `system:controller:device-taint-eviction-controller` name. Kept frozen
    // so the private-identity migration below migrates untouched V10 pairs out to private
    // `system:rk-device-taint-eviction-controller`.
    Row {
        marker: MIGRATION_V10_DEVICE_TAINT_EVICTION,
        steps: &[Step::Grant {
            role: legacy_v10_device_taint_eviction_cluster_role,
            binding: legacy_v10_device_taint_eviction_cluster_role_binding,
        }],
    },
    // The `rk-controllers-rest` controllers (CronJob, HPA, ResourceQuota,
    // ReplicationController, Endpoints, EndpointSlice mirroring) run in the
    // server: their additive role (the V9 pattern — the controller-manager
    // role is not patched), bound only while it is exactly stock.
    Row {
        marker: MIGRATION_V11_CONTROLLERS_REST,
        steps: &[Step::FencedGrant {
            role: controller_manager_rest_cluster_role,
            binding: controller_manager_rest_cluster_role_binding,
        }],
    },
    // The in-process CSR approver auto-approves kubelet client certificates
    // through these revocable bindings to the stock `nodeclient` /
    // `selfnodeclient` bootstrap roles, each created only while its target
    // role is exactly stock.
    Row {
        marker: MIGRATION_V12_CSR_AUTOAPPROVE,
        steps: &[
            Step::VerifiedBinding {
                binding: node_autoapprove_rotation_cluster_role_binding,
            },
            Step::VerifiedBinding {
                binding: node_autoapprove_bootstrap_cluster_role_binding,
            },
        ],
    },
    // Historical V13 row: granted the storage version migrator (KEP-4192, GA
    // and default-on upstream in v1.37) under upstream's
    // `system:controller:storage-version-migrator-controller` name. Kept
    // frozen (FencedGrant) so the private-identity migration below migrates
    // untouched V13 pairs out to private
    // `system:rk-storage-version-migrator-controller`.
    Row {
        marker: MIGRATION_V13_STORAGE_VERSION_MIGRATOR,
        steps: &[Step::FencedGrant {
            role: legacy_v13_storage_version_migrator_cluster_role,
            binding: legacy_v13_storage_version_migrator_cluster_role_binding,
        }],
    },
    // Move the in-process garbage collector, Namespace controller, DRA
    // ResourceClaim controller, DRA device taint eviction controller, and
    // storage version migrator out of upstream's `system:controller:*`
    // namespace into private `system:rk-*` identities so upstream's
    // `ServiceAccount`-bound defaults reconcile at 41/41 parity while
    // customized legacy pairs stay preserved untouched.
    Row {
        marker: MIGRATION_V14_PRIVATE_CONTROLLER_IDENTITIES,
        steps: &[
            Step::MigratePrivateControllerIdentity {
                legacy: LEGACY_ROLE_GARBAGE_COLLECTOR,
                legacy_role: legacy_v6_garbage_collector_cluster_role,
                legacy_binding: legacy_v6_garbage_collector_cluster_role_binding,
                desired_role: garbage_collector_cluster_role,
                desired_binding: garbage_collector_cluster_role_binding,
            },
            Step::MigratePrivateControllerIdentity {
                legacy: LEGACY_ROLE_NAMESPACE_CONTROLLER,
                legacy_role: legacy_v6_namespace_controller_cluster_role,
                legacy_binding: legacy_v6_namespace_controller_cluster_role_binding,
                desired_role: namespace_controller_cluster_role,
                desired_binding: namespace_controller_cluster_role_binding,
            },
            Step::MigratePrivateControllerIdentity {
                legacy: LEGACY_ROLE_RESOURCE_CLAIM_CONTROLLER,
                legacy_role: legacy_resourceclaim_controller_cluster_role,
                legacy_binding: legacy_resourceclaim_controller_cluster_role_binding,
                desired_role: resourceclaim_controller_cluster_role,
                desired_binding: resourceclaim_controller_cluster_role_binding,
            },
            Step::MigratePrivateControllerIdentity {
                legacy: LEGACY_ROLE_DEVICE_TAINT_EVICTION_CONTROLLER,
                legacy_role: legacy_v10_device_taint_eviction_cluster_role,
                legacy_binding: legacy_v10_device_taint_eviction_cluster_role_binding,
                desired_role: device_taint_eviction_controller_cluster_role,
                desired_binding: device_taint_eviction_controller_cluster_role_binding,
            },
            Step::MigratePrivateControllerIdentity {
                legacy: LEGACY_ROLE_STORAGE_VERSION_MIGRATOR_CONTROLLER,
                legacy_role: legacy_v13_storage_version_migrator_cluster_role,
                legacy_binding: legacy_v13_storage_version_migrator_cluster_role_binding,
                desired_role: storage_version_migrator_controller_cluster_role,
                desired_binding: storage_version_migrator_controller_cluster_role_binding,
            },
        ],
    },
];

/// Marker of the last row of [`MIGRATIONS`]: what a migrated store records.
#[must_use]
pub fn latest_marker() -> &'static [u8] {
    MIGRATIONS.last().map_or(&[], |r| r.marker)
}

/// `(verbs, apiGroup, resources)` of one frozen rule.
type FrozenRule = (
    &'static [&'static str],
    &'static str,
    &'static [&'static str],
);

/// The rules of `ClusterRole/system:rk-controller-manager` as `381ebd1`
/// created them (marker `v4-controller-manager`). FROZEN: historical data,
/// compared verbatim with what that server stored.
const CONTROLLER_MANAGER_V4: &[FrozenRule] = &[
    (
        &[
            "delete",
            "deletecollection",
            "get",
            "list",
            "patch",
            "update",
            "watch",
        ],
        "",
        &[
            "configmaps",
            "endpoints",
            "events",
            "limitranges",
            "persistentvolumeclaims",
            "pods",
            "podtemplates",
            "replicationcontrollers",
            "resourcequotas",
            "secrets",
            "serviceaccounts",
            "services",
        ],
    ),
    (
        &["delete", "get", "list", "patch", "update", "watch"],
        "",
        &["namespaces", "nodes", "persistentvolumes"],
    ),
    (
        &[
            "delete",
            "deletecollection",
            "get",
            "list",
            "patch",
            "update",
            "watch",
        ],
        "apps",
        &[
            "controllerrevisions",
            "daemonsets",
            "deployments",
            "replicasets",
            "statefulsets",
        ],
    ),
    (
        &[
            "delete",
            "deletecollection",
            "get",
            "list",
            "patch",
            "update",
            "watch",
        ],
        "autoscaling",
        &["horizontalpodautoscalers"],
    ),
    (
        &[
            "delete",
            "deletecollection",
            "get",
            "list",
            "patch",
            "update",
            "watch",
        ],
        "batch",
        &["cronjobs", "jobs"],
    ),
    (
        &[
            "delete",
            "deletecollection",
            "get",
            "list",
            "patch",
            "update",
            "watch",
        ],
        "coordination.k8s.io",
        &["leases"],
    ),
    (
        &[
            "delete",
            "deletecollection",
            "get",
            "list",
            "patch",
            "update",
            "watch",
        ],
        "discovery.k8s.io",
        &["endpointslices"],
    ),
    (
        &[
            "delete",
            "deletecollection",
            "get",
            "list",
            "patch",
            "update",
            "watch",
        ],
        "events.k8s.io",
        &["events"],
    ),
    (
        &[
            "delete",
            "deletecollection",
            "get",
            "list",
            "patch",
            "update",
            "watch",
        ],
        "networking.k8s.io",
        &["ingresses", "networkpolicies"],
    ),
    (
        &[
            "delete",
            "deletecollection",
            "get",
            "list",
            "patch",
            "update",
            "watch",
        ],
        "policy",
        &["poddisruptionbudgets"],
    ),
    (
        &["delete", "deletecollection", "get", "list", "watch"],
        "rbac.authorization.k8s.io",
        &["rolebindings", "roles"],
    ),
    (
        &["get", "list", "watch"],
        "rbac.authorization.k8s.io",
        &["clusterrolebindings", "clusterroles"],
    ),
    (&["create"], "", &["configmaps", "events", "pods"]),
    (&["create"], "apps", &["replicasets"]),
    (&["create"], "discovery.k8s.io", &["endpointslices"]),
    (&["create"], "events.k8s.io", &["events"]),
    (
        &["patch", "update"],
        "",
        &["namespaces/finalize", "namespaces/status"],
    ),
    (
        &["patch", "update"],
        "apps",
        &["deployments/status", "replicasets/status"],
    ),
];

/// What `bbdcad8` (marker `v5-controller-manager`) added to
/// [`CONTROLLER_MANAGER_V4`]. FROZEN.
const CONTROLLER_MANAGER_V5_EXTRA: &[FrozenRule] =
    &[(&["patch", "update"], "batch", &["jobs/status"])];

/// Number of leading [`CONTROLLER_MANAGER_V4`] rules (the per-group
/// garbage-collector / namespace-cleanup rules and the two RBAC rules) that
/// v8 keeps verbatim; v8 replaces everything after them by
/// [`CONTROLLER_MANAGER_V8_TAIL`].
const CONTROLLER_MANAGER_V8_KEPT: usize = 12;

/// The `create`, status-subresource and `*/scale` rules of the v8 default
/// (marker `v8-workload-controllers`), in the order the role derivation
/// emits them. FROZEN.
const CONTROLLER_MANAGER_V8_TAIL: &[FrozenRule] = &[
    (
        &["create"],
        "",
        &["configmaps", "events", "persistentvolumeclaims", "pods"],
    ),
    (&["create"], "apps", &["controllerrevisions", "replicasets"]),
    (&["create"], "discovery.k8s.io", &["endpointslices"]),
    (&["create"], "events.k8s.io", &["events"]),
    (
        &["patch", "update"],
        "",
        &[
            "namespaces/finalize",
            "namespaces/status",
            "nodes/status",
            "pods/status",
        ],
    ),
    (
        &["patch", "update"],
        "apps",
        &[
            "daemonsets/status",
            "deployments/status",
            "replicasets/status",
            "statefulsets/status",
        ],
    ),
    (&["patch", "update"], "batch", &["jobs/status"]),
    (
        &["patch", "update"],
        "policy",
        &["poddisruptionbudgets/status"],
    ),
    (&["get"], "*", &["*/scale"]),
];

fn thaw(rules: &[FrozenRule]) -> Vec<PolicyRule> {
    let strs = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    rules
        .iter()
        .map(|&(verbs, group, resources)| PolicyRule {
            verbs: Some(strs(verbs)),
            api_groups: vec![group.to_owned()],
            resources: strs(resources),
            resource_names: Vec::new(),
            non_resource_urls: Vec::new(),
        })
        .collect()
}

/// Frozen `127db85` ("R1") rules of the controller-manager role.
#[must_use]
pub fn controller_manager_rules_r1() -> Vec<PolicyRule> {
    controller_manager_cluster_role_r1()
        .rules
        .unwrap_or_default()
}

/// Frozen `381ebd1` (v4) rules of the controller-manager role.
#[must_use]
pub fn controller_manager_rules_v4() -> Vec<PolicyRule> {
    thaw(CONTROLLER_MANAGER_V4)
}

/// Frozen `bbdcad8` (v5) rules of the controller-manager role.
#[must_use]
pub fn controller_manager_rules_v5() -> Vec<PolicyRule> {
    let mut rules = thaw(CONTROLLER_MANAGER_V4);
    rules.extend(thaw(CONTROLLER_MANAGER_V5_EXTRA));
    rules
}

/// Frozen v8 rules of the controller-manager role (marker
/// `v8-workload-controllers`): the v4 garbage-collector / RBAC rules, then
/// [`CONTROLLER_MANAGER_V8_TAIL`].
#[must_use]
pub fn controller_manager_rules_v8() -> Vec<PolicyRule> {
    let kept = CONTROLLER_MANAGER_V4
        .get(..CONTROLLER_MANAGER_V8_KEPT)
        .unwrap_or(CONTROLLER_MANAGER_V4);
    let mut rules = thaw(kept);
    rules.extend(thaw(CONTROLLER_MANAGER_V8_TAIL));
    rules
}

/// What one [`Step`] did (returned for tests and logs).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// The object was absent and has been created.
    Created,
    /// The exact previous default was replaced (or the edit applied).
    Updated,
    /// Already as wanted, or the edit had nothing to change.
    Unchanged,
    /// Rules that are no frozen default (or an aggregated role): an
    /// operator's, preserved.
    PreservedCustom,
    /// Absent after its grant row was recorded: an operator's deletion.
    PreservedAbsent,
}

/// Where a store's marker puts it in [`MIGRATIONS`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Position {
    /// Rows `[n..]` are still to be applied (`n == len`: nothing to do).
    Next(usize),
    /// A marker no row has: nothing may run and it must not be rewritten.
    Unknown,
}

/// Position of `marker` (the stored value, `None` when never written).
#[must_use]
pub fn position(marker: Option<&[u8]>) -> Position {
    match marker {
        None => Position::Next(0),
        Some(m) => MIGRATIONS
            .iter()
            .position(|r| r.marker == m)
            .map_or(Position::Unknown, |i| Position::Next(i + 1)),
    }
}

/// `true` while rows of [`MIGRATIONS`] remain to be applied to a store at
/// `marker` (a marker no row has, i.e. written by a newer server, has none).
#[must_use]
pub fn pending(marker: Option<&[u8]>) -> bool {
    matches!(position(marker), Position::Next(n) if n < MIGRATIONS.len())
}

/// Loads persisted preserved-legacy controller names and expires any entry
/// whose legacy `ClusterRole` AND `ClusterRoleBinding` are both now absent.
async fn load_and_expire_private_id_preserved_legacy_roles<C: RkClient, S: KvStore>(
    client: &C,
    ctx: &RequestContext,
    store: &S,
    marker_rev: Revision,
) -> Result<Result<BTreeSet<String>, Option<(Vec<u8>, Revision)>>, ServerError> {
    let (preserved, preserved_rev) = read_private_id_preserved_legacy_roles_with_rev(store).await?;
    if preserved.is_empty() {
        return Ok(Ok(preserved));
    }
    let mut still_preserved = BTreeSet::new();
    for name in &preserved {
        let role_exists = get_cluster_role(client, ctx, name).await?.is_some();
        let binding_exists = get_cluster_role_binding(client, ctx, name).await?.is_some();
        if role_exists || binding_exists {
            still_preserved.insert(name.clone());
        }
    }
    if still_preserved == preserved {
        return Ok(Ok(still_preserved));
    }
    match cas_private_id_preserved_legacy_roles_with_marker_check(
        store,
        marker_rev,
        preserved_rev,
        &still_preserved,
    )
    .await?
    {
        Ok(()) => Ok(Ok(still_preserved)),
        Err(current) => Ok(Err(current)),
    }
}

/// Returns `true` iff `existing_rules` grants every `(verb, apiGroup, resource)`
/// permission required by `desired_rules` (rules narrowed by `resourceNames` do
/// not satisfy an unconstrained desired rule).
fn rules_cover_desired(existing_rules: &[PolicyRule], desired_rules: &[PolicyRule]) -> bool {
    let covers_triple = |verb: &str, group: &str, resource: &str| {
        existing_rules.iter().any(|r| {
            r.resource_names.is_empty()
                && r.verbs.iter().flatten().any(|v| v == "*" || v == verb)
                && r.api_groups.iter().any(|g| g == "*" || g == group)
                && r.resources.iter().any(|x| x == "*" || x == resource)
        })
    };
    desired_rules.iter().all(|req| {
        req.verbs.iter().flatten().all(|verb| {
            req.api_groups.iter().all(|group| {
                req.resources
                    .iter()
                    .all(|resource| covers_triple(verb, group, resource))
            })
        })
    })
}

/// Returns `true` iff an observed legacy `(ClusterRole, ClusterRoleBinding)`
/// pair still binds the legacy controller user (or upstream's replacement
/// ServiceAccount binding) to the legacy role AND that role still grants every
/// permission of `pair.desired_role`.
///
/// Prevents V14 from re-granting permissions that an operator revoked (e.g.
/// emptying `subjects: []`, removing the legacy `User`, repointing `roleRef`,
/// deleting one side, or narrowing `rules`).
fn legacy_pair_still_grants_desired(
    existing_role: Option<&ClusterRole>,
    existing_binding: Option<&ClusterRoleBinding>,
    binding_is_exact_upstream: bool,
    pair: &V6ControllerPair<'_>,
) -> bool {
    let (Some(role), Some(binding)) = (existing_role, existing_binding) else {
        return false;
    };
    if binding.role_ref != pair.legacy_binding.role_ref {
        return false;
    }
    let binds_controller = binding_is_exact_upstream
        || pair
            .legacy_binding
            .subjects
            .first()
            .is_some_and(|legacy_subj| binding.subjects.iter().any(|s| s == legacy_subj));
    if !binds_controller {
        return false;
    }
    let desired_rules = pair.desired_role.rules.as_deref().unwrap_or(&[]);
    let existing_rules = role.rules.as_deref().unwrap_or(&[]);
    rules_cover_desired(existing_rules, desired_rules)
}

/// Migrates one wave5 V6 `User`-bound `system:controller:*` identity to its
/// private `system:rk-*` counterpart.
///
/// - **Customised V6 pair** (`role_is_custom || binding_is_custom`): leave BOTH
///   legacy objects untouched (`PreservedCustom` -> persisted skip set for
///   Wave 6). Install/verify the private `system:rk-*` pair ONLY if the
///   observed legacy pair still grants `desired_role` to the controller —
///   never re-granting an operator-revoked (`subjects: []`) or narrowed role.
/// - **Exact untouched V6 pair** (`role_is_exact_v6 && binding_is_exact_v6`):
///   verify/install the exact private `system:rk-*` pair first, then atomically
///   delete BOTH legacy objects in one `ExpectRev::Exact` `BatchTxnRequest`
///   via [`delete_observed_legacy_pair_atomic`] (re-reading and reclassifying
///   on conflict; emitting attributed `delete` audit events only on commit).
/// - **Already-upstream pair** (`(role_is_exact_v6 || role_is_exact_upstream)
///   && binding_is_exact_upstream`, e.g. fresh bootstrap where Wave 2/3 created
///   upstream defaults): leave upstream untouched and verify/install the exact
///   private `system:rk-*` pair.
/// - **Dangling V6 binding** (`!role_is_exact_v6 && binding_is_exact_v6`):
///   source role is missing, so never create a private binding whose effect
///   exceeds the deleted source AND never let Wave 6 recreate the deleted
///   upstream role under the dangling legacy `User` binding; log a warning and
///   preserve (`PreservedCustom`) so V14 commits cleanly without stalling HA.
/// - **Operator-deleted V6 binding/pair** (`existing_binding.is_none()`, or
///   post-delete crash recovery before V14 marker commit): leave any existing
///   private pair intact and do not resurrect an operator-revoked grant.
struct V6ControllerPair<'a> {
    legacy: &'a str,
    legacy_role: &'a ClusterRole,
    legacy_binding: &'a ClusterRoleBinding,
    desired_role: &'a ClusterRole,
    desired_binding: &'a ClusterRoleBinding,
}

async fn migrate_v6_private_controller_pair<C: RkClient, S: KvStore + 'static>(
    client: &C,
    audit_client: Option<&AuditingLoopback<S>>,
    ctx: &RequestContext,
    store: &S,
    pair: &V6ControllerPair<'_>,
) -> Result<LegacyPairDecision, ServerError> {
    let legacy = pair.legacy;
    for _ in 0..MAX_RETRIES {
        let existing_role = get_cluster_role(client, ctx, legacy).await?;
        let existing_binding = get_cluster_role_binding(client, ctx, legacy).await?;

        let role_is_exact_v6 = existing_role
            .as_ref()
            .is_some_and(|r| is_exact_shipped_legacy_role(r, pair.legacy_role));
        let role_is_exact_upstream = existing_role
            .as_ref()
            .is_some_and(is_exact_upstream_controller_role);
        let binding_is_exact_v6 = existing_binding
            .as_ref()
            .is_some_and(|b| is_exact_shipped_legacy_binding(b, pair.legacy_binding));
        let binding_is_exact_upstream = existing_binding
            .as_ref()
            .is_some_and(is_exact_upstream_controller_binding);

        let role_is_custom = existing_role
            .as_ref()
            .is_some_and(|_| !role_is_exact_v6 && !role_is_exact_upstream);
        let binding_is_custom = existing_binding
            .as_ref()
            .is_some_and(|_| !binding_is_exact_v6 && !binding_is_exact_upstream);

        if role_is_custom || binding_is_custom {
            // Customized V6 pair: preserve both legacy objects untouched.
            // Ensure the private `system:rk-*` pair ONLY when the legacy pair
            // still grants `desired_role` to the controller (never re-granting
            // an operator-revoked empty-subjects binding or narrowed role).
            if legacy_pair_still_grants_desired(
                existing_role.as_ref(),
                existing_binding.as_ref(),
                binding_is_exact_upstream,
                pair,
            ) && ensure_exact_role_and_binding_pair(
                client,
                ctx,
                pair.desired_role,
                pair.desired_binding,
            )
            .await?
                != ExactInstallOutcome::Verified
            {
                return Ok(LegacyPairDecision::DestinationConflict);
            }
            return Ok(LegacyPairDecision::PreservedCustom);
        }

        if role_is_exact_v6 && binding_is_exact_v6 {
            if ensure_exact_role_and_binding_pair(
                client,
                ctx,
                pair.desired_role,
                pair.desired_binding,
            )
            .await?
                != ExactInstallOutcome::Verified
            {
                return Ok(LegacyPairDecision::DestinationConflict);
            }
            if let (Some(role_existing), Some(binding_existing)) =
                (existing_role.as_ref(), existing_binding.as_ref())
            {
                if delete_observed_legacy_pair_atomic(
                    audit_client,
                    ctx,
                    store,
                    legacy,
                    &role_existing.metadata,
                    &binding_existing.metadata,
                )
                .await?
                .is_none()
                {
                    continue;
                }
            }
            return Ok(LegacyPairDecision::Migrated);
        }

        if (role_is_exact_v6 || role_is_exact_upstream) && binding_is_exact_upstream {
            if ensure_exact_role_and_binding_pair(
                client,
                ctx,
                pair.desired_role,
                pair.desired_binding,
            )
            .await?
                != ExactInstallOutcome::Verified
            {
                return Ok(LegacyPairDecision::DestinationConflict);
            }
            return Ok(LegacyPairDecision::Migrated);
        }

        if !role_is_exact_v6 && binding_is_exact_v6 {
            // Legacy source role missing while legacy V6 User binding remains:
            // never create a private binding whose effect exceeds the deleted
            // source, and never let Wave 6 recreate the deleted upstream role
            // under the dangling legacy User binding. Preserve it as skipped and
            // warn so V14 commits cleanly without stalling HA; deleting the
            // dangling binding expires the skip entry on the next restart.
            crate::log::warn(
                "rbac-migration",
                "dangling_legacy_binding",
                format!(
                    "ClusterRoleBinding/{legacy} references missing ClusterRole/{legacy}; \
                     skipping private controller migration and upstream reconciliation until resolved"
                ),
            );
            return Ok(LegacyPairDecision::PreservedCustom);
        }

        // Remaining cases: operator deleted the V6 binding/pair before V14 (or
        // crash recovery right after V14 created the private pair and deleted
        // the legacy V6 pair). Leave the private pair as-is without resurrecting
        // an operator-revoked grant.
        return Ok(LegacyPairDecision::Migrated);
    }
    Ok(LegacyPairDecision::DestinationConflict)
}

/// Result of [`run`]: Wave 6 skip names plus an optional deferred V14 marker
/// commit that [`crate::bootstrap`] finalizes ONLY AFTER Wave 6 stock-binding
/// reconciliation succeeds.
pub(crate) struct RunOutcome {
    pub(crate) skip_wave6: BTreeSet<String>,
    pub(crate) pending_private_id_commit: Option<PendingPrivateIdCommit>,
}

/// Deferred CAS commit for the final private-identity migration row (V14),
/// held until Wave 6 completes so a leader crash before Wave 6 cannot leave
/// V14 committed with missing stock controller bindings.
pub(crate) struct PendingPrivateIdCommit {
    expected_rev: Option<Revision>,
    marker: &'static [u8],
    preserved_custom: BTreeSet<String>,
}

/// Commits the deferred V14 marker atomically with its preserved-legacy skip
/// set after Wave 6 finishes. If a concurrent leader already advanced the
/// marker to or past `pending.marker`, succeeds without overwriting.
pub(crate) async fn commit_private_id_marker<S: KvStore>(
    store: &S,
    pending: PendingPrivateIdCommit,
) -> Result<(), ServerError> {
    match cas_rbac_migration_marker_with_private_id_preserved(
        store,
        pending.expected_rev,
        pending.marker,
        &pending.preserved_custom,
    )
    .await?
    {
        Ok(_) => Ok(()),
        Err(current) => {
            if !pending(current.as_ref().map(|(v, _)| v.as_slice())) {
                return Ok(());
            }
            Err(err_bootstrap(
                "compare-and-swap deferred RBAC migration marker conflicted with concurrent writer",
            ))
        }
    }
}

/// Applies every row of [`MIGRATIONS`] after the store's marker (see the
/// module documentation for the guarantees) and returns the set of wave5 V6
/// legacy controller names that Wave 6 MUST skip plus any deferred V14 marker
/// commit to apply after Wave 6 completes.
///
/// # Errors
/// [`ServerError`] on API or storage failure; the failed row's marker is
/// not recorded.
#[allow(clippy::too_many_lines)]
pub(crate) async fn run<C: RkClient, S: KvStore + 'static>(
    client: &C,
    audit_client: Option<&AuditingLoopback<S>>,
    ctx: &RequestContext,
    store: &S,
) -> Result<RunOutcome, ServerError> {
    let mut observed = read_rbac_migration_marker_with_rev(store).await?;
    for _ in 0..MAX_RETRIES {
        let pos = position(observed.as_ref().map(|(v, _)| v.as_slice()));
        let Position::Next(start) = pos else {
            // Unknown newer marker: never touch objects or rewrite the marker;
            // still honour any persisted private-id preserved-legacy skip names.
            return Ok(RunOutcome {
                skip_wave6: read_private_id_preserved_legacy_roles(store).await?,
                pending_private_id_commit: None,
            });
        };
        if start == MIGRATIONS.len() {
            let Some((_, marker_rev)) = observed else {
                return Ok(RunOutcome {
                    skip_wave6: BTreeSet::new(),
                    pending_private_id_commit: None,
                });
            };
            match load_and_expire_private_id_preserved_legacy_roles(client, ctx, store, marker_rev)
                .await?
            {
                Ok(skip) => {
                    return Ok(RunOutcome {
                        skip_wave6: skip,
                        pending_private_id_commit: None,
                    });
                }
                Err(current) => {
                    observed = current;
                    continue;
                }
            }
        }

        let mut current_rev = observed.as_ref().map(|(_, rev)| *rev);
        let mut restart_loop = false;
        let mut skip_wave6 = BTreeSet::new();
        let mut pending_private_id_commit = None;

        for row in MIGRATIONS.iter().skip(start) {
            let mut preserved_custom = BTreeSet::new();
            let mut had_destination_conflict = false;
            let mut has_private_migration = false;

            for step in row.steps {
                match *step {
                    Step::MigratePrivateControllerIdentity {
                        legacy,
                        legacy_role,
                        legacy_binding,
                        desired_role,
                        desired_binding,
                    } => {
                        has_private_migration = true;
                        let lr = legacy_role();
                        let lb = legacy_binding();
                        let dr = desired_role();
                        let db = desired_binding();
                        let pair = V6ControllerPair {
                            legacy,
                            legacy_role: &lr,
                            legacy_binding: &lb,
                            desired_role: &dr,
                            desired_binding: &db,
                        };
                        match Box::pin(migrate_v6_private_controller_pair(
                            client,
                            audit_client,
                            ctx,
                            store,
                            &pair,
                        ))
                        .await?
                        {
                            LegacyPairDecision::Migrated => {}
                            LegacyPairDecision::PreservedCustom => {
                                skip_wave6.insert(legacy.to_owned());
                                preserved_custom.insert(legacy.to_owned());
                            }
                            LegacyPairDecision::DestinationConflict => {
                                skip_wave6.insert(legacy.to_owned());
                                had_destination_conflict = true;
                            }
                        }
                    }
                    _ => apply(client, ctx, store, step).await?,
                }
            }

            if has_private_migration {
                if had_destination_conflict {
                    // Leave the marker uncommitted so the next boot retries
                    // cleanly once the conflicting destination object is resolved.
                    return Ok(RunOutcome {
                        skip_wave6,
                        pending_private_id_commit: None,
                    });
                }
                if row.marker == latest_marker() {
                    // Defer committing the final V14 marker until AFTER Wave 6
                    // reconciles all upstream controller roles/bindings so a
                    // crash between V14 and Wave 6 never lets an HA successor
                    // report ready with missing stock bindings.
                    pending_private_id_commit = Some(PendingPrivateIdCommit {
                        expected_rev: current_rev,
                        marker: row.marker,
                        preserved_custom,
                    });
                } else {
                    match cas_rbac_migration_marker_with_private_id_preserved(
                        store,
                        current_rev,
                        row.marker,
                        &preserved_custom,
                    )
                    .await?
                    {
                        Ok(rev) => {
                            current_rev = Some(rev);
                        }
                        Err(current) => {
                            observed = current;
                            restart_loop = true;
                            break;
                        }
                    }
                }
            } else {
                match cas_rbac_migration_marker(store, current_rev, row.marker).await? {
                    Ok(rev) => {
                        current_rev = Some(rev);
                    }
                    Err(current) => {
                        observed = current;
                        restart_loop = true;
                        break;
                    }
                }
            }
        }

        if !restart_loop {
            return Ok(RunOutcome {
                skip_wave6,
                pending_private_id_commit,
            });
        }
    }
    Err(err_bootstrap(
        "compare-and-swap RBAC migration marker: too many concurrent conflicts",
    ))
}

async fn apply<C: RkClient, S: KvStore>(
    client: &C,
    ctx: &RequestContext,
    store: &S,
    step: &Step,
) -> Result<(), ServerError> {
    match *step {
        Step::Grant { role, binding } => {
            let (role, binding) = (role(), binding());
            let label = format!("ClusterRole/{}", role.metadata.name);
            create_if_absent(client, ctx, &ClusterRoleObj(role), &label).await?;
            let label = format!("ClusterRoleBinding/{}", binding.metadata.name);
            create_if_absent(client, ctx, &ClusterRoleBindingObj(binding), &label).await?;
        }
        Step::Replace { role, from, to } => {
            let (from, to) = (from(), to());
            edit_role(client, ctx, role, |rules| {
                if *rules == to {
                    RuleEdit::Unchanged
                } else if *rules == from {
                    *rules = to.clone();
                    RuleEdit::Changed
                } else {
                    RuleEdit::Custom
                }
            })
            .await?;
        }
        Step::Edit { role, edit } => {
            edit_role(client, ctx, role, |rules| {
                if edit(rules) {
                    RuleEdit::Changed
                } else {
                    RuleEdit::Unchanged
                }
            })
            .await?;
        }
        Step::FencedGrant { role, binding } => {
            let desired_role = role();
            let desired_binding = binding();
            if desired_role.metadata.name == LEGACY_ROLE_STORAGE_VERSION_MIGRATOR_CONTROLLER {
                // Historical V13 targeted upstream's
                // `system:controller:storage-version-migrator-controller` name
                // before V14 moved the in-process migrator to private
                // `system:rk-storage-version-migrator-controller`. If Wave 6
                // already reconciled exact upstream defaults at that name, do
                // not trip the legacy V13 fence — V14 immediately follows and
                // ensures the private pair. Any non-upstream / foreign binding
                // still falls through to `ensure_fenced_role_grant` and fails
                // closed.
                let existing_role =
                    get_cluster_role(client, ctx, LEGACY_ROLE_STORAGE_VERSION_MIGRATOR_CONTROLLER)
                        .await?;
                let existing_binding = get_cluster_role_binding(
                    client,
                    ctx,
                    LEGACY_ROLE_STORAGE_VERSION_MIGRATOR_CONTROLLER,
                )
                .await?;
                if existing_role
                    .as_ref()
                    .is_some_and(is_exact_upstream_controller_role)
                    && existing_binding
                        .as_ref()
                        .is_some_and(is_exact_upstream_controller_binding)
                {
                    return Ok(());
                }
            }
            Box::pin(ensure_fenced_role_grant(
                client,
                ctx,
                store,
                &desired_role,
                &desired_binding,
            ))
            .await?;
        }
        Step::VerifiedBinding { binding } => {
            Box::pin(ensure_verified_csr_autoapprove_binding(
                client,
                ctx,
                store,
                &binding(),
            ))
            .await?;
        }
        Step::MigratePrivateControllerIdentity { .. } => {}
    }
    Ok(())
}

async fn create_if_absent<C: RkClient, T: rk_client_api::ResourceObject>(
    client: &C,
    ctx: &RequestContext,
    obj: &T,
    label: &str,
) -> Result<Outcome, ServerError> {
    match client
        .create_typed(ctx, obj, &CreateOptions::default())
        .await
    {
        Ok(_) => Ok(Outcome::Created),
        Err(e) if e.is_already_exists() => Ok(Outcome::Unchanged),
        Err(e) => Err(err_bootstrap(format!("create {label}: {e}"))),
    }
}

enum RuleEdit {
    Changed,
    Unchanged,
    Custom,
}

const MAX_RETRIES: usize = 8;

/// Reads `ClusterRole/<name>`, lets `decide` edit a copy of its rules and
/// writes the result back guarded by the observed `resourceVersion`.
async fn edit_role<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    name: &str,
    decide: impl Fn(&mut Vec<PolicyRule>) -> RuleEdit,
) -> Result<Outcome, ServerError> {
    for _ in 0..MAX_RETRIES {
        let mut existing = match client
            .get_typed::<ClusterRoleObj>(ctx, NamespaceScope::Cluster, name, &GetOptions::default())
            .await
        {
            Ok(cr) => cr,
            Err(e) if e.is_not_found() => return Ok(Outcome::PreservedAbsent),
            Err(e) => return Err(err_bootstrap(format!("get ClusterRole/{name}: {e}"))),
        };
        if existing.0.aggregation_rule.is_some() {
            return Ok(Outcome::PreservedCustom);
        }
        let mut rules = existing.0.rules.clone().unwrap_or_default();
        match decide(&mut rules) {
            RuleEdit::Unchanged => return Ok(Outcome::Unchanged),
            RuleEdit::Custom => return Ok(Outcome::PreservedCustom),
            RuleEdit::Changed => {}
        }
        if existing.0.metadata.resource_version.is_empty() {
            return Err(err_bootstrap(format!(
                "ClusterRole/{name} has no resourceVersion to guard the migration"
            )));
        }
        // The observed `resourceVersion` stays in `metadata`: the update is
        // a compare-and-swap against exactly the object just inspected.
        existing.0.rules = Some(rules);
        match client
            .update_typed(ctx, &existing, &UpdateOptions::default())
            .await
        {
            Ok(_) => return Ok(Outcome::Updated),
            Err(e) if e.is_conflict() || e.is_not_found() => {}
            Err(e) => return Err(err_bootstrap(format!("migrate ClusterRole/{name}: {e}"))),
        }
    }
    Err(err_bootstrap(format!(
        "migrate ClusterRole/{name}: it kept changing (409 Conflict)"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The reserved-ID ledger (`migrations/ledger.toml`, `[rbac]`): the
    /// table's markers are exactly a prefix of its non-withdrawn entries, in
    /// order, and every marker carries its ledger id (`v<id>-<slug>`).
    /// Pending reservations may follow; a row may never skip one.
    #[test]
    fn migrations_follow_the_reserved_ledger() {
        const LEDGER: &str = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../migrations/ledger.toml"
        ));
        let mut in_rbac = false;
        let mut reserved: Vec<(u32, String)> = Vec::new();
        for line in LEDGER.lines().map(str::trim) {
            if line.starts_with('[') {
                in_rbac = line == "[rbac]";
                continue;
            }
            if !in_rbac || line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (id, value) = line.split_once('=').expect("`<id> = \"<marker>\"`");
            let id: u32 = id.trim().parse().expect("integer id");
            let value = value.split(" #").next().unwrap().trim().trim_matches('"');
            if let Some(&(last, _)) = reserved.last() {
                assert_eq!(
                    id,
                    last + 1,
                    "ledger ids must be consecutive without skips: {last} then {id}"
                );
            }
            reserved.push((id, value.to_owned()));
        }
        let live: Vec<&(u32, String)> = reserved.iter().filter(|(_, m)| m != "withdrawn").collect();
        assert!(
            MIGRATIONS.len() <= live.len(),
            "every MIGRATIONS row needs a reservation in migrations/ledger.toml"
        );
        for (row, (id, marker)) in MIGRATIONS.iter().zip(live) {
            assert_eq!(
                std::str::from_utf8(row.marker).unwrap(),
                marker,
                "MIGRATIONS must follow migrations/ledger.toml [rbac] in order"
            );
            assert!(marker.starts_with(&format!("v{id}-")), "{id} = {marker:?}");
        }
    }

    /// The table is append-only data: unique markers in the recorded
    /// historical order, and every `Replace` chain of a role links (each
    /// `from` is the previous `to`) and ENDS at the role's current default —
    /// so a role created today and a role migrated from any earlier default
    /// are the same role. Changing a default without a new row fails here.
    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn table_is_ordered_and_replace_chains_end_at_the_current_default() {
        let markers: Vec<&[u8]> = MIGRATIONS.iter().map(|r| r.marker).collect();
        assert_eq!(
            markers,
            [
                &b"v3-controller-manager"[..],
                b"v4-controller-manager",
                b"v5-controller-manager",
                b"v6-controller-identities",
                b"v7-storage-protection",
                b"v8-workload-controllers",
                b"v9-volume-controllers",
                b"v10-device-taint-eviction",
                b"v11-controllers-rest",
                b"v12-csr-autoapprove",
                b"v13-storage-version-migrator",
                MIGRATION_V14_PRIVATE_CONTROLLER_IDENTITIES,
            ]
        );
        assert_eq!(latest_marker(), MIGRATION_V14_PRIVATE_CONTROLLER_IDENTITIES);
        assert_eq!(
            position(Some(MIGRATION_V13_STORAGE_VERSION_MIGRATOR)),
            Position::Next(MIGRATIONS.len() - 1)
        );
        assert_eq!(
            position(Some(MIGRATION_V12_CSR_AUTOAPPROVE)),
            Position::Next(MIGRATIONS.len() - 2)
        );
        assert_eq!(
            position(Some(b"v11-controllers-rest")),
            Position::Next(MIGRATIONS.len() - 3)
        );
        assert_eq!(
            position(Some(MIGRATION_V10_DEVICE_TAINT_EVICTION)),
            Position::Next(MIGRATIONS.len() - 4)
        );
        assert_eq!(
            position(Some(b"v9-volume-controllers")),
            Position::Next(MIGRATIONS.len() - 5)
        );
        assert_eq!(
            position(Some(b"v8-workload-controllers")),
            Position::Next(MIGRATIONS.len() - 6)
        );
        assert_eq!(position(None), Position::Next(0));
        assert_eq!(position(Some(b"v3-controller-manager")), Position::Next(1));
        assert_eq!(position(Some(b"v5-controller-manager")), Position::Next(3));
        assert_eq!(
            position(Some(latest_marker())),
            Position::Next(MIGRATIONS.len())
        );
        assert_eq!(position(Some(b"v99-from-the-future")), Position::Unknown);
        assert!(pending(None));
        assert!(pending(Some(MIGRATION_V13_STORAGE_VERSION_MIGRATOR)));
        assert!(!pending(Some(latest_marker())));
        assert!(!pending(Some(b"v99-from-the-future")));
        // The markers of the unmerged `rk-controllers-rest` drafts were never
        // shipped on this line: unknown, so nothing runs over them.
        for draft in [
            &b"v5-controller-manager-rest"[..],
            b"v6-controllers-rest-rbac",
            b"v7-controller-manager-gc",
        ] {
            assert_eq!(position(Some(draft)), Position::Unknown);
        }
        // The rejected rk-csi-local draft marker (a controller-manager role
        // patch) was never shipped: unknown, so nothing runs over it.
        assert_eq!(
            position(Some(b"v5-controller-manager-storage")),
            Position::Unknown
        );
        assert_eq!(position(Some(b"")), Position::Unknown);

        let mut last: std::collections::BTreeMap<&str, Vec<PolicyRule>> =
            std::collections::BTreeMap::new();
        for row in MIGRATIONS {
            for step in row.steps {
                if let Step::Replace { role, from, to } = *step {
                    if let Some(prev) = last.get(role) {
                        assert_eq!(*prev, from(), "{role}: chain broken at {:?}", row.marker);
                    }
                    assert_ne!(from(), to(), "{role}: no-op row {:?}", row.marker);
                    last.insert(role, to());
                }
            }
        }
        assert_eq!(
            last.get(ROLE_CONTROLLER_MANAGER),
            controller_manager_cluster_role().rules.as_ref(),
            "the controller-manager default changed: append a `Step::Replace` row \
             from the frozen v8 rules to a new frozen literal"
        );
        assert_eq!(last.len(), 1);
    }

    /// V9 is a pure `Grant` of the volume controllers' OWN role (the V7
    /// pattern): it never touches the controller-manager role, never
    /// overlaps the storage-protection role's resources it does not need,
    /// and holds no wildcard, `escalate`/`bind`, secrets or events grant.
    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn v9_grants_only_the_volume_controllers_own_role() {
        use crate::authz::{
            ROLE_VOLUME_CONTROLLERS, storage_protection_cluster_role,
            volume_controllers_cluster_role,
        };
        let row = MIGRATIONS
            .iter()
            .find(|r| r.marker == MIGRATION_V9_VOLUME_CONTROLLERS)
            .expect("V9 volume controllers row must exist");
        assert_eq!(row.marker, MIGRATION_V9_VOLUME_CONTROLLERS);
        assert_eq!(row.steps.len(), 1);
        let Some(Step::Grant { role, binding }) = row.steps.first().copied() else {
            panic!("V9 must be a single Grant step");
        };
        let (role, binding) = (role(), binding());
        assert_eq!(role.metadata.name, ROLE_VOLUME_CONTROLLERS);
        assert_ne!(role.metadata.name, ROLE_CONTROLLER_MANAGER);
        assert_eq!(binding.role_ref.name, ROLE_VOLUME_CONTROLLERS);
        assert_eq!(binding.subjects.len(), 1);
        assert_eq!(
            binding.subjects.first().map(|s| s.name.as_str()),
            Some(crate::volume_controllers::VOLUME_CONTROLLERS_USER)
        );
        assert!(role.aggregation_rule.is_none());
        let rules = volume_controllers_cluster_role().rules.unwrap();
        let allows = |verb: &str, group: &str, res: &str| {
            rules.iter().any(|r| {
                r.verbs.iter().flatten().any(|v| v == verb)
                    && r.api_groups.iter().any(|g| g == group)
                    && r.resources.iter().any(|x| x == res)
            })
        };
        for rule in &rules {
            assert!(!rule.api_groups.iter().any(|g| g == "*"), "{rule:?}");
            assert!(!rule.resources.iter().any(|r| r.contains('*')), "{rule:?}");
            for v in rule.verbs.iter().flatten() {
                assert!(
                    !matches!(v.as_str(), "*" | "escalate" | "bind" | "impersonate"),
                    "{rule:?}"
                );
            }
            for r in &rule.resources {
                assert!(
                    !matches!(
                        r.as_str(),
                        "secrets" | "events" | "volumeattributesclasses" | "configmaps"
                    ),
                    "{rule:?}"
                );
            }
        }
        // PV binder.
        for res in ["persistentvolumes", "persistentvolumeclaims"] {
            for verb in ["get", "list", "watch", "update"] {
                assert!(allows(verb, "", res), "{verb} {res}");
            }
            for verb in ["create", "delete", "patch", "deletecollection"] {
                assert!(!allows(verb, "", res), "unexpected {verb} {res}");
            }
            assert!(allows("update", "", &format!("{res}/status")));
        }
        for verb in ["get", "list", "watch"] {
            assert!(allows(verb, "storage.k8s.io", "storageclasses"));
        }
        // Attach-detach.
        for verb in ["create", "delete", "get", "list", "watch"] {
            assert!(
                allows(verb, "storage.k8s.io", "volumeattachments"),
                "{verb}"
            );
        }
        for verb in ["update", "patch", "deletecollection"] {
            assert!(
                !allows(verb, "storage.k8s.io", "volumeattachments"),
                "{verb}"
            );
        }
        for res in ["csidrivers", "csinodes", "storageclasses"] {
            for verb in ["create", "update", "patch", "delete"] {
                assert!(!allows(verb, "storage.k8s.io", res), "{verb} {res}");
            }
        }
        assert!(allows("patch", "", "nodes/status"));
        assert!(!allows("update", "", "nodes"));
        assert!(!allows("delete", "", "pods"));
        // Nothing V7 grants for the protection finalizers is duplicated.
        let v7 = storage_protection_cluster_role().rules.unwrap();
        assert!(
            v7.iter()
                .all(|r| !r.resources.iter().any(|x| x == "volumeattachments"))
        );
        // The controller-manager default is untouched by V9.
        assert_eq!(
            controller_manager_cluster_role().rules,
            Some(controller_manager_rules_v8())
        );
    }

    /// V10 is a pure `Grant` of upstream's
    /// `system:controller:device-taint-eviction-controller` role (KEP-5055):
    /// pod eviction, read-only DRA objects, `devicetaintrules/status` and
    /// events; nothing else, and no other role is touched.
    #[test]
    fn v10_grants_only_upstreams_device_taint_eviction_role() {
        use crate::authz::{
            LEGACY_ROLE_DEVICE_TAINT_EVICTION_CONTROLLER,
            LEGACY_USER_DEVICE_TAINT_EVICTION_CONTROLLER, ROLE_DEVICE_TAINT_EVICTION_CONTROLLER,
            USER_DEVICE_TAINT_EVICTION_CONTROLLER,
        };
        let row = MIGRATIONS
            .iter()
            .find(|r| r.marker == MIGRATION_V10_DEVICE_TAINT_EVICTION)
            .expect("V10 device taint eviction row must exist");
        assert_eq!(row.marker, MIGRATION_V10_DEVICE_TAINT_EVICTION);
        assert_eq!(row.steps.len(), 1);
        let Some(Step::Grant { role, binding }) = row.steps.first().copied() else {
            panic!("V10 must be a single Grant step");
        };
        let (role, binding) = (role(), binding());
        assert_eq!(
            role.metadata.name,
            LEGACY_ROLE_DEVICE_TAINT_EVICTION_CONTROLLER
        );
        assert_eq!(
            binding.role_ref.name,
            LEGACY_ROLE_DEVICE_TAINT_EVICTION_CONTROLLER
        );
        assert_eq!(
            binding.subjects.first().map(|s| s.name.as_str()),
            Some(LEGACY_USER_DEVICE_TAINT_EVICTION_CONTROLLER)
        );
        // Current private role carries the exact same rule set under `system:rk-*`.
        let private_role = device_taint_eviction_controller_cluster_role();
        let private_binding = device_taint_eviction_controller_cluster_role_binding();
        assert_eq!(
            private_role.metadata.name,
            ROLE_DEVICE_TAINT_EVICTION_CONTROLLER
        );
        assert_eq!(
            private_binding.role_ref.name,
            ROLE_DEVICE_TAINT_EVICTION_CONTROLLER
        );
        assert_eq!(
            private_binding.subjects.first().map(|s| s.name.as_str()),
            Some(USER_DEVICE_TAINT_EVICTION_CONTROLLER)
        );
        assert_eq!(private_role.rules, role.rules);
        let rules = role.rules.unwrap();
        let allows = |verb: &str, group: &str, res: &str| {
            rules.iter().any(|r| {
                r.verbs.iter().flatten().any(|v| v == verb)
                    && r.api_groups.iter().any(|g| g == group)
                    && r.resources.iter().any(|x| x == res)
            })
        };
        assert!(allows("delete", "", "pods"));
        assert!(allows("update", "", "pods/status"));
        assert!(allows(
            "update",
            "resource.k8s.io",
            "devicetaintrules/status"
        ));
        for res in [
            "resourceclaims",
            "resourceslices",
            "deviceclasses",
            "devicetaintrules",
        ] {
            for verb in ["get", "list", "watch"] {
                assert!(allows(verb, "resource.k8s.io", res), "{verb} {res}");
            }
            for verb in ["create", "update", "patch", "delete"] {
                assert!(
                    !allows(verb, "resource.k8s.io", res),
                    "unexpected {verb} {res}"
                );
            }
        }
        assert!(!allows("create", "", "pods"));
        assert!(!allows("update", "", "pods"));
        for rule in &rules {
            for v in rule.verbs.iter().flatten() {
                assert!(!matches!(v.as_str(), "*" | "escalate" | "bind"), "{rule:?}");
            }
        }
        assert_eq!(
            controller_manager_cluster_role().rules,
            Some(controller_manager_rules_v8())
        );
    }

    /// V13 is a pure `FencedGrant` (wildcard `patch`: never bound through a
    /// conflicting pre-existing binding) of upstream's
    /// `system:controller:storage-version-migrator-controller` role
    /// (KEP-4192): `list` / `patch` on every resource, the CRD reads and
    /// status patch, `storageversionmigrations/status` updates, and the
    /// controller's own reads of `storageversionmigrations`; nothing else,
    /// and no other role is touched.
    #[test]
    fn v13_grants_only_upstreams_storage_version_migrator_role() {
        use crate::authz::{
            LEGACY_ROLE_STORAGE_VERSION_MIGRATOR_CONTROLLER,
            LEGACY_USER_STORAGE_VERSION_MIGRATOR_CONTROLLER,
            ROLE_STORAGE_VERSION_MIGRATOR_CONTROLLER, USER_STORAGE_VERSION_MIGRATOR_CONTROLLER,
        };
        let row = MIGRATIONS
            .iter()
            .find(|r| r.marker == MIGRATION_V13_STORAGE_VERSION_MIGRATOR)
            .expect("V13 storage version migrator row must exist");
        assert_eq!(row.steps.len(), 1);
        let Some(Step::FencedGrant { role, binding }) = row.steps.first().copied() else {
            panic!("V13 must be a single FencedGrant step");
        };
        let (role, binding) = (role(), binding());
        assert_eq!(
            role.metadata.name,
            LEGACY_ROLE_STORAGE_VERSION_MIGRATOR_CONTROLLER
        );
        assert_eq!(
            binding.role_ref.name,
            LEGACY_ROLE_STORAGE_VERSION_MIGRATOR_CONTROLLER
        );
        assert_eq!(
            binding.subjects.first().map(|s| s.name.as_str()),
            Some(LEGACY_USER_STORAGE_VERSION_MIGRATOR_CONTROLLER)
        );
        // Current private role carries upstream's exact 4-rule policy under
        // `system:rk-*` (without the extra `get`/`watch storageversionmigrations`
        // rule that historical V13 carried).
        let private_role = storage_version_migrator_controller_cluster_role();
        let private_binding = storage_version_migrator_controller_cluster_role_binding();
        assert_eq!(
            private_role.metadata.name,
            ROLE_STORAGE_VERSION_MIGRATOR_CONTROLLER
        );
        assert_eq!(
            private_binding.role_ref.name,
            ROLE_STORAGE_VERSION_MIGRATOR_CONTROLLER
        );
        assert_eq!(
            private_binding.subjects.first().map(|s| s.name.as_str()),
            Some(USER_STORAGE_VERSION_MIGRATOR_CONTROLLER)
        );
        let upstream_svm = rk_authz::bootstrap::controller_roles()
            .into_iter()
            .find(|r| r.metadata.name == LEGACY_ROLE_STORAGE_VERSION_MIGRATOR_CONTROLLER)
            .expect("upstream storage-version-migrator-controller role must exist");
        assert_eq!(private_role.rules, upstream_svm.rules);
        let private_rules = private_role.rules.unwrap();
        let private_allows = |verb: &str, group: &str, res: &str| {
            private_rules.iter().any(|r| {
                r.verbs.iter().flatten().any(|v| v == verb)
                    && r.api_groups.iter().any(|g| g == group)
                    && r.resources.iter().any(|x| x == res)
            })
        };
        assert!(private_allows("list", "*", "*"));
        assert!(private_allows("patch", "*", "*"));
        assert!(private_allows(
            "update",
            "storagemigration.k8s.io",
            "storageversionmigrations/status"
        ));
        assert!(private_allows(
            "get",
            "apiextensions.k8s.io",
            "customresourcedefinitions"
        ));
        for verb in ["get", "watch"] {
            assert!(
                !private_allows(verb, "storagemigration.k8s.io", "storageversionmigrations"),
                "private role must not carry extra {verb} storageversionmigrations"
            );
        }
        let rules = role.rules.unwrap();
        let allows = |verb: &str, group: &str, res: &str| {
            rules.iter().any(|r| {
                r.verbs.iter().flatten().any(|v| v == verb)
                    && r.api_groups.iter().any(|g| g == group)
                    && r.resources.iter().any(|x| x == res)
            })
        };
        assert!(allows("list", "*", "*"));
        assert!(allows("patch", "*", "*"));
        assert!(allows(
            "update",
            "storagemigration.k8s.io",
            "storageversionmigrations/status"
        ));
        for verb in ["get", "list", "watch"] {
            assert!(allows(
                verb,
                "storagemigration.k8s.io",
                "storageversionmigrations"
            ));
        }
        assert!(allows(
            "get",
            "apiextensions.k8s.io",
            "customresourcedefinitions"
        ));
        for verb in ["create", "delete", "deletecollection", "update"] {
            assert!(!allows(verb, "*", "*"), "unexpected {verb} */*");
        }
        for rule in &rules {
            for v in rule.verbs.iter().flatten() {
                assert!(
                    !matches!(v.as_str(), "*" | "escalate" | "bind" | "impersonate"),
                    "{rule:?}"
                );
            }
            let mut sorted = rule.verbs.clone().unwrap_or_default();
            sorted.sort();
            assert_eq!(rule.verbs.as_deref(), Some(sorted.as_slice()), "{rule:?}");
        }
        assert_eq!(
            controller_manager_cluster_role().rules,
            Some(controller_manager_rules_v8())
        );
    }

    /// The frozen literals are what the old servers derived: v4 is v5
    /// without `jobs/status`, R1 is neither.
    #[test]
    fn frozen_controller_manager_defaults_differ_as_recorded() {
        let (r1, v4, v5) = (
            controller_manager_rules_r1(),
            controller_manager_rules_v4(),
            controller_manager_rules_v5(),
        );
        assert_eq!(v4.len(), 18);
        assert_eq!(v5.len(), 19);
        assert_eq!(v5.get(..18), Some(v4.as_slice()));
        let last = v5.last().unwrap();
        assert_eq!(last.api_groups, ["batch"]);
        assert_eq!(last.resources, ["jobs/status"]);
        assert!(r1 != v4 && r1 != v5 && !r1.is_empty());
        // No frozen default ever held a wildcard.
        for rule in v4.iter().chain(&v5) {
            assert!(!rule.api_groups.iter().any(|g| g == "*"));
            assert!(!rule.resources.iter().any(|r| r == "*"));
        }
    }

    /// v8 keeps every v4 garbage-collector / RBAC rule, only ADDS grants to
    /// the v5 `create` / status rules (nothing v5 allowed is dropped), and
    /// its only wildcard is the read-only `get` on `*/scale`.
    #[test]
    fn frozen_v8_extends_v5_with_the_workload_controller_grants() {
        let (v4, v5, v8) = (
            controller_manager_rules_v4(),
            controller_manager_rules_v5(),
            controller_manager_rules_v8(),
        );
        assert_eq!(v8.len(), 21);
        assert_eq!(v8.get(..12), v4.get(..12));
        assert_eq!(v8, controller_manager_cluster_role().rules.unwrap());
        let grants = |rules: &[PolicyRule]| {
            let mut out = std::collections::BTreeSet::new();
            for r in rules {
                for v in r.verbs.iter().flatten() {
                    for g in &r.api_groups {
                        for res in &r.resources {
                            out.insert((v.clone(), g.clone(), res.clone()));
                        }
                    }
                }
            }
            out
        };
        let (g5, g8) = (grants(&v5), grants(&v8));
        assert!(g5.is_subset(&g8), "v8 dropped {:?}", g5.difference(&g8));
        let added: Vec<(String, String, String)> = g8.difference(&g5).cloned().collect();
        let t = |v: &str, g: &str, r: &str| (v.to_owned(), g.to_owned(), r.to_owned());
        let mut want = vec![
            t("create", "", "persistentvolumeclaims"),
            t("create", "apps", "controllerrevisions"),
            t("get", "*", "*/scale"),
        ];
        for (g, r) in [
            ("", "nodes/status"),
            ("", "pods/status"),
            ("apps", "daemonsets/status"),
            ("apps", "statefulsets/status"),
            ("policy", "poddisruptionbudgets/status"),
        ] {
            want.push(t("patch", g, r));
            want.push(t("update", g, r));
        }
        want.sort();
        assert_eq!(added, want);
        for rule in &v8 {
            if rule.api_groups.iter().any(|g| g == "*") {
                assert_eq!(rule.resources, ["*/scale"]);
                assert_eq!(rule.verbs.as_deref(), Some(&["get".to_owned()][..]));
            }
            assert!(!rule.resources.iter().any(|r| r == "*"));
        }
    }
}
