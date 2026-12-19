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

use rk_api_rbac::{ClusterRole, ClusterRoleBinding, PolicyRule};
use rk_client_api::{
    CreateOptions, GetOptions, NamespaceScope, RequestContext, RkClient, UpdateOptions,
};
use rk_store_api::KvStore;

use crate::authz::{
    MIGRATION_V3_CONTROLLER_MANAGER, MIGRATION_V4_CONTROLLER_MANAGER,
    MIGRATION_V5_CONTROLLER_MANAGER, MIGRATION_V6_CONTROLLER_IDENTITIES,
    MIGRATION_V7_STORAGE_PROTECTION, MIGRATION_V8_WORKLOAD_CONTROLLERS,
    MIGRATION_V9_VOLUME_CONTROLLERS, MIGRATION_V10_DEVICE_TAINT_EVICTION,
    MIGRATION_V11_CONTROLLERS_REST, MIGRATION_V12_CSR_AUTOAPPROVE,
    MIGRATION_V13_STORAGE_VERSION_MIGRATOR, MIGRATION_V14_CONTROLLER_SERVICE_ACCOUNTS,
    MIGRATION_V15_EPHEMERAL_VOLUME_CONTROLLER, MIGRATION_V16_CLUSTERROLE_AGGREGATION,
    MIGRATION_V17_LOCAL_CSI_RESIZER, MIGRATION_V18_SERVICE_LB_CONTROLLER, MIGRATION_V19_VAP_STATUS,
    MIGRATION_V20_RESOURCEQUOTA_CONTROLLER, MIGRATION_V21_PVC_UNUSED_STATUS,
    MIGRATION_V22_PV_RECYCLER, ROLE_CONTROLLER_MANAGER, ROLE_STORAGE_PROTECTION,
    clusterrole_aggregation_controller_cluster_role,
    clusterrole_aggregation_controller_cluster_role_binding, controller_manager_cluster_role,
    controller_manager_cluster_role_binding, controller_manager_cluster_role_r1,
    controller_manager_rest_cluster_role, controller_manager_rest_cluster_role_binding,
    device_taint_eviction_controller_cluster_role,
    device_taint_eviction_controller_cluster_role_binding,
    ephemeral_volume_controller_cluster_role, ephemeral_volume_controller_cluster_role_binding,
    garbage_collector_cluster_role, garbage_collector_cluster_role_binding,
    local_csi_resizer_cluster_role, local_csi_resizer_cluster_role_binding,
    namespace_controller_cluster_role, namespace_controller_cluster_role_binding,
    node_autoapprove_bootstrap_cluster_role_binding,
    node_autoapprove_rotation_cluster_role_binding, node_controller_cluster_role,
    node_controller_cluster_role_binding, pv_recycler_cluster_role,
    pv_recycler_cluster_role_binding, read_rbac_migration_marker,
    resourceclaim_controller_cluster_role, resourceclaim_controller_cluster_role_binding,
    resourcequota_controller_cluster_role, resourcequota_controller_cluster_role_binding,
    sa_controller_cluster_role, sa_controller_cluster_role_binding,
    service_lb_controller_cluster_role, service_lb_controller_cluster_role_binding,
    storage_protection_cluster_role, storage_protection_cluster_role_binding,
    storage_protection_pvc_status_rule, storage_version_migrator_controller_cluster_role,
    storage_version_migrator_controller_cluster_role_binding, vap_status_controller_cluster_role,
    vap_status_controller_cluster_role_binding, volume_controllers_cluster_role,
    volume_controllers_cluster_role_binding, write_rbac_migration_marker,
};
use crate::bootstrap::{
    ClusterRoleBindingObj, ClusterRoleObj, ensure_fenced_role_grant,
    ensure_verified_csr_autoapprove_binding, reconcile_stock_grant,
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
    /// Upstream-style additive reconciliation
    /// (`pkg/registry/rbac/reconciliation`, `RemoveExtraSubjects = false`,
    /// `Confirm = true`): creates absent roles/bindings, respects
    /// `rbac.authorization.kubernetes.io/autoupdate: "false"`, adds missing
    /// rules/subjects without removing extra ones, and recreates a binding
    /// with a differing immutable `roleRef` using a UID precondition: see
    /// [`crate::bootstrap::reconcile_stock_grant`].
    Reconcile {
        /// The role's current default.
        role: fn() -> ClusterRole,
        /// The binding's default.
        binding: fn() -> ClusterRoleBinding,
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
    // The garbage collector and the Namespace controller act on EVERY
    // served resource (custom resources included) under their own
    // identities, with upstream's `system:controller:*` rules.
    Row {
        marker: MIGRATION_V6_CONTROLLER_IDENTITIES,
        steps: &[
            Step::Grant {
                role: garbage_collector_cluster_role,
                binding: garbage_collector_cluster_role_binding,
            },
            Step::Grant {
                role: namespace_controller_cluster_role,
                binding: namespace_controller_cluster_role_binding,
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
    // The DRA device taint eviction controller (KEP-5055, default-on
    // upstream in v1.37) runs in the server under upstream's own
    // `system:controller:device-taint-eviction-controller` identity: a
    // separate, revocable grant (the V7 / V9 pattern).
    Row {
        marker: MIGRATION_V10_DEVICE_TAINT_EVICTION,
        steps: &[Step::Grant {
            role: device_taint_eviction_controller_cluster_role,
            binding: device_taint_eviction_controller_cluster_role_binding,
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
    // The storage version migrator (KEP-4192, GA and default-on upstream in
    // v1.37) runs in the server under upstream's own `kube-system`
    // `storage-version-migrator-controller` ServiceAccount identity. Use
    // upstream additive reconciliation so stores imported from K3s/upstream
    // (which already carry this stock role + SA binding) reconcile cleanly
    // while honouring `autoupdate: "false"`.
    Row {
        marker: MIGRATION_V13_STORAGE_VERSION_MIGRATOR,
        steps: &[Step::Reconcile {
            role: storage_version_migrator_controller_cluster_role,
            binding: storage_version_migrator_controller_cluster_role_binding,
        }],
    },
    // Reconcile all 7 in-process `system:controller:*` roles and bindings to
    // upstream's `kube-system` ServiceAccount subjects (`RemoveExtraSubjects=false`):
    // - imported K3s/upstream stores already hold SA subjects and gain any
    //   missing controller rules without losing extra rules/subjects;
    // - existing RustKube stores (User-subject bindings) gain the SA subject
    //   while keeping the legacy User subjects so rollback to a pre-V14
    //   binary remains authorized.
    Row {
        marker: MIGRATION_V14_CONTROLLER_SERVICE_ACCOUNTS,
        steps: &[
            Step::Reconcile {
                role: node_controller_cluster_role,
                binding: node_controller_cluster_role_binding,
            },
            Step::Reconcile {
                role: sa_controller_cluster_role,
                binding: sa_controller_cluster_role_binding,
            },
            Step::Reconcile {
                role: resourceclaim_controller_cluster_role,
                binding: resourceclaim_controller_cluster_role_binding,
            },
            Step::Reconcile {
                role: garbage_collector_cluster_role,
                binding: garbage_collector_cluster_role_binding,
            },
            Step::Reconcile {
                role: namespace_controller_cluster_role,
                binding: namespace_controller_cluster_role_binding,
            },
            Step::Reconcile {
                role: device_taint_eviction_controller_cluster_role,
                binding: device_taint_eviction_controller_cluster_role_binding,
            },
            Step::Reconcile {
                role: storage_version_migrator_controller_cluster_role,
                binding: storage_version_migrator_controller_cluster_role_binding,
            },
        ],
    },
    // The ephemeral volume controller (default-on upstream) runs in the
    // server under upstream's own `kube-system` `ephemeral-volume-controller`
    // ServiceAccount identity; additive reconciliation like V13.
    Row {
        marker: MIGRATION_V15_EPHEMERAL_VOLUME_CONTROLLER,
        steps: &[Step::Reconcile {
            role: ephemeral_volume_controller_cluster_role,
            binding: ephemeral_volume_controller_cluster_role_binding,
        }],
    },
    // The ClusterRole aggregation controller (default-on upstream) runs in
    // the server under upstream's own `kube-system`
    // `clusterrole-aggregation-controller` ServiceAccount identity; additive
    // reconciliation like V15.
    Row {
        marker: MIGRATION_V16_CLUSTERROLE_AGGREGATION,
        steps: &[Step::Reconcile {
            role: clusterrole_aggregation_controller_cluster_role,
            binding: clusterrole_aggregation_controller_cluster_role_binding,
        }],
    },
    // The in-process local CSI resizer writes claim `/status` (resize
    // progress and the new capacity) as the provisioner's own user, through
    // an additive role: the one-time provisioner grant is never patched.
    Row {
        marker: MIGRATION_V17_LOCAL_CSI_RESIZER,
        steps: &[Step::Reconcile {
            role: local_csi_resizer_cluster_role,
            binding: local_csi_resizer_cluster_role_binding,
        }],
    },
    // The Service load-balancer controller (`--lb-mode`) runs in the server
    // under its own `kube-system` `service-lb-controller` ServiceAccount
    // identity; additive reconciliation like V15.
    Row {
        marker: MIGRATION_V18_SERVICE_LB_CONTROLLER,
        steps: &[Step::Reconcile {
            role: service_lb_controller_cluster_role,
            binding: service_lb_controller_cluster_role_binding,
        }],
    },
    // The ValidatingAdmissionPolicy status controller (default-on upstream)
    // runs in the server under upstream's own `kube-system`
    // `validatingadmissionpolicy-status-controller` ServiceAccount identity;
    // additive reconciliation like V15.
    Row {
        marker: MIGRATION_V19_VAP_STATUS,
        steps: &[Step::Reconcile {
            role: vap_status_controller_cluster_role,
            binding: vap_status_controller_cluster_role_binding,
        }],
    },
    // The ResourceQuota controller (default-on upstream) runs in the server
    // under upstream's own `kube-system` `resourcequota-controller`
    // ServiceAccount identity so it can list/watch every served resource
    // (including DRA `resource.k8s.io/v1` `ResourceClaim`s and CRDs);
    // additive reconciliation like V19.
    Row {
        marker: MIGRATION_V20_RESOURCEQUOTA_CONTROLLER,
        steps: &[Step::Reconcile {
            role: resourcequota_controller_cluster_role,
            binding: resourcequota_controller_cluster_role_binding,
        }],
    },
    // The PVC protection controller maintains the `Unused` condition on
    // Bound claims (`PersistentVolumeClaimUnusedSinceTime`), adding
    // `update` on `persistentvolumeclaims/status` to its existing role
    // rule-wise while preserving every other (operator) rule.
    Row {
        marker: MIGRATION_V21_PVC_UNUSED_STATUS,
        steps: &[Step::Edit {
            role: ROLE_STORAGE_PROTECTION,
            edit: add_storage_protection_pvc_status,
        }],
    },
    // The PV binder runs upstream NFS recycler pods (`default/recycler-for-<pv>`)
    // via an additive role (the V17 pattern: V9 stays untouched).
    Row {
        marker: MIGRATION_V22_PV_RECYCLER,
        steps: &[Step::Reconcile {
            role: pv_recycler_cluster_role,
            binding: pv_recycler_cluster_role_binding,
        }],
    },
];

/// Adds `update` on `persistentvolumeclaims/status` to the storage protection
/// role unless an equivalent grant already exists; idempotent.
fn add_storage_protection_pvc_status(rules: &mut Vec<PolicyRule>) -> bool {
    let allowed = rules.iter().any(|r| {
        let verb = r
            .verbs
            .as_ref()
            .is_some_and(|vs| vs.iter().any(|v| v == "update" || v == "*"));
        let group = r.api_groups.iter().any(|g| g.is_empty() || g == "*");
        let resource = r.resources.iter().any(|res| {
            res == "persistentvolumeclaims/status"
                || res == "persistentvolumeclaims/*"
                || res == "*/status"
                || res == "*"
        });
        verb && group && resource
    });
    if allowed {
        return false;
    }
    rules.push(storage_protection_pvc_status_rule());
    true
}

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

/// Ordered marker names of the [`MIGRATIONS`] rows still pending on a store at
/// `marker` (empty when up to date or at an unknown newer marker).
#[must_use]
pub fn pending_markers(marker: Option<&[u8]>) -> Vec<&'static str> {
    match position(marker) {
        Position::Next(n) if n < MIGRATIONS.len() => MIGRATIONS
            .get(n..)
            .unwrap_or_default()
            .iter()
            .filter_map(|r| std::str::from_utf8(r.marker).ok())
            .collect(),
        Position::Next(_) | Position::Unknown => Vec::new(),
    }
}

/// Applies every row of [`MIGRATIONS`] after the store's marker (see the
/// module documentation for the guarantees).
///
/// # Errors
/// [`ServerError`] on API or storage failure; the failed row's marker is
/// not recorded.
pub(crate) async fn run<C: RkClient, S: KvStore>(
    client: &C,
    ctx: &RequestContext,
    store: &S,
) -> Result<(), ServerError> {
    let marker = read_rbac_migration_marker(store).await?;
    let Position::Next(start) = position(marker.as_deref()) else {
        return Ok(());
    };
    for row in MIGRATIONS.iter().skip(start) {
        for step in row.steps {
            apply(client, ctx, store, step).await?;
        }
        write_rbac_migration_marker(store, row.marker).await?;
    }
    Ok(())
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
                    rules.clone_from(&to);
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
            Box::pin(ensure_fenced_role_grant(
                client,
                ctx,
                store,
                &role(),
                &binding(),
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
        Step::Reconcile { role, binding } => {
            Box::pin(reconcile_stock_grant(client, ctx, &role(), &binding())).await?;
        }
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
                b"v14-controller-service-accounts",
                b"v15-ephemeral-volume-controller",
                b"v16-clusterrole-aggregation-controller",
                b"v17-local-csi-resizer",
                b"v18-service-lb-controller",
                b"v19-validatingadmissionpolicy-status-controller",
                b"v20-resourcequota-controller",
                b"v21-pvc-protection-unused-status",
                b"v22-pv-recycler-pods",
            ]
        );
        assert_eq!(latest_marker(), b"v22-pv-recycler-pods");
        assert_eq!(
            position(Some(b"v21-pvc-protection-unused-status")),
            Position::Next(MIGRATIONS.len() - 1)
        );
        assert_eq!(
            position(Some(b"v20-resourcequota-controller")),
            Position::Next(MIGRATIONS.len() - 2)
        );
        assert_eq!(
            position(Some(b"v19-validatingadmissionpolicy-status-controller")),
            Position::Next(MIGRATIONS.len() - 3)
        );
        assert_eq!(
            position(Some(b"v18-service-lb-controller")),
            Position::Next(MIGRATIONS.len() - 4)
        );
        assert_eq!(
            position(Some(b"v17-local-csi-resizer")),
            Position::Next(MIGRATIONS.len() - 5)
        );
        assert_eq!(
            position(Some(b"v16-clusterrole-aggregation-controller")),
            Position::Next(MIGRATIONS.len() - 6)
        );
        assert_eq!(
            position(Some(b"v15-ephemeral-volume-controller")),
            Position::Next(MIGRATIONS.len() - 7)
        );
        assert_eq!(
            position(Some(b"v14-controller-service-accounts")),
            Position::Next(MIGRATIONS.len() - 8)
        );
        assert_eq!(
            position(Some(b"v13-storage-version-migrator")),
            Position::Next(MIGRATIONS.len() - 9)
        );
        assert_eq!(
            position(Some(b"v12-csr-autoapprove")),
            Position::Next(MIGRATIONS.len() - 10)
        );
        assert_eq!(
            position(Some(b"v11-controllers-rest")),
            Position::Next(MIGRATIONS.len() - 11)
        );
        assert_eq!(
            position(Some(b"v10-device-taint-eviction")),
            Position::Next(MIGRATIONS.len() - 12)
        );
        assert_eq!(
            position(Some(b"v9-volume-controllers")),
            Position::Next(MIGRATIONS.len() - 13)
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
        assert!(pending(Some(b"v13-storage-version-migrator")));
        assert!(!pending(Some(latest_marker())));
        assert!(!pending(Some(b"v16-from-the-future")));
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

    #[test]
    fn pending_markers_lists_remaining_rows_in_order() {
        assert_eq!(pending_markers(None).len(), MIGRATIONS.len());
        assert_eq!(
            pending_markers(Some(b"v19-validatingadmissionpolicy-status-controller")),
            vec![
                "v20-resourcequota-controller",
                "v21-pvc-protection-unused-status",
                "v22-pv-recycler-pods",
            ]
        );
        assert_eq!(
            pending_markers(Some(b"v18-service-lb-controller")),
            vec![
                "v19-validatingadmissionpolicy-status-controller",
                "v20-resourcequota-controller",
                "v21-pvc-protection-unused-status",
                "v22-pv-recycler-pods",
            ]
        );
        assert!(pending_markers(Some(latest_marker())).is_empty());
        assert!(pending_markers(Some(b"v99-from-the-future")).is_empty());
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
            .unwrap();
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
            KUBE_SYSTEM_SA_NAMESPACE, ROLE_DEVICE_TAINT_EVICTION_CONTROLLER,
            SA_DEVICE_TAINT_EVICTION_CONTROLLER,
        };
        let row = MIGRATIONS
            .iter()
            .find(|r| r.marker == MIGRATION_V10_DEVICE_TAINT_EVICTION)
            .unwrap();
        assert_eq!(row.steps.len(), 1);
        let Some(Step::Grant { role, binding }) = row.steps.first().copied() else {
            panic!("V10 must be a single Grant step");
        };
        let (role, binding) = (role(), binding());
        assert_eq!(role.metadata.name, ROLE_DEVICE_TAINT_EVICTION_CONTROLLER);
        assert_eq!(binding.role_ref.name, ROLE_DEVICE_TAINT_EVICTION_CONTROLLER);
        let subj = binding.subjects.first().expect("SA subject");
        assert_eq!(subj.kind, "ServiceAccount");
        assert_eq!(subj.namespace, KUBE_SYSTEM_SA_NAMESPACE);
        assert_eq!(subj.name, SA_DEVICE_TAINT_EVICTION_CONTROLLER);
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

    /// V15 reconciles upstream's `system:controller:ephemeral-volume-controller`
    /// role (pods read, `pods/finalizers` update, PVC read + create, events)
    /// bound to its `kube-system` ServiceAccount.
    #[test]
    fn v15_grants_only_upstreams_ephemeral_volume_role() {
        use crate::authz::{
            KUBE_SYSTEM_SA_NAMESPACE, ROLE_EPHEMERAL_VOLUME_CONTROLLER,
            SA_EPHEMERAL_VOLUME_CONTROLLER,
        };
        let row = MIGRATIONS
            .iter()
            .find(|r| r.marker == MIGRATION_V15_EPHEMERAL_VOLUME_CONTROLLER)
            .unwrap();
        let [Step::Reconcile { role, binding }] = row.steps else {
            panic!("V15 must be a single Reconcile step");
        };
        let (role, binding) = (role(), binding());
        assert_eq!(role.metadata.name, ROLE_EPHEMERAL_VOLUME_CONTROLLER);
        assert_eq!(binding.role_ref.name, ROLE_EPHEMERAL_VOLUME_CONTROLLER);
        let subj = binding.subjects.first().expect("SA subject");
        assert_eq!(
            (
                subj.kind.as_str(),
                subj.namespace.as_str(),
                subj.name.as_str()
            ),
            (
                "ServiceAccount",
                KUBE_SYSTEM_SA_NAMESPACE,
                SA_EPHEMERAL_VOLUME_CONTROLLER
            )
        );
        let rules = role.rules.unwrap();
        let allows = |verb: &str, res: &str| {
            rules.iter().any(|r| {
                r.verbs.iter().flatten().any(|v| v == verb)
                    && r.api_groups.iter().any(String::is_empty)
                    && r.resources.iter().any(|x| x == res)
            })
        };
        for (verb, res) in [
            ("watch", "pods"),
            ("update", "pods/finalizers"),
            ("list", "persistentvolumeclaims"),
            ("create", "persistentvolumeclaims"),
            ("create", "events"),
        ] {
            assert!(allows(verb, res), "{verb} {res}");
        }
        assert!(!allows("delete", "persistentvolumeclaims"));
        assert!(!allows("create", "pods"));
    }

    /// V16 reconciles upstream's
    /// `system:controller:clusterrole-aggregation-controller` role
    /// (`escalate get list watch update patch` on `clusterroles`, nothing
    /// else) bound to its `kube-system` ServiceAccount.
    #[test]
    fn v16_grants_only_upstreams_clusterrole_aggregation_role() {
        use crate::authz::{
            KUBE_SYSTEM_SA_NAMESPACE, ROLE_CLUSTERROLE_AGGREGATION_CONTROLLER,
            SA_CLUSTERROLE_AGGREGATION_CONTROLLER,
        };
        let row = MIGRATIONS
            .iter()
            .find(|r| r.marker == MIGRATION_V16_CLUSTERROLE_AGGREGATION)
            .unwrap();
        let [Step::Reconcile { role, binding }] = row.steps else {
            panic!("V16 must be a single Reconcile step");
        };
        let (role, binding) = (role(), binding());
        assert_eq!(role.metadata.name, ROLE_CLUSTERROLE_AGGREGATION_CONTROLLER);
        assert_eq!(
            binding.role_ref.name,
            ROLE_CLUSTERROLE_AGGREGATION_CONTROLLER
        );
        let subj = binding.subjects.first().expect("SA subject");
        assert_eq!(
            (
                subj.kind.as_str(),
                subj.namespace.as_str(),
                subj.name.as_str()
            ),
            (
                "ServiceAccount",
                KUBE_SYSTEM_SA_NAMESPACE,
                SA_CLUSTERROLE_AGGREGATION_CONTROLLER
            )
        );
        let rules = role.rules.unwrap();
        let [rule] = rules.as_slice() else {
            panic!("one rule");
        };
        let mut verbs = rule.verbs.clone().unwrap_or_default();
        verbs.sort();
        assert_eq!(
            verbs,
            ["escalate", "get", "list", "patch", "update", "watch"]
        );
        assert_eq!(rule.api_groups, ["rbac.authorization.k8s.io"]);
        assert_eq!(rule.resources, ["clusterroles"]);
        assert!(rule.resource_names.is_empty() && rule.non_resource_urls.is_empty());
    }

    /// V17 grants the in-process provisioner's user `update` on
    /// `persistentvolumeclaims/status` (the resizer's claim status writes)
    /// through its own additive role.
    #[test]
    fn v17_grants_the_local_csi_resizer_only_claim_status_updates() {
        use crate::authz::ROLE_LOCAL_CSI_RESIZER;
        use crate::csi_provisioner::USER_LOCAL_CSI_PROVISIONER;
        let row = MIGRATIONS
            .iter()
            .find(|r| r.marker == MIGRATION_V17_LOCAL_CSI_RESIZER)
            .unwrap();
        let [Step::Reconcile { role, binding }] = row.steps else {
            panic!("V17 must be a single Reconcile step");
        };
        let (role, binding) = (role(), binding());
        assert_eq!(role.metadata.name, ROLE_LOCAL_CSI_RESIZER);
        assert_eq!(binding.role_ref.name, ROLE_LOCAL_CSI_RESIZER);
        let subj = binding.subjects.first().expect("user subject");
        assert_eq!(
            (subj.kind.as_str(), subj.name.as_str()),
            ("User", USER_LOCAL_CSI_PROVISIONER)
        );
        let rules = role.rules.unwrap();
        let [rule] = rules.as_slice() else {
            panic!("one rule");
        };
        assert_eq!(rule.verbs.as_deref(), Some(&["update".to_owned()][..]));
        assert_eq!(rule.api_groups, [""]);
        assert_eq!(rule.resources, ["persistentvolumeclaims/status"]);
        assert!(rule.resource_names.is_empty() && rule.non_resource_urls.is_empty());
    }

    /// V18 reconciles the Service load-balancer controller's role and
    /// binds its `kube-system` ServiceAccount. The role
    /// writes Services (finalizer, annotation, status) and events only;
    /// everything else it touches is read-only.
    #[test]
    fn v18_grants_the_service_lb_controller() {
        use crate::authz::{
            KUBE_SYSTEM_SA_NAMESPACE, ROLE_SERVICE_LB_CONTROLLER, SA_SERVICE_LB_CONTROLLER,
        };
        let row = MIGRATIONS
            .iter()
            .find(|r| r.marker == MIGRATION_V18_SERVICE_LB_CONTROLLER)
            .unwrap();
        let [Step::Reconcile { role, binding }] = row.steps else {
            panic!("V18 must be a single Reconcile step");
        };
        let (role, binding) = (role(), binding());
        assert_eq!(role.metadata.name, ROLE_SERVICE_LB_CONTROLLER);
        assert_eq!(binding.role_ref.name, ROLE_SERVICE_LB_CONTROLLER);
        let subj = binding.subjects.first().expect("sa subject");
        assert_eq!(
            (
                subj.kind.as_str(),
                subj.namespace.as_str(),
                subj.name.as_str()
            ),
            (
                "ServiceAccount",
                KUBE_SYSTEM_SA_NAMESPACE,
                SA_SERVICE_LB_CONTROLLER
            )
        );
        let writes = ["create", "update", "patch", "delete", "deletecollection"];
        for rule in role.rules.unwrap() {
            let writes_here = rule
                .verbs
                .iter()
                .flatten()
                .any(|v| writes.contains(&v.as_str()));
            if writes_here {
                assert!(
                    rule.resources
                        .iter()
                        .all(|r| ["services", "services/status", "events"].contains(&r.as_str())),
                    "{rule:?}"
                );
            }
            assert!(
                !rule
                    .verbs
                    .iter()
                    .flatten()
                    .any(|v| v == "delete" || v == "*"),
                "{rule:?}"
            );
        }
    }

    /// V19 reconciles upstream's
    /// `system:controller:validatingadmissionpolicy-status-controller` role
    /// bound to its `kube-system` ServiceAccount: reads policies, writes only
    /// their `/status` and events.
    #[test]
    fn v19_grants_only_upstreams_vap_status_role() {
        use crate::authz::{
            KUBE_SYSTEM_SA_NAMESPACE, ROLE_VAP_STATUS_CONTROLLER, SA_VAP_STATUS_CONTROLLER,
        };
        let row = MIGRATIONS
            .iter()
            .find(|r| r.marker == MIGRATION_V19_VAP_STATUS)
            .unwrap();
        let [Step::Reconcile { role, binding }] = row.steps else {
            panic!("V19 must be a single Reconcile step");
        };
        let (role, binding) = (role(), binding());
        assert_eq!(role.metadata.name, ROLE_VAP_STATUS_CONTROLLER);
        assert_eq!(binding.role_ref.name, ROLE_VAP_STATUS_CONTROLLER);
        let subj = binding.subjects.first().expect("sa subject");
        assert_eq!(
            (
                subj.kind.as_str(),
                subj.namespace.as_str(),
                subj.name.as_str()
            ),
            (
                "ServiceAccount",
                KUBE_SYSTEM_SA_NAMESPACE,
                SA_VAP_STATUS_CONTROLLER
            )
        );
        let rules = role.rules.unwrap();
        let got: Vec<(Vec<String>, Vec<String>, Vec<String>)> = rules
            .iter()
            .map(|r| {
                let mut verbs = r.verbs.clone().unwrap_or_default();
                verbs.sort();
                (verbs, r.api_groups.clone(), r.resources.clone())
            })
            .collect();
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            got,
            vec![
                (
                    s(&["get", "list", "watch"]),
                    s(&["admissionregistration.k8s.io"]),
                    s(&["validatingadmissionpolicies"]),
                ),
                (
                    s(&["get", "patch", "update"]),
                    s(&["admissionregistration.k8s.io"]),
                    s(&["validatingadmissionpolicies/status"]),
                ),
                (
                    s(&["create", "patch", "update"]),
                    s(&["", "events.k8s.io"]),
                    s(&["events"]),
                ),
            ]
        );
    }

    /// V20 reconciles upstream's
    /// `system:controller:resourcequota-controller` role bound to its
    /// `kube-system` ServiceAccount: `list`/`watch` on every resource,
    /// `update` on `resourcequotas/status`, and events.
    #[test]
    fn v20_grants_only_upstreams_resourcequota_role() {
        use crate::authz::{
            KUBE_SYSTEM_SA_NAMESPACE, ROLE_RESOURCEQUOTA_CONTROLLER, SA_RESOURCEQUOTA_CONTROLLER,
        };
        let row = MIGRATIONS
            .iter()
            .find(|r| r.marker == MIGRATION_V20_RESOURCEQUOTA_CONTROLLER)
            .unwrap();
        let [Step::Reconcile { role, binding }] = row.steps else {
            panic!("V20 must be a single Reconcile step");
        };
        let (role, binding) = (role(), binding());
        assert_eq!(role.metadata.name, ROLE_RESOURCEQUOTA_CONTROLLER);
        assert_eq!(binding.role_ref.name, ROLE_RESOURCEQUOTA_CONTROLLER);
        let subj = binding.subjects.first().expect("sa subject");
        assert_eq!(
            (
                subj.kind.as_str(),
                subj.namespace.as_str(),
                subj.name.as_str()
            ),
            (
                "ServiceAccount",
                KUBE_SYSTEM_SA_NAMESPACE,
                SA_RESOURCEQUOTA_CONTROLLER
            )
        );
        let rules = role.rules.unwrap();
        let got: Vec<(Vec<String>, Vec<String>, Vec<String>)> = rules
            .iter()
            .map(|r| {
                let mut verbs = r.verbs.clone().unwrap_or_default();
                verbs.sort();
                (verbs, r.api_groups.clone(), r.resources.clone())
            })
            .collect();
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            got,
            vec![
                (s(&["list", "watch"]), s(&["*"]), s(&["*"])),
                (s(&["update"]), s(&[""]), s(&["resourcequotas/status"])),
                (
                    s(&["create", "patch", "update"]),
                    s(&["", "events.k8s.io"]),
                    s(&["events"]),
                ),
            ]
        );
    }

    /// V21 edits the existing storage-protection role to add `update` on
    /// `persistentvolumeclaims/status`: the current default already carries
    /// it, the edit is idempotent, and other (operator) rules survive.
    #[test]
    fn v21_adds_pvc_status_update_to_storage_protection_role() {
        use crate::authz::storage_protection_cluster_role;
        let row = MIGRATIONS
            .iter()
            .find(|r| r.marker == MIGRATION_V21_PVC_UNUSED_STATUS)
            .unwrap();
        let [Step::Edit { role, edit }] = row.steps else {
            panic!("V21 must be a single Edit step");
        };
        assert_eq!(*role, ROLE_STORAGE_PROTECTION);
        let allows_status = |r: &PolicyRule| {
            r.verbs
                .as_ref()
                .is_some_and(|vs| vs.iter().any(|v| v == "update"))
                && r.api_groups.iter().any(String::is_empty)
                && r.resources
                    .iter()
                    .any(|res| res == "persistentvolumeclaims/status")
        };
        let mut fresh = storage_protection_cluster_role().rules.unwrap();
        assert_eq!(
            fresh.iter().filter(|r| allows_status(r)).count(),
            1,
            "default role has the status update grant"
        );
        assert!(!edit(&mut fresh), "current default is unchanged");
        // Old V7/V20 role (without the status rule) plus an operator rule.
        let mut old: Vec<PolicyRule> = fresh
            .iter()
            .filter(|r| !allows_status(r))
            .cloned()
            .collect();
        assert_eq!(old.len(), fresh.len() - 1);
        old.push(PolicyRule {
            verbs: Some(vec!["get".to_owned()]),
            api_groups: vec!["example.com".to_owned()],
            resources: vec!["widgets".to_owned()],
            resource_names: Vec::new(),
            non_resource_urls: Vec::new(),
        });
        let mut migrated = old.clone();
        assert!(edit(&mut migrated), "old role gains the status grant");
        assert_eq!(migrated.len(), old.len() + 1);
        assert!(
            old.iter().all(|r| migrated.contains(r)),
            "other rules survive"
        );
        assert_eq!(migrated.iter().filter(|r| allows_status(r)).count(), 1);
        assert!(!edit(&mut migrated), "second edit is a no-op");
    }

    /// V13 reconciles upstream's
    /// `system:controller:storage-version-migrator-controller` role
    /// (KEP-4192) and binds its `kube-system` ServiceAccount subject via
    /// `Step::Reconcile`: `list` / `patch` on every resource, the CRD reads
    /// and status patch, `storageversionmigrations/status` updates, and the
    /// controller's own reads of `storageversionmigrations`; nothing else,
    /// and no other role is touched.
    #[test]
    fn v13_grants_only_upstreams_storage_version_migrator_role() {
        use crate::authz::{
            KUBE_SYSTEM_SA_NAMESPACE, ROLE_STORAGE_VERSION_MIGRATOR_CONTROLLER,
            SA_STORAGE_VERSION_MIGRATOR_CONTROLLER,
        };
        let row = MIGRATIONS
            .iter()
            .find(|r| r.marker == MIGRATION_V13_STORAGE_VERSION_MIGRATOR)
            .unwrap();
        assert_eq!(row.steps.len(), 1);
        let Some(Step::Reconcile { role, binding }) = row.steps.first().copied() else {
            panic!("V13 must be a single Reconcile step");
        };
        let (role, binding) = (role(), binding());
        assert_eq!(role.metadata.name, ROLE_STORAGE_VERSION_MIGRATOR_CONTROLLER);
        assert_eq!(
            binding.role_ref.name,
            ROLE_STORAGE_VERSION_MIGRATOR_CONTROLLER
        );
        let subj = binding.subjects.first().expect("SA subject");
        assert_eq!(subj.kind, "ServiceAccount");
        assert_eq!(subj.namespace, KUBE_SYSTEM_SA_NAMESPACE);
        assert_eq!(subj.name, SA_STORAGE_VERSION_MIGRATOR_CONTROLLER);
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

    /// V22 grants only `create`/`delete` on `pods` to the volume controllers
    /// identity via an additive role (V9 stays untouched).
    #[test]
    fn v22_grants_pv_recycler_pods_role() {
        use crate::authz::ROLE_PV_RECYCLER;
        assert_eq!(latest_marker(), MIGRATION_V22_PV_RECYCLER);
        let row = MIGRATIONS.last().unwrap();
        let [Step::Reconcile { role, binding }] = row.steps else {
            panic!("V22 must be a single Reconcile step");
        };
        let (role, binding) = (role(), binding());
        assert_eq!(role.metadata.name, ROLE_PV_RECYCLER);
        assert_eq!(binding.role_ref.name, ROLE_PV_RECYCLER);
        assert_eq!(
            binding.subjects.first().map(|s| s.name.as_str()),
            Some(crate::volume_controllers::VOLUME_CONTROLLERS_USER)
        );
        let rules = role.rules.unwrap();
        assert_eq!(rules.len(), 1);
        let r = &rules[0];
        assert_eq!(r.api_groups, vec![String::new()]);
        assert_eq!(r.resources, vec!["pods".to_owned()]);
        assert_eq!(
            r.verbs.as_deref(),
            Some(&["create".to_owned(), "delete".to_owned()][..])
        );
    }
}
