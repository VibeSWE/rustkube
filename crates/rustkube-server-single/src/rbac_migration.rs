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
//! row (never edit or reorder an existing row, never reuse a marker):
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
use rk_raft_store::RaftStore;
use rk_store_api::Revision;

use crate::audit::AuditingLoopback;
use crate::authz::{
    LEGACY_ROLE_GARBAGE_COLLECTOR, LEGACY_ROLE_NAMESPACE_CONTROLLER,
    MIGRATION_V3_CONTROLLER_MANAGER, MIGRATION_V4_CONTROLLER_MANAGER,
    MIGRATION_V5_CONTROLLER_MANAGER, MIGRATION_V6_CONTROLLER_IDENTITIES,
    MIGRATION_V7_STORAGE_PROTECTION, MIGRATION_V8_WORKLOAD_CONTROLLERS,
    MIGRATION_V9_PRIVATE_CONTROLLER_IDENTITIES, ROLE_CONTROLLER_MANAGER, cas_rbac_migration_marker,
    cas_rbac_migration_marker_with_v9_preserved,
    cas_v9_preserved_legacy_controller_roles_with_marker_check, controller_manager_cluster_role,
    controller_manager_cluster_role_binding, controller_manager_cluster_role_r1,
    garbage_collector_cluster_role, garbage_collector_cluster_role_binding,
    legacy_v6_garbage_collector_cluster_role, legacy_v6_garbage_collector_cluster_role_binding,
    legacy_v6_namespace_controller_cluster_role,
    legacy_v6_namespace_controller_cluster_role_binding, namespace_controller_cluster_role,
    namespace_controller_cluster_role_binding, read_rbac_migration_marker_with_rev,
    read_v9_preserved_legacy_controller_roles, read_v9_preserved_legacy_controller_roles_with_rev,
    storage_protection_cluster_role, storage_protection_cluster_role_binding,
};
use crate::bootstrap::{
    ClusterRoleBindingObj, ClusterRoleObj, ExactInstallOutcome, LegacyPairDecision,
    delete_observed_legacy_pair_atomic, ensure_exact_role_and_binding_pair, get_cluster_role,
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
    /// Migrates a wave5 V6 `User`-bound `system:controller:*` identity to its
    /// private `system:rk-*` counterpart using exact-match classification,
    /// `PreservedCustom` persistence (while still ensuring the private pair so
    /// the in-process controller keeps working), and atomic `BatchTxnRequest`
    /// deletion with commit-only audit events.
    MigratePrivateControllerIdentity {
        /// Legacy `system:controller:*` object name.
        legacy: &'static str,
        /// Frozen wave5 V6 `ClusterRole`.
        legacy_role: fn() -> ClusterRole,
        /// Frozen wave5 V6 `User`-bound `ClusterRoleBinding`.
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
    // Move the in-process garbage collector and Namespace controller out of
    // upstream's `system:controller:*` namespace into private `system:rk-*`
    // identities so upstream's `ServiceAccount`-bound defaults reconcile at
    // 41/41 parity while customized V6 pairs stay preserved untouched.
    Row {
        marker: MIGRATION_V9_PRIVATE_CONTROLLER_IDENTITIES,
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

/// Loads persisted V9 preserved-legacy controller names and expires any entry
/// whose legacy `ClusterRole` AND `ClusterRoleBinding` are both now absent.
async fn load_and_expire_v9_preserved_legacy_roles<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    store: &RaftStore,
    marker_rev: Revision,
) -> Result<Result<BTreeSet<String>, Option<(Vec<u8>, Revision)>>, ServerError> {
    let (preserved, preserved_rev) =
        read_v9_preserved_legacy_controller_roles_with_rev(store).await?;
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
    match cas_v9_preserved_legacy_controller_roles_with_marker_check(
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

/// Migrates one wave5 V6 `User`-bound `system:controller:*` identity to its
/// private `system:rk-*` counterpart.
///
/// Unlike legacy `node-controller`/`serviceaccount-controller`, wave5 V6's
/// `ClusterRole` rules already match upstream v1.37.3 verbatim — only the
/// `ClusterRoleBinding` differs (`User` vs upstream `ServiceAccount`).
/// Therefore:
/// - **Customised V6 pair** (`role_is_custom || binding_is_custom`): leave BOTH
///   legacy objects untouched (`PreservedCustom` -> persisted skip set for
///   Wave 6) AND still install/verify the private `system:rk-*` pair so the
///   in-process controller continues operating with no 403.
/// - **Exact untouched V6 pair** (`role_is_exact_v6 && binding_is_exact_v6`):
///   verify/install the exact private `system:rk-*` pair first, then atomically
///   delete BOTH legacy objects in one `ExpectRev::Exact` `BatchTxnRequest`
///   via [`delete_observed_legacy_pair_atomic`] (re-reading and reclassifying
///   on conflict; emitting attributed `delete` audit events only on commit).
/// - **Already-upstream pair** (`role_is_exact_v6 && binding_is_exact_upstream`,
///   e.g. fresh bootstrap where Wave 2/3 created upstream defaults): leave
///   upstream untouched and verify/install the exact private `system:rk-*` pair.
/// - **Dangling V6 binding** (`!role_is_exact_v6 && binding_is_exact_v6`):
///   never bind to a missing source role (`DestinationConflict`).
/// - **Operator-deleted V6 binding/pair** (`existing_binding.is_none()`, or
///   post-delete crash recovery before V9 marker commit): leave any existing
///   private pair intact and do not resurrect an operator-revoked grant.
struct V6ControllerPair<'a> {
    legacy: &'a str,
    legacy_role: &'a ClusterRole,
    legacy_binding: &'a ClusterRoleBinding,
    desired_role: &'a ClusterRole,
    desired_binding: &'a ClusterRoleBinding,
}

async fn migrate_v6_private_controller_pair<C: RkClient>(
    client: &C,
    audit_client: Option<&AuditingLoopback>,
    ctx: &RequestContext,
    store: &RaftStore,
    pair: &V6ControllerPair<'_>,
) -> Result<LegacyPairDecision, ServerError> {
    let legacy = pair.legacy;
    for _ in 0..MAX_RETRIES {
        let existing_role = get_cluster_role(client, ctx, legacy).await?;
        let existing_binding = get_cluster_role_binding(client, ctx, legacy).await?;

        let role_is_exact_v6 = existing_role
            .as_ref()
            .is_some_and(|r| is_exact_shipped_legacy_role(r, pair.legacy_role));
        let binding_is_exact_v6 = existing_binding
            .as_ref()
            .is_some_and(|b| is_exact_shipped_legacy_binding(b, pair.legacy_binding));
        let binding_is_exact_upstream = existing_binding
            .as_ref()
            .is_some_and(is_exact_upstream_controller_binding);

        let role_is_custom = existing_role
            .as_ref()
            .is_some_and(|r| !role_is_exact_v6 && !is_exact_upstream_controller_role(r));
        let binding_is_custom = existing_binding
            .as_ref()
            .is_some_and(|_| !binding_is_exact_v6 && !binding_is_exact_upstream);

        if role_is_custom || binding_is_custom {
            // Customized V6 pair: preserve both legacy objects untouched AND
            // ensure the private `system:rk-*` pair so the in-process
            // controller continues operating with no 403.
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

        if role_is_exact_v6 && binding_is_exact_upstream {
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
            // never create a private binding whose effect exceeds the source.
            return Ok(LegacyPairDecision::DestinationConflict);
        }

        // Remaining cases: operator deleted the V6 binding/pair before V9 (or
        // crash recovery right after V9 created the private pair and deleted
        // the legacy V6 pair). Leave the private pair as-is without resurrecting
        // an operator-revoked grant.
        return Ok(LegacyPairDecision::Migrated);
    }
    Ok(LegacyPairDecision::DestinationConflict)
}

/// Applies every row of [`MIGRATIONS`] after the store's marker (see the
/// module documentation for the guarantees) and returns the set of wave5 V6
/// legacy controller names that Wave 6 MUST skip (customised V6 pairs preserved
/// untouched or blocked by a destination conflict).
///
/// # Errors
/// [`ServerError`] on API or storage failure; the failed row's marker is
/// not recorded.
#[allow(clippy::too_many_lines)]
pub(crate) async fn run<C: RkClient>(
    client: &C,
    audit_client: Option<&AuditingLoopback>,
    ctx: &RequestContext,
    store: &RaftStore,
) -> Result<BTreeSet<String>, ServerError> {
    let mut observed = read_rbac_migration_marker_with_rev(store).await?;
    for _ in 0..MAX_RETRIES {
        let pos = position(observed.as_ref().map(|(v, _)| v.as_slice()));
        let Position::Next(start) = pos else {
            // Unknown newer marker: never touch objects or rewrite the marker;
            // still honour any persisted V9 preserved-legacy skip names.
            return read_v9_preserved_legacy_controller_roles(store).await;
        };
        if start == MIGRATIONS.len() {
            let Some((_, marker_rev)) = observed else {
                return Ok(BTreeSet::new());
            };
            match load_and_expire_v9_preserved_legacy_roles(client, ctx, store, marker_rev).await? {
                Ok(skip) => return Ok(skip),
                Err(current) => {
                    observed = current;
                    continue;
                }
            }
        }

        let mut current_rev = observed.as_ref().map(|(_, rev)| *rev);
        let mut restart_loop = false;
        let mut skip_wave6 = BTreeSet::new();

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
                    _ => apply(client, ctx, step).await?,
                }
            }

            if has_private_migration {
                if had_destination_conflict {
                    // Leave the V9 marker uncommitted so the next boot retries
                    // cleanly once the conflicting destination object is resolved.
                    return Ok(skip_wave6);
                }
                match cas_rbac_migration_marker_with_v9_preserved(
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
            return Ok(skip_wave6);
        }
    }
    Err(err_bootstrap(
        "compare-and-swap RBAC migration marker: too many concurrent conflicts",
    ))
}

async fn apply<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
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

    /// The table is append-only data: unique markers in the recorded
    /// historical order, and every `Replace` chain of a role links (each
    /// `from` is the previous `to`) and ENDS at the role's current default —
    /// so a role created today and a role migrated from any earlier default
    /// are the same role. Changing a default without a new row fails here.
    #[test]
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
                MIGRATION_V9_PRIVATE_CONTROLLER_IDENTITIES,
            ]
        );
        assert_eq!(latest_marker(), MIGRATION_V9_PRIVATE_CONTROLLER_IDENTITIES);
        assert_eq!(position(None), Position::Next(0));
        assert_eq!(position(Some(b"v3-controller-manager")), Position::Next(1));
        assert_eq!(position(Some(b"v5-controller-manager")), Position::Next(3));
        assert_eq!(
            position(Some(latest_marker())),
            Position::Next(MIGRATIONS.len())
        );
        assert_eq!(position(Some(b"v99-from-the-future")), Position::Unknown);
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
