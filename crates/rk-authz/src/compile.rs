//! `rbac/v1` objects → immutable [`RbacSnapshot`], informer-facing
//! [`RbacObjectCache`], and the swap-published [`SnapshotStore`].
//!
//! Binding kinds are preserved across the compiler boundary
//! ([`rk_authz_eval::BindingKind`]): a `RoleBinding` whose
//! `metadata.namespace` is empty is rejected by the snapshot builder (never
//! promoted to cluster scope), and every `roleRef` is validated for its binding
//! kind before any grant is published.

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock};

use rk_api_rbac::{
    ClusterRole, ClusterRoleBinding, PolicyRule, Role, RoleBinding, RoleRef, Subject,
};
use rk_authz_eval::{
    BindingSpec, RbacSnapshot, RoleRefSpec, Rule, SnapshotBuilder, SnapshotError, SubjectSpec,
};

use crate::aggregation::aggregate_cluster_roles;

/// `rbac/v1.PolicyRule` → evaluator [`Rule`].
#[must_use]
pub fn rule_from_policy_rule(rule: &PolicyRule) -> Rule {
    Rule {
        verbs: rule.verbs.clone().unwrap_or_default(),
        api_groups: rule.api_groups.clone(),
        resources: rule.resources.clone(),
        resource_names: rule.resource_names.clone(),
        non_resource_urls: rule.non_resource_urls.clone(),
    }
}

/// Evaluator [`Rule`] → `rbac/v1.PolicyRule`.
#[must_use]
pub fn policy_rule_from_rule(rule: &Rule) -> PolicyRule {
    PolicyRule {
        verbs: Some(rule.verbs.clone()),
        api_groups: rule.api_groups.clone(),
        resources: rule.resources.clone(),
        resource_names: rule.resource_names.clone(),
        non_resource_urls: rule.non_resource_urls.clone(),
    }
}

/// Converts a list of policy rules.
#[must_use]
pub fn rules_from_policy(rules: &[PolicyRule]) -> Vec<Rule> {
    rules.iter().map(rule_from_policy_rule).collect()
}

/// `rbac/v1.Subject` → [`SubjectSpec`].
#[must_use]
pub fn subject_spec(subject: &Subject) -> SubjectSpec {
    SubjectSpec {
        kind: subject.kind.clone(),
        name: subject.name.clone(),
        namespace: subject.namespace.clone(),
    }
}

/// `rbac/v1.RoleRef` → [`RoleRefSpec`].
#[must_use]
pub fn role_ref_spec(role_ref: &RoleRef) -> RoleRefSpec {
    RoleRefSpec {
        api_group: role_ref.api_group.clone(),
        kind: role_ref.kind.clone(),
        name: role_ref.name.clone(),
    }
}

/// Compiles an [`RbacSnapshot`] from the full RBAC object set using the
/// **stored** `.rules` of every `ClusterRole` and `Role` (upstream
/// `DefaultRuleResolver.GetRoleReferenceRules`,
/// `pkg/registry/rbac/validation/rule.go:254`). Aggregated `ClusterRole`s
/// derive their rules from the clusterrole-aggregation controller rather than
/// recomputing aggregation inside the authorizer.
///
/// Fails closed: an unrepresentable snapshot compiles to
/// [`RbacSnapshot::empty`]; use [`try_compile_snapshot`] to observe the error.
#[must_use]
pub fn compile_snapshot(
    cluster_roles: &[ClusterRole],
    cluster_role_bindings: &[ClusterRoleBinding],
    roles: &[Role],
    role_bindings: &[RoleBinding],
) -> RbacSnapshot {
    try_compile_snapshot(cluster_roles, cluster_role_bindings, roles, role_bindings)
        .unwrap_or_default()
}

/// [`compile_snapshot`] reporting snapshots whose interned offsets do not fit
/// `u32` instead of publishing them.
///
/// # Errors
/// [`SnapshotError::TooLarge`].
pub fn try_compile_snapshot(
    cluster_roles: &[ClusterRole],
    cluster_role_bindings: &[ClusterRoleBinding],
    roles: &[Role],
    role_bindings: &[RoleBinding],
) -> Result<RbacSnapshot, SnapshotError> {
    let mut b = SnapshotBuilder::new();
    for cr in cluster_roles {
        let rules = rules_from_policy(cr.rules.as_deref().unwrap_or_default());
        b.add_cluster_role(&cr.metadata.name, rules);
    }
    for r in roles {
        let rules = rules_from_policy(r.rules.as_deref().unwrap_or_default());
        b.add_namespaced_role(&r.metadata.namespace, &r.metadata.name, rules);
    }
    for crb in cluster_role_bindings {
        b.add_binding(BindingSpec::cluster(
            crb.metadata.name.as_str(),
            role_ref_spec(&crb.role_ref),
            crb.subjects.iter().map(subject_spec).collect(),
        ));
    }
    for rb in role_bindings {
        // Kind stays `RoleBinding` even with an empty namespace: the builder
        // rejects it rather than widening it to cluster scope.
        b.add_binding(BindingSpec::namespaced(
            rb.metadata.namespace.as_str(),
            rb.metadata.name.as_str(),
            role_ref_spec(&rb.role_ref),
            rb.subjects.iter().map(subject_spec).collect(),
        ));
    }
    b.try_build()
}

/// Latest-state cache of every RBAC object, fed by informer events and
/// recompiled into a fresh [`RbacSnapshot`] on demand.
#[derive(Clone, Debug, Default)]
pub struct RbacObjectCache {
    cluster_roles: BTreeMap<String, ClusterRole>,
    cluster_role_bindings: BTreeMap<String, ClusterRoleBinding>,
    roles: BTreeMap<(String, String), Role>,
    role_bindings: BTreeMap<(String, String), RoleBinding>,
}

impl RbacObjectCache {
    /// Empty cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Cache pre-seeded with the upstream bootstrap policy.
    #[must_use]
    pub fn with_bootstrap_policy() -> Self {
        let mut cache = Self::new();
        for cr in crate::bootstrap::cluster_roles() {
            cache.upsert_cluster_role(cr);
        }
        for crb in crate::bootstrap::cluster_role_bindings() {
            cache.upsert_cluster_role_binding(crb);
        }
        for r in crate::bootstrap::roles() {
            cache.upsert_role(r);
        }
        for rb in crate::bootstrap::role_bindings() {
            cache.upsert_role_binding(rb);
        }
        cache
    }

    /// Adds or replaces a `ClusterRole`.
    pub fn upsert_cluster_role(&mut self, cr: ClusterRole) {
        self.cluster_roles.insert(cr.metadata.name.clone(), cr);
    }

    /// Removes a `ClusterRole`.
    pub fn remove_cluster_role(&mut self, name: &str) -> Option<ClusterRole> {
        self.cluster_roles.remove(name)
    }

    /// Adds or replaces a `ClusterRoleBinding`.
    pub fn upsert_cluster_role_binding(&mut self, crb: ClusterRoleBinding) {
        self.cluster_role_bindings
            .insert(crb.metadata.name.clone(), crb);
    }

    /// Removes a `ClusterRoleBinding`.
    pub fn remove_cluster_role_binding(&mut self, name: &str) -> Option<ClusterRoleBinding> {
        self.cluster_role_bindings.remove(name)
    }

    /// `true` if `ClusterRole/<name>` is present in the cache.
    #[must_use]
    pub fn contains_cluster_role(&self, name: &str) -> bool {
        self.cluster_roles.contains_key(name)
    }

    /// `true` if `ClusterRoleBinding/<name>` is present in the cache.
    #[must_use]
    pub fn contains_cluster_role_binding(&self, name: &str) -> bool {
        self.cluster_role_bindings.contains_key(name)
    }

    /// Adds or replaces a `Role`.
    pub fn upsert_role(&mut self, r: Role) {
        let key = (r.metadata.namespace.clone(), r.metadata.name.clone());
        self.roles.insert(key, r);
    }

    /// Removes a `Role`.
    pub fn remove_role(&mut self, namespace: &str, name: &str) -> Option<Role> {
        self.roles.remove(&(namespace.to_owned(), name.to_owned()))
    }

    /// Adds or replaces a `RoleBinding`.
    pub fn upsert_role_binding(&mut self, rb: RoleBinding) {
        let key = (rb.metadata.namespace.clone(), rb.metadata.name.clone());
        self.role_bindings.insert(key, rb);
    }

    /// Removes a `RoleBinding`.
    pub fn remove_role_binding(&mut self, namespace: &str, name: &str) -> Option<RoleBinding> {
        self.role_bindings
            .remove(&(namespace.to_owned(), name.to_owned()))
    }

    /// `ClusterRole`s with aggregation resolved (what the aggregation
    /// controller would persist).
    #[must_use]
    pub fn aggregated_cluster_roles(&self) -> Vec<ClusterRole> {
        let crs: Vec<ClusterRole> = self.cluster_roles.values().cloned().collect();
        let effective = aggregate_cluster_roles(&crs);
        crs.into_iter()
            .zip(effective)
            .map(|(mut cr, rules)| {
                if cr.aggregation_rule.is_some() {
                    cr.rules = Some(rules);
                }
                cr
            })
            .collect()
    }

    /// Compiles the current object set.
    #[must_use]
    pub fn compile(&self) -> RbacSnapshot {
        let crs: Vec<ClusterRole> = self.cluster_roles.values().cloned().collect();
        let crbs: Vec<ClusterRoleBinding> = self.cluster_role_bindings.values().cloned().collect();
        let roles: Vec<Role> = self.roles.values().cloned().collect();
        let rbs: Vec<RoleBinding> = self.role_bindings.values().cloned().collect();
        compile_snapshot(&crs, &crbs, &roles, &rbs)
    }
}

/// Publication point for the current [`RbacSnapshot`].
///
/// The snapshot and its generation are published **together** under one
/// `RwLock`: a writer assigns the incremented generation while holding the
/// write lock, so [`SnapshotStore::load_with_generation`] never observes a
/// policy paired with another policy's generation. Readers clone an `Arc`
/// under a read lock held for a single pointer copy (never across
/// evaluation); the replaced snapshot is dropped outside the lock — the
/// zero-new-dependency equivalent of `ArcSwap`.
#[derive(Debug)]
pub struct SnapshotStore {
    current: RwLock<(Arc<RbacSnapshot>, u64)>,
}

impl Default for SnapshotStore {
    fn default() -> Self {
        Self::new(RbacSnapshot::empty())
    }
}

impl SnapshotStore {
    /// Store publishing `snapshot` as generation 0.
    #[must_use]
    pub fn new(snapshot: RbacSnapshot) -> Self {
        Self {
            current: RwLock::new((Arc::new(snapshot), 0)),
        }
    }

    /// Current snapshot.
    #[must_use]
    pub fn load(&self) -> Arc<RbacSnapshot> {
        self.load_with_generation().0
    }

    /// Current snapshot and the generation it was published as (one
    /// consistent pair).
    #[must_use]
    pub fn load_with_generation(&self) -> (Arc<RbacSnapshot>, u64) {
        let guard = self.current.read().unwrap_or_else(PoisonError::into_inner);
        (Arc::clone(&guard.0), guard.1)
    }

    /// Publishes `snapshot`, returning the new generation.
    pub fn store(&self, snapshot: RbacSnapshot) -> u64 {
        self.store_arc(Arc::new(snapshot))
    }

    /// Publishes an already shared snapshot, returning the new generation.
    pub fn store_arc(&self, snapshot: Arc<RbacSnapshot>) -> u64 {
        let (previous, generation) = {
            let mut guard = self.current.write().unwrap_or_else(PoisonError::into_inner);
            let generation = guard.1.wrapping_add(1);
            let previous = std::mem::replace(&mut *guard, (snapshot, generation));
            (previous, generation)
        };
        drop(previous);
        generation
    }

    /// Number of snapshots published since construction.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.load_with_generation().1
    }
}
