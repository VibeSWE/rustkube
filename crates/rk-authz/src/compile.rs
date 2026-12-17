//! `rbac/v1` objects → immutable [`RbacSnapshot`], informer-facing
//! [`RbacObjectCache`], and the swap-published [`SnapshotStore`].
//!
//! Binding kinds are preserved across the compiler boundary
//! ([`rk_authz_eval::BindingKind`]): a `RoleBinding` whose
//! `metadata.namespace` is empty is rejected by the snapshot builder (never
//! promoted to cluster scope), and every `roleRef` is validated for its binding
//! kind before any grant is published.

use std::borrow::Borrow;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use arc_swap::ArcSwap;

use rk_api_rbac::{
    ClusterRole, ClusterRoleBinding, PolicyRule, Role, RoleBinding, RoleRef, Subject,
};
use rk_authz_eval::{
    BindingSpec, RbacSnapshot, RoleRefSpec, Rule, SnapshotBuilder, SnapshotError, SubjectSpec,
};

use crate::aggregation::effective_cluster_role_rules;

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

/// Compiles an [`RbacSnapshot`] from the full RBAC object set, resolving
/// `ClusterRole` `aggregationRule`s first (the aggregated rules replace the
/// stored rules exactly as the upstream aggregation controller would).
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
    try_compile_snapshot_refs(cluster_roles, cluster_role_bindings, roles, role_bindings)
}

/// Borrowed counterpart of [`try_compile_snapshot`]: feeds references and
/// iterators straight into [`SnapshotBuilder`] without deep-cloning the input
/// RBAC objects into intermediate `Vec`s.
///
/// # Errors
/// [`SnapshotError::TooLarge`].
pub fn try_compile_snapshot_refs<'a, R, Icrb, Ir, Irb>(
    cluster_roles: &[R],
    cluster_role_bindings: Icrb,
    roles: Ir,
    role_bindings: Irb,
) -> Result<RbacSnapshot, SnapshotError>
where
    R: Borrow<ClusterRole>,
    Icrb: IntoIterator<Item = &'a ClusterRoleBinding>,
    Ir: IntoIterator<Item = &'a Role>,
    Irb: IntoIterator<Item = &'a RoleBinding>,
{
    let mut b = SnapshotBuilder::new();
    let effective = effective_cluster_role_rules(cluster_roles);
    for (cr, rules) in cluster_roles.iter().zip(&effective) {
        b.add_cluster_role(&cr.borrow().metadata.name, rules_from_policy(rules));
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
        let crs: Vec<&ClusterRole> = self.cluster_roles.values().collect();
        let effective = effective_cluster_role_rules(&crs);
        crs.iter()
            .zip(effective)
            .map(|(cr, rules)| {
                let mut out = (*cr).clone();
                if out.aggregation_rule.is_some() {
                    out.rules = Some(rules.into_owned());
                }
                out
            })
            .collect()
    }

    /// Compiles the current object set.
    #[must_use]
    pub fn compile(&self) -> RbacSnapshot {
        let crs: Vec<&ClusterRole> = self.cluster_roles.values().collect();
        try_compile_snapshot_refs(
            &crs,
            self.cluster_role_bindings.values(),
            self.roles.values(),
            self.role_bindings.values(),
        )
        .unwrap_or_default()
    }
}

/// Publication point for the current [`RbacSnapshot`].
///
/// The snapshot, generation, and revision watermark are published **together**
/// via [`ArcSwap`]: writers serialize on `writer: Mutex<Watermark>` so
/// generations and the F-089 watermark advance atomically, while readers load
/// without taking a lock or bouncing a shared reader-count cache line.
/// Replaced snapshots are dropped outside the writer lock.
///
/// **One revision watermark for every publisher (F-089).** A snapshot loaded
/// from storage carries the store revision it was read at; [`Self::store_at`]
/// checks and advances that watermark under the writer lock before swapping,
/// so two independent publishers (the API pipeline's post-write refresh and
/// the watch-fed RBAC syncer) can never regress the live policy to an older
/// revision — a revoked grant can never reappear because a slower publisher
/// finished last.
#[derive(Debug)]
pub struct SnapshotStore {
    writer: Mutex<Watermark>,
    current: ArcSwap<Published>,
}

#[derive(Debug, Default)]
struct Watermark {
    generation: u64,
    revision: Option<u64>,
}

#[derive(Debug)]
struct Published {
    snapshot: Arc<RbacSnapshot>,
    generation: u64,
    /// Store revision the live snapshot is current through (`None` until a
    /// revisioned publish).
    revision: Option<u64>,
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
            writer: Mutex::new(Watermark::default()),
            current: ArcSwap::from_pointee(Published {
                snapshot: Arc::new(snapshot),
                generation: 0,
                revision: None,
            }),
        }
    }

    /// Runs `f` on the current [`RbacSnapshot`] using a wait-free guard without
    /// cloning its `Arc`. `f` must be short and synchronous.
    #[inline]
    pub fn with_current<R>(&self, f: impl FnOnce(&RbacSnapshot) -> R) -> R {
        let guard = self.current.load();
        f(&guard.snapshot)
    }

    /// Current snapshot.
    #[inline]
    #[must_use]
    pub fn load(&self) -> Arc<RbacSnapshot> {
        Arc::clone(&self.current.load().snapshot)
    }

    /// Current snapshot and the generation it was published as (one
    /// consistent pair).
    #[inline]
    #[must_use]
    pub fn load_with_generation(&self) -> (Arc<RbacSnapshot>, u64) {
        let guard = self.current.load();
        (Arc::clone(&guard.snapshot), guard.generation)
    }

    /// Publishes `snapshot` unconditionally (boot-time and test publication),
    /// returning the new generation. The revision watermark is left as is, so
    /// a later [`Self::store_at`] still orders against it.
    pub fn store(&self, snapshot: RbacSnapshot) -> u64 {
        self.store_arc(Arc::new(snapshot))
    }

    /// Publishes an already shared snapshot unconditionally, returning the new
    /// generation (see [`Self::store`]).
    pub fn store_arc(&self, snapshot: Arc<RbacSnapshot>) -> u64 {
        let mut guard = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let generation = guard.generation.wrapping_add(1);
        guard.generation = generation;
        let next = Arc::new(Published {
            snapshot,
            generation,
            revision: guard.revision,
        });
        let previous = self.current.swap(next);
        drop(guard);
        drop(previous);
        generation
    }

    /// Publishes `snapshot`, loaded from storage at revision `rev`, unless a
    /// snapshot of a strictly newer revision is already live. Returns `true`
    /// if published, `false` if discarded as stale (the live snapshot then
    /// already reflects every write through a revision `> rev`).
    pub fn store_at(&self, snapshot: Arc<RbacSnapshot>, rev: u64) -> bool {
        let mut guard = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.revision.is_some_and(|cur| rev < cur) {
            drop(guard);
            return false;
        }
        guard.generation = guard.generation.wrapping_add(1);
        guard.revision = Some(rev);
        let next = Arc::new(Published {
            snapshot,
            generation: guard.generation,
            revision: Some(rev),
        });
        let previous = self.current.swap(next);
        drop(guard);
        drop(previous);
        true
    }

    /// Store revision the live snapshot is current through (`None` before the
    /// first [`Self::store_at`]).
    #[inline]
    #[must_use]
    pub fn revision(&self) -> Option<u64> {
        self.current.load().revision
    }

    /// Certifies — atomically with every [`Self::store_at`] — that the live
    /// snapshot is current through `through`, given the caller proved the RBAC
    /// objects did not change in `(basis, through]` relative to the snapshot
    /// published at exactly `basis`:
    ///
    /// * live revision `>= through`: already current, `true` (nothing changes);
    /// * live revision `== basis`: the watermark advances to `through` (no
    ///   republish; any snapshot loaded below it is then rejected as stale), `true`;
    /// * anything else — in particular a snapshot published concurrently while
    ///   the proof ran — `false`: never certified (the caller reloads).
    pub fn certify_through(&self, basis: u64, through: u64) -> bool {
        let mut guard = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        match guard.revision {
            Some(p) if p >= through => true,
            Some(p) if p == basis => {
                guard.revision = Some(through);
                let cur = self.current.load_full();
                let next = Arc::new(Published {
                    snapshot: Arc::clone(&cur.snapshot),
                    generation: guard.generation,
                    revision: Some(through),
                });
                let previous = self.current.swap(next);
                drop(guard);
                drop(previous);
                drop(cur);
                true
            }
            _ => false,
        }
    }

    /// Number of snapshots published since construction.
    #[inline]
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.current.load().generation
    }
}

#[cfg(test)]
mod snapshot_store_revision_tests {
    use super::{RbacSnapshot, SnapshotStore};
    use std::sync::Arc;

    /// F-089 negative: a publisher that loaded an OLDER revision and finishes
    /// last (the watch-fed syncer racing the pipeline's post-write refresh)
    /// must not replace the newer live snapshot.
    #[test]
    fn older_revision_never_replaces_a_newer_live_snapshot() {
        let store = SnapshotStore::default();
        let newer = Arc::new(RbacSnapshot::empty());
        let older = Arc::new(RbacSnapshot::empty());
        assert!(store.store_at(Arc::clone(&newer), 20));
        let generation = store.generation();
        assert!(
            !store.store_at(Arc::clone(&older), 19),
            "stale publish discarded"
        );
        assert!(Arc::ptr_eq(&store.load(), &newer));
        assert_eq!(
            (store.revision(), store.generation()),
            (Some(20), generation)
        );
        // Same revision republishes (an idempotent reload); newer always wins.
        assert!(store.store_at(Arc::clone(&older), 20));
        assert!(store.store_at(Arc::clone(&newer), 21));
        assert!(!store.store_at(older, 20));
        assert!(Arc::ptr_eq(&store.load(), &newer));
    }

    #[test]
    fn certify_through_advances_only_from_the_proven_basis() {
        let store = SnapshotStore::default();
        assert!(!store.certify_through(0, 5), "nothing published yet");
        assert!(store.store_at(Arc::new(RbacSnapshot::empty()), 10));
        assert!(store.certify_through(10, 20));
        assert_eq!(store.revision(), Some(20));
        assert!(store.certify_through(10, 18), "already current");
        assert!(!store.store_at(Arc::new(RbacSnapshot::empty()), 15));
        assert!(
            !store.certify_through(12, 30),
            "basis is not the live revision"
        );
        assert_eq!(store.revision(), Some(20));
    }
}
