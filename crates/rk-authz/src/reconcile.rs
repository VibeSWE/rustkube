//! Upstream bootstrap-policy auto-reconciliation (port of
//! `k8s.io/component-helpers/auth/rbac/reconciliation` v0.37.3,
//! `reconcile_role.go` / `reconcile_rolebindings.go`) in the
//! **union** mode `kube-apiserver`'s `rbac/bootstrap-roles` post-start hook
//! uses (`pkg/registry/rbac/rest/storage_rbac.go:207-260`:
//! `RemoveExtraPermissions` / `RemoveExtraSubjects` unset, `Confirm: true`).
//!
//! Pure decisions only: the caller performs the returned
//! [`ReconcileOperation`] (create / update / delete-then-create) with its own
//! client and retries on conflict.

use std::collections::BTreeMap;

use rk_api_meta::LabelSelector;
use rk_api_rbac::{AggregationRule, ClusterRole, ClusterRoleBinding, PolicyRule, Subject};
use rk_authz_eval::escalation::uncovered_rules_bounded;

use crate::bootstrap::AUTOUPDATE_ANNOTATION;
use crate::compile::{policy_rule_from_rule, rules_from_policy};

/// Upstream `ReconcileOperation`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReconcileOperation {
    /// Nothing to do.
    None,
    /// The object is absent: create the expected object.
    Create,
    /// Update the existing object to the reconciled one.
    Update,
    /// Binding `roleRef` differs (immutable): delete, then create the
    /// expected binding.
    Recreate,
}

/// Result of [`reconcile_cluster_role`] (upstream `ReconcileClusterRoleResult`).
#[derive(Clone, Debug)]
pub struct ClusterRoleReconcile {
    /// Object to create / update to.
    pub role: ClusterRole,
    /// What to do (ignored when [`Self::protected`]).
    pub operation: ReconcileOperation,
    /// `rbac.authorization.kubernetes.io/autoupdate: "false"` on the stored
    /// object: upstream skips every write (`reconcile_role.go:135-137`).
    pub protected: bool,
    /// Atomic (broken-down) expected rules the stored role did not cover.
    pub missing_rules: Vec<PolicyRule>,
}

/// Result of [`reconcile_cluster_role_binding`] (upstream
/// `ReconcileClusterRoleBindingResult`).
#[derive(Clone, Debug)]
pub struct ClusterRoleBindingReconcile {
    /// Object to create / update to.
    pub binding: ClusterRoleBinding,
    /// What to do (ignored when [`Self::protected`]).
    pub operation: ReconcileOperation,
    /// `autoupdate: "false"` on the stored binding.
    pub protected: bool,
    /// Expected subjects the stored binding lacked.
    pub missing_subjects: Vec<Subject>,
}

/// `true` when the stored object opts out of reconciliation.
fn is_protected(annotations: Option<&BTreeMap<String, String>>) -> bool {
    annotations
        .and_then(|a| a.get(AUTOUPDATE_ANNOTATION))
        .is_some_and(|v| v == "false")
}

/// Upstream `merge(expected, existing)` (`reconcile_role.go:244-255`):
/// later maps win, `nil` stays `nil` only when every input is `nil`.
fn merge(
    expected: Option<&BTreeMap<String, String>>,
    existing: Option<&BTreeMap<String, String>>,
) -> Option<BTreeMap<String, String>> {
    let mut out: Option<BTreeMap<String, String>> = None;
    for m in [expected, existing].into_iter().flatten() {
        let o = out.get_or_insert_with(BTreeMap::new);
        for (k, v) in m {
            o.insert(k.clone(), v.clone());
        }
    }
    out
}

/// Upstream `validation.Covers(owner, servant)` second result: the atomic
/// `BreakdownRule` sub-rules of `servant` no `owner` rule covers, in
/// breakdown order.
#[must_use]
pub fn missing_rules(owner: &[PolicyRule], servant: &[PolicyRule]) -> Vec<PolicyRule> {
    let owner = rules_from_policy(owner);
    let owner_refs: Vec<_> = owner.iter().collect();
    let servant = rules_from_policy(servant);
    uncovered_rules_bounded(&owner_refs, &servant, usize::MAX)
        .0
        .iter()
        .map(policy_rule_from_rule)
        .collect()
}

/// `equality.Semantic.DeepEqual` for label selectors (`nil` == empty).
fn selector_semantic_eq(a: &LabelSelector, b: &LabelSelector) -> bool {
    let empty = BTreeMap::new();
    a.match_labels.as_ref().unwrap_or(&empty) == b.match_labels.as_ref().unwrap_or(&empty)
        && a.match_expressions == b.match_expressions
}

/// Upstream `aggregationRuleCovers(owner, servant)` second result
/// (`reconcile_role.go:260-289`).
fn missing_selectors(
    owner: Option<&AggregationRule>,
    servant: Option<&AggregationRule>,
) -> Vec<LabelSelector> {
    match (owner, servant) {
        (_, None) => Vec::new(),
        (None, Some(s)) => s.cluster_role_selectors.clone(),
        (Some(o), Some(s)) => s
            .cluster_role_selectors
            .iter()
            .filter(|sel| {
                !o.cluster_role_selectors
                    .iter()
                    .any(|own| selector_semantic_eq(own, sel))
            })
            .cloned()
            .collect(),
    }
}

/// Upstream `ReconcileRoleOptions.run` + `computeReconciledRole`
/// (`reconcile_role.go:101-241`) with `RemoveExtraPermissions: false`:
/// creates an absent role; otherwise merges missing labels / annotations
/// (stored values win), appends the broken-down expected rules the stored
/// rules do not cover, appends missing aggregation selectors, and drops an
/// aggregation rule the expected role does not have.
#[must_use]
pub fn reconcile_cluster_role(
    existing: Option<&ClusterRole>,
    expected: &ClusterRole,
) -> ClusterRoleReconcile {
    let Some(existing) = existing else {
        return ClusterRoleReconcile {
            role: expected.clone(),
            operation: ReconcileOperation::Create,
            protected: false,
            missing_rules: expected.rules.clone().unwrap_or_default(),
        };
    };
    let mut op = ReconcileOperation::None;
    let mut role = existing.clone();
    let protected = is_protected(existing.metadata.annotations.as_ref());

    role.metadata.annotations = merge(
        expected.metadata.annotations.as_ref(),
        existing.metadata.annotations.as_ref(),
    );
    if role.metadata.annotations != existing.metadata.annotations {
        op = ReconcileOperation::Update;
    }
    role.metadata.labels = merge(
        expected.metadata.labels.as_ref(),
        existing.metadata.labels.as_ref(),
    );
    if role.metadata.labels != existing.metadata.labels {
        op = ReconcileOperation::Update;
    }

    let missing = missing_rules(
        existing.rules.as_deref().unwrap_or_default(),
        expected.rules.as_deref().unwrap_or_default(),
    );
    if !missing.is_empty() {
        role.rules
            .get_or_insert_with(Vec::new)
            .extend(missing.iter().cloned());
        op = ReconcileOperation::Update;
    }

    let missing_sel = missing_selectors(
        existing.aggregation_rule.as_deref(),
        expected.aggregation_rule.as_deref(),
    );
    if expected.aggregation_rule.is_none() && existing.aggregation_rule.is_some() {
        role.aggregation_rule = None;
        op = ReconcileOperation::Update;
    } else if !missing_sel.is_empty() {
        role.aggregation_rule
            .get_or_insert_with(Box::default)
            .cluster_role_selectors
            .extend(missing_sel);
        op = ReconcileOperation::Update;
    }

    ClusterRoleReconcile {
        role,
        operation: op,
        protected,
        missing_rules: missing,
    }
}

/// Upstream `ReconcileRoleBindingOptions.run` +
/// `computeReconciledRoleBinding` (`reconcile_rolebindings.go:90-217`) with
/// `RemoveExtraSubjects: false`: creates an absent binding; a different
/// `roleRef` (immutable) means delete + recreate with the expected binding;
/// otherwise merges labels / annotations (stored values win) and appends the
/// missing subjects.
#[must_use]
pub fn reconcile_cluster_role_binding(
    existing: Option<&ClusterRoleBinding>,
    expected: &ClusterRoleBinding,
) -> ClusterRoleBindingReconcile {
    let Some(existing) = existing else {
        return ClusterRoleBindingReconcile {
            binding: expected.clone(),
            operation: ReconcileOperation::Create,
            protected: false,
            missing_subjects: expected.subjects.clone(),
        };
    };
    let protected = is_protected(existing.metadata.annotations.as_ref());
    if expected.role_ref != existing.role_ref {
        return ClusterRoleBindingReconcile {
            binding: expected.clone(),
            operation: ReconcileOperation::Recreate,
            protected,
            missing_subjects: expected.subjects.clone(),
        };
    }
    let mut op = ReconcileOperation::None;
    let mut binding = existing.clone();
    binding.metadata.annotations = merge(
        expected.metadata.annotations.as_ref(),
        existing.metadata.annotations.as_ref(),
    );
    if binding.metadata.annotations != existing.metadata.annotations {
        op = ReconcileOperation::Update;
    }
    binding.metadata.labels = merge(
        expected.metadata.labels.as_ref(),
        existing.metadata.labels.as_ref(),
    );
    if binding.metadata.labels != existing.metadata.labels {
        op = ReconcileOperation::Update;
    }
    // Upstream `diffSubjectLists` (`reconcile_rolebindings.go:234-250`).
    let mut missing: Vec<Subject> = Vec::new();
    for s in &expected.subjects {
        if !existing.subjects.contains(s) && !missing.contains(s) {
            missing.push(s.clone());
        }
    }
    if !missing.is_empty() {
        binding.subjects.extend(missing.iter().cloned());
        op = ReconcileOperation::Update;
    }
    ClusterRoleBindingReconcile {
        binding,
        operation: op,
        protected,
        missing_subjects: missing,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bootstrap::{controller_role_bindings, controller_roles, service_account, user};

    fn node_controller() -> ClusterRole {
        controller_roles()
            .into_iter()
            .find(|r| r.metadata.name == "system:controller:node-controller")
            .unwrap()
    }

    fn pr(verbs: &[&str], group: &str, resources: &[&str]) -> PolicyRule {
        PolicyRule {
            verbs: Some(verbs.iter().map(|s| (*s).to_owned()).collect()),
            api_groups: vec![group.to_owned()],
            resources: resources.iter().map(|s| (*s).to_owned()).collect(),
            ..PolicyRule::default()
        }
    }

    #[test]
    fn absent_role_is_created_verbatim() {
        let exp = node_controller();
        let r = reconcile_cluster_role(None, &exp);
        assert_eq!(r.operation, ReconcileOperation::Create);
        assert_eq!(r.role.rules, exp.rules);
    }

    #[test]
    fn identical_role_is_a_no_op() {
        let exp = node_controller();
        let r = reconcile_cluster_role(Some(&exp), &exp);
        assert_eq!(r.operation, ReconcileOperation::None);
        assert!(r.missing_rules.is_empty());
    }

    #[test]
    fn missing_permissions_are_appended_broken_down_and_extras_kept() {
        let exp = node_controller();
        let mut stale = exp.clone();
        let rules = stale.rules.as_mut().unwrap();
        // Drop the `pods` rule (delete/get/list/watch) and add an extra one.
        rules.retain(|r| r.resources != ["pods"]);
        rules.push(pr(&["get"], "", &["secrets"]));
        stale.metadata.labels = None;
        let r = reconcile_cluster_role(Some(&stale), &exp);
        assert_eq!(r.operation, ReconcileOperation::Update);
        assert!(!r.protected);
        // Upstream `BreakdownRule` order: group, resource, verb.
        assert_eq!(
            r.missing_rules,
            vec![
                pr(&["delete"], "", &["pods"]),
                pr(&["get"], "", &["pods"]),
                pr(&["list"], "", &["pods"]),
                pr(&["watch"], "", &["pods"]),
            ]
        );
        let got = r.role.rules.unwrap();
        assert!(
            got.contains(&pr(&["get"], "", &["secrets"])),
            "union keeps extras"
        );
        assert!(got.ends_with(&r.missing_rules));
        assert_eq!(r.role.metadata.labels, exp.metadata.labels);
    }

    #[test]
    fn autoupdate_false_is_protected_and_stored_labels_win() {
        let exp = node_controller();
        let mut stale = exp.clone();
        stale.rules = Some(Vec::new());
        stale
            .metadata
            .annotations
            .as_mut()
            .unwrap()
            .insert(AUTOUPDATE_ANNOTATION.into(), "false".into());
        let r = reconcile_cluster_role(Some(&stale), &exp);
        assert!(r.protected);
        assert_eq!(
            r.role.metadata.annotations.unwrap()[AUTOUPDATE_ANNOTATION],
            "false"
        );
    }

    #[test]
    fn bindings_union_subjects_and_recreate_on_role_ref_change() {
        let exp = controller_role_bindings()
            .into_iter()
            .find(|b| b.metadata.name == "system:controller:node-controller")
            .unwrap();
        assert_eq!(
            exp.subjects,
            vec![service_account("kube-system", "node-controller")]
        );
        let mut legacy = exp.clone();
        legacy.subjects = vec![user("system:controller:node-controller")];
        let r = reconcile_cluster_role_binding(Some(&legacy), &exp);
        assert_eq!(r.operation, ReconcileOperation::Update);
        assert_eq!(
            r.binding.subjects,
            vec![
                user("system:controller:node-controller"),
                service_account("kube-system", "node-controller"),
            ]
        );
        let mut other_ref = exp.clone();
        other_ref.role_ref.name = "something-else".into();
        let r = reconcile_cluster_role_binding(Some(&other_ref), &exp);
        assert_eq!(r.operation, ReconcileOperation::Recreate);
        assert_eq!(r.binding.subjects, exp.subjects);
        assert_eq!(
            reconcile_cluster_role_binding(Some(&exp), &exp).operation,
            ReconcileOperation::None
        );
    }
}
