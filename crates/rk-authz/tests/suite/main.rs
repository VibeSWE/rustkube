//! Consolidated `rk-authz` integration suite (one test binary):
//! * [`corpus`]: realistic multi-namespace RBAC corpus on top of the upstream
//!   bootstrap policy (aggregated `admin` / `edit` / `view`, ServiceAccounts,
//!   subresources, `resourceNames`, non-resource URLs, system components);
//! * [`reviews`]: `SubjectAccessReview`, `SelfSubjectAccessReview`,
//!   `LocalSubjectAccessReview`, `SelfSubjectRulesReview`, authorizer chain;
//! * [`escalation`]: `escalate` / `bind` prevention on API objects;
//! * [`aggregation`]: `proptest` invariants of `aggregationRule` resolution.

#![allow(clippy::unwrap_used, clippy::panic, clippy::too_many_lines)]

mod aggregation;
mod corpus;
mod escalation;
mod reviews;

use std::collections::BTreeMap;

use rk_api_meta::{LabelSelector, ObjectMeta};
use rk_api_rbac::{
    AggregationRule, ClusterRole, ClusterRoleBinding, PolicyRule, Role, RoleBinding, RoleRef,
    Subject,
};
use rk_authz::RbacObjectCache;
use rk_authz::bootstrap::{group, service_account, user};
use rk_client_api::Identity;

pub(crate) fn rule(verbs: &[&str], groups: &[&str], resources: &[&str]) -> PolicyRule {
    let v = |xs: &[&str]| xs.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
    PolicyRule {
        verbs: Some(v(verbs)),
        api_groups: v(groups),
        resources: v(resources),
        ..PolicyRule::default()
    }
}

pub(crate) fn meta(namespace: &str, name: &str, labels: &[(&str, &str)]) -> ObjectMeta {
    ObjectMeta {
        name: name.to_owned(),
        namespace: namespace.to_owned(),
        labels: (!labels.is_empty()).then(|| {
            labels
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect()
        }),
        ..ObjectMeta::default()
    }
}

pub(crate) fn cluster_role(
    name: &str,
    labels: &[(&str, &str)],
    rules: Vec<PolicyRule>,
) -> ClusterRole {
    ClusterRole {
        metadata: meta("", name, labels),
        rules: Some(rules),
        ..ClusterRole::default()
    }
}

pub(crate) fn aggregated_role(name: &str, selector: &[(&str, &str)]) -> ClusterRole {
    let match_labels: BTreeMap<String, String> = selector
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    ClusterRole {
        metadata: meta("", name, &[]),
        aggregation_rule: Some(Box::new(AggregationRule {
            cluster_role_selectors: vec![LabelSelector {
                match_labels: Some(match_labels),
                match_expressions: Vec::new(),
            }],
        })),
        ..ClusterRole::default()
    }
}

pub(crate) fn role(namespace: &str, name: &str, rules: Vec<PolicyRule>) -> Role {
    Role {
        metadata: meta(namespace, name, &[]),
        rules: Some(rules),
        ..Role::default()
    }
}

pub(crate) fn role_ref(kind: &str, name: &str) -> RoleRef {
    RoleRef {
        api_group: "rbac.authorization.k8s.io".to_owned(),
        kind: kind.to_owned(),
        name: name.to_owned(),
    }
}

pub(crate) fn crb(name: &str, role: &str, subjects: Vec<Subject>) -> ClusterRoleBinding {
    ClusterRoleBinding {
        metadata: meta("", name, &[]),
        subjects,
        role_ref: role_ref("ClusterRole", role),
        ..ClusterRoleBinding::default()
    }
}

pub(crate) fn rb(
    namespace: &str,
    name: &str,
    kind: &str,
    role: &str,
    subjects: Vec<Subject>,
) -> RoleBinding {
    RoleBinding {
        metadata: meta(namespace, name, &[]),
        subjects,
        role_ref: role_ref(kind, role),
        ..RoleBinding::default()
    }
}

pub(crate) fn identity(name: &str, groups: &[&str]) -> Identity {
    let mut id = Identity::new(name);
    id.groups = groups.iter().map(|g| (*g).to_owned()).collect();
    id
}

/// Bootstrap policy plus a realistic multi-tenant workload.
pub(crate) fn realistic_cache() -> RbacObjectCache {
    let mut c = RbacObjectCache::with_bootstrap_policy();
    // CRD contributes to the aggregated view/edit roles.
    c.upsert_cluster_role(cluster_role(
        "widgets-view",
        &[("rbac.authorization.k8s.io/aggregate-to-view", "true")],
        vec![rule(
            &["get", "list", "watch"],
            &["example.com"],
            &["widgets"],
        )],
    ));
    c.upsert_cluster_role(cluster_role(
        "widgets-edit",
        &[("rbac.authorization.k8s.io/aggregate-to-edit", "true")],
        vec![rule(
            &["create", "update", "patch", "delete"],
            &["example.com"],
            &["widgets"],
        )],
    ));
    c.upsert_cluster_role(aggregated_role("monitoring-all", &[("team", "sre")]));
    c.upsert_cluster_role(cluster_role(
        "sre-metrics",
        &[("team", "sre")],
        vec![PolicyRule {
            verbs: Some(vec!["get".into()]),
            non_resource_urls: vec!["/metrics".into(), "/debug/*".into()],
            ..PolicyRule::default()
        }],
    ));
    c.upsert_cluster_role(cluster_role(
        "sre-nodes",
        &[("team", "sre")],
        vec![rule(
            &["get", "list", "watch"],
            &[""],
            &["nodes", "nodes/status"],
        )],
    ));
    for team in ["payments", "search", "ml"] {
        c.upsert_role_binding(rb(
            team,
            "admins",
            "ClusterRole",
            "admin",
            vec![group(&format!("{team}-admins"))],
        ));
        c.upsert_role_binding(rb(
            team,
            "devs",
            "ClusterRole",
            "edit",
            vec![group(&format!("{team}-devs"))],
        ));
        c.upsert_role_binding(rb(
            team,
            "viewers",
            "ClusterRole",
            "view",
            vec![group("auditors")],
        ));
        c.upsert_role_binding(rb(
            team,
            "deployer",
            "ClusterRole",
            "edit",
            vec![service_account("", "deployer")],
        ));
        c.upsert_role(role(
            team,
            "config-reader",
            vec![PolicyRule {
                resource_names: vec!["app-config".into()],
                ..rule(&["get", "watch"], &[""], &["configmaps"])
            }],
        ));
        c.upsert_role_binding(rb(
            team,
            "app",
            "Role",
            "config-reader",
            vec![service_account(team, "app")],
        ));
    }
    c.upsert_cluster_role_binding(crb("sre", "monitoring-all", vec![group("sre")]));
    c.upsert_cluster_role_binding(crb("ops-root", "cluster-admin", vec![user("ops-root")]));
    // Simulate the converged clusterrole-aggregation controller writing `.rules`
    // onto aggregated ClusterRoles (compile() evaluates stored rules only, matching
    // upstream DefaultRuleResolver, pkg/registry/rbac/validation/rule.go:254).
    for cr in c.aggregated_cluster_roles() {
        c.upsert_cluster_role(cr);
    }
    c
}
