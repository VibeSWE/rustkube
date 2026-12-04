//! `rbac.authorization.k8s.io/v1` validation: ports of
//! `k8s.io/kubernetes/pkg/apis/rbac/validation` (Kubernetes v1.37.3).
//!
//! Names are path-segment names (`ValidateRBACName`); `roleRef` is immutable.

use rk_api_meta::generated::meta_v1::LabelSelector;

use crate::GROUP;
use crate::rbac_v1::{
    ClusterRole, ClusterRoleBinding, PolicyRule, Role, RoleBinding, RoleRef, Subject,
};

pub use rk_api_meta::validation::*;

fn metadata_path() -> FieldPath {
    FieldPath::new("metadata")
}

/// `ValidateRBACName` (`path.IsValidPathSegmentName`).
#[must_use]
pub fn validate_rbac_name(name: &str, prefix: bool) -> Vec<String> {
    validate_path_segment_name(name, prefix)
}

/// `ValidatePolicyRule`: verbs required; non-resource URLs only on
/// cluster rules and never mixed with resources; resource rules need API
/// groups and resources.
#[must_use]
pub fn validate_policy_rule(rule: &PolicyRule, namespaced: bool, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    if rule.verbs.as_ref().is_none_or(Vec::is_empty) {
        errs.push(FieldError::required(
            &path.child("verbs"),
            "verbs must contain at least one value",
        ));
    }
    if !rule.non_resource_urls.is_empty() {
        let p = path.child("nonResourceURLs");
        let urls = || BadValue::string_list(Some(&rule.non_resource_urls));
        if namespaced {
            errs.push(FieldError::invalid(
                &p,
                urls(),
                "namespaced rules cannot apply to non-resource URLs",
            ));
        }
        if !rule.api_groups.is_empty()
            || !rule.resources.is_empty()
            || !rule.resource_names.is_empty()
        {
            errs.push(FieldError::invalid(
                &p,
                urls(),
                "rules cannot apply to both regular resources and non-resource URLs",
            ));
        }
        return errs;
    }
    if rule.api_groups.is_empty() {
        errs.push(FieldError::required(
            &path.child("apiGroups"),
            "resource rules must supply at least one api group",
        ));
    }
    if rule.resources.is_empty() {
        errs.push(FieldError::required(
            &path.child("resources"),
            "resource rules must supply at least one resource",
        ));
    }
    errs
}

fn validate_rules(rules: Option<&Vec<PolicyRule>>, namespaced: bool) -> ErrorList {
    let path = FieldPath::new("rules");
    let mut errs = ErrorList::new();
    for (i, r) in rules.into_iter().flatten().enumerate() {
        errs.append(validate_policy_rule(r, namespaced, &path.index(i)));
    }
    errs
}

/// `ValidateRole`.
#[must_use]
pub fn validate_role(role: &Role) -> ErrorList {
    let mut errs = validate_object_meta(&role.metadata, true, validate_rbac_name, &metadata_path());
    errs.append(validate_rules(role.rules.as_ref(), true));
    errs
}

/// `ValidateRoleUpdate`.
#[must_use]
pub fn validate_role_update(new: &Role, old: &Role) -> ErrorList {
    let mut errs = validate_role(new);
    errs.append(validate_object_meta_update(
        &new.metadata,
        &old.metadata,
        &metadata_path(),
    ));
    errs
}

fn validate_aggregation_selector(sel: &LabelSelector, path: &FieldPath) -> ErrorList {
    let mut errs = validate_label_selector(Some(sel), path);
    if sel.validate().is_err() {
        errs.push(FieldError::invalid(
            path,
            BadValue::Omitted,
            "invalid label selector.",
        ));
    }
    errs
}

/// `ValidateClusterRole`: cluster-scoped; rules; a non-nil
/// `aggregationRule` needs at least one valid selector.
#[must_use]
pub fn validate_cluster_role(role: &ClusterRole) -> ErrorList {
    let mut errs =
        validate_object_meta(&role.metadata, false, validate_rbac_name, &metadata_path());
    errs.append(validate_rules(role.rules.as_ref(), false));
    if let Some(agg) = role.aggregation_rule.as_deref() {
        let path = FieldPath::new("aggregationRule").child("clusterRoleSelectors");
        if agg.cluster_role_selectors.is_empty() {
            errs.push(FieldError::required(
                &path,
                "at least one clusterRoleSelector required if aggregationRule is non-nil",
            ));
        }
        for (i, sel) in agg.cluster_role_selectors.iter().enumerate() {
            errs.append(validate_aggregation_selector(sel, &path.index(i)));
        }
    }
    errs
}

/// `ValidateClusterRoleUpdate`.
#[must_use]
pub fn validate_cluster_role_update(new: &ClusterRole, old: &ClusterRole) -> ErrorList {
    let mut errs = validate_cluster_role(new);
    errs.append(validate_object_meta_update(
        &new.metadata,
        &old.metadata,
        &metadata_path(),
    ));
    errs
}

/// `ValidateRoleBindingSubject`.
#[must_use]
pub fn validate_subject(s: &Subject, namespaced: bool, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let name_path = path.child("name");
    if s.name.is_empty() {
        errs.push(FieldError::required(&name_path, ""));
    }
    let api_group = path.child("apiGroup");
    match s.kind.as_str() {
        "ServiceAccount" => {
            if !s.name.is_empty() {
                errs.append(invalid_each(
                    &name_path,
                    &s.name,
                    name_is_dns_subdomain(&s.name, false),
                ));
            }
            if !s.api_group.is_empty() {
                errs.push(FieldError::not_supported(&api_group, &s.api_group, &[""]));
            }
            if !namespaced && s.namespace.is_empty() {
                errs.push(FieldError::required(&path.child("namespace"), ""));
            }
        }
        "User" | "Group" => {
            if s.api_group != GROUP {
                errs.push(FieldError::not_supported(
                    &api_group,
                    &s.api_group,
                    &[GROUP],
                ));
            }
        }
        other => errs.push(FieldError::not_supported(
            &path.child("kind"),
            other,
            &["ServiceAccount", "User", "Group"],
        )),
    }
    errs
}

/// `roleRef` and `subjects` checks shared by both binding kinds.
fn validate_binding_body(
    role_ref: &RoleRef,
    subjects: &[Subject],
    kinds: &[&str],
    namespaced: bool,
) -> ErrorList {
    let rp = FieldPath::new("roleRef");
    let mut errs = ErrorList::new();
    if role_ref.api_group != GROUP {
        errs.push(FieldError::not_supported(
            &rp.child("apiGroup"),
            &role_ref.api_group,
            &[GROUP],
        ));
    }
    if !kinds.contains(&role_ref.kind.as_str()) {
        errs.push(FieldError::not_supported(
            &rp.child("kind"),
            &role_ref.kind,
            kinds,
        ));
    }
    let np = rp.child("name");
    if role_ref.name.is_empty() {
        errs.push(FieldError::required(&np, ""));
    } else {
        errs.append(invalid_each(
            &np,
            &role_ref.name,
            validate_rbac_name(&role_ref.name, false),
        ));
    }
    let sp = FieldPath::new("subjects");
    for (i, s) in subjects.iter().enumerate() {
        errs.append(validate_subject(s, namespaced, &sp.index(i)));
    }
    errs
}

/// `json.Marshal(rbac.RoleRef)` (internal type: Go field names).
fn role_ref_json(r: &RoleRef) -> BadValue {
    BadValue::GoSyntax(format!(
        "{{\"APIGroup\":{},\"Kind\":{},\"Name\":{}}}",
        json_quote(&r.api_group),
        json_quote(&r.kind),
        json_quote(&r.name)
    ))
}

/// `ValidateImmutableField(new.RoleRef, old.RoleRef, "roleRef")`.
fn validate_role_ref_unchanged(new: &RoleRef, old: &RoleRef) -> ErrorList {
    validate_immutable_field(new, old, &FieldPath::new("roleRef"), || role_ref_json(new))
}

/// `ValidateRoleBinding`: `roleRef` names a `Role` / `ClusterRole` of the
/// RBAC group; every subject valid.
#[must_use]
pub fn validate_role_binding(rb: &RoleBinding) -> ErrorList {
    let mut errs = validate_object_meta(&rb.metadata, true, validate_rbac_name, &metadata_path());
    errs.append(validate_binding_body(
        &rb.role_ref,
        &rb.subjects,
        &["Role", "ClusterRole"],
        true,
    ));
    errs
}

/// `ValidateRoleBindingUpdate`: `roleRef` is immutable.
#[must_use]
pub fn validate_role_binding_update(new: &RoleBinding, old: &RoleBinding) -> ErrorList {
    let mut errs = validate_role_binding(new);
    errs.append(validate_object_meta_update(
        &new.metadata,
        &old.metadata,
        &metadata_path(),
    ));
    errs.append(validate_role_ref_unchanged(&new.role_ref, &old.role_ref));
    errs
}

/// `ValidateClusterRoleBinding`: cluster-scoped, `roleRef` names a
/// `ClusterRole`, service-account subjects carry a namespace.
#[must_use]
pub fn validate_cluster_role_binding(crb: &ClusterRoleBinding) -> ErrorList {
    let mut errs = validate_object_meta(&crb.metadata, false, validate_rbac_name, &metadata_path());
    errs.append(validate_binding_body(
        &crb.role_ref,
        &crb.subjects,
        &["ClusterRole"],
        false,
    ));
    errs
}

/// `ValidateClusterRoleBindingUpdate`: `roleRef` is immutable.
#[must_use]
pub fn validate_cluster_role_binding_update(
    new: &ClusterRoleBinding,
    old: &ClusterRoleBinding,
) -> ErrorList {
    let mut errs = validate_cluster_role_binding(new);
    errs.append(validate_object_meta_update(
        &new.metadata,
        &old.metadata,
        &metadata_path(),
    ));
    errs.append(validate_role_ref_unchanged(&new.role_ref, &old.role_ref));
    errs
}
