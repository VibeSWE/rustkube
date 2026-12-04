//! `rbac.authorization.k8s.io/v1` defaulting: ports of
//! `k8s.io/kubernetes/pkg/apis/rbac/v1` `SetDefaults_*` (Kubernetes v1.37.3).
//!
//! Every `apply_defaults_*` function is idempotent; each rule mirrors a row
//! of [`crate::rbac_v1::DEFAULTS`]. Roles and ClusterRoles have no defaults.

use crate::GROUP;
use crate::rbac_v1::{ClusterRoleBinding, RoleBinding, RoleRef, Subject};

fn default_role_ref(r: &mut RoleRef) {
    if r.api_group.is_empty() {
        GROUP.clone_into(&mut r.api_group);
    }
}

/// `SetDefaults_Subject`: `apiGroup` from `kind` (`""` for
/// `ServiceAccount`, the RBAC group for `User` / `Group`).
pub fn apply_defaults_subject(s: &mut Subject) {
    if s.api_group.is_empty() && matches!(s.kind.as_str(), "User" | "Group") {
        GROUP.clone_into(&mut s.api_group);
    }
}

/// `SetDefaults_RoleBinding` (`roleRef.apiGroup`) plus every subject.
pub fn apply_defaults_role_binding(rb: &mut RoleBinding) {
    default_role_ref(&mut rb.role_ref);
    rb.subjects.iter_mut().for_each(apply_defaults_subject);
}

/// `SetDefaults_ClusterRoleBinding` (`roleRef.apiGroup`) plus every subject.
pub fn apply_defaults_cluster_role_binding(crb: &mut ClusterRoleBinding) {
    default_role_ref(&mut crb.role_ref);
    crb.subjects.iter_mut().for_each(apply_defaults_subject);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binding_defaults() {
        let mut rb = RoleBinding {
            subjects: vec![
                Subject {
                    kind: "User".into(),
                    ..Subject::default()
                },
                Subject {
                    kind: "ServiceAccount".into(),
                    ..Subject::default()
                },
            ],
            ..RoleBinding::default()
        };
        apply_defaults_role_binding(&mut rb);
        assert_eq!(rb.role_ref.api_group, "rbac.authorization.k8s.io");
        let groups: Vec<&str> = rb.subjects.iter().map(|s| s.api_group.as_str()).collect();
        assert_eq!(groups, ["rbac.authorization.k8s.io", ""]);
    }
}
