//! The RBAC objects RustKube's control plane writes itself: the bootstrap
//! policy, the dedicated controller, agent and CSI grants, and every grant of
//! the [`crate::rbac_migration::MIGRATIONS`] table (ROLLBACK-RBAC-RESIDUE).
//!
//! A rollback export (`rustkube migrate export-snapshot`) uses this fixed list
//! to recognise RustKube-owned RBAC positively, never by a name pattern: an
//! object is RustKube residue only when its kind and name are listed here,
//! the import baseline does not hold it, and it carries the
//! [`rk_authz::bootstrap::BOOTSTRAPPING_LABEL`] that every listed object is
//! created with. Everything else an administrator created stays, whatever
//! its name.
//!
//! The list is built from the very constructors bootstrap calls, so it cannot
//! drift from what a server writes; a test boots the bootstrap and checks
//! that every RBAC object it stores is listed here.

use std::collections::BTreeMap;

pub use rk_api_rbac::{
    AggregationRule, ClusterRole, ClusterRoleBinding, PolicyRule, Role, RoleBinding, RoleRef,
    Subject,
};
use rk_authz::bootstrap as rbac_bootstrap;

use crate::authz;
use crate::rbac_migration::{MIGRATIONS, Step};

/// The RBAC objects the control plane writes, each kind keyed by name
/// (namespaced kinds by `(namespace, name)`), with the default content
/// RustKube writes. `system:node`'s binding subject is per node: it is listed
/// without one (control-plane-only form).
#[derive(Clone, Debug, Default)]
pub struct ControlPlaneRbac {
    /// `ClusterRole`s by name.
    pub cluster_roles: BTreeMap<String, ClusterRole>,
    /// `ClusterRoleBinding`s by name.
    pub cluster_role_bindings: BTreeMap<String, ClusterRoleBinding>,
    /// `Role`s by `(namespace, name)`.
    pub roles: BTreeMap<(String, String), Role>,
    /// `RoleBinding`s by `(namespace, name)`.
    pub role_bindings: BTreeMap<(String, String), RoleBinding>,
}

impl ControlPlaneRbac {
    fn role(&mut self, r: ClusterRole) {
        self.cluster_roles
            .entry(r.metadata.name.clone())
            .or_insert(r);
    }

    fn binding(&mut self, b: ClusterRoleBinding) {
        self.cluster_role_bindings
            .entry(b.metadata.name.clone())
            .or_insert(b);
    }
}

/// Every RBAC object RustKube's control plane writes (see the module
/// documentation). The first constructor of a name wins: the bootstrap
/// policy first, then the dedicated grants, then the migration table.
#[must_use]
pub fn control_plane_rbac() -> ControlPlaneRbac {
    let mut out = ControlPlaneRbac::default();
    for r in authz::bootstrap_cluster_roles() {
        out.role(r);
    }
    for b in authz::bootstrap_cluster_role_bindings_for_mode("", true) {
        out.binding(b);
    }
    for r in rbac_bootstrap::roles() {
        let key = (r.metadata.namespace.clone(), r.metadata.name.clone());
        out.roles.entry(key).or_insert(r);
    }
    for b in rbac_bootstrap::role_bindings() {
        let key = (b.metadata.namespace.clone(), b.metadata.name.clone());
        out.role_bindings.entry(key).or_insert(b);
    }
    out.role(authz::network_policy_agent_cluster_role());
    out.binding(authz::network_policy_agent_cluster_role_binding());
    out.role(authz::local_csi_provisioner_cluster_role());
    out.binding(authz::local_csi_provisioner_cluster_role_binding());
    let (reader, binding) = authz::local_csi_source_reader();
    out.role(reader);
    out.binding(binding);
    out.binding(authz::apiserver_kubelet_client_cluster_role_binding());
    for row in MIGRATIONS {
        for step in row.steps {
            match *step {
                Step::Grant { role, binding }
                | Step::FencedGrant { role, binding }
                | Step::Reconcile { role, binding } => {
                    out.role(role());
                    out.binding(binding());
                }
                Step::VerifiedBinding { binding } => out.binding(binding()),
                Step::Replace { .. } | Step::Edit { .. } => {}
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_listed_object_carries_the_bootstrapping_label() {
        let l = control_plane_rbac();
        let labelled = |m: &rk_api_meta::ObjectMeta| {
            m.labels
                .as_ref()
                .and_then(|l| l.get(rbac_bootstrap::BOOTSTRAPPING_LABEL))
                .is_some_and(|v| v == "rbac-defaults")
        };
        let mut missing: Vec<String> = Vec::new();
        missing.extend(
            l.cluster_roles
                .values()
                .filter(|r| !labelled(&r.metadata))
                .map(|r| format!("ClusterRole/{}", r.metadata.name)),
        );
        missing.extend(
            l.cluster_role_bindings
                .values()
                .filter(|b| !labelled(&b.metadata))
                .map(|b| format!("ClusterRoleBinding/{}", b.metadata.name)),
        );
        missing.extend(
            l.roles
                .values()
                .filter(|r| !labelled(&r.metadata))
                .map(|r| format!("Role/{}", r.metadata.name)),
        );
        missing.extend(
            l.role_bindings
                .values()
                .filter(|b| !labelled(&b.metadata))
                .map(|b| format!("RoleBinding/{}", b.metadata.name)),
        );
        assert!(missing.is_empty(), "unlabelled: {missing:?}");
    }

    #[test]
    fn the_list_names_every_rustkube_grant_of_the_rehearsal_residue() {
        let l = control_plane_rbac();
        for name in [
            "system:controller:service-lb-controller",
            "system:controller:storage-protection-controller",
            "system:rk-bootstrap",
            "system:rk-controller-manager",
            "system:rk-controller-manager:controllers-rest",
            "system:rk-local-csi-provisioner",
            "system:rk-local-csi-provisioner:resizer",
            "system:rk-local-csi-provisioner:source-reader",
            "system:rk-network-policy-agent",
            "system:rk-rbac-syncer",
            "system:rk-volume-controllers",
        ] {
            assert!(l.cluster_roles.contains_key(name), "ClusterRole/{name}");
            assert!(
                l.cluster_role_bindings.contains_key(name),
                "ClusterRoleBinding/{name}"
            );
        }
        for name in [
            "system:rk-node-autoapprove-bootstrap",
            "system:rk-node-autoapprove-certificate-rotation",
            authz::BINDING_APISERVER_KUBELET_CLIENT,
        ] {
            assert!(
                l.cluster_role_bindings.contains_key(name),
                "ClusterRoleBinding/{name}"
            );
        }
        for name in [
            "system:node",
            "system:controller:node-controller",
            "system:controller:resource-claim-controller",
            "system:controller:service-account-controller",
            "system:controller:storage-version-migrator-controller",
        ] {
            assert!(l.cluster_roles.contains_key(name), "ClusterRole/{name}");
        }
    }
}
