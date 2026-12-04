//! RBAC + `system:masters` [`rk_authz::AuthorizerChain`] bridged to
//! `rk-apiserver`, plus live [`SnapshotStore`] compilation helpers.

use std::sync::Arc;

use rk_api_meta::ObjectMeta;
use rk_api_rbac::{ClusterRole, ClusterRoleBinding, PolicyRule, RoleRef, Subject};
use rk_apiserver::{Authorizer as ApiserverAuthorizer, AuthzAttributes, Decision as ApiDecision};
use rk_authz::{
    Attributes, Authorizer as _, AuthorizerChain, AuthzRequest, Decision as RbacDecision,
    RbacAuthorizer, RbacObjectCache, ResourceAttrs, SnapshotStore, Target, UserInfo,
    bootstrap as rbac_bootstrap,
};
use rk_client_api::NODE_USER_PREFIX;

use crate::error::{ServerError, err_auth};

/// Username of the in-process single-node lifecycle/taint controller.
pub const USER_NODE_CONTROLLER: &str = "system:controller:node-controller";
/// ClusterRole / ClusterRoleBinding name for the node lifecycle controller.
pub const ROLE_NODE_CONTROLLER: &str = "system:controller:node-controller";

/// Returns the `ClusterRole` granting the in-process node-lifecycle controller
/// permission to reconcile Node taints and `spec.podCIDR` (never bypassing RBAC).
#[must_use]
pub fn node_controller_cluster_role() -> ClusterRole {
    let mut labels = std::collections::BTreeMap::new();
    labels.insert(
        rbac_bootstrap::BOOTSTRAPPING_LABEL.to_owned(),
        "rbac-defaults".to_owned(),
    );
    let mut annotations = std::collections::BTreeMap::new();
    annotations.insert(
        rbac_bootstrap::AUTOUPDATE_ANNOTATION.to_owned(),
        "true".to_owned(),
    );
    ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: ObjectMeta {
            name: ROLE_NODE_CONTROLLER.to_owned(),
            labels: Some(labels),
            annotations: Some(annotations),
            ..ObjectMeta::default()
        },
        rules: Some(vec![
            PolicyRule {
                verbs: Some(vec![
                    "get".to_owned(),
                    "list".to_owned(),
                    "patch".to_owned(),
                    "update".to_owned(),
                    "watch".to_owned(),
                ]),
                api_groups: vec![String::new()],
                resources: vec!["nodes".to_owned(), "nodes/status".to_owned()],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
            PolicyRule {
                verbs: Some(vec![
                    "create".to_owned(),
                    "patch".to_owned(),
                    "update".to_owned(),
                ]),
                api_groups: vec![String::new(), "events.k8s.io".to_owned()],
                resources: vec!["events".to_owned()],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
        ]),
        aggregation_rule: None,
    }
}

/// Returns the `ClusterRoleBinding` binding `User("system:controller:node-controller")`
/// to `ClusterRole/system:controller:node-controller`.
#[must_use]
pub fn node_controller_cluster_role_binding() -> ClusterRoleBinding {
    let mut labels = std::collections::BTreeMap::new();
    labels.insert(
        rbac_bootstrap::BOOTSTRAPPING_LABEL.to_owned(),
        "rbac-defaults".to_owned(),
    );
    let mut annotations = std::collections::BTreeMap::new();
    annotations.insert(
        rbac_bootstrap::AUTOUPDATE_ANNOTATION.to_owned(),
        "true".to_owned(),
    );
    ClusterRoleBinding {
        type_meta: ClusterRoleBinding::type_meta(),
        metadata: ObjectMeta {
            name: ROLE_NODE_CONTROLLER.to_owned(),
            labels: Some(labels),
            annotations: Some(annotations),
            ..ObjectMeta::default()
        },
        subjects: vec![rbac_bootstrap::user(USER_NODE_CONTROLLER)],
        role_ref: RoleRef {
            api_group: "rbac.authorization.k8s.io".to_owned(),
            kind: "ClusterRole".to_owned(),
            name: ROLE_NODE_CONTROLLER.to_owned(),
        },
    }
}

/// Returns the bootstrap `ClusterRole`s including `system:controller:node-controller`.
#[must_use]
pub fn bootstrap_cluster_roles() -> Vec<ClusterRole> {
    let mut roles = rbac_bootstrap::cluster_roles();
    roles.push(node_controller_cluster_role());
    roles
}

/// Returns the bootstrap `ClusterRoleBinding`s with `system:node` scoped to
/// `User("system:node:<node_name>")` (never the whole `system:nodes` group)
/// plus `system:controller:node-controller`.
#[must_use]
pub fn bootstrap_cluster_role_bindings(node_name: &str) -> Vec<ClusterRoleBinding> {
    let node_user = format!("{NODE_USER_PREFIX}{node_name}");
    let mut bindings = rbac_bootstrap::cluster_role_bindings();
    for b in &mut bindings {
        if b.metadata.name == "system:node" {
            b.subjects = vec![Subject {
                kind: "User".to_owned(),
                api_group: "rbac.authorization.k8s.io".to_owned(),
                name: node_user.clone(),
                namespace: String::new(),
            }];
        }
    }
    bindings.push(node_controller_cluster_role_binding());
    bindings
}

/// Builds the initial [`RbacObjectCache`] seeded with bootstrap policy for `node_name`.
#[must_use]
pub fn initial_rbac_cache(node_name: &str) -> RbacObjectCache {
    let mut cache = RbacObjectCache::new();
    for cr in bootstrap_cluster_roles() {
        cache.upsert_cluster_role(cr);
    }
    for crb in bootstrap_cluster_role_bindings(node_name) {
        cache.upsert_cluster_role_binding(crb);
    }
    for r in rbac_bootstrap::roles() {
        cache.upsert_role(r);
    }
    for rb in rbac_bootstrap::role_bindings() {
        cache.upsert_role_binding(rb);
    }
    cache
}

/// Builds the [`SnapshotStore`] and [`AuthorizerChain`] (`system:masters` first,
/// then live RBAC over the snapshot store; default-deny for everything else).
///
/// # Errors
/// [`ServerError`] if authorizer chain construction fails.
pub fn build_authorizer(
    node_name: &str,
) -> Result<(Arc<SnapshotStore>, ChainAuthorizerAdapter), ServerError> {
    let initial = initial_rbac_cache(node_name).compile();
    let store = Arc::new(SnapshotStore::new(initial));
    let rbac = Arc::new(RbacAuthorizer::new(Arc::clone(&store)));
    let chain = AuthorizerChain::with_privileged_group(vec![("rbac".to_owned(), rbac)])
        .map_err(|e| err_auth(format!("build AuthorizerChain: {e}")))?;
    Ok((store, ChainAuthorizerAdapter { chain }))
}

/// Bridges [`rk_authz::AuthorizerChain`] to [`rk_apiserver::Authorizer`].
#[derive(Clone, Debug)]
pub struct ChainAuthorizerAdapter {
    chain: AuthorizerChain,
}

impl ChainAuthorizerAdapter {
    /// Evaluates `attrs` directly (also usable by the HTTPS `/metrics` handler).
    #[must_use]
    pub fn evaluate(&self, attrs: &AuthzAttributes<'_>) -> ApiDecision {
        let user = UserInfo::new(&attrs.identity.username, &attrs.identity.groups);
        let target = if attrs.resource_request {
            Target::Resource(ResourceAttrs {
                group: attrs.api_group,
                resource: attrs.resource,
                subresource: attrs.subresource,
                name: attrs.name,
            })
        } else {
            Target::NonResource { path: attrs.path }
        };
        let req = AuthzRequest {
            user,
            verb: attrs.verb,
            namespace: attrs.namespace,
            target,
        };
        let mut full = Attributes::new(req);
        full.uid = &attrs.identity.uid;
        full.extra = rk_authz::sar::Extra::Identity(&attrs.identity.extra);
        match self.chain.decide(&full) {
            RbacDecision::Allow => ApiDecision::Allow,
            RbacDecision::Deny | RbacDecision::NoOpinion => {
                let res = self.chain.explain(&full);
                ApiDecision::Deny(res.reason)
            }
        }
    }
}

impl ApiserverAuthorizer for ChainAuthorizerAdapter {
    fn authorize(&self, attrs: &AuthzAttributes<'_>) -> ApiDecision {
        self.evaluate(attrs)
    }
}
