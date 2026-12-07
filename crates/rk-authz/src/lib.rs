//! # `rk-authz` — Tier 1 RBAC authorizer (Track 04 §2.3)
//!
//! Turns `rbac.authorization.k8s.io/v1` objects into the hot, immutable
//! [`rk_authz_eval::RbacSnapshot`] and serves every authorization API from it
//! with **zero storage reads**:
//!
//! * [`compile`]: `ClusterRole` / `ClusterRoleBinding` / `Role` / `RoleBinding`
//!   → [`RbacSnapshot`]; [`RbacObjectCache`] for informer-driven recompiles and
//!   [`SnapshotStore`] publishing `(snapshot, generation)` pairs atomically
//!   (`RwLock<(Arc<_>, u64)>` swap).
//! * [`aggregation`]: upstream `ClusterRoleAggregationController` semantics
//!   (`aggregationRule` label selectors via [`rk_api_meta::LabelSelector`],
//!   name-ordered, self-skipping, semantically deduplicated), computed as the
//!   deterministic least fixed point from leaf rules (cycles included).
//! * [`bootstrap`]: upstream bootstrap `ClusterRole`s / `ClusterRoleBinding`s /
//!   `Role`s / `RoleBinding`s (`cluster-admin`, `admin`, `edit`, `view`,
//!   `system:node`, `system:kube-scheduler`, `system:kube-controller-manager`,
//!   `system:discovery`, `system:basic-user`, `system:public-info-viewer`,
//!   `system:service-account-issuer-discovery`, …) plus the 41 upstream
//!   per-controller `system:controller:*` roles and their `kube-system`
//!   ServiceAccount bindings ([`bootstrap::controller_roles`]).
//! * [`reconcile`]: upstream bootstrap-policy auto-reconciliation decisions
//!   (union mode: add missing permissions / subjects, honour
//!   `rbac.authorization.kubernetes.io/autoupdate: "false"`).
//! * [`sar`]: [`Authorizer`] trait over full [`Attributes`], default-deny
//!   [`AuthorizerChain`] (first `Allow` / `Deny` wins, named reasons, rule
//!   resolver union) with the first-in-chain [`PrivilegedGroups`]
//!   (`system:masters`) authorizer, [`RbacAuthorizer`], and the
//!   `SubjectAccessReview` / `SelfSubjectAccessReview` /
//!   `LocalSubjectAccessReview` / `SelfSubjectRulesReview` evaluators.
//! * [`selectors`]: access-review field / label selector validation and
//!   parsing (`status.evaluationError` on parse failures).
//! * [`node`]: upstream Node authorizer over a materialized, incrementally
//!   maintained [`NodeGraph`] (node -> bound pods -> Secrets / ConfigMaps /
//!   PVCs -> PVs -> CSI secrets / ServiceAccounts) plus `NodeRules()`.
//! * [`escalation`]: `escalate` / `bind` prevention for `Role` /
//!   `ClusterRole` / `RoleBinding` / `ClusterRoleBinding` writes: request-URL
//!   name / namespace scoping, `escalate` / `bind` asked of the configured
//!   chain, the kernel's upstream `ConfirmNoEscalation` coverage fallback, and
//!   upstream `Forbidden` errors.
//!
//! Zero async, zero I/O, zero `unsafe`, zero `rk-store-*`.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap
    )
)]

pub mod aggregation;
pub mod bootstrap;
pub mod compile;
pub mod escalation;
pub mod node;
pub mod reconcile;
pub mod sar;
pub mod selectors;

pub use compile::{
    RbacObjectCache, SnapshotStore, compile_snapshot, policy_rule_from_rule, rule_from_policy_rule,
    try_compile_snapshot,
};
pub use node::{
    GraphObject, MIRROR_POD_ANNOTATION, NODE_LEASE_NAMESPACE, NodeAuthorizer, NodeGraph, NodeScope,
    is_mirror_pod, node_rules, pod_refs,
};
pub use rk_authz_eval::{
    AuthzRequest, Decision, RbacSnapshot, ResourceAttrs, Rule, Target, UserInfo,
};
pub use sar::{
    AlwaysAllow, AlwaysDeny, Attributes, Authorizer, AuthorizerChain, AuthorizerResult, ChainError,
    PrivilegedGroups, RbacAuthorizer, ReviewError, RuleResolution, Subject,
};

/// Converts an authenticated [`rk_client_api::Identity`] into evaluator user
/// attributes (borrowed).
#[must_use]
pub fn user_info(identity: &rk_client_api::Identity) -> UserInfo<'_> {
    UserInfo::new(&identity.username, &identity.groups)
}
