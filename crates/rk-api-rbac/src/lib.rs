//! # `rk-api-rbac` — Tier 0 `rbac.authorization.k8s.io/v1` types
//!
//! * [`generated`]: the checked-in `cargo xtask apigen` output for `rbac/v1`
//!   (12 messages, API group `rbac.authorization.k8s.io`) with its relocation-free
//!   descriptor tables (`rk_api_meta::schema`).
//! * Every generated type is re-exported at the crate root; each served kind
//!   carries `API_VERSION` / `KIND` / `PLURAL` / `NAMESPACED` and `type_meta()`.
//! * [`defaults`]: upstream `SetDefaults_*` ports for Role, ClusterRole, RoleBinding and ClusterRoleBinding
//!   (idempotent; each rule mirrors a row of the generated `DEFAULTS` table).
//! * [`validation`]: upstream `Validate*` / `Validate*Update` ports for Role, ClusterRole, RoleBinding and ClusterRoleBinding,
//!   returning `rk_api_meta::validation::ErrorList`.
//!
//! Zero async, zero I/O, zero `unsafe`.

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

pub mod defaults;
pub mod validation;
#[rustfmt::skip]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap
)]
pub mod generated;

pub use generated::rbac_v1;
pub use generated::rbac_v1::{
    AggregationRule, ClusterRole, ClusterRoleBinding, ClusterRoleBindingList, ClusterRoleList,
    PolicyRule, Role, RoleBinding, RoleBindingList, RoleList, RoleRef, Subject,
};
pub use generated::rbac_v1::{GROUP, VERSION};

/// `apiVersion` of every kind in this crate (`rbac.authorization.k8s.io/v1`).
pub const API_VERSION: &str = "rbac.authorization.k8s.io/v1";

rk_api_meta::impl_kinds! {
    api_version: API_VERSION;
    table: rbac_v1;
    ClusterRoleBinding => "clusterrolebindings", cluster, list ClusterRoleBindingList;
    ClusterRole => "clusterroles", cluster, list ClusterRoleList;
    RoleBinding => "rolebindings", namespaced, list RoleBindingList;
    Role => "roles", namespaced, list RoleList;
}
