//! # `rk-api-node` — Tier 0 `node.k8s.io/v1` types
//!
//! * [`generated`]: the checked-in `cargo xtask apigen` output for `node.k8s.io/v1`
//!   (4 messages, API group `node.k8s.io`) with its relocation-free
//!   descriptor tables (`rk_api_meta::schema`).
//! * Every primary-version generated type is re-exported at the crate root; each
//!   served kind carries `API_VERSION` / `KIND` / `PLURAL` / `NAMESPACED` and
//!   `type_meta()`.
//! * [`validation`]: upstream `ValidateRuntimeClass` /
//!   `ValidateRuntimeClassUpdate` ports, returning
//!   `rk_api_meta::validation::ErrorList`.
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

pub mod validation;
pub mod warnings;
#[rustfmt::skip]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap
)]
pub mod generated;

pub use generated::node_v1;
pub use generated::node_v1::{GROUP, VERSION};
pub use generated::node_v1::{Overhead, RuntimeClass, RuntimeClassList, Scheduling};

/// `apiVersion` of every primary kind in this crate (`node.k8s.io/v1`).
pub const API_VERSION: &str = "node.k8s.io/v1";

rk_api_meta::impl_kinds! {
    api_version: API_VERSION;
    table: node_v1;
    RuntimeClass => "runtimeclasses", cluster, list RuntimeClassList;
}
