//! # `rk-api-scheduling` — Tier 0 `scheduling.k8s.io/v1` types
//!
//! * [`generated`]: the checked-in `cargo xtask apigen` output for `scheduling/v1`
//!   (2 messages, API group `scheduling.k8s.io`) with its relocation-free
//!   descriptor tables (`rk_api_meta::schema`).
//! * Every generated type is re-exported at the crate root; each served kind
//!   carries `API_VERSION` / `KIND` / `PLURAL` / `NAMESPACED` and `type_meta()`.
//! * [`defaults`]: upstream `SetDefaults_PriorityClass`.
//! * [`validation`]: upstream `ValidatePriorityClass` /
//!   `ValidatePriorityClassUpdate`, returning `rk_api_meta::validation::ErrorList`.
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

pub use generated::scheduling_v1;
pub use generated::scheduling_v1::{GROUP, VERSION};
pub use generated::scheduling_v1::{PriorityClass, PriorityClassList};

/// `apiVersion` of every kind in this crate (`scheduling.k8s.io/v1`).
pub const API_VERSION: &str = "scheduling.k8s.io/v1";

rk_api_meta::impl_kinds! {
    api_version: API_VERSION;
    table: scheduling_v1;
    PriorityClass => "priorityclasses", cluster, list PriorityClassList;
}
