//! # `rk-api-policy` — Tier 0 `policy/v1` types
//!
//! * [`generated`]: the checked-in `cargo xtask apigen` output for `policy/v1`
//!   (5 messages, API group `policy`) with its relocation-free
//!   descriptor tables (`rk_api_meta::schema`).
//! * Every generated type is re-exported at the crate root; each served kind
//!   carries `API_VERSION` / `KIND` / `PLURAL` / `NAMESPACED` and `type_meta()`.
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

#[rustfmt::skip]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap
)]
pub mod generated;

pub use generated::policy_v1;
pub use generated::policy_v1::{
    Eviction, PodDisruptionBudget, PodDisruptionBudgetList, PodDisruptionBudgetSpec,
    PodDisruptionBudgetStatus,
};
pub use generated::policy_v1::{GROUP, VERSION};

/// `apiVersion` of every kind in this crate (`policy/v1`).
pub const API_VERSION: &str = "policy/v1";

rk_api_meta::impl_kinds! {
    api_version: API_VERSION;
    table: policy_v1;
    PodDisruptionBudget => "poddisruptionbudgets", namespaced, list PodDisruptionBudgetList;
}
