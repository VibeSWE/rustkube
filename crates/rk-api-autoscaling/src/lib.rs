//! # `rk-api-autoscaling` — Tier 0 `autoscaling/v1` types
//!
//! * [`generated`]: the checked-in `cargo xtask apigen` output for `autoscaling/v1`
//!   (8 messages, API group `autoscaling`) with its relocation-free
//!   descriptor tables (`rk_api_meta::schema`).
//! * Every generated type is re-exported at the crate root; each served kind
//!   carries `API_VERSION` / `KIND` / `PLURAL` / `NAMESPACED` and `type_meta()`.
//! * [`defaults`]: upstream `SetDefaults_*` ports for HorizontalPodAutoscaler
//!   (idempotent; each rule mirrors a row of the generated `DEFAULTS` table).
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

pub use generated::autoscaling_v1;
pub use generated::autoscaling_v1::{
    CrossVersionObjectReference, HorizontalPodAutoscaler, HorizontalPodAutoscalerList,
    HorizontalPodAutoscalerSpec, HorizontalPodAutoscalerStatus, Scale, ScaleSpec, ScaleStatus,
};
pub use generated::autoscaling_v1::{GROUP, VERSION};
pub use generated::autoscaling_v2;

/// `apiVersion` of `autoscaling/v1` kinds.
pub const API_VERSION: &str = "autoscaling/v1";

/// `apiVersion` of `autoscaling/v2` kinds.
pub const API_VERSION_V2: &str = "autoscaling/v2";

rk_api_meta::impl_kinds! {
    api_version: API_VERSION;
    table: autoscaling_v1;
    HorizontalPodAutoscaler => "horizontalpodautoscalers", namespaced, list HorizontalPodAutoscalerList;
}

mod kinds_v2 {
    #[cfg(test)]
    use crate::autoscaling_v2;
    use crate::autoscaling_v2::{HorizontalPodAutoscaler, HorizontalPodAutoscalerList};

    rk_api_meta::impl_kinds! {
        api_version: crate::API_VERSION_V2;
        table: autoscaling_v2;
        HorizontalPodAutoscaler => "horizontalpodautoscalers", namespaced, list HorizontalPodAutoscalerList;
    }
}
