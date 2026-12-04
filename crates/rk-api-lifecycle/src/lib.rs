//! # `rk-api-lifecycle` — Tier 0 `lifecycle.k8s.io/v1alpha1` types
//!
//! * [`generated`]: the checked-in `cargo xtask apigen` output for
//!   `lifecycle.k8s.io/v1alpha1` (15 messages, API group `lifecycle.k8s.io`)
//!   with its relocation-free descriptor tables (`rk_api_meta::schema`).
//! * Every primary-version generated type is re-exported at the crate root; each
//!   served kind carries `API_VERSION` / `KIND` / `PLURAL` / `NAMESPACED` and
//!   `type_meta()`.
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

pub use generated::lifecycle_v1alpha1;
pub use generated::lifecycle_v1alpha1::{
    Eviction, EvictionList, EvictionPodReference, EvictionRequest, EvictionRequestList,
    EvictionRequestPodReference, EvictionRequestSpec, EvictionRequestStatus, EvictionRequestTarget,
    EvictionSpec, EvictionStatus, EvictionTarget, Requester, ResponderStatus, TargetResponder,
};
pub use generated::lifecycle_v1alpha1::{GROUP, VERSION};

/// `apiVersion` of every primary kind in this crate (`lifecycle.k8s.io/v1alpha1`).
pub const API_VERSION: &str = "lifecycle.k8s.io/v1alpha1";

rk_api_meta::impl_kinds! {
    api_version: API_VERSION;
    table: lifecycle_v1alpha1;
    Eviction => "evictions", namespaced, list EvictionList;
    EvictionRequest => "evictionrequests", namespaced, list EvictionRequestList;
}
