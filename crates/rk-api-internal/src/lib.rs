//! # `rk-api-internal` — Tier 0 `internal.apiserver.k8s.io/v1alpha1` types
//!
//! * [`generated`]: the checked-in `cargo xtask apigen` output for
//!   `internal.apiserver.k8s.io/v1alpha1` (6 messages, API group
//!   `internal.apiserver.k8s.io`) with its relocation-free descriptor tables
//!   (`rk_api_meta::schema`).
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

pub use generated::internal_v1alpha1;
pub use generated::internal_v1alpha1::{GROUP, VERSION};
pub use generated::internal_v1alpha1::{
    ServerStorageVersion, StorageVersion, StorageVersionCondition, StorageVersionList,
    StorageVersionSpec, StorageVersionStatus,
};

/// `apiVersion` of every primary kind in this crate (`internal.apiserver.k8s.io/v1alpha1`).
pub const API_VERSION: &str = "internal.apiserver.k8s.io/v1alpha1";

rk_api_meta::impl_kinds! {
    api_version: API_VERSION;
    table: internal_v1alpha1;
    StorageVersion => "storageversions", cluster, list StorageVersionList;
}
