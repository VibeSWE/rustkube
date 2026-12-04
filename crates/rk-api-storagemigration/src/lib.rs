//! # `rk-api-storagemigration` — Tier 0 `storagemigration.k8s.io/v1` types
//!
//! * [`generated`]: the checked-in `cargo xtask apigen` output for `storagemigration.k8s.io/v1`
//!   (4 messages, API group `storagemigration.k8s.io`) with its relocation-free
//!   descriptor tables (`rk_api_meta::schema`).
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

pub use generated::storagemigration_v1;
pub use generated::storagemigration_v1::{GROUP, VERSION};
pub use generated::storagemigration_v1::{
    StorageVersionMigration, StorageVersionMigrationList, StorageVersionMigrationSpec,
    StorageVersionMigrationStatus,
};
pub use generated::storagemigration_v1beta1;

/// `apiVersion` of every primary kind in this crate (`storagemigration.k8s.io/v1`).
pub const API_VERSION: &str = "storagemigration.k8s.io/v1";

rk_api_meta::impl_kinds! {
    api_version: API_VERSION;
    table: storagemigration_v1;
    StorageVersionMigration => "storageversionmigrations", cluster, list StorageVersionMigrationList;
}

mod kinds_v1beta1 {
    #[cfg(test)]
    use crate::storagemigration_v1beta1;
    use crate::storagemigration_v1beta1::{StorageVersionMigration, StorageVersionMigrationList};

    rk_api_meta::impl_kinds! {
        api_version: "storagemigration.k8s.io/v1beta1";
        table: storagemigration_v1beta1;
        StorageVersionMigration => "storageversionmigrations", cluster, list StorageVersionMigrationList;
    }
}
