//! # `rk-api-storage` — Tier 0 `storage.k8s.io/v1` types
//!
//! * [`generated`]: the checked-in `cargo xtask apigen` output for `storage.k8s.io/v1`
//!   (24 messages, API group `storage.k8s.io`) with its relocation-free
//!   descriptor tables (`rk_api_meta::schema`).
//! * Every primary-version generated type is re-exported at the crate root; each
//!   served kind carries `API_VERSION` / `KIND` / `PLURAL` / `NAMESPACED` and
//!   `type_meta()`.
//! * [`defaults`]: upstream `SetDefaults_StorageClass` / `SetDefaults_CSIDriver`
//!   ports (idempotent).
//! * [`validation`]: upstream `Validate*` / `Validate*Update` ports for
//!   StorageClass, CSIDriver, CSINode, CSIStorageCapacity, VolumeAttachment
//!   and VolumeAttributesClass, returning `rk_api_meta::validation::ErrorList`.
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
pub mod warnings;
#[rustfmt::skip]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap
)]
pub mod generated;

pub use generated::storage_v1;
pub use generated::storage_v1::{
    CSIDriver, CSIDriverList, CSIDriverSpec, CSINode, CSINodeDriver, CSINodeList, CSINodeSpec,
    CSINodeStatus, CSIStorageCapacity, CSIStorageCapacityList, StorageClass, StorageClassList,
    StorageHealth, StorageHealthCondition, TokenRequest, VolumeAttachment, VolumeAttachmentList,
    VolumeAttachmentSource, VolumeAttachmentSpec, VolumeAttachmentStatus, VolumeAttributesClass,
    VolumeAttributesClassList, VolumeError, VolumeNodeResources,
};
pub use generated::storage_v1::{GROUP, VERSION};

/// `apiVersion` of every primary kind in this crate (`storage.k8s.io/v1`).
pub const API_VERSION: &str = "storage.k8s.io/v1";

rk_api_meta::impl_kinds! {
    api_version: API_VERSION;
    table: storage_v1;
    CSIDriver => "csidrivers", cluster, list CSIDriverList;
    CSINode => "csinodes", cluster, list CSINodeList;
    CSIStorageCapacity => "csistoragecapacities", namespaced, list CSIStorageCapacityList;
    StorageClass => "storageclasses", cluster, list StorageClassList;
    VolumeAttachment => "volumeattachments", cluster, list VolumeAttachmentList;
    VolumeAttributesClass => "volumeattributesclasses", cluster, list VolumeAttributesClassList;
}
