//! OpenAPI v2/v3 schema & path generation, gnostic protobuf encoders, and
//! `OpenApiBundle` pruning/merging split out of `rk-apiserver` so they compile
//! in parallel with the core request pipeline.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
    )
)]

pub mod bundle;
pub mod catalog;
pub mod gnostic;
pub mod gnostic_v3;
pub mod meta;
pub mod paths;
pub mod schema;
pub mod tables;

pub use bundle::{BundleError, OpenApiBundle};
pub use catalog::{
    CONNECT_SUBRESOURCES, GroupInfo, KUBE_VERSION, OpenApiCatalog, PATCH_MEDIA_TYPES, ResourceInfo,
    SERVER_SIDE_APPLY, SubresourceInfo, VersionInfo, is_connect_subresource,
};
