//! # `rk-api-apiextensions` — Tier 0 `apiextensions.k8s.io/v1` types
//!
//! * [`generated`]: the checked-in `cargo xtask apigen` output for `apiextensions.k8s.io/v1`
//!   (26 messages, API group `apiextensions.k8s.io`) with its relocation-free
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

pub use generated::apiextensions_v1;
pub use generated::apiextensions_v1::{
    ConversionRequest, ConversionResponse, ConversionReview, CustomResourceColumnDefinition,
    CustomResourceConversion, CustomResourceDefinition, CustomResourceDefinitionCondition,
    CustomResourceDefinitionList, CustomResourceDefinitionNames, CustomResourceDefinitionSpec,
    CustomResourceDefinitionStatus, CustomResourceDefinitionVersion,
    CustomResourceSubresourceScale, CustomResourceSubresourceStatus, CustomResourceSubresources,
    CustomResourceValidation, ExternalDocumentation, JSONSchemaProps, JSONSchemaPropsOrArray,
    JSONSchemaPropsOrBool, JSONSchemaPropsOrStringArray, SelectableField, ServiceReference,
    ValidationRule, WebhookClientConfig, WebhookConversion,
};
pub use generated::apiextensions_v1::{GROUP, VERSION};

/// `apiVersion` of every primary kind in this crate (`apiextensions.k8s.io/v1`).
pub const API_VERSION: &str = "apiextensions.k8s.io/v1";

rk_api_meta::impl_kinds! {
    api_version: API_VERSION;
    table: apiextensions_v1;
    CustomResourceDefinition => "customresourcedefinitions", cluster, list CustomResourceDefinitionList;
}
