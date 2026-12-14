//! # `rk-api-meta` — Tier 0 `meta.k8s.io/v1` types and well-known codecs
//!
//! * [`generated`]: the checked-in `cargo xtask apigen` output for `meta/v1`
//!   (38 messages) and the relocation-free descriptor-table contract
//!   ([`schema`]) every generated API group crate builds on.
//! * [`wellknown`]: hand-written [`Quantity`], [`Time`], [`MicroTime`],
//!   [`Duration`], [`IntOrString`], [`FieldsV1`], [`RawExtension`] and [`Any`]
//!   whose JSON and protobuf forms match `k8s.io/apimachinery` v0.37.3 byte for
//!   byte (verified differentially against Go).
//! * [`status`]: `apierrors`-style [`Status`] constructors.
//! * [`selector`]: [`LabelSelector`] evaluation (`LabelSelectorAsSelector`).
//! * [`meta`]: [`ObjectMeta`] / [`TypeMeta`] / [`ListMeta`] accessors and the
//!   [`impl_kinds!`] group/version/kind helper for generated group crates.
//! * [`validation`]: `k8s.io/apimachinery` `util/validation` (+ `field`) and
//!   `api/validation` ports shared by every group crate: [`validation::FieldPath`],
//!   [`validation::FieldError`], [`validation::ErrorList`] (→ HTTP 422 [`Status`]),
//!   DNS-1123 / DNS-1035 / qualified-name / label validators and `ObjectMeta`
//!   create/update validation.
//!
//! Zero async, zero I/O, zero dependencies, zero `unsafe`.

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

#[rustfmt::skip]
pub mod generated;
mod go_isprint;
pub mod meta;
pub mod selector;
pub mod semantic;
pub mod status;
pub mod validation;
pub mod wellknown;

pub use generated::meta_v1;
pub use generated::meta_v1::{
    APIGroup, APIGroupList, APIResource, APIResourceList, APIVersions, ApplyOptions, Condition,
    CreateOptions, DeleteOptions, FieldSelectorRequirement, GetOptions, GroupVersionForDiscovery,
    LabelSelector, LabelSelectorRequirement, List, ListMeta, ListOptions, ManagedFieldsEntry,
    ObjectMeta, OwnerReference, PartialObjectMetadata, PartialObjectMetadataList, PatchOptions,
    Preconditions, RootPaths, ServerAddressByClientCIDR, ShardInfo, Status, StatusCause,
    StatusDetails, Table, TableColumnDefinition, TableOptions, TableRow, TableRowCondition,
    TypeMeta, UpdateOptions, WatchEvent,
};
pub use generated::schema;
pub use go_isprint::is_print;
pub use selector::SelectorError;
pub use semantic::semantic_eq;
pub use status::{GroupResource, strconv_quote};
pub use wellknown::{
    Any, Duration, Error, ErrorKind, FieldsV1, Format, IntOrString, Json, JsonTopKind, MicroTime,
    Quantity, QuantityError, RawExtension, Time, WellKnownMut, WellKnownRef, WireCodec,
    decode_json_string, is_valid_json, is_valid_json_utf8, scan_raw_field, validate_json_any,
    with_json_float, write_json_float, write_json_string,
};
