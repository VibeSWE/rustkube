//! # `rk-api-discovery` — Tier 0 `discovery.k8s.io/v1` types
//!
//! * [`generated`]: the checked-in `cargo xtask apigen` output for `discovery/v1`
//!   (8 messages, API group `discovery.k8s.io`) with its relocation-free
//!   descriptor tables (`rk_api_meta::schema`).
//! * Every generated type is re-exported at the crate root; each served kind
//!   carries `API_VERSION` / `KIND` / `PLURAL` / `NAMESPACED` and `type_meta()`.
//! * [`defaults`]: upstream `SetDefaults_*` ports for EndpointSlice
//!   (idempotent; each rule mirrors a row of the generated `DEFAULTS` table).
//! * [`validation`]: upstream `Validate*` / `Validate*Update` ports for EndpointSlice,
//!   returning `rk_api_meta::validation::ErrorList`.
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

pub use generated::discovery_v1;
pub use generated::discovery_v1::{
    Endpoint, EndpointConditions, EndpointHints, EndpointPort, EndpointSlice, EndpointSliceList,
    ForNode, ForZone,
};
pub use generated::discovery_v1::{GROUP, VERSION};

/// `apiVersion` of every kind in this crate (`discovery.k8s.io/v1`).
pub const API_VERSION: &str = "discovery.k8s.io/v1";

rk_api_meta::impl_kinds! {
    api_version: API_VERSION;
    table: discovery_v1;
    EndpointSlice => "endpointslices", namespaced, list EndpointSliceList;
}
