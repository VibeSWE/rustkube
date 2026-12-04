//! # `rk-api-authentication` — Tier 0 `authentication.k8s.io/v1` types
//!
//! * [`generated`]: the checked-in `cargo xtask apigen` output for `authentication/v1`
//!   (10 messages, API group `authentication.k8s.io`) with its relocation-free
//!   descriptor tables (`rk_api_meta::schema`).
//! * Every generated type is re-exported at the crate root; each served kind
//!   carries `API_VERSION` / `KIND` / `PLURAL` / `NAMESPACED` and `type_meta()`.
//! * [`defaults`]: upstream `SetDefaults_*` ports for TokenRequest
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
#[rustfmt::skip]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap
)]
pub mod generated;

pub use generated::authentication_v1;
pub use generated::authentication_v1::{
    BoundObjectReference, SelfSubjectReview, SelfSubjectReviewStatus, TokenRequest,
    TokenRequestSpec, TokenRequestStatus, TokenReview, TokenReviewSpec, TokenReviewStatus,
    UserInfo,
};
pub use generated::authentication_v1::{GROUP, VERSION};

/// `apiVersion` of every kind in this crate (`authentication.k8s.io/v1`).
pub const API_VERSION: &str = "authentication.k8s.io/v1";

rk_api_meta::impl_kinds! {
    api_version: API_VERSION;
    table: authentication_v1;
    SelfSubjectReview => "selfsubjectreviews", cluster;
    TokenReview => "tokenreviews", cluster;
}
