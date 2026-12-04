//! # `rk-api-authorization` — Tier 0 `authorization.k8s.io/v1` types
//!
//! * [`generated`]: the checked-in `cargo xtask apigen` output for `authorization/v1`
//!   (15 messages, API group `authorization.k8s.io`) with its relocation-free
//!   descriptor tables (`rk_api_meta::schema`).
//! * Every generated type is re-exported at the crate root; each served kind
//!   carries `API_VERSION` / `KIND` / `PLURAL` / `NAMESPACED` and `type_meta()`.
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

pub use generated::authorization_v1;
pub use generated::authorization_v1::{
    FieldSelectorAttributes, LabelSelectorAttributes, LocalSubjectAccessReview,
    NonResourceAttributes, NonResourceRule, ResourceAttributes, ResourceRule,
    SelfSubjectAccessReview, SelfSubjectAccessReviewSpec, SelfSubjectRulesReview,
    SelfSubjectRulesReviewSpec, SubjectAccessReview, SubjectAccessReviewSpec,
    SubjectAccessReviewStatus, SubjectRulesReviewStatus,
};
pub use generated::authorization_v1::{GROUP, VERSION};

/// `apiVersion` of every kind in this crate (`authorization.k8s.io/v1`).
pub const API_VERSION: &str = "authorization.k8s.io/v1";

rk_api_meta::impl_kinds! {
    api_version: API_VERSION;
    table: authorization_v1;
    LocalSubjectAccessReview => "localsubjectaccessreviews", namespaced;
    SelfSubjectAccessReview => "selfsubjectaccessreviews", cluster;
    SelfSubjectRulesReview => "selfsubjectrulesreviews", cluster;
    SubjectAccessReview => "subjectaccessreviews", cluster;
}
