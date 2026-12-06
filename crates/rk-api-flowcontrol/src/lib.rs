//! # `rk-api-flowcontrol` — Tier 0 `flowcontrol.apiserver.k8s.io/v1` types
//!
//! * [`generated`]: the checked-in `cargo xtask apigen` output for `flowcontrol.apiserver.k8s.io/v1`
//!   (23 messages, API group `flowcontrol.apiserver.k8s.io`) with its relocation-free
//!   descriptor tables (`rk_api_meta::schema`).
//! * Every primary-version generated type is re-exported at the crate root; each
//!   served kind carries `API_VERSION` / `KIND` / `PLURAL` / `NAMESPACED` and
//!   `type_meta()`.
//! * [`defaults`]: upstream `SetDefaults_FlowSchemaSpec` /
//!   `SetDefaults_PriorityLevelConfiguration` (and its nested members).
//! * [`validation`]: upstream `ValidateFlowSchema` /
//!   `ValidatePriorityLevelConfiguration` (+ update / status-update),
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

pub use generated::flowcontrol_v1;
pub use generated::flowcontrol_v1::{
    ExemptPriorityLevelConfiguration, FlowDistinguisherMethod, FlowSchema, FlowSchemaCondition,
    FlowSchemaList, FlowSchemaSpec, FlowSchemaStatus, GroupSubject, LimitResponse,
    LimitedPriorityLevelConfiguration, NonResourcePolicyRule, PolicyRulesWithSubjects,
    PriorityLevelConfiguration, PriorityLevelConfigurationCondition,
    PriorityLevelConfigurationList, PriorityLevelConfigurationReference,
    PriorityLevelConfigurationSpec, PriorityLevelConfigurationStatus, QueuingConfiguration,
    ResourcePolicyRule, ServiceAccountSubject, Subject, UserSubject,
};
pub use generated::flowcontrol_v1::{GROUP, VERSION};

/// `apiVersion` of every primary kind in this crate (`flowcontrol.apiserver.k8s.io/v1`).
pub const API_VERSION: &str = "flowcontrol.apiserver.k8s.io/v1";

rk_api_meta::impl_kinds! {
    api_version: API_VERSION;
    table: flowcontrol_v1;
    FlowSchema => "flowschemas", cluster, list FlowSchemaList;
    PriorityLevelConfiguration => "prioritylevelconfigurations", cluster, list PriorityLevelConfigurationList;
}
