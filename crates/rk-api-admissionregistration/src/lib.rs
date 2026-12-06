//! # `rk-api-admissionregistration` — Tier 0 `admissionregistration.k8s.io/v1, admissionregistration.k8s.io/v1beta1, admissionregistration.k8s.io/v1alpha1` types
//!
//! * [`generated`]: the checked-in `cargo xtask apigen` output for `admissionregistration.k8s.io/v1, admissionregistration.k8s.io/v1beta1, admissionregistration.k8s.io/v1alpha1`
//!   (96 messages, API group `admissionregistration.k8s.io`) with its relocation-free
//!   descriptor tables (`rk_api_meta::schema`).
//! * Every primary-version generated type is re-exported at the crate root; each
//!   served kind carries `API_VERSION` / `KIND` / `PLURAL` / `NAMESPACED` and
//!   `type_meta()`.
//! * [`defaults`]: upstream `SetDefaults_*` ports for every served v1 kind.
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

pub use generated::admissionregistration_v1;
pub use generated::admissionregistration_v1::{
    ApplyConfiguration, AuditAnnotation, ExpressionWarning, JSONPatch, MatchCondition,
    MatchResources, MutatingAdmissionPolicy, MutatingAdmissionPolicyBinding,
    MutatingAdmissionPolicyBindingList, MutatingAdmissionPolicyBindingSpec,
    MutatingAdmissionPolicyList, MutatingAdmissionPolicySpec, MutatingWebhook,
    MutatingWebhookConfiguration, MutatingWebhookConfigurationList, Mutation,
    NamedRuleWithOperations, ParamKind, ParamRef, Rule, RuleWithOperations, ServiceReference,
    TypeChecking, ValidatingAdmissionPolicy, ValidatingAdmissionPolicyBinding,
    ValidatingAdmissionPolicyBindingList, ValidatingAdmissionPolicyBindingSpec,
    ValidatingAdmissionPolicyList, ValidatingAdmissionPolicySpec, ValidatingAdmissionPolicyStatus,
    ValidatingWebhook, ValidatingWebhookConfiguration, ValidatingWebhookConfigurationList,
    Validation, Variable, WebhookClientConfig,
};
pub use generated::admissionregistration_v1::{GROUP, VERSION};
pub use generated::admissionregistration_v1alpha1;
pub use generated::admissionregistration_v1beta1;

/// `apiVersion` of every primary kind in this crate (`admissionregistration.k8s.io/v1`).
pub const API_VERSION: &str = "admissionregistration.k8s.io/v1";

rk_api_meta::impl_kinds! {
    api_version: API_VERSION;
    table: admissionregistration_v1;
    MutatingAdmissionPolicy => "mutatingadmissionpolicies", cluster, list MutatingAdmissionPolicyList;
    MutatingAdmissionPolicyBinding => "mutatingadmissionpolicybindings", cluster, list MutatingAdmissionPolicyBindingList;
    MutatingWebhookConfiguration => "mutatingwebhookconfigurations", cluster, list MutatingWebhookConfigurationList;
    ValidatingAdmissionPolicy => "validatingadmissionpolicies", cluster, list ValidatingAdmissionPolicyList;
    ValidatingAdmissionPolicyBinding => "validatingadmissionpolicybindings", cluster, list ValidatingAdmissionPolicyBindingList;
    ValidatingWebhookConfiguration => "validatingwebhookconfigurations", cluster, list ValidatingWebhookConfigurationList;
}

mod kinds_v1beta1 {
    #[cfg(test)]
    use crate::admissionregistration_v1beta1;
    use crate::admissionregistration_v1beta1::{
        MutatingAdmissionPolicy, MutatingAdmissionPolicyBinding,
        MutatingAdmissionPolicyBindingList, MutatingAdmissionPolicyList,
    };

    rk_api_meta::impl_kinds! {
        api_version: "admissionregistration.k8s.io/v1beta1";
        table: admissionregistration_v1beta1;
    MutatingAdmissionPolicy => "mutatingadmissionpolicies", cluster, list MutatingAdmissionPolicyList;
    MutatingAdmissionPolicyBinding => "mutatingadmissionpolicybindings", cluster, list MutatingAdmissionPolicyBindingList;
    }
}
mod kinds_v1alpha1 {
    #[cfg(test)]
    use crate::admissionregistration_v1alpha1;
    use crate::admissionregistration_v1alpha1::{
        MutatingAdmissionPolicy, MutatingAdmissionPolicyBinding,
        MutatingAdmissionPolicyBindingList, MutatingAdmissionPolicyList,
    };

    rk_api_meta::impl_kinds! {
        api_version: "admissionregistration.k8s.io/v1alpha1";
        table: admissionregistration_v1alpha1;
    MutatingAdmissionPolicy => "mutatingadmissionpolicies", cluster, list MutatingAdmissionPolicyList;
    MutatingAdmissionPolicyBinding => "mutatingadmissionpolicybindings", cluster, list MutatingAdmissionPolicyBindingList;
    }
}
