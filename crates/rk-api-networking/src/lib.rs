//! # `rk-api-networking` — Tier 0 `networking.k8s.io/v1` types
//!
//! * [`generated`]: the checked-in `cargo xtask apigen` output for `networking/v1`
//!   (35 messages, API group `networking.k8s.io`) with its relocation-free
//!   descriptor tables (`rk_api_meta::schema`).
//! * Every generated type is re-exported at the crate root; each served kind
//!   carries `API_VERSION` / `KIND` / `PLURAL` / `NAMESPACED` and `type_meta()`.
//! * [`defaults`]: upstream `SetDefaults_*` ports for NetworkPolicy and IngressClass
//!   (idempotent; each rule mirrors a row of the generated `DEFAULTS` table).
//! * [`validation`]: upstream `pkg/apis/networking/validation` ports for
//!   NetworkPolicy, Ingress, IngressClass, IPAddress and ServiceCIDR.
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
pub mod validation;

pub use generated::networking_v1;
pub use generated::networking_v1::{GROUP, VERSION};
pub use generated::networking_v1::{
    HTTPIngressPath, HTTPIngressRuleValue, IPAddress, IPAddressList, IPAddressSpec, IPBlock,
    Ingress, IngressBackend, IngressClass, IngressClassList, IngressClassParametersReference,
    IngressClassSpec, IngressList, IngressLoadBalancerIngress, IngressLoadBalancerStatus,
    IngressPortStatus, IngressRule, IngressRuleValue, IngressServiceBackend, IngressSpec,
    IngressStatus, IngressTLS, NetworkPolicy, NetworkPolicyEgressRule, NetworkPolicyIngressRule,
    NetworkPolicyList, NetworkPolicyPeer, NetworkPolicyPort, NetworkPolicySpec, ParentReference,
    ServiceBackendPort, ServiceCIDR, ServiceCIDRList, ServiceCIDRSpec, ServiceCIDRStatus,
};

/// `apiVersion` of every kind in this crate (`networking.k8s.io/v1`).
pub const API_VERSION: &str = "networking.k8s.io/v1";

rk_api_meta::impl_kinds! {
    api_version: API_VERSION;
    table: networking_v1;
    IngressClass => "ingressclasses", cluster, list IngressClassList;
    Ingress => "ingresses", namespaced, list IngressList;
    IPAddress => "ipaddresses", cluster, list IPAddressList;
    NetworkPolicy => "networkpolicies", namespaced, list NetworkPolicyList;
    ServiceCIDR => "servicecidrs", cluster, list ServiceCIDRList;
}
