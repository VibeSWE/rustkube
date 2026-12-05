//! # `rk-api-certificates` — Tier 0 `certificates.k8s.io/v1` types
//!
//! * [`generated`]: the checked-in `cargo xtask apigen` output for `certificates.k8s.io/v1`
//!   (12 messages, API group `certificates.k8s.io`) with its relocation-free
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

pub use generated::certificates_v1;
pub use generated::certificates_v1::{
    CertificateSigningRequest, CertificateSigningRequestCondition, CertificateSigningRequestList,
    CertificateSigningRequestSpec, CertificateSigningRequestStatus, ClusterTrustBundle,
    ClusterTrustBundleList, ClusterTrustBundleSpec, PodCertificateRequest,
    PodCertificateRequestList, PodCertificateRequestSpec, PodCertificateRequestStatus,
};
pub use generated::certificates_v1::{GROUP, VERSION};
pub use generated::certificates_v1beta1;

/// `apiVersion` of every primary kind in this crate (`certificates.k8s.io/v1`).
pub const API_VERSION: &str = "certificates.k8s.io/v1";

rk_api_meta::impl_kinds! {
    api_version: API_VERSION;
    table: certificates_v1;
    CertificateSigningRequest => "certificatesigningrequests", cluster, list CertificateSigningRequestList;
    ClusterTrustBundle => "clustertrustbundles", cluster, list ClusterTrustBundleList;
    PodCertificateRequest => "podcertificaterequests", namespaced, list PodCertificateRequestList;
}

mod kinds_v1beta1 {
    #[cfg(test)]
    use crate::certificates_v1beta1;
    use crate::certificates_v1beta1::{
        ClusterTrustBundle, ClusterTrustBundleList, PodCertificateRequest,
        PodCertificateRequestList,
    };

    rk_api_meta::impl_kinds! {
        api_version: "certificates.k8s.io/v1beta1";
        table: certificates_v1beta1;
        ClusterTrustBundle => "clustertrustbundles", cluster, list ClusterTrustBundleList;
        PodCertificateRequest => "podcertificaterequests", namespaced, list PodCertificateRequestList;
    }
}
