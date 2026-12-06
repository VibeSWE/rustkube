//! `CertificateSubjectRestriction` built-in validating admission plugin.
//!
//! Mirrors upstream
//! `k8s.io/kubernetes/plugin/pkg/admission/certificates/subjectrestriction/admission.go`:
//! * Runs in Phase 2 (**Validating**) on `certificates.k8s.io/certificatesigningrequests`
//!   `Create` requests (empty subresource only).
//! * Rejects any `CertificateSigningRequest` targeting
//!   `kubernetes.io/kube-apiserver-client` whose X.509 PKCS#10 `Subject`
//!   carries `O=system:masters` (`403 Forbidden`), or whose `spec.request`
//!   cannot be parsed as a PEM `CERTIFICATE REQUEST`.
//! * Passes through CSRs targeting any other signer, non-`Create` operations,
//!   and subresource requests (e.g. `approval`, `status`).

use rk_api_meta::GroupResource;

use crate::error::AdmissionError;
use crate::object::{AdmissionAttributes, AdmissionObject, AdmissionOperation};

/// Canonical upstream plugin name.
pub const PLUGIN_NAME: &str = "CertificateSubjectRestriction";

/// Upstream `certificatesv1.KubeAPIServerClientSignerName`.
pub const KUBE_APISERVER_CLIENT_SIGNER_NAME: &str = rk_authn::SIGNER_KUBE_APISERVER_CLIENT;

/// Restricted cluster-admin organization (`O=system:masters`).
pub const SYSTEM_MASTERS_GROUP: &str = "system:masters";

const CSR_GROUP: &str = "certificates.k8s.io";
const CSR_RESOURCE: &str = "certificatesigningrequests";

#[inline]
const fn csr_gr() -> GroupResource<'static> {
    GroupResource::new(CSR_GROUP, CSR_RESOURCE)
}

/// Validating phase of `CertificateSubjectRestriction`.
///
/// # Errors
/// Returns `403 Forbidden` when creating a `CertificateSigningRequest` for
/// `kubernetes.io/kube-apiserver-client` whose object type mismatches, whose
/// PEM PKCS#10 CSR fails to parse, or whose X.509 `Subject.Organization`
/// contains `system:masters`.
pub fn validate(attrs: &AdmissionAttributes, obj: &AdmissionObject) -> Result<(), AdmissionError> {
    if attrs.operation != AdmissionOperation::Create {
        return Ok(());
    }
    if attrs.gvr.group != CSR_GROUP || attrs.gvr.resource != CSR_RESOURCE || attrs.has_subresource()
    {
        return Ok(());
    }

    let name = attrs.effective_name(obj);
    let Some(csr) = obj.as_certificate_signing_request() else {
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            csr_gr(),
            name,
            "expected type CertificateSigningRequest",
        ));
    };

    if csr.spec.signer_name != KUBE_APISERVER_CLIENT_SIGNER_NAME {
        return Ok(());
    }

    let request = csr.spec.request.as_deref().unwrap_or_default();
    let parsed = rk_authn::parse_csr_subject_pem(request).map_err(|err| {
        AdmissionError::forbidden(
            PLUGIN_NAME,
            csr_gr(),
            name,
            &format!("failed to parse CSR: {}", err.message()),
        )
    })?;

    if parsed
        .organizations
        .iter()
        .any(|group| group == SYSTEM_MASTERS_GROUP)
    {
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            csr_gr(),
            name,
            "use of kubernetes.io/kube-apiserver-client signer with system:masters group is not allowed",
        ));
    }

    Ok(())
}
