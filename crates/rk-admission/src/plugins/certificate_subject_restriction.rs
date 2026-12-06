//! `CertificateSubjectRestriction` built-in validating admission plugin.
//!
//! Mirrors upstream
//! `k8s.io/kubernetes/plugin/pkg/admission/certificates/subjectrestriction`
//! (default-on): a `certificates.k8s.io` `CertificateSigningRequest`
//! **create** for the `kubernetes.io/kube-apiserver-client` signer whose
//! PKCS#10 subject carries the organization `system:masters` is refused
//! with `403 Forbidden`, so nobody can ask the cluster's client CA for an
//! unrevocable cluster-admin credential through the CSR API. Every other
//! signer, operation and subresource is untouched.

use crate::error::AdmissionError;
use crate::object::{AdmissionAttributes, AdmissionObject, AdmissionOperation};
use rk_api_meta::GroupResource;

/// Canonical upstream plugin name.
pub const PLUGIN_NAME: &str = "CertificateSubjectRestriction";

/// `certificatesv1.KubeAPIServerClientSignerName`.
pub const KUBE_APISERVER_CLIENT_SIGNER: &str = "kubernetes.io/kube-apiserver-client";

/// The group the signer may never be asked to certify.
pub const SYSTEM_MASTERS: &str = "system:masters";

/// Validating phase of `CertificateSubjectRestriction`.
///
/// # Errors
/// `403 Forbidden` for a `kube-apiserver-client` request naming
/// `system:masters`, or one whose `spec.request` does not parse.
pub fn validate(attrs: &AdmissionAttributes, obj: &AdmissionObject) -> Result<(), AdmissionError> {
    if attrs.operation != AdmissionOperation::Create
        || attrs.has_subresource()
        || attrs.gvr.group != "certificates.k8s.io"
        || attrs.gvr.resource != "certificatesigningrequests"
    {
        return Ok(());
    }
    let forbidden = |msg: &str| {
        AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("certificates.k8s.io", "certificatesigningrequests"),
            attrs.effective_name(obj),
            msg,
        )
    };
    let Some(csr) = obj.as_certificate_signing_request() else {
        return Err(forbidden("expected type CertificateSigningRequest"));
    };
    if csr.spec.signer_name != KUBE_APISERVER_CLIENT_SIGNER {
        return Ok(());
    }
    let orgs =
        rk_authn::csr_subject_organizations_pem(csr.spec.request.as_deref().unwrap_or_default())
            .map_err(|e| forbidden(&format!("failed to parse CSR: {e}")))?;
    if orgs.iter().any(|o| o == SYSTEM_MASTERS) {
        return Err(forbidden(&format!(
            "use of {KUBE_APISERVER_CLIENT_SIGNER} signer with {SYSTEM_MASTERS} group is not allowed"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use rk_api_certificates::CertificateSigningRequest;
    use rk_client_api::{GroupVersionResource, Identity, Subresource};

    use super::*;
    use crate::error::AdmissionErrorKind;

    fn request(signer: &str, orgs: &[&str]) -> AdmissionObject {
        let orgs: Vec<String> = orgs.iter().map(|o| (*o).to_owned()).collect();
        let generated = rk_authn::generate_csr("jane", &orgs).expect("csr");
        let mut csr = CertificateSigningRequest::default();
        csr.metadata.name = "jane".to_owned();
        csr.spec.signer_name = signer.to_owned();
        csr.spec.request = Some(generated.csr_pem.into_bytes());
        AdmissionObject::CertificateSigningRequest(Box::new(csr))
    }

    fn attrs(op: AdmissionOperation, subresource: Option<Subresource>) -> AdmissionAttributes {
        let mut a = AdmissionAttributes::new(
            GroupVersionResource::new("certificates.k8s.io", "v1", "certificatesigningrequests"),
            op,
            Identity::new("jane"),
        );
        a.subresource = subresource;
        a
    }

    /// Upstream `TestPlugin_Validate` (`subjectrestriction/admission_test.go`):
    /// "should reject requests if signerName is `kubernetes.io/kube-apiserver-client`
    /// and group contains system:masters", "should admit requests if
    /// signerName is NOT ...", "should admit if group does not contain
    /// system:masters", "should reject if the request cannot be parsed",
    /// "ignored if subresource is set" / operations other than create.
    #[test]
    fn plugin_validate() {
        let create = attrs(AdmissionOperation::Create, None);
        let err = validate(
            &create,
            &request(KUBE_APISERVER_CLIENT_SIGNER, &["a", SYSTEM_MASTERS]),
        )
        .expect_err("system:masters must be refused");
        assert_eq!(err.kind(), AdmissionErrorKind::Forbidden);
        assert!(
            err.to_string().contains(
                "use of kubernetes.io/kube-apiserver-client signer with system:masters group is not allowed"
            ),
            "{err}"
        );
        // Another signer may name the group; another group is fine.
        validate(&create, &request("example.com/signer", &[SYSTEM_MASTERS])).expect("other signer");
        validate(
            &create,
            &request(KUBE_APISERVER_CLIENT_SIGNER, &["system:notmasters"]),
        )
        .expect("other group");
        // Unparseable request for the restricted signer: refused.
        let mut bad = request(KUBE_APISERVER_CLIENT_SIGNER, &[]);
        if let AdmissionObject::CertificateSigningRequest(c) = &mut bad {
            c.spec.request = Some(b"not a csr".to_vec());
        }
        let err = validate(&create, &bad).expect_err("unparseable");
        assert!(err.to_string().contains("failed to parse CSR"), "{err}");
        // Only plain creates are inspected.
        let masters = request(KUBE_APISERVER_CLIENT_SIGNER, &[SYSTEM_MASTERS]);
        validate(&attrs(AdmissionOperation::Update, None), &masters).expect("update");
        validate(
            &attrs(AdmissionOperation::Create, Some(Subresource::Status)),
            &masters,
        )
        .expect("subresource");
    }
}
