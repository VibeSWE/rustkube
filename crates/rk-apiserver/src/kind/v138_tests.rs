//! Per-kind rules that changed in Kubernetes v1.38.0.

use super::*;

fn bodies(errs: &ErrorList) -> Vec<String> {
    errs.iter()
        .map(|e| format!("{}: {}", e.field, e.body()))
        .collect()
}

fn meta(annotations: &[(&str, &str)]) -> ObjectMeta {
    ObjectMeta {
        name: "web".to_owned(),
        namespace: "default".to_owned(),
        resource_version: "7".to_owned(),
        annotations: Some(
            annotations
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        ),
        ..ObjectMeta::default()
    }
}

/// `ValidateDeploymentStatusUpdate` / `ValidateReplicaSetStatusUpdate` /
/// `ValidateJobUpdateStatus`: the delegation annotations are immutable
/// through `/status` too, where annotations stay writable.
#[test]
fn delegation_annotations_are_immutable_through_status() {
    const WORKLOAD: &str = "scheduling.k8s.io/workload-name";
    let want = ["metadata.annotations[scheduling.k8s.io/workload-name]: \
         Invalid value: \"x\": field is immutable"];
    let (old, new) = (meta(&[(WORKLOAD, "w")]), meta(&[(WORKLOAD, "x")]));

    let deployment = |metadata: &ObjectMeta| Deployment {
        metadata: metadata.clone(),
        ..Deployment::default()
    };
    assert_eq!(
        bodies(&deployment(&new).validate_status_update(&deployment(&old))),
        want
    );
    assert!(
        deployment(&old)
            .validate_status_update(&deployment(&old))
            .is_empty()
    );

    let replica_set = |metadata: &ObjectMeta| ReplicaSet {
        metadata: metadata.clone(),
        ..ReplicaSet::default()
    };
    assert_eq!(
        bodies(&replica_set(&new).validate_status_update(&replica_set(&old))),
        want
    );

    let job = |metadata: &ObjectMeta| Job {
        metadata: metadata.clone(),
        ..Job::default()
    };
    assert_eq!(bodies(&job(&new).validate_status_update(&job(&old))), want);
}

fn csr(conditions: &[&str]) -> CertificateSigningRequest {
    let mut csr = CertificateSigningRequest {
        metadata: meta(&[]),
        ..CertificateSigningRequest::default()
    };
    csr.metadata.namespace.clear();
    csr.status.conditions = conditions
        .iter()
        .map(
            |t| rk_api_certificates::certificates_v1::CertificateSigningRequestCondition {
                type_: (*t).to_owned(),
                status: "True".to_owned(),
                ..Default::default()
            },
        )
        .collect();
    csr
}

/// `TestValidateCertificateSigningRequestUpdate` /
/// `TestDeclarativeValidateUpdate`: `Approved` and `Denied` exclude each
/// other by the declarative `zeroOrOneOfMember` rule, ratcheted on update.
#[test]
fn csr_approved_and_denied_are_zero_or_one_of() {
    let both = csr(&[CSR_APPROVED, CSR_DENIED]);
    let want = [
        r#"status.conditions: Invalid value: "{conditions[{\"type\": \"Approved\"}], conditions[{\"type\": \"Denied\"}]}": must specify at most one of: `conditions[{"type": "Approved"}]`, `conditions[{"type": "Denied"}]`"#,
    ];
    assert_eq!(bodies(&validate_csr_decision(&both, None)), want);
    assert_eq!(
        bodies(&validate_csr_decision(&both, Some(&csr(&[CSR_APPROVED])))),
        want
    );
    // Stored objects that already hold both stay updatable.
    assert!(validate_csr_decision(&both, Some(&both)).is_empty());
    for one in [&[][..], &[CSR_APPROVED], &[CSR_DENIED], &[CSR_FAILED]] {
        assert!(validate_csr_decision(&csr(one), None).is_empty());
    }
    // The approval endpoint reports it once, without the handwritten error.
    assert_eq!(
        bodies(&validate_csr_update(
            &both,
            &csr(&[CSR_APPROVED]),
            true,
            false
        )),
        want
    );
}

/// `ValidateCertificateSigningRequestUpdate` (v1.38) checks the metadata and
/// that `spec` / `status` did not change: a stored request that today's rules
/// reject (no request, no signer, both decisions) stays updatable.
#[test]
fn csr_main_update_only_changes_metadata() {
    let old = csr(&[CSR_APPROVED, CSR_DENIED]);
    assert!(!validate_csr(&old).is_empty());
    let mut new = old.clone();
    new.metadata.labels = Some([("a".to_owned(), "b".to_owned())].into_iter().collect());
    assert!(new.validate_update(&old).is_empty());

    let mut new = old.clone();
    new.spec.signer_name = "example.com/other".to_owned();
    new.status.conditions.clear();
    assert_eq!(
        bodies(&new.validate_update(&old)),
        [
            "spec: Invalid value: null: field is immutable",
            "status: Invalid value: null: field is immutable"
        ]
    );
}

/// `clustertrustbundle` and `podcertificaterequest` strategies (v1.38) set
/// `metadata.generation`; the bundle's `signerName` is declared immutable.
#[test]
fn certificate_kinds_track_generation() {
    assert!(crate::registry::CLUSTERTRUSTBUNDLES.tracks_generation);
    assert!(crate::registry::PODCERTIFICATEREQUESTS.tracks_generation);

    let old = ClusterTrustBundle::default();
    let mut new = old.clone();
    assert!(new.spec_eq(&old));
    new.spec.signer_name = "example.com/signer".to_owned();
    assert!(!new.spec_eq(&old));
    assert!(
        bodies(&new.validate_update(&old))
            .contains(&"spec.signerName: Invalid value: null: field is immutable".to_owned())
    );
}

/// `resourcequotaStrategy.WarningsOnCreate`.
#[test]
fn resource_quota_warns_when_a_request_exceeds_its_limit() {
    type Hard<'a> = &'a [(&'a str, &'a str)];
    let quota = |hard: Hard<'_>| ResourceQuota {
        spec: rk_api_core::ResourceQuotaSpec {
            hard: Some(
                hard.iter()
                    .map(|(k, v)| ((*k).to_owned(), Quantity::parse(v).unwrap()))
                    .collect(),
            ),
            ..Default::default()
        },
        ..ResourceQuota::default()
    };
    let cases: [(Hard<'_>, &[&str]); 8] = [
        // Every checked resource, in upstream order.
        (
            &[
                ("limits.cpu", "1"),
                ("limits.ephemeral-storage", "1Gi"),
                ("limits.memory", "1Gi"),
                ("limits.storage", "1Gi"),
                ("requests.cpu", "2"),
                ("requests.ephemeral-storage", "2Gi"),
                ("requests.memory", "2Gi"),
                ("requests.storage", "2Gi"),
            ],
            &[
                "ResourceQuota requests.cpu (2) should be less than limits.cpu (1)",
                "ResourceQuota requests.memory (2Gi) should be less than limits.memory (1Gi)",
                "ResourceQuota requests.storage (2Gi) should be less than limits.storage (1Gi)",
                "ResourceQuota requests.ephemeral-storage (2Gi) should be less than limits.ephemeral-storage (1Gi)",
            ],
        ),
        // The bare names stand in for cpu and memory, printed canonically.
        (
            &[
                ("cpu", "1500m"),
                ("limits.cpu", "1000m"),
                ("limits.memory", "1024Mi"),
                ("memory", "2048Mi"),
            ],
            &[
                "ResourceQuota cpu (1500m) should be less than limits.cpu (1)",
                "ResourceQuota memory (2Gi) should be less than limits.memory (1Gi)",
            ],
        ),
        // A `requests.` name hides the bare one.
        (
            &[("cpu", "9"), ("limits.cpu", "2"), ("requests.cpu", "1")],
            &[],
        ),
        // Storage has no bare name.
        (
            &[
                ("ephemeral-storage", "2Gi"),
                ("limits.ephemeral-storage", "1Gi"),
                ("limits.storage", "1Gi"),
                ("storage", "2Gi"),
            ],
            &[],
        ),
        // Equal values, also across notations.
        (&[("limits.cpu", "1"), ("requests.cpu", "1000m")], &[]),
        // One side only, and resources that are not checked.
        (&[("requests.cpu", "2")], &[]),
        (&[("limits.cpu", "2")], &[]),
        (&[("limits.pods", "1"), ("requests.pods", "2")], &[]),
    ];
    for (hard, want) in cases {
        let new = quota(hard);
        assert_eq!(new.warnings_on_create(), want, "{hard:?}");
        assert!(new.warnings_on_update(&quota(&[])).is_empty(), "{hard:?}");
    }
    assert!(ResourceQuota::default().warnings_on_create().is_empty());
}
