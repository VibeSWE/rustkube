//! API pipeline tests for built-in admission plugins `CertificateSubjectRestriction`
//! (N4) and `DefaultIngressClass` (W5).

use base64::Engine as _;
use rk_admission::AdmissionChain;
use rk_apiserver::{ApiPipeline, PipelineConfig};
use rk_mvcc_cacher::MvccCacher;
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call, json_of};

const CSRS: &str = "/apis/certificates.k8s.io/v1/certificatesigningrequests";
const INGRESS_CLASSES: &str = "/apis/networking.k8s.io/v1/ingressclasses";
const INGRESSES: &str = "/apis/networking.k8s.io/v1/namespaces/default/ingresses";

fn pipeline() -> ApiPipeline<MvccCacher> {
    ApiPipeline::new(MvccCacher::new()).with_config(PipelineConfig {
        elide_noop_updates: true,
        admission: Some(AdmissionChain::default()),
    })
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[test]
fn n4_certificate_subject_restriction_blocks_system_masters_csr() {
    let api = pipeline();

    // 1. CSR with O=system:masters and kube-apiserver-client signer -> 403 Forbidden.
    let masters = rk_authn::generate_csr("system:masters", &["system:masters".to_owned()]).unwrap();
    let (status, body) = json_of(call(
        &api,
        Method::Post,
        CSRS,
        &json!({
            "apiVersion": "certificates.k8s.io/v1",
            "kind": "CertificateSigningRequest",
            "metadata": {"name": "csr-masters"},
            "spec": {
                "request": b64(masters.csr_pem.as_bytes()),
                "signerName": "kubernetes.io/kube-apiserver-client",
                "usages": ["client auth"],
            }
        }),
    ));
    assert_eq!(status, 403, "body: {body}");
    assert_eq!(body["reason"], "Forbidden");
    assert!(
        body["message"]
            .as_str()
            .unwrap()
            .contains("use of kubernetes.io/kube-apiserver-client signer with system:masters group is not allowed"),
        "unexpected message: {body}"
    );

    // 2. CSR with multiple O values including system:masters -> 403 Forbidden.
    let multi =
        rk_authn::generate_csr("alice", &["devs".to_owned(), "system:masters".to_owned()]).unwrap();
    let (status, body) = json_of(call(
        &api,
        Method::Post,
        CSRS,
        &json!({
            "apiVersion": "certificates.k8s.io/v1",
            "kind": "CertificateSigningRequest",
            "metadata": {"name": "csr-multi-masters"},
            "spec": {
                "request": b64(multi.csr_pem.as_bytes()),
                "signerName": "kubernetes.io/kube-apiserver-client",
                "usages": ["client auth"],
            }
        }),
    ));
    assert_eq!(status, 403, "body: {body}");

    // 3. Non-masters CSR for kube-apiserver-client -> 201 Created.
    let ok = rk_authn::generate_csr("bob", &["developers".to_owned()]).unwrap();
    let (status, body) = json_of(call(
        &api,
        Method::Post,
        CSRS,
        &json!({
            "apiVersion": "certificates.k8s.io/v1",
            "kind": "CertificateSigningRequest",
            "metadata": {"name": "csr-devs"},
            "spec": {
                "request": b64(ok.csr_pem.as_bytes()),
                "signerName": "kubernetes.io/kube-apiserver-client",
                "usages": ["client auth"],
            }
        }),
    ));
    assert_eq!(status, 201, "body: {body}");

    // 4. system:masters CSR for a different custom signer -> 201 Created.
    let (status, body) = json_of(call(
        &api,
        Method::Post,
        CSRS,
        &json!({
            "apiVersion": "certificates.k8s.io/v1",
            "kind": "CertificateSigningRequest",
            "metadata": {"name": "csr-other-signer"},
            "spec": {
                "request": b64(masters.csr_pem.as_bytes()),
                "signerName": "example.com/custom-signer",
                "usages": ["client auth"],
            }
        }),
    ));
    assert_eq!(status, 201, "body: {body}");
}

#[test]
fn w5_default_ingress_class_defaults_and_tiebreaks_on_create() {
    let api = pipeline();
    let (ns_status, ns_body) = json_of(call(
        &api,
        Method::Post,
        "/api/v1/namespaces",
        &json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {"name": "default"}
        }),
    ));
    assert_eq!(ns_status, 201, "body: {ns_body}");

    let sample_ingress = |name: &str, class: Option<&str>, legacy_ann: Option<&str>| {
        let mut meta = json!({"name": name});
        if let Some(ann) = legacy_ann {
            meta["annotations"] = json!({"kubernetes.io/ingress.class": ann});
        }
        let mut spec = json!({
            "rules": [{"http": {"paths": [{"path": "/", "pathType": "Prefix",
                "backend": {"service": {"name": "svc", "port": {"number": 80}}}}]}}]
        });
        if let Some(c) = class {
            spec["ingressClassName"] = json!(c);
        }
        json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "Ingress",
            "metadata": meta,
            "spec": spec,
        })
    };

    // 1. No default IngressClass -> spec.ingressClassName stays unset.
    let (status, body) = json_of(call(
        &api,
        Method::Post,
        INGRESSES,
        &sample_ingress("no-default", None, None),
    ));
    assert_eq!(status, 201, "body: {body}");
    assert!(body["spec"]["ingressClassName"].is_null());

    // 2. Create two default IngressClasses ("zeta" then "alpha") -> tie-breaker
    //    picks newest creationTimestamp, then lowest alphabetical name ("alpha").
    for name in ["zeta", "alpha"] {
        let (status, body) = json_of(call(
            &api,
            Method::Post,
            INGRESS_CLASSES,
            &json!({
                "apiVersion": "networking.k8s.io/v1",
                "kind": "IngressClass",
                "metadata": {
                    "name": name,
                    "annotations": {"ingressclass.kubernetes.io/is-default-class": "true"}
                },
                "spec": {"controller": "example.com/ingress"}
            }),
        ));
        assert_eq!(status, 201, "body: {body}");
    }
    let (_, zeta) = json_of(call(
        &api,
        Method::Get,
        &format!("{INGRESS_CLASSES}/zeta"),
        &Value::Null,
    ));
    let (_, alpha) = json_of(call(
        &api,
        Method::Get,
        &format!("{INGRESS_CLASSES}/alpha"),
        &Value::Null,
    ));
    let expected_first = if alpha["metadata"]["creationTimestamp"].as_str()
        >= zeta["metadata"]["creationTimestamp"].as_str()
    {
        "alpha"
    } else {
        "zeta"
    };

    let (status, body) = json_of(call(
        &api,
        Method::Post,
        INGRESSES,
        &sample_ingress("gets-default", None, None),
    ));
    assert_eq!(status, 201, "body: {body}");
    assert_eq!(body["spec"]["ingressClassName"], expected_first);

    // 3. Explicit spec.ingressClassName is never overwritten.
    let (status, body) = json_of(call(
        &api,
        Method::Post,
        INGRESSES,
        &sample_ingress("explicit-class", Some("custom"), None),
    ));
    assert_eq!(status, 201, "body: {body}");
    assert_eq!(body["spec"]["ingressClassName"], "custom");

    // 4. Legacy annotation `kubernetes.io/ingress.class` skips defaulting.
    let (status, body) = json_of(call(
        &api,
        Method::Post,
        INGRESSES,
        &sample_ingress("legacy-ann", None, Some("nginx")),
    ));
    assert_eq!(status, 201, "body: {body}");
    assert!(body["spec"]["ingressClassName"].is_null());
}
