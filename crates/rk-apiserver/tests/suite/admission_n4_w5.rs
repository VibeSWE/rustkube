//! API pipeline tests for built-in admission plugins `CertificateSubjectRestriction`
//! (N4) and `DefaultIngressClass` (W5).

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};

use base64::Engine as _;
use rk_admission::{AdmissionChain, AdmissionConfig, BuiltinPlugin};
use rk_apiserver::{ApiPipeline, PipelineConfig};
use rk_mvcc_cacher::MvccCacher;
use rk_store_api::{
    BatchTxnRequest, BatchTxnResponse, KvEntry, KvStore, ListPage, Revision, StoreError,
    TxnOutcome, TxnRequest,
};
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

struct FailingIngressClassStore {
    inner: MvccCacher,
    fail_ingress_classes: AtomicBool,
}

impl FailingIngressClassStore {
    fn new(fail_ingress_classes: bool) -> Self {
        Self {
            inner: MvccCacher::new(),
            fail_ingress_classes: AtomicBool::new(fail_ingress_classes),
        }
    }
}

impl KvStore for FailingIngressClassStore {
    type Watch = <MvccCacher as KvStore>::Watch;

    fn current_revision(&self) -> Revision {
        self.inner.current_revision()
    }

    fn compacted_revision(&self) -> Revision {
        self.inner.compacted_revision()
    }

    fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.inner.read_index()
    }

    async fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> Result<(Option<KvEntry>, Revision), StoreError> {
        self.inner.get(key, at).await
    }

    async fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> Result<ListPage, StoreError> {
        if self.fail_ingress_classes.load(Ordering::SeqCst)
            && prefix
                .windows(b"ingressclasses".len())
                .any(|w| w == b"ingressclasses")
        {
            return Err(StoreError::Transient("ingressclass store unavailable"));
        }
        self.inner.list_page(prefix, start_after, limit, at).await
    }

    async fn txn(&self, req: TxnRequest) -> Result<TxnOutcome, StoreError> {
        self.inner.txn(req).await
    }

    async fn batch_txn(&self, req: BatchTxnRequest) -> Result<BatchTxnResponse, StoreError> {
        self.inner.batch_txn(req).await
    }

    fn compact(&self, rev: Revision) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.inner.compact(rev)
    }

    fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
        self.inner.subscribe(prefix, from_rev)
    }

    fn subscribe_prefixes_from_or_future(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<Self::Watch, StoreError> {
        self.inner
            .subscribe_prefixes_from_or_future(prefixes, from_rev)
    }

    fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
        self.inner.watch_list(prefix)
    }
}

#[test]
fn w5_gates_ingress_class_prefetch_and_maps_lookup_failure_to_403() {
    let classless_ingress = |name: &str| {
        json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "Ingress",
            "metadata": {"name": name},
            "spec": {
                "rules": [{"http": {"paths": [{"path": "/", "pathType": "Prefix",
                    "backend": {"service": {"name": "svc", "port": {"number": 80}}}}]}}]
            },
        })
    };
    let ns_body = json!({
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {"name": "default"}
    });

    // 1. DefaultIngressClass disabled: failing IngressClass list must NOT block classless Ingress.
    let disabled_chain = AdmissionChain::with_config(
        AdmissionConfig::all().with_plugin(BuiltinPlugin::DefaultIngressClass, false),
    );
    let api_disabled = crate::common::fault_pipeline(FailingIngressClassStore::new(true))
        .with_config(PipelineConfig {
            elide_noop_updates: true,
            admission: Some(disabled_chain),
        });
    assert_eq!(
        json_of(call(
            &api_disabled,
            Method::Post,
            "/api/v1/namespaces",
            &ns_body
        ))
        .0,
        201
    );
    let (status, body) = json_of(call(
        &api_disabled,
        Method::Post,
        INGRESSES,
        &classless_ingress("ing-disabled-w5"),
    ));
    assert_eq!(status, 201, "body: {body}");
    assert!(body["spec"]["ingressClassName"].is_null());

    // 2. DefaultIngressClass enabled: IngressClass list failure maps to 403 Forbidden
    //    on the incoming Ingress (matching upstream `admission.NewForbidden(attr, err)`).
    let api_enabled = crate::common::fault_pipeline(FailingIngressClassStore::new(true))
        .with_config(PipelineConfig {
            elide_noop_updates: true,
            admission: Some(AdmissionChain::default()),
        });
    assert_eq!(
        json_of(call(
            &api_enabled,
            Method::Post,
            "/api/v1/namespaces",
            &ns_body
        ))
        .0,
        201
    );
    let (status, body) = json_of(call(
        &api_enabled,
        Method::Post,
        INGRESSES,
        &classless_ingress("ing-fail-lookup"),
    ));
    assert_eq!(status, 403, "expected 403 Forbidden, got body: {body}");
    assert_eq!(body["reason"], "Forbidden");
    assert_eq!(body["details"]["group"], "networking.k8s.io");
    assert_eq!(body["details"]["kind"], "ingresses");
    assert_eq!(body["details"]["name"], "ing-fail-lookup");
    assert!(
        body["message"]
            .as_str()
            .unwrap_or_default()
            .contains(r#"ingresses.networking.k8s.io "ing-fail-lookup" is forbidden:"#),
        "unexpected message: {body}"
    );
}
