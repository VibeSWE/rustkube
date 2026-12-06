//! Shipped-server end-to-end tests for built-in admission plugins:
//! * **N4 (`CertificateSubjectRestriction`)** — rejects `system:masters` CSRs for
//!   `kubernetes.io/kube-apiserver-client` with `403 Forbidden`, while allowing
//!   non-masters CSRs and other signers.
//! * **W5 (`DefaultIngressClass`)** — defaults `spec.ingressClassName` on
//!   `Ingress` Create using upstream tie-breaking (newest `creationTimestamp`,
//!   then lowest alphabetical name), and respects explicit `spec.ingressClassName`
//!   and legacy `kubernetes.io/ingress.class` annotations.

use std::collections::BTreeMap;
use std::time::Duration;

use rk_api_certificates::{CertificateSigningRequest, CertificateSigningRequestSpec};
use rk_api_meta::ObjectMeta;
use rk_api_networking::{
    HTTPIngressPath, HTTPIngressRuleValue, Ingress, IngressBackend, IngressClass, IngressClassSpec,
    IngressRule, IngressServiceBackend, IngressSpec, ServiceBackendPort,
};
use rk_client_api::{
    ClientError, ContentFormat, CreateOptions, EncodedBody, GroupVersionKind, GroupVersionResource,
    Identity, NamespaceScope, RequestContext, ResourceObject, RkClient,
};
use rk_client_remote::RemoteClient;
use rustkube_server_single::{ServerConfig, SingleNodeServer, StorageMode};
use tempfile::TempDir;

macro_rules! net_cert_obj {
    ($name:ident, $inner:ty, $group:expr, $version:expr, $resource:expr, $kind:expr, $ns:expr) => {
        #[derive(Clone, Debug, Default)]
        struct $name($inner);

        impl ResourceObject for $name {
            fn gvr() -> GroupVersionResource {
                GroupVersionResource::new($group, $version, $resource)
            }
            fn gvk() -> GroupVersionKind {
                GroupVersionKind::new($group, $version, $kind)
            }
            fn is_namespaced() -> bool {
                $ns
            }
            fn metadata(&self) -> &ObjectMeta {
                &self.0.metadata
            }
            fn metadata_mut(&mut self) -> &mut ObjectMeta {
                &mut self.0.metadata
            }
            fn encode(&self, format: ContentFormat) -> Result<EncodedBody, ClientError> {
                let mut out = Vec::new();
                match format {
                    ContentFormat::Json => rk_wire::encode_json(&self.0, &mut out),
                    ContentFormat::Protobuf | ContentFormat::Cbor => {
                        rk_wire::encode_protobuf(&self.0, &mut out)
                    }
                }
                .map_err(|e| ClientError::codec(e.to_string()))?;
                Ok(EncodedBody::new(format, out))
            }
            fn decode(body: &EncodedBody) -> Result<Self, ClientError> {
                let wf = match body.format {
                    ContentFormat::Json => rk_wire::WireFormat::Json,
                    ContentFormat::Protobuf | ContentFormat::Cbor => rk_wire::WireFormat::Protobuf,
                };
                let mut warnings = Vec::new();
                let inner: $inner = rk_wire::decode(
                    body.as_slice(),
                    wf,
                    &rk_wire::DecodeOptions::default(),
                    &mut warnings,
                )
                .map_err(|e| ClientError::codec(e.to_string()))?;
                Ok(Self(inner))
            }
        }
    };
}

net_cert_obj!(
    CsrObj,
    CertificateSigningRequest,
    "certificates.k8s.io",
    "v1",
    "certificatesigningrequests",
    "CertificateSigningRequest",
    false
);
net_cert_obj!(
    IngressClassObj,
    IngressClass,
    "networking.k8s.io",
    "v1",
    "ingressclasses",
    "IngressClass",
    false
);
net_cert_obj!(
    IngressObj,
    Ingress,
    "networking.k8s.io",
    "v1",
    "ingresses",
    "Ingress",
    true
);

fn sample_ingress(
    name: &str,
    class_name: Option<&str>,
    legacy_annotation: Option<&str>,
) -> IngressObj {
    let annotations = legacy_annotation.map(|val| {
        let mut m = BTreeMap::new();
        m.insert("kubernetes.io/ingress.class".to_owned(), val.to_owned());
        m
    });
    IngressObj(Ingress {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: name.to_owned(),
            annotations,
            ..ObjectMeta::default()
        },
        spec: IngressSpec {
            ingress_class_name: class_name.map(str::to_owned),
            rules: vec![IngressRule {
                host: String::new(),
                ingress_rule_value: rk_api_networking::IngressRuleValue {
                    http: Some(Box::new(HTTPIngressRuleValue {
                        paths: Some(vec![HTTPIngressPath {
                            path: "/".to_owned(),
                            path_type: Some("Prefix".to_owned()),
                            backend: IngressBackend {
                                service: Some(Box::new(IngressServiceBackend {
                                    name: "backend-svc".to_owned(),
                                    port: ServiceBackendPort {
                                        number: 80,
                                        ..ServiceBackendPort::default()
                                    },
                                })),
                                resource: None,
                            },
                        }]),
                    })),
                },
            }],
            ..IngressSpec::default()
        },
        ..Ingress::default()
    })
}

fn default_ingress_class(name: &str) -> IngressClassObj {
    let mut annotations = BTreeMap::new();
    annotations.insert(
        "ingressclass.kubernetes.io/is-default-class".to_owned(),
        "true".to_owned(),
    );
    IngressClassObj(IngressClass {
        metadata: ObjectMeta {
            name: name.to_owned(),
            annotations: Some(annotations),
            ..ObjectMeta::default()
        },
        spec: IngressClassSpec {
            controller: "example.com/ingress-controller".to_owned(),
            parameters: None,
        },
        ..IngressClass::default()
    })
}

/// Shipped-server proof for N4 (`CertificateSubjectRestriction`) over real mTLS HTTPS.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shipped_server_n4_certificate_subject_restriction() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());

    let make_csr = |name: &str, signer: &str, cn: &str, orgs: &[&str]| {
        let org_vec: Vec<String> = orgs.iter().map(|s| (*s).to_owned()).collect();
        let generated = rk_authn::generate_csr(cn, &org_vec).unwrap();
        CsrObj(CertificateSigningRequest {
            metadata: ObjectMeta {
                name: name.to_owned(),
                ..ObjectMeta::default()
            },
            spec: CertificateSigningRequestSpec {
                request: Some(generated.csr_pem.into_bytes()),
                signer_name: signer.to_owned(),
                usages: vec!["client auth".to_owned()],
                ..CertificateSigningRequestSpec::default()
            },
            ..CertificateSigningRequest::default()
        })
    };

    // 1. O=system:masters targeting kubernetes.io/kube-apiserver-client -> 403 Forbidden.
    let err = remote
        .create_typed(
            &ctx,
            &make_csr(
                "n4-masters",
                "kubernetes.io/kube-apiserver-client",
                "system:masters",
                &["system:masters"],
            ),
            &CreateOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), Some(403), "expected 403, got {err}");
    assert!(
        err.to_string().contains(
            "use of kubernetes.io/kube-apiserver-client signer with system:masters group is not allowed"
        ),
        "unexpected error: {err}"
    );

    // 2. Multi-organization CSR containing system:masters -> 403 Forbidden.
    let err_multi = remote
        .create_typed(
            &ctx,
            &make_csr(
                "n4-multi",
                "kubernetes.io/kube-apiserver-client",
                "alice",
                &["engineering", "system:masters"],
            ),
            &CreateOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        err_multi.status_code(),
        Some(403),
        "expected 403 on multi-O, got {err_multi}"
    );

    // 3. Non-masters CSR targeting kubernetes.io/kube-apiserver-client -> 201 Created.
    let created = remote
        .create_typed(
            &ctx,
            &make_csr(
                "n4-allowed",
                "kubernetes.io/kube-apiserver-client",
                "bob",
                &["engineering"],
            ),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(created.0.metadata.name, "n4-allowed");

    // 4. system:masters CSR targeting a different signer -> 201 Created.
    let other_signer = remote
        .create_typed(
            &ctx,
            &make_csr(
                "n4-other-signer",
                "example.com/custom-signer",
                "system:masters",
                &["system:masters"],
            ),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(other_signer.0.metadata.name, "n4-other-signer");

    handle.shutdown().await.unwrap();
}

/// Shipped-server proof for W5 (`DefaultIngressClass`) over real mTLS HTTPS.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shipped_server_w5_default_ingress_class() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());

    // 1. No default IngressClass -> Ingress keeps spec.ingressClassName == None.
    let ing_no_def = remote
        .create_typed(
            &ctx,
            &sample_ingress("w5-no-default", None, None),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(ing_no_def.0.spec.ingress_class_name, None);

    // 2. Create first default IngressClass ("aaa-nginx") -> Ingress defaults to it.
    remote
        .create_typed(
            &ctx,
            &default_ingress_class("aaa-nginx"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let ing_one = remote
        .create_typed(
            &ctx,
            &sample_ingress("w5-single-default", None, None),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        ing_one.0.spec.ingress_class_name.as_deref(),
        Some("aaa-nginx")
    );

    // 3. Explicit spec.ingressClassName and legacy annotation are preserved.
    let ing_explicit = remote
        .create_typed(
            &ctx,
            &sample_ingress("w5-explicit", Some("custom-class"), None),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        ing_explicit.0.spec.ingress_class_name.as_deref(),
        Some("custom-class")
    );
    let ing_legacy = remote
        .create_typed(
            &ctx,
            &sample_ingress("w5-legacy", None, Some("legacy-class")),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(ing_legacy.0.spec.ingress_class_name, None);

    // 4. Create a strictly newer default IngressClass ("zzz-traefik") after 1.1s
    //    (metav1.Time has second wire precision) -> newest wins despite higher name!
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let newer_ic = remote
        .create_typed(
            &ctx,
            &default_ingress_class("zzz-traefik"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    assert!(
        newer_ic.0.metadata.creation_timestamp.unix_seconds() > 0,
        "creationTimestamp must be populated"
    );
    let ing_newer = remote
        .create_typed(
            &ctx,
            &sample_ingress("w5-newest-wins", None, None),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        ing_newer.0.spec.ingress_class_name.as_deref(),
        Some("zzz-traefik")
    );

    // Verify GET also returns the persisted defaulted class.
    let fetched = remote
        .get_typed::<IngressObj>(
            &ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "w5-newest-wins",
            &rk_client_api::GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        fetched.0.spec.ingress_class_name.as_deref(),
        Some("zzz-traefik")
    );

    handle.shutdown().await.unwrap();
}
