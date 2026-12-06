//! Shipped-server end-to-end tests for Fix 2 (`ServiceCIDR/kubernetes`
//! bootstrap & reconciliation) and Fix 1 (CSR `/approval` and `/status`
//! metadata preservation through the real `SingleNodeServer` HTTPS listener).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use rk_api_certificates::{
    CertificateSigningRequest, CertificateSigningRequestCondition, CertificateSigningRequestSpec,
};
use rk_api_meta::ObjectMeta;
use rk_api_networking::ServiceCIDR;
use rk_client_api::{
    ClientError, CollectionRef, ContentFormat, CreateOptions, DeleteOptions, EncodedBody,
    GetOptions, GroupVersionKind, GroupVersionResource, Identity, ListOptions, NamespaceScope,
    ObjectRef, RequestContext, ResourceObject, RkClient, Subresource, UpdateOptions,
};
use rk_client_remote::RemoteClient;
use rustkube_server_single::{ServerConfig, SingleNodeServer};
use tempfile::TempDir;

#[derive(Clone, Debug, Default)]
struct ServiceCidrObj(ServiceCIDR);

impl ResourceObject for ServiceCidrObj {
    fn gvr() -> GroupVersionResource {
        GroupVersionResource::new("networking.k8s.io", "v1", "servicecidrs")
    }
    fn gvk() -> GroupVersionKind {
        GroupVersionKind::new("networking.k8s.io", "v1", "ServiceCIDR")
    }
    fn is_namespaced() -> bool {
        false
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
        let inner: ServiceCIDR = rk_wire::decode(
            body.as_slice(),
            wf,
            &rk_wire::DecodeOptions::default(),
            &mut warnings,
        )
        .map_err(|e| ClientError::codec(e.to_string()))?;
        Ok(Self(inner))
    }
}

#[tokio::test]
async fn default_service_cidr_bootstrapped_ready_immutable_and_recreated_on_delete() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg = ServerConfig::for_tests(tmp.path());
    let handle = SingleNodeServer::start(cfg)
        .await
        .expect("start SingleNodeServer");
    let client = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path())
        .expect("load admin.kubeconfig");
    let ctx = RequestContext::new(Identity::new("system:admin").with_group("system:masters"));

    // 1. Default ServiceCIDR `kubernetes` exists right after boot with Ready=True.
    let sc = client
        .get_typed::<ServiceCidrObj>(
            &ctx,
            NamespaceScope::Cluster,
            "kubernetes",
            &GetOptions::default(),
        )
        .await
        .expect("default ServiceCIDR/kubernetes must exist after boot");
    assert_eq!(sc.0.metadata.name, "kubernetes");
    assert_eq!(sc.0.spec.cidrs, vec!["10.96.0.0/12"]);
    assert_eq!(sc.0.status.conditions.len(), 1);
    let cond = &sc.0.status.conditions[0];
    assert_eq!(cond.type_, "Ready");
    assert_eq!(cond.status, "True");
    assert_eq!(cond.reason, "");
    assert_eq!(cond.message, "Kubernetes default Service CIDR is ready");
    assert_eq!(cond.observed_generation, 0);
    assert!(!cond.last_transition_time.is_zero());
    let first_uid = sc.0.metadata.uid.clone();

    // 2. GET /status subresource and LIST match the conformance sequence.
    let target = ObjectRef::new(ServiceCidrObj::gvr(), NamespaceScope::Cluster, "kubernetes");
    let raw_status = client
        .get_subresource(&ctx, &target, &Subresource::Status, &GetOptions::default())
        .await
        .expect("GET servicecidrs/kubernetes/status");
    let status_sc = ServiceCidrObj::decode(&raw_status.body).expect("decode /status");
    assert_eq!(status_sc.0.metadata.uid, first_uid);

    let list = client
        .list_typed::<ServiceCidrObj>(&ctx, NamespaceScope::Cluster, &ListOptions::default())
        .await
        .expect("LIST servicecidrs");
    assert!(
        list.items.iter().any(|i| i.0.metadata.name == "kubernetes"),
        "LIST servicecidrs must contain default kubernetes"
    );

    // 3. spec.cidrs is immutable on update.
    let mut mutated = sc.clone();
    mutated.0.spec.cidrs = vec!["10.100.0.0/16".to_owned()];
    let err = client
        .update_typed(&ctx, &mutated, &UpdateOptions::default())
        .await
        .expect_err("mutating ServiceCIDR spec.cidrs must be rejected");
    assert_eq!(err.status_code(), Some(422), "expected 422 Invalid: {err}");

    // 4. Deleting ServiceCIDR/kubernetes triggers background reconciliation.
    client
        .delete_typed::<ServiceCidrObj>(
            &ctx,
            NamespaceScope::Cluster,
            "kubernetes",
            &DeleteOptions::default(),
        )
        .await
        .expect("delete ServiceCIDR/kubernetes");

    let deadline = Instant::now() + Duration::from_secs(5);
    let recreated = loop {
        if let Ok(found) = client
            .get_typed::<ServiceCidrObj>(
                &ctx,
                NamespaceScope::Cluster,
                "kubernetes",
                &GetOptions::default(),
            )
            .await
        {
            let is_ready = found
                .0
                .status
                .conditions
                .iter()
                .any(|c| c.type_ == "Ready" && c.status == "True");
            if found.0.metadata.uid != first_uid && is_ready {
                break found;
            }
        }
        assert!(
            Instant::now() < deadline,
            "default ServiceCIDR/kubernetes was not recreated with Ready=True within 5s"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(recreated.0.spec.cidrs, vec!["10.96.0.0/12"]);

    // 5. Shipped-server HTTPS check for Fix 1: CSR /approval PUT keeps annotations.
    let csr_gen = rk_authn::generate_node_client_csr("e2e-https").unwrap();
    let csr_gvr =
        GroupVersionResource::new("certificates.k8s.io", "v1", "certificatesigningrequests");
    let csr_obj = CertificateSigningRequest {
        type_meta: CertificateSigningRequest::type_meta(),
        metadata: ObjectMeta {
            name: "e2e-https-csr".to_owned(),
            ..ObjectMeta::default()
        },
        spec: CertificateSigningRequestSpec {
            request: Some(csr_gen.csr_pem.into_bytes()),
            signer_name: "example.com/e2e-https".to_owned(),
            usages: vec!["digital signature".to_owned(), "client auth".to_owned()],
            ..CertificateSigningRequestSpec::default()
        },
        ..CertificateSigningRequest::default()
    };
    let mut create_bytes = Vec::new();
    rk_wire::encode_json(&csr_obj, &mut create_bytes).expect("encode CSR");
    let created = client
        .create(
            &ctx,
            &CollectionRef::new(csr_gvr.clone(), NamespaceScope::Cluster),
            EncodedBody::json(create_bytes),
            &CreateOptions::default(),
        )
        .await
        .expect("create CSR over HTTPS");
    let decode_csr = |body: &EncodedBody| -> CertificateSigningRequest {
        let wf = match body.format {
            ContentFormat::Json => rk_wire::WireFormat::Json,
            ContentFormat::Protobuf | ContentFormat::Cbor => rk_wire::WireFormat::Protobuf,
        };
        let mut warnings = Vec::new();
        rk_wire::decode(
            body.as_slice(),
            wf,
            &rk_wire::DecodeOptions::default(),
            &mut warnings,
        )
        .expect("decode CSR")
    };
    let mut csr = decode_csr(&created.body);
    csr.metadata
        .annotations
        .get_or_insert_with(BTreeMap::new)
        .insert("https-approval".to_owned(), "kept".to_owned());
    csr.status
        .conditions
        .push(CertificateSigningRequestCondition {
            type_: "Approved".to_owned(),
            status: "True".to_owned(),
            reason: "E2E".to_owned(),
            message: "Approved over HTTPS".to_owned(),
            ..CertificateSigningRequestCondition::default()
        });
    let mut approval_bytes = Vec::new();
    rk_wire::encode_json(&csr, &mut approval_bytes).expect("encode approval CSR");
    let csr_ref = ObjectRef::new(csr_gvr, NamespaceScope::Cluster, "e2e-https-csr");
    let approved = client
        .update_subresource(
            &ctx,
            &csr_ref,
            &Subresource::Custom("approval".to_owned()),
            EncodedBody::json(approval_bytes),
            &UpdateOptions::default(),
        )
        .await
        .expect("PUT CSR /approval over HTTPS");
    let approved_csr = decode_csr(&approved.body);
    assert_eq!(
        approved_csr
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get("https-approval"))
            .map(String::as_str),
        Some("kept"),
        "CSR /approval PUT over HTTPS must keep annotation"
    );
    assert_eq!(approved_csr.status.conditions[0].type_, "Approved");

    handle.shutdown().await.expect("shutdown server");
}
