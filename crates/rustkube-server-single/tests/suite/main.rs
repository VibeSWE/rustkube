//! Consolidated integration test suite for `rustkube-server-single` (1 binary).
//!
//! Covers every build-graph exit criterion:
//! 1. Boot-to-Ready + Lease in `< 2.0s` on durable `RaftStore` + HTTPS `/healthz` `/livez` `/readyz` `/metrics`.
//! 2. Bootstrap namespaces, default ServiceAccounts, `kubernetes` Service, RBAC, and `0600` `admin.kubeconfig` over real mTLS HTTPS.
//! 3. Loopback authz + admission (`NodeRestriction`, `NamespaceLifecycle`, `ServiceAccount`) + structured audit enforcement.
//! 4. End-to-end single-node Pod lifecycle over HTTPS (`admin.kubeconfig`) -> `rk-scheduler` -> `rk-kubelet` -> `Running` + `Ready=True`.
//! 5. Restart durability & idempotency on durable `RaftStore` with unchanged PKI/kubeconfig and preserved `resourceVersion`.

#![allow(clippy::unwrap_used, clippy::too_many_lines, clippy::panic)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::Request;
use http_body_util::{BodyExt as _, Empty};
use hyper_util::rt::TokioIo;
use rk_api_coordination::Lease;
use rk_api_core::{ConfigMap, Container, Namespace, Node, Pod, PodSpec, Service, ServiceAccount};
use rk_api_meta::ObjectMeta;
use rk_api_rbac::{ClusterRole, ClusterRoleBinding};
use rk_client_api::{
    ClientError, ContentFormat, CreateOptions, EncodedBody, GetOptions, GroupVersionKind,
    GroupVersionResource, Identity, ListOptions, NamespaceScope, RequestContext, ResourceObject,
    RkClient,
};
use rk_client_remote::RemoteClient;
use rk_kubelet::api::{NodeObj, PodObj, Typed};
use rustkube_server_single::{AuditDecision, ServerConfig, SingleNodeServer, StorageMode};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tempfile::TempDir;
use tokio::net::TcpStream;

macro_rules! test_obj {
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

test_obj!(NsObj, Namespace, "", "v1", "namespaces", "Namespace", false);
test_obj!(
    SaObj,
    ServiceAccount,
    "",
    "v1",
    "serviceaccounts",
    "ServiceAccount",
    true
);
test_obj!(SvcObj, Service, "", "v1", "services", "Service", true);
test_obj!(CmObj, ConfigMap, "", "v1", "configmaps", "ConfigMap", true);
test_obj!(
    LeaseObj,
    Lease,
    "coordination.k8s.io",
    "v1",
    "leases",
    "Lease",
    true
);
test_obj!(
    CrObj,
    ClusterRole,
    "rbac.authorization.k8s.io",
    "v1",
    "clusterroles",
    "ClusterRole",
    false
);
test_obj!(
    CrbObj,
    ClusterRoleBinding,
    "rbac.authorization.k8s.io",
    "v1",
    "clusterrolebindings",
    "ClusterRoleBinding",
    false
);

fn node_is_ready(n: &Node) -> bool {
    n.status
        .conditions
        .iter()
        .any(|c| c.type_ == "Ready" && c.status == "True")
}

fn pod_is_ready(p: &Pod) -> bool {
    p.status
        .conditions
        .iter()
        .any(|c| c.type_ == "Ready" && c.status == "True")
}

fn sample_pod(namespace: &str, name: &str) -> PodObj {
    Typed(Pod {
        type_meta: Pod::type_meta(),
        metadata: ObjectMeta {
            name: name.to_owned(),
            namespace: namespace.to_owned(),
            ..ObjectMeta::default()
        },
        spec: PodSpec {
            containers: Some(vec![Container {
                name: "app".to_owned(),
                image: "busybox:1.36".to_owned(),
                ..Container::default()
            }]),
            ..PodSpec::default()
        },
        ..Pod::default()
    })
}

async fn wait_for_lease<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    node_name: &str,
    timeout: Duration,
) -> Lease {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(l) = client
            .get_typed::<LeaseObj>(
                ctx,
                NamespaceScope::Namespaced("kube-node-lease".to_owned()),
                node_name,
                &GetOptions::default(),
            )
            .await
        {
            return l.0;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for kube-node-lease/{node_name}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn wait_for_pod_running(
    client: &RemoteClient,
    ctx: &RequestContext,
    ns: &str,
    name: &str,
    timeout: Duration,
) -> Pod {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(pod) = client
            .get_typed::<PodObj>(
                ctx,
                NamespaceScope::Namespaced(ns.to_owned()),
                name,
                &GetOptions::default(),
            )
            .await
        {
            if pod.0.status.phase == "Running" && pod_is_ready(&pod.0) {
                return pod.0;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for Pod {ns}/{name} to become Running + Ready=True"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn raw_https_get(
    addr: SocketAddr,
    path: &str,
    ca_pem: &str,
    client_cert_pem: Option<(&str, &str)>,
) -> (u16, String) {
    let ca_ders = rk_authn::decode_pem_all(ca_pem, "CERTIFICATE").unwrap();
    let mut roots = rustls::RootCertStore::empty();
    for der in ca_ders {
        roots.add(CertificateDer::from(der)).unwrap();
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    let mut tls_cfg = match client_cert_pem {
        Some((cert_pem, key_pem)) => {
            let certs: Vec<CertificateDer<'static>> =
                rk_authn::decode_pem_all(cert_pem, "CERTIFICATE")
                    .unwrap()
                    .into_iter()
                    .map(CertificateDer::from)
                    .collect();
            let key = rk_authn::decode_pem_single_secret(key_pem, "PRIVATE KEY").unwrap();
            builder
                .with_client_auth_cert(
                    certs,
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
                )
                .unwrap()
        }
        None => builder.with_no_client_auth(),
    };
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let server_name = ServerName::try_from("localhost").unwrap();
    let tls = connector.connect(server_name, tcp).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ignored = conn.await;
    });
    let req = Request::builder()
        .method("GET")
        .uri(path)
        .header("host", format!("127.0.0.1:{}", addr.port()))
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

// ---------------------------------------------------------------------------
// 1. Boot-to-Ready < 2s + health/metrics/anonymous-denied
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn boot_to_ready_under_two_seconds() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = "fast-node".to_owned();
    cfg.storage = StorageMode::Durable;

    let started = Instant::now();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let admin_ctx = RequestContext::new(Identity::apiserver());
    let lb = handle.loopback();

    let node = lb
        .get_typed::<NodeObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "fast-node",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    let lease = wait_for_lease(&lb, &admin_ctx, "fast-node", Duration::from_secs(2)).await;
    let total_boot = started.elapsed();

    assert!(node_is_ready(&node.0), "Node must be Ready=True");
    assert!(
        !node
            .0
            .spec
            .taints
            .iter()
            .any(|t| t.key == "node.kubernetes.io/not-ready"),
        "not-ready taint must be cleared once node is Ready=True"
    );
    assert_eq!(node.0.spec.pod_cidr, "10.244.0.0/16");
    assert_eq!(
        lease.spec.holder_identity.as_deref(),
        Some("fast-node"),
        "Node Lease holderIdentity must match node name"
    );
    assert!(
        total_boot < Duration::from_secs(2),
        "boot-to-Ready + Lease took {total_boot:?} (must be < 2.0s)"
    );

    // Verify HTTPS /healthz, /livez, /readyz, /metrics with admin mTLS cert AND anonymous 401.
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();

    let (anon_code, _) =
        raw_https_get(handle.local_addr(), "/api/v1/nodes", &kc.ca_cert_pem, None).await;
    assert_eq!(
        anon_code, 401,
        "anonymous HTTPS requests must be denied with 401"
    );

    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    for ep in ["/healthz", "/livez", "/readyz"] {
        let (code, body) = raw_https_get(handle.local_addr(), ep, &kc.ca_cert_pem, creds).await;
        assert_eq!(code, 200, "{ep} should return 200");
        assert_eq!(body, "ok", "{ep} body");
    }

    // /metrics on both main API bind addr and dedicated metrics bind addr.
    let (mcode, mbody) =
        raw_https_get(handle.local_addr(), "/metrics", &kc.ca_cert_pem, creds).await;
    assert_eq!(mcode, 200, "/metrics on API port should return 200");
    assert!(
        mbody.contains("apiserver_request_total"),
        "expected Prometheus apiserver metrics on API port, got: {mbody}"
    );
    let metrics_addr = handle.metrics_addr().expect("metrics listener enabled");
    let (mcode2, mbody2) = raw_https_get(metrics_addr, "/metrics", &kc.ca_cert_pem, creds).await;
    assert_eq!(mcode2, 200, "/metrics on metrics port should return 200");
    assert!(mbody2.contains("apiserver_request_total"));

    handle.shutdown().await.unwrap();
}

// ---------------------------------------------------------------------------
// 2. Bootstrap objects & admin kubeconfig over real HTTPS TLS
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bootstrap_objects_and_admin_kubeconfig() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "bootstrap-node".to_owned();

    let handle = SingleNodeServer::start(cfg).await.unwrap();

    // Check admin.kubeconfig mode is 0600 and parses cleanly.
    let kc_path = handle.kubeconfig_path();
    let mode = std::fs::metadata(kc_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "admin.kubeconfig must be mode 0600");

    // Real HTTPS mTLS client loaded from admin.kubeconfig.
    let remote = RemoteClient::from_kubeconfig_file(kc_path).unwrap();
    let ctx = RequestContext::new(Identity::default());

    // GET /api/v1/nodes over real HTTPS TLS.
    let nodes = remote
        .list_typed::<NodeObj>(&ctx, NamespaceScope::Cluster, &ListOptions::default())
        .await
        .unwrap();
    assert_eq!(nodes.items.len(), 1);
    assert_eq!(nodes.items[0].0.metadata.name, "bootstrap-node");
    assert!(node_is_ready(&nodes.items[0].0));

    // Verify all 4 bootstrap namespaces and their `default` ServiceAccounts.
    for ns_name in ["default", "kube-system", "kube-public", "kube-node-lease"] {
        let ns = remote
            .get_typed::<NsObj>(
                &ctx,
                NamespaceScope::Cluster,
                ns_name,
                &GetOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(ns.0.metadata.name, ns_name);

        let sa = remote
            .get_typed::<SaObj>(
                &ctx,
                NamespaceScope::Namespaced(ns_name.to_owned()),
                "default",
                &GetOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(sa.0.metadata.name, "default");
        assert_eq!(sa.0.automount_service_account_token, Some(false));
    }

    // Verify `default/kubernetes` Service has ClusterIP 10.96.0.1:443 -> <apiserver-port>.
    let svc = remote
        .get_typed::<SvcObj>(
            &ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "kubernetes",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(svc.0.spec.cluster_ip, "10.96.0.1");
    assert_eq!(svc.0.spec.ports.len(), 1);
    assert_eq!(svc.0.spec.ports[0].port, 443);
    assert_eq!(
        svc.0.spec.ports[0].target_port,
        rk_api_meta::IntOrString::from_int(i32::from(handle.local_addr().port()))
    );

    // Verify key bootstrap RBAC ClusterRoles and ClusterRoleBindings.
    for role in ["cluster-admin", "system:kube-scheduler", "system:node"] {
        let cr = remote
            .get_typed::<CrObj>(&ctx, NamespaceScope::Cluster, role, &GetOptions::default())
            .await
            .unwrap();
        assert_eq!(cr.0.metadata.name, role);
    }
    let node_crb = remote
        .get_typed::<CrbObj>(
            &ctx,
            NamespaceScope::Cluster,
            "system:node",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert!(
        node_crb
            .0
            .subjects
            .iter()
            .any(|s| s.kind == "User" && s.name == "system:node:bootstrap-node"),
        "system:node ClusterRoleBinding must bind User system:node:bootstrap-node"
    );

    handle.shutdown().await.unwrap();
}

// ---------------------------------------------------------------------------
// 3. Loopback authz + admission + audit enforcement
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loopback_authz_admission_and_audit_enforcement() {
    let dir = TempDir::new().unwrap();
    let audit_file = dir.path().join("audit.jsonl");
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "audit-node".to_owned();
    cfg.audit_log_path = Some(audit_file.clone());

    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let lb = handle.loopback();
    let admin_ctx = RequestContext::new(Identity::apiserver());

    // Wait for node lease so kubelet writes are guaranteed present in audit log.
    let _lease = wait_for_lease(&lb, &admin_ctx, "audit-node", Duration::from_secs(2)).await;

    // 1. Unauthorized Loopback identity MUST be rejected with 403 Forbidden AND audited!
    let unpriv_ctx =
        RequestContext::new(Identity::new("unprivileged-bob").with_group("system:authenticated"));
    let err = lb
        .list_typed::<PodObj>(
            &unpriv_ctx,
            NamespaceScope::Cluster,
            &ListOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        err.status_code(),
        Some(403),
        "expected 403 Forbidden, got {err}"
    );

    let err_write = lb
        .create_typed(
            &unpriv_ctx,
            &sample_pod("default", "forbidden-pod"),
            &CreateOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        err_write.status_code(),
        Some(403),
        "expected 403 Forbidden on unauthorized create, got {err_write}"
    );

    // 2. A foreign node identity (`system:node:rogue-node`) is NOT bound in RBAC -> 403!
    let rogue_node_ctx = RequestContext::new(Identity::node("rogue-node").unwrap());
    let err_rogue = lb
        .create_typed(
            &rogue_node_ctx,
            &Typed(Node {
                type_meta: Node::type_meta(),
                metadata: ObjectMeta {
                    name: "rogue-node".to_owned(),
                    ..ObjectMeta::default()
                },
                ..Node::default()
            }),
            &CreateOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(err_rogue.status_code(), Some(403));

    // 3. Admission (`NodeRestriction`) rejects the real kubelet identity trying to create a non-mirror Pod!
    let local_node_ctx = RequestContext::new(Identity::node("audit-node").unwrap());
    let err_nr = lb
        .create_typed(
            &local_node_ctx,
            &sample_pod("default", "non-mirror-from-node"),
            &CreateOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        err_nr.status_code(),
        Some(403),
        "NodeRestriction must reject non-mirror Pod creation by kubelet over Loopback: {err_nr}"
    );

    // 4. Admission (`NamespaceLifecycle` / `ServiceAccount`) rejects invalid Pods even over Loopback as `system:apiserver`!
    let bad_ns_pod = sample_pod("no-such-namespace", "bad-ns-pod");
    let err_ns = lb
        .create_typed(&admin_ctx, &bad_ns_pod, &CreateOptions::default())
        .await
        .unwrap_err();
    assert_eq!(
        err_ns.status_code(),
        Some(404),
        "NamespaceLifecycle must reject Pod in missing namespace over Loopback: {err_ns}"
    );

    let mut bad_sa_pod = sample_pod("default", "missing-sa-pod");
    bad_sa_pod.0.spec.service_account_name = "does-not-exist".to_owned();
    let err_sa = lb
        .create_typed(&admin_ctx, &bad_sa_pod, &CreateOptions::default())
        .await
        .unwrap_err();
    assert_eq!(
        err_sa.status_code(),
        Some(403),
        "ServiceAccount admission must reject missing SA over Loopback: {err_sa}"
    );

    // 5. Submit a valid Pod and wait for scheduler + kubelet to process it so their Loopback writes appear in audit.
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let remote_ctx = RequestContext::new(Identity::default());
    remote
        .create_typed(
            &remote_ctx,
            &sample_pod("default", "audited-pod"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let _running = wait_for_pod_running(
        &remote,
        &remote_ctx,
        "default",
        "audited-pod",
        Duration::from_secs(5),
    )
    .await;

    let audit = handle.audit().snapshot();
    assert!(
        audit.iter().any(|r| r.username == "system:apiserver"
            && r.verb == "create"
            && r.resource == "namespaces"
            && r.decision == AuditDecision::Allow),
        "bootstrap writes must be audited under system:apiserver"
    );
    assert!(
        audit.iter().any(|r| r.username == "system:node:audit-node"
            && r.resource == "nodes"
            && r.verb == "create"
            && r.decision == AuditDecision::Allow),
        "kubelet node registration must be audited under system:node:audit-node"
    );
    assert!(
        audit.iter().any(|r| r.username == "system:node:audit-node"
            && r.resource == "leases"
            && r.decision == AuditDecision::Allow),
        "kubelet lease heartbeat must be audited under system:node:audit-node"
    );
    assert!(
        audit.iter().any(|r| r.username == "system:node:audit-node"
            && r.resource == "pods"
            && r.subresource == "status"
            && r.decision == AuditDecision::Allow),
        "kubelet pod status update must be audited under system:node:audit-node"
    );
    assert!(
        audit.iter().any(|r| r.username == "system:kube-scheduler"
            && r.resource == "pods"
            && r.subresource == "binding"
            && r.verb == "create"
            && r.decision == AuditDecision::Allow),
        "scheduler pods/binding write must be audited under system:kube-scheduler"
    );
    assert!(
        audit.iter().any(|r| r.username == "unprivileged-bob"
            && r.resource == "pods"
            && r.decision == AuditDecision::Deny),
        "unauthorized Loopback request must be audited with Deny"
    );
    // Verify JSON-lines audit log file was written.
    let audit_text = std::fs::read_to_string(&audit_file).unwrap();
    assert!(audit_text.contains("system:kube-scheduler"));
    assert!(audit_text.contains("system:node:audit-node"));

    handle.shutdown().await.unwrap();
}

// ---------------------------------------------------------------------------
// 4. End-to-End Single-Node Pod Lifecycle over HTTPS (admin.kubeconfig)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_single_node_pod_lifecycle() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Durable;
    cfg.node_name = "e2e-node".to_owned();

    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());

    let pod = sample_pod("default", "nginx-e2e");
    let created = remote
        .create_typed(&ctx, &pod, &CreateOptions::default())
        .await
        .unwrap();
    assert_eq!(created.0.metadata.name, "nginx-e2e");
    assert_eq!(created.0.spec.service_account_name, "default");

    let running = wait_for_pod_running(
        &remote,
        &ctx,
        "default",
        "nginx-e2e",
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(running.spec.node_name, "e2e-node");
    assert_eq!(running.status.phase, "Running");
    assert!(pod_is_ready(&running));
    assert!(
        !running.status.pod_ip.is_empty(),
        "kubelet should report assigned pod IP"
    );
    assert_eq!(running.status.container_statuses.len(), 1);
    assert!(running.status.container_statuses[0].ready);
    assert!(
        running.status.container_statuses[0].state.running.is_some(),
        "container status must be Running"
    );

    // Verify FakeRuntime actually created the sandbox + started the container.
    let fake = handle.fake_kubelet().expect("fake kubelet handles");
    assert!(
        fake.runtime.sandbox_ready(&running.metadata.uid) == Some(true),
        "FakeRuntime sandbox should be ready"
    );

    handle.shutdown().await.unwrap();
}

// ---------------------------------------------------------------------------
// 5. Restart durability & idempotency on durable RaftStore
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_durability_and_idempotency() {
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().to_path_buf();

    // First boot on durable RaftStore.
    let mut cfg1 = ServerConfig::for_tests(&data_dir);
    cfg1.storage = StorageMode::Durable;
    cfg1.node_name = "durable-node".to_owned();
    let handle1 = SingleNodeServer::start(cfg1).await.unwrap();
    let bound_addr = handle1.local_addr();

    let pki_dir = data_dir.join("pki");
    let ca_before = std::fs::read(pki_dir.join("ca.crt")).unwrap();
    let admin_cert_before = std::fs::read(pki_dir.join("admin.crt")).unwrap();
    let admin_key_before = std::fs::read(pki_dir.join("admin.key")).unwrap();
    let kc_before = std::fs::read(handle1.kubeconfig_path()).unwrap();

    let remote1 = RemoteClient::from_kubeconfig_file(handle1.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());

    // Create a ConfigMap and a Pod, wait for Pod Running.
    let mut data = BTreeMap::new();
    data.insert("key".to_owned(), "persisted-value".to_owned());
    let cm = CmObj(ConfigMap {
        type_meta: ConfigMap::type_meta(),
        metadata: ObjectMeta {
            name: "survive-cm".to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        },
        data: Some(data),
        ..ConfigMap::default()
    });
    let created_cm = remote1
        .create_typed(&ctx, &cm, &CreateOptions::default())
        .await
        .unwrap();
    let cm_rv = created_cm.0.metadata.resource_version.clone();
    let cm_uid = created_cm.0.metadata.uid.clone();

    let created_pod = remote1
        .create_typed(
            &ctx,
            &sample_pod("default", "survive-pod"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let pod_uid = created_pod.0.metadata.uid.clone();
    let running_before = wait_for_pod_running(
        &remote1,
        &ctx,
        "default",
        "survive-pod",
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(running_before.spec.node_name, "durable-node");

    // Clean shutdown (flushes RaftStore & releases WAL flock).
    handle1.shutdown().await.unwrap();

    // Second boot on exact same data_dir and same bind port!
    let mut cfg2 = ServerConfig::for_tests(&data_dir);
    cfg2.storage = StorageMode::Durable;
    cfg2.node_name = "durable-node".to_owned();
    cfg2.bind_addr = bound_addr;

    let restart_start = Instant::now();
    let handle2 = SingleNodeServer::start(cfg2).await.unwrap();
    let lb2 = handle2.loopback();
    let admin_ctx = RequestContext::new(Identity::apiserver());
    let _lease = wait_for_lease(&lb2, &admin_ctx, "durable-node", Duration::from_secs(2)).await;
    let restart_elapsed = restart_start.elapsed();
    assert!(
        restart_elapsed < Duration::from_secs(2),
        "restart boot-to-Ready took {restart_elapsed:?} (must be < 2.0s)"
    );

    // Verify PKI & admin.kubeconfig are byte-for-byte unchanged!
    assert_eq!(std::fs::read(pki_dir.join("ca.crt")).unwrap(), ca_before);
    assert_eq!(
        std::fs::read(pki_dir.join("admin.crt")).unwrap(),
        admin_cert_before
    );
    assert_eq!(
        std::fs::read(pki_dir.join("admin.key")).unwrap(),
        admin_key_before
    );
    assert_eq!(std::fs::read(handle2.kubeconfig_path()).unwrap(), kc_before);

    // Connect over HTTPS using the persisted admin.kubeconfig and verify durable state!
    let remote2 = RemoteClient::from_kubeconfig_file(handle2.kubeconfig_path()).unwrap();

    let node_after = remote2
        .get_typed::<NodeObj>(
            &ctx,
            NamespaceScope::Cluster,
            "durable-node",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert!(node_is_ready(&node_after.0));

    let cm_after = remote2
        .get_typed::<CmObj>(
            &ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "survive-cm",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(cm_after.0.metadata.uid, cm_uid);
    assert_eq!(
        cm_after.0.metadata.resource_version, cm_rv,
        "ConfigMap resourceVersion must be preserved across restart"
    );
    assert_eq!(
        cm_after
            .0
            .data
            .as_ref()
            .and_then(|m| m.get("key"))
            .map(String::as_str),
        Some("persisted-value")
    );

    let pod_after = remote2
        .get_typed::<PodObj>(
            &ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "survive-pod",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(pod_after.0.metadata.uid, pod_uid);
    assert_eq!(pod_after.0.spec.node_name, "durable-node");

    // Verify kubelet re-adopts/converges the survived pod to Running after restart.
    let pod_running_after = wait_for_pod_running(
        &remote2,
        &ctx,
        "default",
        "survive-pod",
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(pod_running_after.metadata.uid, pod_uid);

    // Verify default-SA controller creates `default` SA for a brand-new namespace after restart.
    let new_ns = NsObj(Namespace {
        type_meta: Namespace::type_meta(),
        metadata: ObjectMeta {
            name: "user-ns".to_owned(),
            ..ObjectMeta::default()
        },
        ..Namespace::default()
    });
    remote2
        .create_typed(&ctx, &new_ns, &CreateOptions::default())
        .await
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if remote2
            .get_typed::<SaObj>(
                &ctx,
                NamespaceScope::Namespaced("user-ns".to_owned()),
                "default",
                &GetOptions::default(),
            )
            .await
            .is_ok()
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "default SA controller did not create user-ns/default ServiceAccount"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    handle2.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_rbac_sync_updates_authorizer() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "rbac-sync-node".to_owned();

    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let lb = handle.loopback();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let admin_ctx = RequestContext::new(Identity::default());
    let alice_ctx = RequestContext::new(Identity::new("alice").with_group("system:authenticated"));

    // Initially alice cannot list ConfigMaps.
    let err = lb
        .list_typed::<CmObj>(
            &alice_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            &ListOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), Some(403));

    // Admin grants alice read access to ConfigMaps via HTTPS.
    let cr = CrObj(ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: ObjectMeta {
            name: "cm-reader".to_owned(),
            ..ObjectMeta::default()
        },
        rules: Some(vec![rk_api_rbac::PolicyRule {
            verbs: Some(vec!["get".to_owned(), "list".to_owned()]),
            api_groups: vec![String::new()],
            resources: vec!["configmaps".to_owned()],
            resource_names: Vec::new(),
            non_resource_urls: Vec::new(),
        }]),
        aggregation_rule: None,
    });
    remote
        .create_typed(&admin_ctx, &cr, &CreateOptions::default())
        .await
        .unwrap();

    let crb = CrbObj(ClusterRoleBinding {
        type_meta: ClusterRoleBinding::type_meta(),
        metadata: ObjectMeta {
            name: "alice-cm-reader".to_owned(),
            ..ObjectMeta::default()
        },
        subjects: vec![rk_api_rbac::Subject {
            kind: "User".to_owned(),
            api_group: "rbac.authorization.k8s.io".to_owned(),
            name: "alice".to_owned(),
            namespace: String::new(),
        }],
        role_ref: rk_api_rbac::RoleRef {
            api_group: "rbac.authorization.k8s.io".to_owned(),
            kind: "ClusterRole".to_owned(),
            name: "cm-reader".to_owned(),
        },
    });
    remote
        .create_typed(&admin_ctx, &crb, &CreateOptions::default())
        .await
        .unwrap();

    // Live RBAC syncer publishes the new snapshot; alice's Loopback list now succeeds!
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if lb
            .list_typed::<CmObj>(
                &alice_ctx,
                NamespaceScope::Namespaced("default".to_owned()),
                &ListOptions::default(),
            )
            .await
            .is_ok()
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "RBAC syncer did not publish alice's new ClusterRoleBinding"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    handle.shutdown().await.unwrap();
}
