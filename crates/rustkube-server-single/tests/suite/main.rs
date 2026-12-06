//! Consolidated integration test suite for `rustkube-server-single` (1 binary).
//!
//! Covers every build-graph exit criterion:
//! 1. Boot-to-Ready + Lease in `< 2.0s` on durable `RaftStore` + HTTPS `/healthz` `/livez` `/readyz` `/metrics`.
//! 2. Bootstrap namespaces, default ServiceAccounts, `kubernetes` Service, RBAC, and `0600` `admin.kubeconfig` over real mTLS HTTPS.
//! 3. Loopback authz + admission (`NodeRestriction`, `NamespaceLifecycle`, `ServiceAccount`) + structured audit enforcement.
//! 4. End-to-end single-node Pod lifecycle over HTTPS (`admin.kubeconfig`) -> `rk-scheduler` -> `rk-kubelet` -> `Running` + `Ready=True`.
//! 5. Restart durability & idempotency on durable `RaftStore` with unchanged PKI/kubeconfig and preserved `resourceVersion`.

#![allow(clippy::unwrap_used, clippy::too_many_lines, clippy::panic)]

mod conformance_controllers;
mod regress_rest_r7;
mod regress_rest_r8;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::Request;
use http_body_util::{BodyExt as _, Empty};
use hyper_util::rt::TokioIo;
use rk_api_coordination::Lease;
use rk_api_core::{
    ConfigMap, Container, EnvFromSource, LocalObjectReference, Namespace, Node,
    PersistentVolumeClaim, PersistentVolumeClaimSpec, PersistentVolumeClaimVolumeSource, Pod,
    PodSpec, Secret, SecretEnvSource, Service, ServiceAccount, Toleration, Volume,
    VolumeResourceRequirements, VolumeSource,
};
use rk_api_meta::ObjectMeta;
use rk_api_meta::wellknown::{Format, Quantity};
use rk_api_rbac::{ClusterRole, ClusterRoleBinding, Role, RoleBinding};
use rk_client_api::{
    ClientError, ContentFormat, CreateOptions, DeleteOptions, EncodedBody, GetOptions,
    GroupVersionKind, GroupVersionResource, Identity, ListOptions, NamespaceScope, ObjectRef,
    PatchBody, PatchOptions, RequestContext, ResourceObject, RkClient, Subresource, UpdateOptions,
};
use rk_client_remote::RemoteClient;
use rk_informer::ShutdownController;
use rk_kubelet::api::{NodeObj, PodObj, Typed};
use rk_raft_store::{RaftConfig, RaftStore};
use rk_store_api::{KvStore as _, Revision, TxnRequest};
use rk_wal::{Geometry, LinuxStoreConfig, SyncChoice, SyncMode};
use rustkube_server_single::authz::{
    BOOTSTRAP_VERSION_KEY, BootstrapMarker, BootstrapPhaseGate, BootstrapPlan,
    CURRENT_BOOTSTRAP_VERSION, KEY_BOOTSTRAP_MARKER, MARKER_IN_PROGRESS, MARKER_UPGRADE_PENDING,
    MARKER_V2_COMPLETE, MARKER_V3_COMPLETE, RBAC_AWAITING_BOOTSTRAP_DENY_REASON,
    RBAC_UNHEALTHY_DENY_REASON, bootstrap_cluster_role_bindings, bootstrap_cluster_roles,
    bootstrap_identity, encode_legacy_bootstrap_marker, load_rbac_from_store_consistent,
    load_rbac_snapshot_from_store, node_controller_identity, parse_bootstrap_marker,
    r1_service_account_rules, rbac_syncer_identity, serviceaccount_controller_identity,
};
use rustkube_server_single::controllers::RbacSnapshotSource;
use rustkube_server_single::pki::create_dir_all_durable_with_sync;
use rustkube_server_single::{
    AuditCompletion, AuditDecision, AuditSink, ClusterPki, DEFAULT_RUNTIME_SOCKET, ErrorKind,
    RuntimeMode, ServerConfig, ServerError, ServerHandle, SingleNodeServer, StorageMode,
    build_rt_volume_manager,
};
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
test_obj!(SecretObj, Secret, "", "v1", "secrets", "Secret", true);
test_obj!(
    PvcObj,
    PersistentVolumeClaim,
    "",
    "v1",
    "persistentvolumeclaims",
    "PersistentVolumeClaim",
    true
);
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
test_obj!(
    RoleObj,
    Role,
    "rbac.authorization.k8s.io",
    "v1",
    "roles",
    "Role",
    true
);
test_obj!(
    RoleBindingObj,
    RoleBinding,
    "rbac.authorization.k8s.io",
    "v1",
    "rolebindings",
    "RoleBinding",
    true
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

async fn raw_https_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    ca_pem: &str,
    client_cert_pem: Option<(&str, &str)>,
    extra_headers: &[(&str, &str)],
) -> Result<(u16, String), String> {
    let (status, _headers, body) =
        raw_https_exchange(addr, method, path, ca_pem, client_cert_pem, extra_headers).await?;
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

/// Like [`raw_https_request`], returning the response headers and raw body bytes.
async fn raw_https_exchange(
    addr: SocketAddr,
    method: &str,
    path: &str,
    ca_pem: &str,
    client_cert_pem: Option<(&str, &str)>,
    extra_headers: &[(&str, &str)],
) -> Result<(u16, hyper::HeaderMap, Bytes), String> {
    let ca_ders = rk_authn::decode_pem_all(ca_pem, "CERTIFICATE").map_err(|e| e.to_string())?;
    let mut roots = rustls::RootCertStore::empty();
    for der in ca_ders {
        roots
            .add(CertificateDer::from(der))
            .map_err(|e| e.to_string())?;
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots);
    let mut tls_cfg = match client_cert_pem {
        Some((cert_pem, key_pem)) => {
            let certs: Vec<CertificateDer<'static>> =
                rk_authn::decode_pem_all(cert_pem, "CERTIFICATE")
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .map(CertificateDer::from)
                    .collect();
            let key = rk_authn::decode_pem_single_secret(key_pem, "PRIVATE KEY")
                .map_err(|e| e.to_string())?;
            builder
                .with_client_auth_cert(
                    certs,
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
                )
                .map_err(|e| e.to_string())?
        }
        None => builder.with_no_client_auth(),
    };
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
    let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let server_name = ServerName::try_from("localhost").map_err(|e| e.to_string())?;
    let tls = connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| e.to_string())?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        let _ignored = conn.await;
    });
    let mut req_b = Request::builder()
        .method(method)
        .uri(path)
        .header("host", format!("127.0.0.1:{}", addr.port()));
    for (k, v) in extra_headers {
        req_b = req_b.header(*k, *v);
    }
    let req = req_b
        .body(Empty::<Bytes>::new())
        .map_err(|e| e.to_string())?;
    let resp = sender.send_request(req).await.map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| e.to_string())?
        .to_bytes();
    Ok((status, headers, body))
}

async fn raw_https_post_json(
    addr: SocketAddr,
    path: &str,
    ca_pem: &str,
    client_cert_pem: Option<(&str, &str)>,
    body: &str,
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
        .method("POST")
        .uri(path)
        .header("host", format!("127.0.0.1:{}", addr.port()))
        .header("accept", "application/json")
        .header("content-type", "application/json")
        .body(http_body_util::Full::new(Bytes::from(body.to_owned())))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

async fn raw_https_get(
    addr: SocketAddr,
    path: &str,
    ca_pem: &str,
    client_cert_pem: Option<(&str, &str)>,
) -> (u16, String) {
    raw_https_request(addr, "GET", path, ca_pem, client_cert_pem, &[])
        .await
        .unwrap()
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
        audit.iter().any(|r| r.username == "system:rk-bootstrap"
            && r.verb == "create"
            && r.resource == "namespaces"
            && r.decision == AuditDecision::Allow
            && r.status_code == 201),
        "bootstrap writes must be audited under least-privilege system:rk-bootstrap"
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

// ===========================================================================
// Astra 6.2 R1 Regression Tests (7 P1 + 9 P2 = 16 dedicated tests)
// ===========================================================================

/// [P1-1] Default runtime socket matches `rustkube-kubelet-rt` (`/run/rustkube/rt.sock`),
/// `/readyz` returns `503` throughout startup until Node is Ready=True, and readiness
/// timeout (e.g. unavailable `rustkube-rt` socket) returns `Err(...)` with clean cleanup.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_1_readiness_503_timeout_error_and_default_runtime_socket() {
    assert_eq!(DEFAULT_RUNTIME_SOCKET, "/run/rustkube/rt.sock");
    assert_eq!(
        rustkube_kubelet_rt::RtRuntimeConfig::default().socket,
        std::path::PathBuf::from(DEFAULT_RUNTIME_SOCKET)
    );

    let dir = TempDir::new().unwrap();
    let free_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let bind_addr: SocketAddr = format!("127.0.0.1:{free_port}").parse().unwrap();

    // Pre-bootstrap PKI so our probe task has the CA + admin cert to hit `/readyz` mid-startup.
    let mut pre_cfg = ServerConfig::for_tests(dir.path());
    pre_cfg.bind_addr = bind_addr;
    let pre_pki = ClusterPki::load_or_bootstrap(&pre_cfg).unwrap();
    let ca_pem = pre_pki.ca_cert_pem().to_owned();
    let admin_kc = pre_pki.admin_kubeconfig(&format!("https://127.0.0.1:{free_port}"));

    let mut rt_cfg = ServerConfig::for_tests(dir.path());
    rt_cfg.storage = StorageMode::Durable;
    rt_cfg.bind_addr = bind_addr;
    rt_cfg.metrics_bind_addr = None;
    rt_cfg.runtime = RuntimeMode::Rt {
        socket: dir.path().join("missing-rt.sock"),
    };
    rt_cfg.startup_timeout = Duration::from_millis(800);

    let probe_ca = ca_pem.clone();
    let probe_cert = admin_kc.client_cert_pem.clone();
    let probe_key = admin_kc.client_key_pem.to_string();
    let probe_task = tokio::spawn(async move {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok((code, _body)) = raw_https_request(
                bind_addr,
                "GET",
                "/readyz",
                &probe_ca,
                Some((&probe_cert, &probe_key)),
                &[],
            )
            .await
            {
                return Some(code);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        None
    });

    let err = SingleNodeServer::start(rt_cfg)
        .await
        .expect_err("startup MUST fail with Err on unavailable runtime socket / readiness timeout");
    assert_eq!(
        err.kind(),
        ErrorKind::Kubelet,
        "expected Kubelet timeout error, got {err}"
    );
    assert!(
        err.message().contains("timed out"),
        "expected timeout message, got: {}",
        err.message()
    );

    let saw_readyz_code = probe_task.await.unwrap();
    assert_eq!(
        saw_readyz_code,
        Some(503),
        "/readyz must return 503 while server startup has not reached Ready=True"
    );

    // Verify clean shutdown released the durable WAL lock by booting cleanly on the same data_dir.
    let mut ok_cfg = ServerConfig::for_tests(dir.path());
    ok_cfg.storage = StorageMode::Durable;
    let handle = SingleNodeServer::start(ok_cfg).await.unwrap();
    handle.shutdown().await.unwrap();
}

/// [P1-2] External HTTPS listeners do NOT serve traffic while only compiled bootstrap
/// defaults are loaded: a persisted restriction on a built-in ClusterRole is enforced
/// with `403` from the very first external HTTPS request after restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_2_persisted_rbac_restriction_enforced_from_first_https_request() {
    let dir = TempDir::new().unwrap();
    let mut cfg1 = ServerConfig::for_tests(dir.path());
    cfg1.storage = StorageMode::Durable;
    let handle1 = SingleNodeServer::start(cfg1).await.unwrap();
    let bound_addr = handle1.local_addr();
    let ca_pem = handle1.pki().ca_cert_pem().to_owned();

    let alice_cert = handle1
        .pki()
        .issue_client_cert("alice", vec!["system:authenticated".to_owned()])
        .unwrap();
    let alice_creds = (alice_cert.cert_pem.clone(), alice_cert.key_pem.to_string());

    // Before restriction, built-in `system:discovery` grants `system:authenticated` GET `/apis`.
    let (code_before, _) = raw_https_get(
        bound_addr,
        "/apis",
        &ca_pem,
        Some((&alice_creds.0, &alice_creds.1)),
    )
    .await;
    assert_eq!(
        code_before, 200,
        "alice should initially be allowed GET /apis"
    );

    // Persist a restriction removing `/apis` from built-in `ClusterRole/system:discovery`.
    let remote = RemoteClient::from_kubeconfig_file(handle1.kubeconfig_path()).unwrap();
    let admin_ctx = RequestContext::new(Identity::default());
    let mut discovery_cr = remote
        .get_typed::<CrObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:discovery",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    discovery_cr.0.rules = Some(Vec::new());
    remote
        .update_typed(&admin_ctx, &discovery_cr, &UpdateOptions::default())
        .await
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let (code, _) = raw_https_get(
            bound_addr,
            "/apis",
            &ca_pem,
            Some((&alice_creds.0, &alice_creds.1)),
        )
        .await;
        if code == 403 {
            break;
        }
        assert!(Instant::now() < deadline, "restriction did not take effect");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    handle1.shutdown().await.unwrap();

    // Restart on the exact same data_dir and bind_addr, racing external HTTPS requests
    // as `alice` to guarantee the VERY FIRST accepted HTTPS request returns 403 (never 200!).
    let mut cfg2 = ServerConfig::for_tests(dir.path());
    cfg2.storage = StorageMode::Durable;
    cfg2.bind_addr = bound_addr;

    let probe_ca = ca_pem.clone();
    let probe_cert = alice_creds.0.clone();
    let probe_key = alice_creds.1.clone();
    let racer = tokio::spawn(async move {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok((code, _)) = raw_https_request(
                bound_addr,
                "GET",
                "/apis",
                &probe_ca,
                Some((&probe_cert, &probe_key)),
                &[],
            )
            .await
            {
                return code;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("never connected to restarted server");
    });

    let handle2 = SingleNodeServer::start(cfg2).await.unwrap();
    let first_code = racer.await.unwrap();
    assert_eq!(
        first_code, 403,
        "persisted RBAC restriction MUST be enforced as 403 from the very first HTTPS request"
    );
    handle2.shutdown().await.unwrap();
}

/// [P1-3] Deleting a bootstrap ClusterRoleBinding persists across restart and never
/// survives in the live authorizer (empty initial cache + single-revision consistent sync).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_3_deleted_bootstrap_binding_never_survives_restart_and_consistent_rbac_sync() {
    let dir = TempDir::new().unwrap();
    let mut cfg1 = ServerConfig::for_tests(dir.path());
    cfg1.storage = StorageMode::Durable;
    let handle1 = SingleNodeServer::start(cfg1).await.unwrap();

    let remote1 = RemoteClient::from_kubeconfig_file(handle1.kubeconfig_path()).unwrap();
    let admin_ctx = RequestContext::new(Identity::default());
    let alice = handle1
        .pki()
        .issue_client_cert("alice", vec!["system:authenticated".to_owned()])
        .unwrap();
    let alice_creds = (alice.cert_pem.clone(), alice.key_pem.to_string());
    let ca_pem = handle1.pki().ca_cert_pem().to_owned();

    remote1
        .delete_typed::<CrbObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:discovery",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let (code, _) = raw_https_get(
            handle1.local_addr(),
            "/apis",
            &ca_pem,
            Some((&alice_creds.0, &alice_creds.1)),
        )
        .await;
        if code == 403 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "live RBAC sync did not drop deleted binding"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    handle1.shutdown().await.unwrap();

    let mut cfg2 = ServerConfig::for_tests(dir.path());
    cfg2.storage = StorageMode::Durable;
    let handle2 = SingleNodeServer::start(cfg2).await.unwrap();
    let (code_after, _) = raw_https_get(
        handle2.local_addr(),
        "/apis",
        &ca_pem,
        Some((&alice_creds.0, &alice_creds.1)),
    )
    .await;
    assert_eq!(
        code_after, 403,
        "deleted bootstrap binding must NOT survive restart into live authorizer"
    );

    let remote2 = RemoteClient::from_kubeconfig_file(handle2.kubeconfig_path()).unwrap();
    let get_err = remote2
        .get_typed::<CrbObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:discovery",
            &GetOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        get_err.status_code(),
        Some(404),
        "deleted bootstrap binding must remain 404 after restart"
    );

    let fresh_store = rk_authz::SnapshotStore::new(rk_authz::RbacObjectCache::new().compile());
    let cache = Box::pin(rustkube_server_single::bootstrap::refresh_rbac_snapshot(
        &handle2.loopback(),
        &fresh_store,
    ))
    .await
    .unwrap();
    let snap = cache.compile();
    let groups = ["system:authenticated".to_owned()];
    let user = rk_authz::UserInfo::new("alice", &groups);
    let req = rk_authz::AuthzRequest {
        user,
        verb: "get",
        namespace: "",
        target: rk_authz::Target::NonResource { path: "/apis" },
    };
    assert_ne!(
        snap.authorize(&req),
        rk_authz::Decision::Allow,
        "consistent single-RV snapshot must not grant deleted system:discovery binding"
    );

    handle2.shutdown().await.unwrap();
}

/// [P1-4] Least-privilege internal identities (no `system:masters` bypass) and
/// node-scoped Secret authorization (allowing ONLY Secrets bound to Pods on `<node-name>`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_4_least_privilege_internal_identities_and_node_secret_scoping() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "scoped-node".to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();

    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let admin_ctx = RequestContext::new(Identity::default());
    let lb = handle.loopback();

    for name in ["bound-secret", "unbound-secret"] {
        let sec = SecretObj(Secret {
            type_meta: Secret::type_meta(),
            metadata: ObjectMeta {
                name: name.to_owned(),
                namespace: "default".to_owned(),
                ..ObjectMeta::default()
            },
            ..Secret::default()
        });
        remote
            .create_typed(&admin_ctx, &sec, &CreateOptions::default())
            .await
            .unwrap();
    }

    let mut pod = sample_pod("default", "secret-consumer");
    pod.0.spec.containers.as_mut().unwrap()[0].env_from = vec![EnvFromSource {
        secret_ref: Some(Box::new(SecretEnvSource {
            local_object_reference: LocalObjectReference {
                name: "bound-secret".to_owned(),
            },
            optional: None,
        })),
        ..EnvFromSource::default()
    }];
    remote
        .create_typed(&admin_ctx, &pod, &CreateOptions::default())
        .await
        .unwrap();
    let _running = wait_for_pod_running(
        &remote,
        &admin_ctx,
        "default",
        "secret-consumer",
        Duration::from_secs(5),
    )
    .await;

    // 1. `system:kube-scheduler` cannot read Secrets -> 403.
    let sched_ctx = RequestContext::new(Identity::kube_scheduler());
    assert_eq!(
        lb.get_typed::<SecretObj>(
            &sched_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "unbound-secret",
            &GetOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403),
        "system:kube-scheduler must be denied Secret reads"
    );

    // 2. `system:node:scoped-node` CAN get `bound-secret`, CANNOT get `unbound-secret`, CANNOT list Secrets.
    let node_ctx = RequestContext::new(Identity::node("scoped-node").unwrap());
    let got_bound = lb
        .get_typed::<SecretObj>(
            &node_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "bound-secret",
            &GetOptions::default(),
        )
        .await;
    assert!(
        got_bound.is_ok(),
        "system:node:scoped-node must be allowed to read a Secret referenced by a Pod bound to it: {got_bound:?}"
    );
    assert_eq!(
        lb.get_typed::<SecretObj>(
            &node_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "unbound-secret",
            &GetOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403),
        "system:node:scoped-node must be denied reading an unbound Secret"
    );
    assert_eq!(
        lb.list_typed::<SecretObj>(
            &node_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            &ListOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403),
        "system:node:scoped-node must be denied listing Secrets"
    );

    // 3. `system:controller:node-controller` cannot read Secrets or create Pods -> 403.
    let nc_ctx = RequestContext::new(node_controller_identity());
    assert_eq!(
        lb.get_typed::<SecretObj>(
            &nc_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "unbound-secret",
            &GetOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403)
    );
    assert_eq!(
        lb.create_typed(
            &nc_ctx,
            &sample_pod("default", "nc-denied"),
            &CreateOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403)
    );

    // 4. `system:controller:serviceaccount-controller` cannot read Secrets, delete SAs, or create Pods -> 403.
    let sa_ctx = RequestContext::new(serviceaccount_controller_identity());
    assert_eq!(
        lb.list_typed::<SecretObj>(&sa_ctx, NamespaceScope::Cluster, &ListOptions::default())
            .await
            .unwrap_err()
            .status_code(),
        Some(403)
    );
    assert_eq!(
        lb.delete_typed::<SaObj>(
            &sa_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "default",
            &DeleteOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403)
    );
    assert_eq!(
        lb.create_typed(
            &sa_ctx,
            &sample_pod("default", "sa-denied"),
            &CreateOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403)
    );

    // 5. `system:rk-rbac-syncer` is read-only on RBAC: cannot mutate ClusterRoles or read Secrets/Pods -> 403.
    let syncer_ctx = RequestContext::new(rbac_syncer_identity());
    assert_eq!(
        lb.delete_typed::<CrObj>(
            &syncer_ctx,
            NamespaceScope::Cluster,
            "view",
            &DeleteOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403)
    );
    assert_eq!(
        lb.get_typed::<SecretObj>(
            &syncer_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "unbound-secret",
            &GetOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403)
    );
    assert_eq!(
        lb.list_typed::<PodObj>(
            &syncer_ctx,
            NamespaceScope::Cluster,
            &ListOptions::default()
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403)
    );

    // 6. `system:rk-bootstrap` post-startup cannot mutate RBAC or read Secrets -> 403.
    let boot_ctx = RequestContext::new(bootstrap_identity());
    assert_eq!(
        lb.delete_typed::<CrObj>(
            &boot_ctx,
            NamespaceScope::Cluster,
            "view",
            &DeleteOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403)
    );
    assert_eq!(
        lb.get_typed::<SecretObj>(
            &boot_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "unbound-secret",
            &GetOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403)
    );

    handle.shutdown().await.unwrap();
}

/// [P1-5] Production `RuntimeMode::Rt` constructs `HostVolumeManager` with
/// memory-backed (`tmpfs`) pod volumes enabled (`memory_backed = true`).
#[test]
fn p1_5_rt_mode_enables_memory_backed_tmpfs_volumes() {
    let dir = TempDir::new().unwrap();
    let cfg = ServerConfig::new(dir.path());
    assert!(matches!(cfg.runtime, RuntimeMode::Rt { .. }));
    let mgr = build_rt_volume_manager(&cfg);
    let dbg = format!("{mgr:?}");
    assert!(
        dbg.contains("memory_backed: true"),
        "production Rt HostVolumeManager must enable memory_backed (tmpfs) volumes, got: {dbg}"
    );
}

/// [P1-6] State directories are `0700` and RaftStore checkpoint files containing
/// Secrets are created with mode `0600` (even under ambient `umask 022`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_6_private_0700_state_dirs_and_0600_checkpoint_files() {
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().join("state-root");
    let mut cfg = ServerConfig::for_tests(&data_dir);
    cfg.storage = StorageMode::Durable;

    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());

    let mut sdata = BTreeMap::new();
    sdata.insert("token".to_owned(), Some(b"super-secret-value".to_vec()));
    let secret = SecretObj(Secret {
        type_meta: Secret::type_meta(),
        metadata: ObjectMeta {
            name: "ckpt-secret".to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        },
        data: Some(sdata),
        ..Secret::default()
    });
    remote
        .create_typed(&ctx, &secret, &CreateOptions::default())
        .await
        .unwrap();
    let ckpt_idx = handle.store().checkpoint().await.unwrap();
    assert!(ckpt_idx > 0, "checkpoint must publish a non-zero index");

    for d in [
        data_dir.clone(),
        data_dir.join("pki"),
        data_dir.join("store"),
        data_dir.join("store/wal"),
        data_dir.join("store/checkpoints"),
    ] {
        let mode = std::fs::symlink_metadata(&d).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "state dir {} must be mode 0700", d.display());
    }

    let mut found_ckpt = false;
    for entry in std::fs::read_dir(data_dir.join("store/checkpoints")).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        if name.to_string_lossy().ends_with(".chk") {
            let mode = std::fs::symlink_metadata(entry.path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode,
                0o600,
                "checkpoint file {} must be mode 0600",
                entry.path().display()
            );
            found_ckpt = true;
        }
    }
    assert!(found_ckpt, "expected at least one .chk checkpoint file");

    for entry in std::fs::read_dir(data_dir.join("store/wal")).unwrap() {
        let entry = entry.unwrap();
        if entry.file_name().to_string_lossy().ends_with(".wal") {
            let mode = std::fs::symlink_metadata(entry.path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode & 0o077,
                0,
                "WAL segment {} must have no group/world permissions (got {:04o})",
                entry.path().display(),
                mode
            );
        }
    }

    handle.shutdown().await.unwrap();
}

/// [P1-7] Reused PKI private keys and `admin.kubeconfig` validate permissions
/// (`0600`) and file type (regular file, never symlink), removing the unvalidated
/// byte-equality fast path.
#[test]
fn p1_7_validates_perms_and_file_type_on_pki_keys_and_kubeconfig() {
    let dir = TempDir::new().unwrap();
    let cfg = ServerConfig::for_tests(dir.path());
    let pki = ClusterPki::load_or_bootstrap(&cfg).unwrap();
    let pki_dir = cfg.pki_dir();

    // 1. Group/world-readable `0644` private key MUST be rejected fail-closed.
    for key_name in ["ca.key", "apiserver.key", "admin.key", "sa.key"] {
        let key_path = pki_dir.join(key_name);
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = ClusterPki::load_or_bootstrap(&cfg).expect_err("0644 private key must fail");
        assert_eq!(err.kind(), ErrorKind::Pki, "{key_name}: {err}");
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    // 2. Symlink private key MUST be rejected fail-closed.
    let decoy = dir.path().join("decoy.key");
    std::fs::write(&decoy, std::fs::read(pki_dir.join("sa.key")).unwrap()).unwrap();
    std::fs::set_permissions(&decoy, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::remove_file(pki_dir.join("sa.key")).unwrap();
    std::os::unix::fs::symlink(&decoy, pki_dir.join("sa.key")).unwrap();
    let err = ClusterPki::load_or_bootstrap(&cfg).expect_err("symlink private key must fail");
    assert_eq!(err.kind(), ErrorKind::Pki);
    std::fs::remove_file(pki_dir.join("sa.key")).unwrap();
    std::fs::copy(&decoy, pki_dir.join("sa.key")).unwrap();
    std::fs::set_permissions(
        pki_dir.join("sa.key"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();

    // 3. `0644` `admin.kubeconfig` with IDENTICAL YAML bytes must NOT be skipped;
    // it must be atomically secured back to `0600`.
    let kc_path = cfg.kubeconfig_path();
    let url = "https://127.0.0.1:6443";
    pki.write_admin_kubeconfig(&kc_path, url).unwrap();
    std::fs::set_permissions(&kc_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    pki.write_admin_kubeconfig(&kc_path, url).unwrap();
    let mode = std::fs::symlink_metadata(&kc_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        mode, 0o600,
        "0644 admin.kubeconfig with identical bytes must be atomically secured to 0600"
    );

    // 4. Symlink `admin.kubeconfig` MUST be rejected fail-closed.
    let target = dir.path().join("other.kubeconfig");
    std::fs::write(&target, std::fs::read(&kc_path).unwrap()).unwrap();
    std::fs::remove_file(&kc_path).unwrap();
    std::os::unix::fs::symlink(&target, &kc_path).unwrap();
    let err = pki
        .write_admin_kubeconfig(&kc_path, url)
        .expect_err("symlink admin.kubeconfig must fail");
    assert_eq!(err.kind(), ErrorKind::Pki);
}

/// [P2-1] Full leaf cert validation (CA signature, key-pair match, SANs, admin
/// CN/O identity) on PKI reuse, plus IPv6 bracketing for `--advertise-host`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2_1_leaf_cert_san_keypair_identity_and_ipv6_url_validation() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.advertise_host = Some("127.0.0.1".to_owned());
    let _pki1 = ClusterPki::load_or_bootstrap(&cfg).unwrap();
    let cert_v1 = std::fs::read(cfg.pki_dir().join("apiserver.crt")).unwrap();

    // 1. Changing `--advertise-host` forces serving leaf regeneration with the new DNS SAN.
    cfg.advertise_host = Some("api.cluster.local".to_owned());
    let pki2 = ClusterPki::load_or_bootstrap(&cfg).unwrap();
    let cert_v2 = std::fs::read(cfg.pki_dir().join("apiserver.crt")).unwrap();
    assert_ne!(
        cert_v1, cert_v2,
        "apiserver.crt must regenerate when required SANs change"
    );
    let cert_ders =
        rk_authn::decode_pem_all(&String::from_utf8(cert_v2).unwrap(), "CERTIFICATE").unwrap();
    let parsed = rk_authn::parse_certificate(&cert_ders[0]).unwrap();
    assert!(
        parsed.dns_names.iter().any(|d| d == "api.cluster.local"),
        "regenerated apiserver.crt must include updated advertise_host SAN"
    );

    // 2. Mismatched `apiserver.key` triggers atomic leaf regeneration.
    let rogue = pki2
        .issue_client_cert("rogue", vec!["system:authenticated".to_owned()])
        .unwrap();
    let key_path = cfg.pki_dir().join("apiserver.key");
    std::fs::write(&key_path, rogue.key_pem.as_bytes()).unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let cert_before_mismatch = std::fs::read(cfg.pki_dir().join("apiserver.crt")).unwrap();
    let _pki3 = ClusterPki::load_or_bootstrap(&cfg).unwrap();
    let cert_after_mismatch = std::fs::read(cfg.pki_dir().join("apiserver.crt")).unwrap();
    assert_ne!(
        cert_before_mismatch, cert_after_mismatch,
        "mismatched apiserver cert/key pair must be regenerated"
    );

    // 3. Reused `admin.crt`+`admin.key` with wrong CN/O (`CN=rogue`) must be rejected
    // and regenerated as `CN=kubernetes-admin, O=system:masters`.
    let admin_cert_path = cfg.pki_dir().join("admin.crt");
    let admin_key_path = cfg.pki_dir().join("admin.key");
    std::fs::write(&admin_cert_path, rogue.cert_pem.as_bytes()).unwrap();
    std::fs::write(&admin_key_path, rogue.key_pem.as_bytes()).unwrap();
    std::fs::set_permissions(&admin_key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let pki4 = ClusterPki::load_or_bootstrap(&cfg).unwrap();
    let kc = pki4.admin_kubeconfig("https://127.0.0.1:6443");
    let verified = kc.verify(&rk_authn::SystemClock).unwrap();
    assert_eq!(verified.username, "kubernetes-admin");
    assert!(verified.groups.iter().any(|g| g == "system:masters"));

    // 4. Bare IPv6 `--advertise-host ::1` is bracketed in `server_url()` and `admin.kubeconfig`.
    let dir6 = TempDir::new().unwrap();
    let mut cfg6 = ServerConfig::for_tests(dir6.path());
    cfg6.storage = StorageMode::Ephemeral;
    cfg6.advertise_host = Some("::1".to_owned());
    let handle6 = SingleNodeServer::start(cfg6).await.unwrap();
    let expected_url = format!("https://[::1]:{}", handle6.local_addr().port());
    assert_eq!(handle6.server_url(), expected_url);
    let kc_yaml = std::fs::read_to_string(handle6.kubeconfig_path()).unwrap();
    let parsed_kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    assert_eq!(parsed_kc.server_url, expected_url);
    handle6.shutdown().await.unwrap();
}

/// [P2-2] Concurrent PKI initialization is serialized via `.init.lock`, and an
/// interrupted first CA bootstrap (`ca.key` without `ca.crt`) recovers cleanly
/// while missing `ca.key` with existing `ca.crt` fails closed.
#[test]
fn p2_2_serialized_pki_init_and_interrupted_ca_recovery() {
    let dir = TempDir::new().unwrap();
    let cfg = ServerConfig::for_tests(dir.path());

    let mut threads = Vec::new();
    for _ in 0..6 {
        let c = cfg.clone();
        threads.push(std::thread::spawn(move || {
            let pki = ClusterPki::load_or_bootstrap(&c).unwrap();
            (pki.ca_cert_der().to_vec(), pki.admin_cert_pem().to_owned())
        }));
    }
    let results: Vec<(Vec<u8>, String)> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    for (ca, admin) in &results[1..] {
        assert_eq!(ca, &results[0].0, "concurrent PKI init must produce one CA");
        assert_eq!(
            admin, &results[0].1,
            "concurrent PKI init must produce one admin cert"
        );
    }

    let dir2 = TempDir::new().unwrap();
    let cfg2 = ServerConfig::for_tests(dir2.path());
    let pki_dir2 = cfg2.pki_dir();
    std::fs::create_dir_all(&pki_dir2).unwrap();
    std::fs::set_permissions(&pki_dir2, std::fs::Permissions::from_mode(0o700)).unwrap();
    let orphan_key = pki_dir2.join("ca.key");
    std::fs::write(&orphan_key, b"orphan-interrupted-key").unwrap();
    std::fs::set_permissions(&orphan_key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let recovered = ClusterPki::load_or_bootstrap(&cfg2).unwrap();
    assert!(!recovered.ca_cert_der().is_empty());

    std::fs::remove_file(pki_dir2.join("ca.key")).unwrap();
    let err =
        ClusterPki::load_or_bootstrap(&cfg2).expect_err("ca.crt without ca.key must fail closed");
    assert_eq!(err.kind(), ErrorKind::Pki);
}

/// [P2-3] Durable top-down ancestor directory creation for nested `--data-dir`
/// and external `--kubeconfig` paths.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2_3_durable_ancestor_dir_creation_for_data_and_kubeconfig() {
    let dir = TempDir::new().unwrap();
    let nested_data = dir.path().join("deep/a/b/data");
    let nested_kc = dir.path().join("ext/x/y/admin.kubeconfig");

    let mut cfg = ServerConfig::for_tests(&nested_data);
    cfg.storage = StorageMode::Ephemeral;
    cfg.kubeconfig_out = Some(nested_kc.clone());

    let handle = SingleNodeServer::start(cfg).await.unwrap();
    assert!(nested_kc.is_file());
    for d in [
        dir.path().join("deep"),
        dir.path().join("deep/a"),
        dir.path().join("deep/a/b"),
        nested_data.clone(),
        dir.path().join("ext"),
        dir.path().join("ext/x"),
        dir.path().join("ext/x/y"),
    ] {
        let mode = std::fs::symlink_metadata(&d).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "ancestor dir {} must be 0700", d.display());
    }
    let kc_mode = std::fs::symlink_metadata(&nested_kc)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(kc_mode, 0o600);
    handle.shutdown().await.unwrap();
}

/// [P2-4] Complete single-event request-outcome auditing (401, 405, 403, 413,
/// admission-denied Loopback writes with separate authz decision vs outcome)
/// and tracked audit-file write error reporting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2_4_complete_request_outcome_auditing_metrics_and_write_error_tracking() {
    let dir = TempDir::new().unwrap();
    let audit_path = dir.path().join("audit.jsonl");
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.audit_log_path = Some(audit_path.clone());

    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin_creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    let alice = handle
        .pki()
        .issue_client_cert("alice", vec!["system:authenticated".to_owned()])
        .unwrap();
    let alice_creds = Some((alice.cert_pem.as_str(), alice.key_pem.as_str()));

    let (code_401, _) = raw_https_get(handle.local_addr(), "/api/v1/nodes", &ca_pem, None).await;
    assert_eq!(code_401, 401);

    let (code_405, _) = raw_https_request(
        handle.local_addr(),
        "POST",
        "/metrics",
        &ca_pem,
        admin_creds,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(code_405, 405);

    let (code_403, _) = raw_https_get(handle.local_addr(), "/metrics", &ca_pem, alice_creds).await;
    assert_eq!(code_403, 403);

    let (code_413, _) = raw_https_request(
        handle.local_addr(),
        "POST",
        "/api/v1/namespaces/default/configmaps",
        &ca_pem,
        admin_creds,
        &[("content-length", "10000000")],
    )
    .await
    .unwrap();
    assert_eq!(code_413, 413);

    let lb = handle.loopback();
    let admin_ctx = RequestContext::new(Identity::apiserver());
    let mut bad_sa_pod = sample_pod("default", "audit-admission-denied");
    bad_sa_pod.0.spec.service_account_name = "missing-sa-for-audit".to_owned();
    let adm_err = lb
        .create_typed(&admin_ctx, &bad_sa_pod, &CreateOptions::default())
        .await
        .unwrap_err();
    assert_eq!(adm_err.status_code(), Some(403));

    let records = handle.audit().snapshot();
    assert!(
        records.iter().any(|r| r.username == "system:anonymous"
            && r.path == "/api/v1/nodes"
            && r.decision == AuditDecision::NotEvaluated
            && r.status_code == 401),
        "anonymous 401 must be audited"
    );
    assert!(
        records.iter().any(|r| r.path == "/metrics"
            && r.decision == AuditDecision::NotEvaluated
            && r.status_code == 405),
        "/metrics 405 must be audited"
    );
    assert!(
        records.iter().any(|r| r.username == "alice"
            && r.path == "/metrics"
            && r.decision == AuditDecision::Deny
            && r.status_code == 403),
        "unauthorized /metrics 403 must be audited"
    );
    assert!(
        records
            .iter()
            .any(|r| r.path == "/api/v1/namespaces/default/configmaps"
                && r.decision == AuditDecision::NotEvaluated
                && r.status_code == 413),
        "oversized-body 413 must be audited"
    );
    assert!(
        records.iter().any(|r| r.username == "system:apiserver"
            && r.resource == "pods"
            && r.verb == "create"
            && r.decision == AuditDecision::Allow
            && r.status_code == 403),
        "admission-denied Loopback write must record authz Allow separately from outcome 403"
    );

    let ro_path = dir.path().join("readonly-audit.jsonl");
    std::fs::write(&ro_path, b"").unwrap();
    let ro_file = std::fs::File::open(&ro_path).unwrap();
    let err_sink = AuditSink::with_file(16, ro_file);
    assert_eq!(err_sink.write_errors(), 0);
    err_sink.record_completion(AuditCompletion {
        username: "test".to_owned(),
        groups: Vec::new(),
        verb: "get".to_owned(),
        resource_request: false,
        api_group: String::new(),
        resource: String::new(),
        subresource: String::new(),
        namespace: String::new(),
        name: String::new(),
        path: "/healthz".to_owned(),
        decision: AuditDecision::Allow,
        status_code: 200,
        duration: Duration::from_micros(42),
        reason: String::new(),
    });
    assert_eq!(
        err_sink.write_errors(),
        1,
        "audit file write errors must be counted and surfaced"
    );
    assert!(err_sink.last_write_error().is_some());

    handle.shutdown().await.unwrap();
}

/// [P2-5] `--service-cidr` must match `rk-apiserver`'s allocator range (`10.96.0.0/12`),
/// and persisted `default/kubernetes` Service `clusterIP`, `port`, `targetPort`, and
/// `protocol` are validated/reconciled on restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2_5_service_cidr_validation_and_persisted_kubernetes_service_check() {
    let dir = TempDir::new().unwrap();
    let mut bad_cfg = ServerConfig::for_tests(dir.path());
    bad_cfg.service_cidr = "10.100.0.0/16".parse().unwrap();
    assert_eq!(
        bad_cfg.validate().unwrap_err().kind(),
        ErrorKind::Config,
        "unsupported sub-CIDR must be rejected at config validation"
    );

    let mut cfg1 = ServerConfig::for_tests(dir.path());
    cfg1.storage = StorageMode::Durable;
    let handle1 = SingleNodeServer::start(cfg1).await.unwrap();
    let remote1 = RemoteClient::from_kubeconfig_file(handle1.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());

    let mut svc = remote1
        .get_typed::<SvcObj>(
            &ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "kubernetes",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    svc.0.spec.ports[0].port = 8443;
    svc.0.spec.ports[0].protocol = "UDP".to_owned();
    remote1
        .update_typed(&ctx, &svc, &UpdateOptions::default())
        .await
        .unwrap();
    handle1.shutdown().await.unwrap();

    let mut cfg2 = ServerConfig::for_tests(dir.path());
    cfg2.storage = StorageMode::Durable;
    let handle2 = SingleNodeServer::start(cfg2).await.unwrap();
    let remote2 = RemoteClient::from_kubeconfig_file(handle2.kubeconfig_path()).unwrap();
    let svc2 = remote2
        .get_typed::<SvcObj>(
            &ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "kubernetes",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(svc2.0.spec.cluster_ip, "10.96.0.1");
    assert_eq!(svc2.0.spec.ports[0].port, 443);
    assert_eq!(svc2.0.spec.ports[0].protocol, "TCP");
    assert_eq!(
        svc2.0.spec.ports[0].target_port,
        rk_api_meta::IntOrString::from_int(i32::from(handle2.local_addr().port()))
    );

    remote2
        .delete_typed::<SvcObj>(
            &ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "kubernetes",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    let mut wrong_svc = svc2;
    wrong_svc.0.metadata.resource_version.clear();
    wrong_svc.0.metadata.uid.clear();
    wrong_svc.0.spec.cluster_ip = "10.96.0.99".to_owned();
    wrong_svc.0.spec.cluster_ips = vec!["10.96.0.99".to_owned()];
    remote2
        .create_typed(&ctx, &wrong_svc, &CreateOptions::default())
        .await
        .unwrap();
    handle2.shutdown().await.unwrap();

    let mut cfg3 = ServerConfig::for_tests(dir.path());
    cfg3.storage = StorageMode::Durable;
    let err = SingleNodeServer::start(cfg3)
        .await
        .expect_err("persisted default/kubernetes Service with wrong ClusterIP must fail closed");
    assert_eq!(err.kind(), ErrorKind::Bootstrap);
}

/// [P2-6] Restarting with a different `--node-name` reconciles
/// `ClusterRoleBinding/system:node` so stale previous node subjects are removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2_6_reconciles_system_node_subject_on_node_name_change() {
    let dir = TempDir::new().unwrap();
    let mut cfg1 = ServerConfig::for_tests(dir.path());
    cfg1.storage = StorageMode::Durable;
    cfg1.node_name = "node-alpha".to_owned();
    let handle1 = SingleNodeServer::start(cfg1).await.unwrap();
    handle1.shutdown().await.unwrap();

    let mut cfg2 = ServerConfig::for_tests(dir.path());
    cfg2.storage = StorageMode::Durable;
    cfg2.node_name = "node-beta".to_owned();
    let handle2 = SingleNodeServer::start(cfg2).await.unwrap();

    let remote2 = RemoteClient::from_kubeconfig_file(handle2.kubeconfig_path()).unwrap();
    let admin_ctx = RequestContext::new(Identity::default());
    let crb = remote2
        .get_typed::<CrbObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:node",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert!(
        crb.0
            .subjects
            .iter()
            .any(|s| s.kind == "User" && s.name == "system:node:node-beta"),
        "active node subject must be bound"
    );
    assert!(
        !crb.0
            .subjects
            .iter()
            .any(|s| s.kind == "User" && s.name == "system:node:node-alpha"),
        "stale previous node subject must be removed on node-name change"
    );

    let stale_ctx = RequestContext::new(Identity::node("node-alpha").unwrap());
    let err = handle2
        .loopback()
        .list_typed::<NodeObj>(&stale_ctx, NamespaceScope::Cluster, &ListOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), Some(403));

    handle2.shutdown().await.unwrap();
}

/// [P2-7] Node controller reconciles `node.kubernetes.io/not-ready:NoSchedule`
/// bidirectionally: adds when `Ready=False`/`Unknown` and removes when `Ready=True`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2_7_bidirectional_not_ready_taint_reconciliation() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "taint-node".to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();

    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());

    let mut node = remote
        .get_typed::<NodeObj>(
            &ctx,
            NamespaceScope::Cluster,
            "taint-node",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert!(node_is_ready(&node.0));
    assert!(
        !rustkube_server_single::controllers::node_has_not_ready_taint(&node.0),
        "Ready=True node must not carry not-ready taint"
    );

    for c in &mut node.0.status.conditions {
        if c.type_ == "Ready" {
            c.status = "False".to_owned();
        }
    }
    let body = node.encode(ContentFormat::Protobuf).unwrap();
    let node_ref = ObjectRef::new(NodeObj::gvr(), NamespaceScope::Cluster, "taint-node");
    remote
        .update_subresource(
            &ctx,
            &node_ref,
            &Subresource::Status,
            body,
            &UpdateOptions::default(),
        )
        .await
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let cur = remote
            .get_typed::<NodeObj>(
                &ctx,
                NamespaceScope::Cluster,
                "taint-node",
                &GetOptions::default(),
            )
            .await
            .unwrap();
        if rustkube_server_single::controllers::node_has_not_ready_taint(&cur.0) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "node controller did not add not-ready:NoSchedule taint when Ready=False"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let mut node_again = remote
        .get_typed::<NodeObj>(
            &ctx,
            NamespaceScope::Cluster,
            "taint-node",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    for c in &mut node_again.0.status.conditions {
        if c.type_ == "Ready" {
            c.status = "True".to_owned();
        }
    }
    let body2 = node_again.encode(ContentFormat::Protobuf).unwrap();
    remote
        .update_subresource(
            &ctx,
            &node_ref,
            &Subresource::Status,
            body2,
            &UpdateOptions::default(),
        )
        .await
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let cur = remote
            .get_typed::<NodeObj>(
                &ctx,
                NamespaceScope::Cluster,
                "taint-node",
                &GetOptions::default(),
            )
            .await
            .unwrap();
        if !rustkube_server_single::controllers::node_has_not_ready_taint(&cur.0) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "node controller did not remove not-ready:NoSchedule taint when Ready=True"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    handle.shutdown().await.unwrap();
}

/// [P2-8] Default ServiceAccount controller watches ServiceAccounts (recreating
/// deleted `default` SA in an active namespace) AND retries failed creates with
/// bounded exponential backoff.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2_8_default_sa_controller_recreates_deleted_sa_and_retries_backoff() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    let handle = SingleNodeServer::start(cfg).await.unwrap();

    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());

    let ns1 = NsObj(Namespace {
        type_meta: Namespace::type_meta(),
        metadata: ObjectMeta {
            name: "sa-watch-ns".to_owned(),
            ..ObjectMeta::default()
        },
        ..Namespace::default()
    });
    remote
        .create_typed(&ctx, &ns1, &CreateOptions::default())
        .await
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    let orig_uid = loop {
        if let Ok(sa) = remote
            .get_typed::<SaObj>(
                &ctx,
                NamespaceScope::Namespaced("sa-watch-ns".to_owned()),
                "default",
                &GetOptions::default(),
            )
            .await
        {
            break sa.0.metadata.uid;
        }
        assert!(Instant::now() < deadline, "initial default SA not created");
        tokio::time::sleep(Duration::from_millis(15)).await;
    };

    remote
        .delete_typed::<SaObj>(
            &ctx,
            NamespaceScope::Namespaced("sa-watch-ns".to_owned()),
            "default",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if let Ok(sa) = remote
            .get_typed::<SaObj>(
                &ctx,
                NamespaceScope::Namespaced("sa-watch-ns".to_owned()),
                "default",
                &GetOptions::default(),
            )
            .await
        {
            if sa.0.metadata.uid != orig_uid {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "default SA controller did not recreate deleted default ServiceAccount"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let orig_cr = remote
        .get_typed::<CrObj>(
            &ctx,
            NamespaceScope::Cluster,
            "system:controller:serviceaccount-controller",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    let mut restricted_cr = orig_cr.clone();
    if let Some(rules) = &mut restricted_cr.0.rules {
        for r in rules.iter_mut() {
            if let Some(verbs) = &mut r.verbs {
                verbs.retain(|v| v != "create");
            }
        }
    }
    remote
        .update_typed(&ctx, &restricted_cr, &UpdateOptions::default())
        .await
        .unwrap();

    let sa_ctrl_ctx = RequestContext::new(serviceaccount_controller_identity());
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let probe = SaObj(ServiceAccount {
            type_meta: ServiceAccount::type_meta(),
            metadata: ObjectMeta {
                name: "probe-sa".to_owned(),
                namespace: "default".to_owned(),
                ..ObjectMeta::default()
            },
            ..ServiceAccount::default()
        });
        if handle
            .loopback()
            .create_typed(&sa_ctrl_ctx, &probe, &CreateOptions::default())
            .await
            .is_err_and(|e| e.status_code() == Some(403))
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "SA controller create revoke did not sync"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let ns2 = NsObj(Namespace {
        type_meta: Namespace::type_meta(),
        metadata: ObjectMeta {
            name: "sa-retry-ns".to_owned(),
            ..ObjectMeta::default()
        },
        ..Namespace::default()
    });
    remote
        .create_typed(&ctx, &ns2, &CreateOptions::default())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        remote
            .get_typed::<SaObj>(
                &ctx,
                NamespaceScope::Namespaced("sa-retry-ns".to_owned()),
                "default",
                &GetOptions::default(),
            )
            .await
            .is_err(),
        "default SA should not exist while create is denied"
    );

    let mut restored_cr = remote
        .get_typed::<CrObj>(
            &ctx,
            NamespaceScope::Cluster,
            "system:controller:serviceaccount-controller",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    restored_cr.0.rules = orig_cr.0.rules;
    remote
        .update_typed(&ctx, &restored_cr, &UpdateOptions::default())
        .await
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if remote
            .get_typed::<SaObj>(
                &ctx,
                NamespaceScope::Namespaced("sa-retry-ns".to_owned()),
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
            "default SA controller backoff retry did not create sa-retry-ns/default after error cleared"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    handle.shutdown().await.unwrap();
}

/// [P2-9] Startup honors early shutdown/SIGTERM cancellation via `ShutdownSignal`,
/// aborting startup waits promptly, draining partially started components, and
/// closing `RaftStore` (releasing the WAL flock).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2_9_cancellable_startup_drains_and_releases_wal_lock() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Durable;
    cfg.runtime = RuntimeMode::Rt {
        socket: dir.path().join("missing-rt.sock"),
    };
    cfg.startup_timeout = Duration::from_secs(30);

    let ctl = ShutdownController::new();
    let cancel_ctl = ctl.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        cancel_ctl.shutdown();
    });

    let started = Instant::now();
    let err = SingleNodeServer::start_with_shutdown(cfg, ctl.signal())
        .await
        .expect_err("cancelled startup must return Err");
    let elapsed = started.elapsed();
    assert_eq!(
        err.kind(),
        ErrorKind::Cancelled,
        "expected Cancelled error, got {err}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "cancelled startup took {elapsed:?} (should abort promptly instead of waiting 30s)"
    );

    let mut ok_cfg = ServerConfig::for_tests(dir.path());
    ok_cfg.storage = StorageMode::Durable;
    let handle = SingleNodeServer::start(ok_cfg).await.unwrap();
    handle.shutdown().await.unwrap();
}

// ===========================================================================
// Astra 6.2 R2 Regression Tests (6 P1 + 4 P2 = 10 dedicated tests)
// ===========================================================================

/// [R2 P1-1] Durable versioned bootstrap completion marker supports interrupted
/// bootstrap recovery AND upgrades from older stores, while preserving deliberate
/// RBAC deletions once the current version marker has been written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p1_1_versioned_bootstrap_marker_interrupted_upgrade_and_deletion_preservation() {
    // 1. Interrupted bootstrap: ONLY Namespace/kube-system persisted (no marker, no RBAC).
    let dir = TempDir::new().unwrap();
    let store_dir = dir.path().join("store");
    let wal_dir = store_dir.join("wal");
    let ckpt_dir = store_dir.join("checkpoints");
    std::fs::create_dir_all(&wal_dir).unwrap();
    std::fs::create_dir_all(&ckpt_dir).unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&store_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&wal_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&ckpt_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let mut wal_cfg = LinuxStoreConfig::new(&wal_dir);
    wal_cfg.geometry = Geometry {
        segment_len: 4 << 20,
        slots: 4,
    };
    wal_cfg.sync = SyncChoice::Fixed(SyncMode::BufferedFdatasync);
    wal_cfg.allow_volatile = true;
    let (store, _) = RaftStore::open_linux(wal_cfg, &ckpt_dir, RaftConfig::default()).unwrap();
    let kube_sys = Namespace {
        type_meta: Namespace::type_meta(),
        metadata: ObjectMeta {
            name: "kube-system".to_owned(),
            uid: "interrupted-kube-system-uid".to_owned(),
            ..ObjectMeta::default()
        },
        ..Namespace::default()
    };
    let mut encoded = Vec::new();
    rk_wire::encode_protobuf(&kube_sys, &mut encoded).unwrap();
    store
        .txn(TxnRequest::create(
            "/registry/namespaces/kube-system",
            encoded,
        ))
        .await
        .unwrap();
    tokio::task::spawn_blocking(move || store.shutdown())
        .await
        .unwrap();

    // Restart must complete all roles/bindings, write server-private v2 marker, and become Ready.
    let mut cfg1 = ServerConfig::for_tests(dir.path());
    cfg1.storage = StorageMode::Durable;
    cfg1.node_name = "bootstrap-r2-node".to_owned();
    let handle1 = SingleNodeServer::start(cfg1).await.unwrap();
    let remote1 = RemoteClient::from_kubeconfig_file(handle1.kubeconfig_path()).unwrap();
    let admin_ctx = RequestContext::new(Identity::default());

    let (marker_entry, _) = handle1
        .store()
        .get(KEY_BOOTSTRAP_MARKER, None)
        .await
        .unwrap();
    let marker_entry = marker_entry.expect("server-private internal bootstrap marker must exist");
    assert_eq!(
        marker_entry.value.as_ref(),
        MARKER_V3_COMPLETE,
        "completed (interrupted-first-boot recovery) bootstrap must commit `v3-complete`"
    );
    // Must NOT store the bootstrap marker as a normal kube-system ConfigMap.
    let cm_err = remote1
        .get_typed::<CmObj>(
            &admin_ctx,
            NamespaceScope::Namespaced("kube-system".to_owned()),
            "rustkube-single-bootstrap",
            &GetOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        cm_err.status_code(),
        Some(404),
        "bootstrap marker must not live in kube-system ConfigMaps"
    );
    for role in [
        "system:node",
        "system:rk-rbac-syncer",
        "system:controller:node-controller",
        "system:discovery",
    ] {
        remote1
            .get_typed::<CrObj>(
                &admin_ctx,
                NamespaceScope::Cluster,
                role,
                &GetOptions::default(),
            )
            .await
            .unwrap();
    }

    // 2. [R4 P1-1] Simulated PRE-MARKER store (e.g. an R3 store): NO private marker
    // key, persisted RBAC present, admin deleted
    // `ClusterRoleBinding/system:kube-controller-manager`, and `ClusterRole/system:node`
    // is still the broad upstream `node_rules()`. A tampered `kube-system` ConfigMap
    // claiming an interrupted/legacy bootstrap must have ZERO effect.
    handle1
        .store()
        .txn(TxnRequest::delete(KEY_BOOTSTRAP_MARKER, None))
        .await
        .unwrap();
    remote1
        .delete_typed::<CrbObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:kube-controller-manager",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    let mut node_cr = remote1
        .get_typed::<CrObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:node",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    node_cr.0.rules = Some(rk_authz::bootstrap::node_rules());
    remote1
        .update_typed(&admin_ctx, &node_cr, &UpdateOptions::default())
        .await
        .unwrap();
    let mut tamper_data = BTreeMap::new();
    tamper_data.insert(BOOTSTRAP_VERSION_KEY.to_owned(), "0".to_owned());
    tamper_data.insert("state".to_owned(), "in-progress".to_owned());
    remote1
        .create_typed(
            &admin_ctx,
            &CmObj(ConfigMap {
                type_meta: ConfigMap::type_meta(),
                metadata: ObjectMeta {
                    name: "rustkube-single-bootstrap".to_owned(),
                    namespace: "kube-system".to_owned(),
                    ..ObjectMeta::default()
                },
                data: Some(tamper_data),
                ..ConfigMap::default()
            }),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let (_, plan_pre) = load_rbac_from_store_consistent(handle1.store())
        .await
        .unwrap();
    assert_eq!(
        plan_pre,
        BootstrapPlan::UpgradePreMarker,
        "absent marker + non-empty persisted RBAC must be classified as a pre-marker store"
    );
    handle1.shutdown().await.unwrap();

    // Restart: must NOT recreate the admin-deleted binding, must narrow
    // `system:node`, and must commit `v2-complete`.
    let mut cfg2 = ServerConfig::for_tests(dir.path());
    cfg2.storage = StorageMode::Durable;
    cfg2.node_name = "bootstrap-r2-node".to_owned();
    let handle2 = SingleNodeServer::start(cfg2).await.unwrap();
    let remote2 = RemoteClient::from_kubeconfig_file(handle2.kubeconfig_path()).unwrap();

    let kcm_err = remote2
        .get_typed::<CrbObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:kube-controller-manager",
            &GetOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        kcm_err.status_code(),
        Some(404),
        "pre-marker store upgrade must NEVER recreate admin-deleted ClusterRoleBinding/system:kube-controller-manager"
    );
    for ns in ["kube-system", "default"] {
        remote2
            .get_typed::<NsObj>(
                &admin_ctx,
                NamespaceScope::Cluster,
                ns,
                &GetOptions::default(),
            )
            .await
            .unwrap_or_else(|e| panic!("pre-marker upgrade must ensure Namespace/{ns}: {e}"));
    }

    let narrowed_node_cr = remote2
        .get_typed::<CrObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:node",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    for rule in narrowed_node_cr.0.rules.unwrap_or_default() {
        for res in &rule.resources {
            let base = res.split_once('/').map_or(res.as_str(), |(b, _)| b);
            assert!(
                !matches!(
                    base,
                    "secrets" | "configmaps" | "persistentvolumeclaims" | "persistentvolumes"
                ),
                "upgrade must strip {res:?} from ClusterRole/system:node"
            );
        }
    }
    let (marker2_entry, _) = handle2
        .store()
        .get(KEY_BOOTSTRAP_MARKER, None)
        .await
        .unwrap();
    assert_eq!(
        marker2_entry.map(|e| parse_bootstrap_marker(&e.value)),
        Some(BootstrapMarker::Complete),
        "pre-marker upgrade must commit `v2-complete`"
    );
    remote2
        .delete_typed::<CmObj>(
            &admin_ctx,
            NamespaceScope::Namespaced("kube-system".to_owned()),
            "rustkube-single-bootstrap",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();

    // 3. Deliberate deletion of a bootstrap binding AFTER v2 marker is written
    // must be preserved across restart, AND a kube-system ConfigMap writer
    // creating/modifying/deleting ConfigMaps cannot spoof or reset the bootstrap version.
    remote2
        .delete_typed::<CrbObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:discovery",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    let mut spoof_data = BTreeMap::new();
    spoof_data.insert(BOOTSTRAP_VERSION_KEY.to_owned(), "0".to_owned());
    let spoof_cm = CmObj(ConfigMap {
        type_meta: ConfigMap::type_meta(),
        metadata: ObjectMeta {
            name: "rustkube-single-bootstrap".to_owned(),
            namespace: "kube-system".to_owned(),
            ..ObjectMeta::default()
        },
        data: Some(spoof_data),
        ..ConfigMap::default()
    });
    remote2
        .create_typed(&admin_ctx, &spoof_cm, &CreateOptions::default())
        .await
        .unwrap();
    handle2.shutdown().await.unwrap();

    let mut cfg3 = ServerConfig::for_tests(dir.path());
    cfg3.storage = StorageMode::Durable;
    cfg3.node_name = "bootstrap-r2-node".to_owned();
    let handle3 = SingleNodeServer::start(cfg3).await.unwrap();
    let remote3 = RemoteClient::from_kubeconfig_file(handle3.kubeconfig_path()).unwrap();
    let err = remote3
        .get_typed::<CrbObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:discovery",
            &GetOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        err.status_code(),
        Some(404),
        "deliberate bootstrap binding deletion must be preserved even when kube-system ConfigMap spoofs bootstrap-version=0"
    );
    // Deleting the spoofed ConfigMap also cannot alter or clear the internal marker.
    remote3
        .delete_typed::<CmObj>(
            &admin_ctx,
            NamespaceScope::Namespaced("kube-system".to_owned()),
            "rustkube-single-bootstrap",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    let (marker3_entry, _) = handle3
        .store()
        .get(KEY_BOOTSTRAP_MARKER, None)
        .await
        .unwrap();
    assert_eq!(
        marker3_entry.map(|e| parse_bootstrap_marker(&e.value)),
        Some(BootstrapMarker::Complete),
    );
    assert!(
        remote3
            .get_typed::<CrbObj>(
                &admin_ctx,
                NamespaceScope::Cluster,
                "system:kube-controller-manager",
                &GetOptions::default(),
            )
            .await
            .is_err_and(|e| e.status_code() == Some(404)),
        "steady-state restart must keep the pre-marker admin deletion"
    );

    // 4. Interrupted first boot recorded by the private marker (`in-progress`) with
    // PARTIAL RBAC persisted: restart MUST complete all waves (recreating the
    // missing `system:discovery` binding) and commit `v2-complete`.
    handle3
        .store()
        .txn(TxnRequest::put(
            KEY_BOOTSTRAP_MARKER,
            MARKER_IN_PROGRESS.to_vec(),
        ))
        .await
        .unwrap();
    let (_, plan_ip) = load_rbac_from_store_consistent(handle3.store())
        .await
        .unwrap();
    assert_eq!(plan_ip, BootstrapPlan::Full);
    handle3.shutdown().await.unwrap();

    let mut cfg4 = ServerConfig::for_tests(dir.path());
    cfg4.storage = StorageMode::Durable;
    cfg4.node_name = "bootstrap-r2-node".to_owned();
    let handle4 = SingleNodeServer::start(cfg4).await.unwrap();
    let remote4 = RemoteClient::from_kubeconfig_file(handle4.kubeconfig_path()).unwrap();
    for crb in ["system:discovery", "system:kube-controller-manager"] {
        remote4
            .get_typed::<CrbObj>(
                &admin_ctx,
                NamespaceScope::Cluster,
                crb,
                &GetOptions::default(),
            )
            .await
            .unwrap_or_else(|e| {
                panic!("interrupted (`in-progress`) first boot must complete Wave 3 ({crb}): {e}")
            });
    }
    let (marker4_entry, _) = handle4
        .store()
        .get(KEY_BOOTSTRAP_MARKER, None)
        .await
        .unwrap();
    assert_eq!(
        marker4_entry.map(|e| e.value.to_vec()),
        Some(MARKER_V3_COMPLETE.to_vec())
    );
    handle4.shutdown().await.unwrap();
}

/// [R4 P1-1] Pure 2-state marker + plan contract (no API-writable input).
#[test]
fn r4_p1_1_bootstrap_marker_and_plan_contract() {
    assert_eq!(
        parse_bootstrap_marker(MARKER_IN_PROGRESS),
        BootstrapMarker::InProgress
    );
    assert_eq!(
        parse_bootstrap_marker(MARKER_V3_COMPLETE),
        BootstrapMarker::Complete
    );
    assert_eq!(
        parse_bootstrap_marker(MARKER_V2_COMPLETE),
        BootstrapMarker::CompleteV2
    );
    assert_eq!(
        parse_bootstrap_marker(&encode_legacy_bootstrap_marker(2)),
        BootstrapMarker::CompleteV2,
        "legacy `bootstrap-version=2` still needs the v3 migration"
    );
    assert_eq!(
        BootstrapPlan::decide(Some(BootstrapMarker::CompleteV2), 40),
        BootstrapPlan::MigrateV3
    );
    assert_eq!(
        parse_bootstrap_marker(&encode_legacy_bootstrap_marker(CURRENT_BOOTSTRAP_VERSION)),
        BootstrapMarker::Complete,
        "legacy R3 `bootstrap-version=2` marker is a completed bootstrap"
    );
    assert_eq!(
        parse_bootstrap_marker(&encode_legacy_bootstrap_marker(1)),
        BootstrapMarker::Legacy
    );
    assert_eq!(parse_bootstrap_marker(b"garbage"), BootstrapMarker::Legacy);

    // Marker states.
    assert_eq!(
        BootstrapPlan::decide(Some(BootstrapMarker::Complete), 0),
        BootstrapPlan::Steady
    );
    assert_eq!(
        BootstrapPlan::decide(Some(BootstrapMarker::Complete), 40),
        BootstrapPlan::Steady
    );
    assert_eq!(
        BootstrapPlan::decide(Some(BootstrapMarker::InProgress), 0),
        BootstrapPlan::Full
    );
    assert_eq!(
        BootstrapPlan::decide(Some(BootstrapMarker::InProgress), 40),
        BootstrapPlan::Full
    );
    // Absent marker: fresh / interrupted-before-RBAC vs. existing pre-marker store.
    assert_eq!(BootstrapPlan::decide(None, 0), BootstrapPlan::Full);
    assert_eq!(
        BootstrapPlan::decide(None, 1),
        BootstrapPlan::UpgradePreMarker
    );
    assert_eq!(
        BootstrapPlan::decide(Some(BootstrapMarker::Legacy), 0),
        BootstrapPlan::UpgradePreMarker
    );
    // [R8 P1-3] Persisted `v2-upgrade-pending` is NEVER `Steady` and stays
    // `UpgradePreMarker` even once zero RBAC objects remain.
    assert_eq!(
        parse_bootstrap_marker(MARKER_UPGRADE_PENDING),
        BootstrapMarker::UpgradePending
    );
    assert_eq!(
        BootstrapPlan::decide(Some(BootstrapMarker::UpgradePending), 0),
        BootstrapPlan::UpgradePreMarker
    );
    assert_eq!(
        BootstrapPlan::decide(Some(BootstrapMarker::UpgradePending), 40),
        BootstrapPlan::UpgradePreMarker
    );
}

/// Barrier-gated fault-injecting [`RbacSnapshotSource`] wired directly into a
/// live [`SingleNodeServer`] for deterministic initial-sync backoff and
/// live HTTPS `/readyz` `503 -> 200` recovery testing (zero manual health toggles).
struct GatedRbacSource {
    store: RaftStore,
    initial_failures_remaining: Arc<AtomicUsize>,
    hold_failure: Arc<AtomicBool>,
    failed_attempts: Arc<AtomicUsize>,
    on_failure: Arc<tokio::sync::Notify>,
}

impl RbacSnapshotSource for GatedRbacSource {
    async fn load_snapshot(&self) -> Result<(rk_authz::RbacObjectCache, Revision), ServerError> {
        let mut cur = self.initial_failures_remaining.load(Ordering::SeqCst);
        while cur > 0 {
            match self.initial_failures_remaining.compare_exchange(
                cur,
                cur - 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => {
                    self.failed_attempts.fetch_add(1, Ordering::SeqCst);
                    self.on_failure.notify_waiters();
                    return Err(ServerError::new(
                        ErrorKind::Storage,
                        "injected transient initial RBAC snapshot failure",
                    ));
                }
                Err(next) => cur = next,
            }
        }
        if self.hold_failure.load(Ordering::Acquire) {
            self.failed_attempts.fetch_add(1, Ordering::SeqCst);
            self.on_failure.notify_waiters();
            return Err(ServerError::new(
                ErrorKind::Storage,
                "injected held RBAC snapshot refresh failure",
            ));
        }
        load_rbac_snapshot_from_store(&self.store).await
    }
}

/// [R2 P1-2 / R3 F2] Live RBAC syncer:
/// 1. Retries transient failures during initial startup sync with bounded exponential backoff.
/// 2. Holds a live refresh failure until HTTPS `GET /readyz` actually observes `503` (zero
///    manual health flag toggles), then releases the fault and verifies `/readyz` recovers to
///    `200` and enforces the revoked RBAC policy WITHOUT another RBAC write.
/// 3. Reads authoritative storage directly so revoking `system:rk-rbac-syncer` cannot wedge sync.
/// 4. Propagates protobuf decode errors as `Err` (never publishing an incomplete snapshot) and
///    degrades live `/readyz` to `503` while corrupt data is present.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p1_2_rbac_syncer_retries_transient_failure_and_reads_store_directly() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;

    let initial_failures_remaining = Arc::new(AtomicUsize::new(2));
    let hold_failure = Arc::new(AtomicBool::new(false));
    let failed_attempts = Arc::new(AtomicUsize::new(0));
    let on_failure = Arc::new(tokio::sync::Notify::new());

    let init_ctl = ShutdownController::new();
    let handle = SingleNodeServer::start_with_rbac_source(cfg, init_ctl.signal(), {
        let initial_failures_remaining = Arc::clone(&initial_failures_remaining);
        let hold_failure = Arc::clone(&hold_failure);
        let failed_attempts = Arc::clone(&failed_attempts);
        let on_failure = Arc::clone(&on_failure);
        move |store: &RaftStore| GatedRbacSource {
            store: store.clone(),
            initial_failures_remaining,
            hold_failure,
            failed_attempts,
            on_failure,
        }
    })
    .await
    .expect("transient initial RBAC snapshot failures must retry with backoff instead of aborting startup");

    assert!(
        failed_attempts.load(Ordering::SeqCst) >= 2,
        "startup must have retried through the 2 injected initial snapshot failures"
    );

    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let admin_ctx = RequestContext::new(Identity::default());
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    let (code_init, _) =
        raw_https_get(handle.local_addr(), "/readyz", &kc.ca_cert_pem, creds).await;
    assert_eq!(
        code_init, 200,
        "/readyz must be 200 after initial backoff recovery"
    );

    // 1. Grant `bob` get/list on ConfigMaps via live API and confirm enforcement.
    let cr = CrObj(ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: ObjectMeta {
            name: "bob-cm-reader".to_owned(),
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
            name: "bob-cm-reader".to_owned(),
            ..ObjectMeta::default()
        },
        subjects: vec![rk_api_rbac::Subject {
            kind: "User".to_owned(),
            api_group: "rbac.authorization.k8s.io".to_owned(),
            name: "bob".to_owned(),
            namespace: String::new(),
        }],
        role_ref: rk_api_rbac::RoleRef {
            api_group: "rbac.authorization.k8s.io".to_owned(),
            kind: "ClusterRole".to_owned(),
            name: "bob-cm-reader".to_owned(),
        },
    });
    remote
        .create_typed(&admin_ctx, &crb, &CreateOptions::default())
        .await
        .unwrap();

    let bob_ctx = RequestContext::new(Identity::new("bob").with_group("system:authenticated"));
    let lb = handle.loopback();
    let deadline = Instant::now() + Duration::from_secs(2);
    while lb
        .list_typed::<CmObj>(
            &bob_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            &ListOptions::default(),
        )
        .await
        .is_err()
    {
        assert!(Instant::now() < deadline, "bob grant did not sync");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // 2. Hold an injected failure barrier BEFORE deleting `bob-cm-reader` (the FINAL RBAC write).
    let fails_before = failed_attempts.load(Ordering::SeqCst);
    hold_failure.store(true, Ordering::Release);
    remote
        .delete_typed::<CrbObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "bob-cm-reader",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();

    // Wait via Notify until the live server's syncer hits the injected failure.
    let fail_deadline = Instant::now() + Duration::from_secs(2);
    while failed_attempts.load(Ordering::SeqCst) == fails_before {
        let notified = on_failure.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if failed_attempts.load(Ordering::SeqCst) > fails_before {
            break;
        }
        let remaining = fail_deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "live RBAC syncer never hit injected failure"
        );
        let _timed_out = tokio::time::timeout(remaining, notified).await.is_err();
    }

    // Observe a REAL live HTTPS `GET /readyz` returning `503` (zero manual health toggle!).
    let degraded_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let (code, body) =
            raw_https_get(handle.local_addr(), "/readyz", &kc.ca_cert_pem, creds).await;
        if code == 503 {
            assert!(
                body.contains("rbac-syncer"),
                "503 /readyz body must identify rbac-syncer: {body:?}"
            );
            break;
        }
        assert!(
            Instant::now() < degraded_deadline,
            "live HTTPS /readyz never degraded to 503 while RBAC refresh was failing (got {code})"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // [R4 P1-2] DURING the refresh fault the revoked `bob` MUST be refused
    // (fail closed) instead of being allowed by the stale snapshot that still
    // contains `bob-cm-reader`.
    let bob_during_fault = lb
        .list_typed::<CmObj>(
            &bob_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            &ListOptions::default(),
        )
        .await
        .expect_err(
            "revoked bob must NOT be authorized by the stale RBAC snapshot during the fault",
        );
    assert_eq!(bob_during_fault.status_code(), Some(403));
    assert!(
        format!("{bob_during_fault:?}").contains(RBAC_UNHEALTHY_DENY_REASON),
        "fault-time denial must name the unhealthy RBAC syncer: {bob_during_fault:?}"
    );
    // `system:masters` break-glass still works during the fault (inspect + write RBAC),
    // and the unauthenticated-style probe endpoints keep answering.
    remote
        .list_typed::<CrbObj>(&admin_ctx, NamespaceScope::Cluster, &ListOptions::default())
        .await
        .expect("system:masters must still list RBAC during the RBAC syncer fault");
    let mut bob_cr = remote
        .get_typed::<CrObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "bob-cm-reader",
            &GetOptions::default(),
        )
        .await
        .expect("system:masters must still read RBAC during the fault");
    bob_cr
        .0
        .metadata
        .labels
        .get_or_insert_with(BTreeMap::new)
        .insert("repaired-during-fault".to_owned(), "true".to_owned());
    remote
        .update_typed(&admin_ctx, &bob_cr, &UpdateOptions::default())
        .await
        .expect("system:masters must still write RBAC during the fault");
    for probe in ["/healthz", "/livez"] {
        let (code, _) = raw_https_get(handle.local_addr(), probe, &kc.ca_cert_pem, creds).await;
        assert_eq!(
            code, 200,
            "{probe} must keep answering during the RBAC fault"
        );
    }

    // Release the fault barrier and assert `/readyz` recovers to `200` AND enforces
    // `bob`'s revocation WITHOUT issuing another RBAC write!
    hold_failure.store(false, Ordering::Release);
    let recover_deadline = Instant::now() + Duration::from_secs(4);
    loop {
        let (code, _) = raw_https_get(handle.local_addr(), "/readyz", &kc.ca_cert_pem, creds).await;
        let bob_res = lb
            .list_typed::<CmObj>(
                &bob_ctx,
                NamespaceScope::Namespaced("default".to_owned()),
                &ListOptions::default(),
            )
            .await;
        if code == 200
            && bob_res
                .as_ref()
                .is_err_and(|e| e.status_code() == Some(403))
        {
            break;
        }
        assert!(
            Instant::now() < recover_deadline,
            "live server failed to recover /readyz=200 + enforce revoked policy without another RBAC write (readyz={code}, bob_res={bob_res:?})"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // 3. Verify deleting `ClusterRoleBinding/system:rk-rbac-syncer` in storage does NOT
    // break live RBAC sync (syncer reads authoritative storage directly).
    remote
        .delete_typed::<CrbObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:rk-rbac-syncer",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    let carol_crb = CrbObj(ClusterRoleBinding {
        type_meta: ClusterRoleBinding::type_meta(),
        metadata: ObjectMeta {
            name: "carol-cm-reader".to_owned(),
            ..ObjectMeta::default()
        },
        subjects: vec![rk_api_rbac::Subject {
            kind: "User".to_owned(),
            api_group: "rbac.authorization.k8s.io".to_owned(),
            name: "carol".to_owned(),
            namespace: String::new(),
        }],
        role_ref: rk_api_rbac::RoleRef {
            api_group: "rbac.authorization.k8s.io".to_owned(),
            kind: "ClusterRole".to_owned(),
            name: "bob-cm-reader".to_owned(),
        },
    });
    remote
        .create_typed(&admin_ctx, &carol_crb, &CreateOptions::default())
        .await
        .unwrap();
    let carol_ctx = RequestContext::new(Identity::new("carol").with_group("system:authenticated"));
    let deadline = Instant::now() + Duration::from_secs(2);
    while lb
        .list_typed::<CmObj>(
            &carol_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            &ListOptions::default(),
        )
        .await
        .is_err()
    {
        assert!(
            Instant::now() < deadline,
            "storage-backed RBAC syncer must keep syncing even after system:rk-rbac-syncer binding is deleted"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // 4. Corrupt protobuf RBAC entry MUST return Err (never publish an incomplete snapshot)
    // and degrade live HTTPS `/readyz` to `503` until removed.
    let corrupt_key = b"/registry/clusterroles/corrupt-rbac-entry";
    handle
        .store()
        .txn(TxnRequest::put(
            corrupt_key.as_slice(),
            b"\xff\xff\xff\xff\x00corrupt-protobuf".as_slice(),
        ))
        .await
        .unwrap();
    assert!(
        load_rbac_snapshot_from_store(handle.store()).await.is_err(),
        "corrupt protobuf RBAC entry must return Err instead of silently skipping"
    );
    assert!(
        load_rbac_from_store_consistent(handle.store())
            .await
            .is_err(),
        "consistent RBAC load must also reject corrupt protobuf RBAC entry"
    );
    let corrupt_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let (code, body) =
            raw_https_get(handle.local_addr(), "/readyz", &kc.ca_cert_pem, creds).await;
        if code == 503 && body.contains("rbac-syncer") {
            break;
        }
        assert!(
            Instant::now() < corrupt_deadline,
            "live /readyz must degrade to 503 on corrupt RBAC protobuf entry (got {code})"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    // [R4 P1-2] While the corrupt entry keeps the syncer unhealthy, even the still
    // GRANTED `carol` is refused (fail closed: no decision from a stale snapshot).
    let carol_during_fault = lb
        .list_typed::<CmObj>(
            &carol_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            &ListOptions::default(),
        )
        .await
        .expect_err("RBAC-dependent requests must fail closed while the syncer is unhealthy");
    assert_eq!(carol_during_fault.status_code(), Some(403));
    assert!(format!("{carol_during_fault:?}").contains(RBAC_UNHEALTHY_DENY_REASON));

    // `system:masters` repairs the fault over HTTPS: a plain DELETE cannot decode the
    // corrupt object, the upstream break-glass
    // `ignoreStoreReadErrorWithClusterBreakingPotential` DELETE removes it.
    assert!(
        remote
            .delete_typed::<CrObj>(
                &admin_ctx,
                NamespaceScope::Cluster,
                "corrupt-rbac-entry",
                &DeleteOptions::default(),
            )
            .await
            .is_err(),
        "plain DELETE of an undecodable object must fail"
    );
    remote
        .delete_typed::<CrObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "corrupt-rbac-entry",
            &DeleteOptions {
                ignore_store_read_error_with_cluster_breaking_potential: Some(true),
                ..DeleteOptions::default()
            },
        )
        .await
        .expect("system:masters must be able to break-glass delete the corrupt RBAC object during the fault");
    assert!(
        handle
            .store()
            .get(corrupt_key.as_slice(), None)
            .await
            .unwrap()
            .0
            .is_none(),
        "corrupt entry must be gone from storage"
    );
    let clean_deadline = Instant::now() + Duration::from_secs(4);
    loop {
        let (code, _) = raw_https_get(handle.local_addr(), "/readyz", &kc.ca_cert_pem, creds).await;
        let carol_res = lb
            .list_typed::<CmObj>(
                &carol_ctx,
                NamespaceScope::Namespaced("default".to_owned()),
                &ListOptions::default(),
            )
            .await;
        if code == 200 && carol_res.is_ok() {
            break;
        }
        assert!(
            Instant::now() < clean_deadline,
            "live /readyz + authorized carol did not recover after the admin repair (readyz={code}, carol={carol_res:?})"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    handle.shutdown().await.unwrap();
}

/// [R2 P1-3] `NodeScopedAuthorizer` enforces BOTH group `system:nodes` AND the
/// active configured `<node-name>` (blocking stale renamed node identities and
/// spoofed usernames missing `system:nodes`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p1_3_node_scoped_authorizer_enforces_group_and_configured_node_name() {
    let dir = TempDir::new().unwrap();
    let mut cfg1 = ServerConfig::for_tests(dir.path());
    cfg1.storage = StorageMode::Durable;
    cfg1.node_name = "alpha".to_owned();
    let handle1 = SingleNodeServer::start(cfg1).await.unwrap();
    let remote1 = RemoteClient::from_kubeconfig_file(handle1.kubeconfig_path()).unwrap();
    let admin_ctx = RequestContext::new(Identity::default());

    let alpha_secret = SecretObj(Secret {
        type_meta: Secret::type_meta(),
        metadata: ObjectMeta {
            name: "alpha-secret".to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        },
        ..Secret::default()
    });
    remote1
        .create_typed(&admin_ctx, &alpha_secret, &CreateOptions::default())
        .await
        .unwrap();

    let mut alpha_pod = sample_pod("default", "alpha-pod");
    alpha_pod.0.spec.containers.as_mut().unwrap()[0].env_from = vec![EnvFromSource {
        secret_ref: Some(Box::new(SecretEnvSource {
            local_object_reference: LocalObjectReference {
                name: "alpha-secret".to_owned(),
            },
            optional: None,
        })),
        ..EnvFromSource::default()
    }];
    remote1
        .create_typed(&admin_ctx, &alpha_pod, &CreateOptions::default())
        .await
        .unwrap();
    let _running = wait_for_pod_running(
        &remote1,
        &admin_ctx,
        "default",
        "alpha-pod",
        Duration::from_secs(5),
    )
    .await;
    handle1.shutdown().await.unwrap();

    // Restart with renamed node `alpha` -> `beta`.
    let mut cfg2 = ServerConfig::for_tests(dir.path());
    cfg2.storage = StorageMode::Durable;
    cfg2.node_name = "beta".to_owned();
    let handle2 = SingleNodeServer::start(cfg2).await.unwrap();
    let remote2 = RemoteClient::from_kubeconfig_file(handle2.kubeconfig_path()).unwrap();
    let lb2 = handle2.loopback();

    // Old `system:node:alpha` MUST get 403 reading `alpha-secret` even though
    // the persisted Pod still names `spec.nodeName == "alpha"`.
    let old_alpha_ctx = RequestContext::new(Identity::node("alpha").unwrap());
    let err_alpha = lb2
        .get_typed::<SecretObj>(
            &old_alpha_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "alpha-secret",
            &GetOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        err_alpha.status_code(),
        Some(403),
        "renamed old system:node:alpha must get 403 reading Secret referenced by old Pod on alpha"
    );

    // Create a new Secret + Pod bound to `beta`.
    let beta_secret = SecretObj(Secret {
        type_meta: Secret::type_meta(),
        metadata: ObjectMeta {
            name: "beta-secret".to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        },
        ..Secret::default()
    });
    remote2
        .create_typed(&admin_ctx, &beta_secret, &CreateOptions::default())
        .await
        .unwrap();
    let mut beta_pod = sample_pod("default", "beta-pod");
    beta_pod.0.spec.containers.as_mut().unwrap()[0].env_from = vec![EnvFromSource {
        secret_ref: Some(Box::new(SecretEnvSource {
            local_object_reference: LocalObjectReference {
                name: "beta-secret".to_owned(),
            },
            optional: None,
        })),
        ..EnvFromSource::default()
    }];
    remote2
        .create_typed(&admin_ctx, &beta_pod, &CreateOptions::default())
        .await
        .unwrap();
    let _running_beta = wait_for_pod_running(
        &remote2,
        &admin_ctx,
        "default",
        "beta-pod",
        Duration::from_secs(5),
    )
    .await;

    // Active `system:node:beta` WITH group `system:nodes` is allowed.
    let valid_beta_ctx = RequestContext::new(Identity::node("beta").unwrap());
    lb2.get_typed::<SecretObj>(
        &valid_beta_ctx,
        NamespaceScope::Namespaced("default".to_owned()),
        "beta-secret",
        &GetOptions::default(),
    )
    .await
    .expect("active system:node:beta with group system:nodes must be allowed");

    // Caller with username `system:node:beta` LACKING group `system:nodes` MUST get 403.
    let no_group_beta_ctx =
        RequestContext::new(Identity::new("system:node:beta").with_group("system:authenticated"));
    let err_no_group = lb2
        .get_typed::<SecretObj>(
            &no_group_beta_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "beta-secret",
            &GetOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        err_no_group.status_code(),
        Some(403),
        "caller system:node:beta lacking group system:nodes must get 403"
    );

    handle2.shutdown().await.unwrap();
}

/// [R2 P1-4] Strips `persistentvolumeclaims/status` (and all secret/cm/pvc/pv
/// subresources) from `ClusterRole/system:node` and enforces PVC + PVC/status
/// access strictly inside `NodeScopedAuthorizer` for PVCs referenced by Pods
/// bound to `<node-name>`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p1_4_strips_pvc_status_from_system_node_and_scopes_via_node_authorizer() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "pvc-node".to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let admin_ctx = RequestContext::new(Identity::default());
    let lb = handle.loopback();

    // 1. Verify ClusterRole/system:node has NO secrets/configmaps/pvc/pv rules or subresources.
    let node_cr = remote
        .get_typed::<CrObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:node",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    for rule in node_cr.0.rules.unwrap_or_default() {
        for r in &rule.resources {
            let base = r.split_once('/').map_or(r.as_str(), |(b, _)| b);
            assert!(
                !matches!(
                    base,
                    "secrets"
                        | "configmaps"
                        | "persistentvolumeclaims"
                        | "persistentvolumes"
                        | "serviceaccounts"
                ),
                "ClusterRole/system:node must not retain {r:?}"
            );
        }
    }

    // 2. Create `referenced-pvc` and `unreferenced-pvc`.
    for name in ["referenced-pvc", "unreferenced-pvc"] {
        let mut reqs = BTreeMap::new();
        reqs.insert(
            "storage".to_owned(),
            Quantity::new(1 << 30, Format::BinarySI),
        );
        let pvc = PvcObj(PersistentVolumeClaim {
            type_meta: PersistentVolumeClaim::type_meta(),
            metadata: ObjectMeta {
                name: name.to_owned(),
                namespace: "default".to_owned(),
                ..ObjectMeta::default()
            },
            spec: PersistentVolumeClaimSpec {
                access_modes: vec!["ReadWriteOnce".to_owned()],
                resources: VolumeResourceRequirements {
                    requests: Some(reqs),
                    ..VolumeResourceRequirements::default()
                },
                ..PersistentVolumeClaimSpec::default()
            },
            ..PersistentVolumeClaim::default()
        });
        remote
            .create_typed(&admin_ctx, &pvc, &CreateOptions::default())
            .await
            .unwrap();
    }

    // 3. Create a Pod referencing `referenced-pvc` and wait for scheduling to `pvc-node`.
    let mut pod = sample_pod("default", "pvc-consumer");
    pod.0.spec.volumes = vec![Volume {
        name: "data".to_owned(),
        volume_source: VolumeSource {
            persistent_volume_claim: Some(Box::new(PersistentVolumeClaimVolumeSource {
                claim_name: "referenced-pvc".to_owned(),
                read_only: false,
            })),
            ..VolumeSource::default()
        },
    }];
    remote
        .create_typed(&admin_ctx, &pod, &CreateOptions::default())
        .await
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let cur = remote
            .get_typed::<PodObj>(
                &admin_ctx,
                NamespaceScope::Namespaced("default".to_owned()),
                "pvc-consumer",
                &GetOptions::default(),
            )
            .await
            .unwrap();
        if cur.0.spec.node_name == "pvc-node" {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "pvc-consumer pod was not scheduled to pvc-node"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let node_ctx = RequestContext::new(Identity::node("pvc-node").unwrap());

    // ServiceAccounts are graph-scoped for the local node too (Astra 6.2 R1
    // P1-6): only the ServiceAccount its own Pod runs as is readable.
    remote
        .create_typed(
            &admin_ctx,
            &SaObj(ServiceAccount {
                metadata: ObjectMeta {
                    name: "unreferenced-sa".to_owned(),
                    namespace: "default".to_owned(),
                    ..ObjectMeta::default()
                },
                ..ServiceAccount::default()
            }),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        lb.get_typed::<SaObj>(
            &node_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "unreferenced-sa",
            &GetOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403),
        "the local node must not read a ServiceAccount none of its Pods uses"
    );
    let consumer_sa = remote
        .get_typed::<PodObj>(
            &admin_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "pvc-consumer",
            &GetOptions::default(),
        )
        .await
        .unwrap()
        .0
        .spec
        .service_account_name;
    assert_eq!(
        consumer_sa, "default",
        "ServiceAccount admission defaults it"
    );
    lb.get_typed::<SaObj>(
        &node_ctx,
        NamespaceScope::Namespaced("default".to_owned()),
        "default",
        &GetOptions::default(),
    )
    .await
    .unwrap();

    let unref_ref = ObjectRef::new(
        PvcObj::gvr(),
        NamespaceScope::Namespaced("default".to_owned()),
        "unreferenced-pvc",
    );
    let ref_ref = ObjectRef::new(
        PvcObj::gvr(),
        NamespaceScope::Namespaced("default".to_owned()),
        "referenced-pvc",
    );

    // Unreferenced PVC: main `get` AND `/status` `get`/`update`/`patch` MUST return 403!
    assert_eq!(
        lb.get_typed::<PvcObj>(
            &node_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "unreferenced-pvc",
            &GetOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403)
    );
    assert_eq!(
        lb.get_subresource(
            &node_ctx,
            &unref_ref,
            &Subresource::Status,
            &GetOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403),
        "GET persistentvolumeclaims/unreferenced/status MUST be denied with 403"
    );
    let unref_pvc = remote
        .get_typed::<PvcObj>(
            &admin_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "unreferenced-pvc",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        lb.update_subresource(
            &node_ctx,
            &unref_ref,
            &Subresource::Status,
            unref_pvc.encode(ContentFormat::Protobuf).unwrap(),
            &UpdateOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403),
        "UPDATE persistentvolumeclaims/unreferenced/status MUST be denied with 403"
    );
    assert_eq!(
        lb.patch_subresource(
            &node_ctx,
            &unref_ref,
            &Subresource::Status,
            PatchBody::merge_patch(br#"{"status":{"phase":"Pending"}}"#.to_vec()),
            &PatchOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403),
        "PATCH persistentvolumeclaims/unreferenced/status MUST be denied with 403"
    );

    // Referenced PVC with live non-terminal Pod: main `get`, `status` `get`/`update`/`patch` MUST succeed!
    lb.get_typed::<PvcObj>(
        &node_ctx,
        NamespaceScope::Namespaced("default".to_owned()),
        "referenced-pvc",
        &GetOptions::default(),
    )
    .await
    .expect("referenced PVC get must be allowed");
    lb.get_subresource(
        &node_ctx,
        &ref_ref,
        &Subresource::Status,
        &GetOptions::default(),
    )
    .await
    .expect("referenced PVC /status get must be allowed");
    let ref_pvc = remote
        .get_typed::<PvcObj>(
            &admin_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "referenced-pvc",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    lb.update_subresource(
        &node_ctx,
        &ref_ref,
        &Subresource::Status,
        ref_pvc.encode(ContentFormat::Protobuf).unwrap(),
        &UpdateOptions::default(),
    )
    .await
    .expect("referenced PVC /status update must be allowed");
    lb.patch_subresource(
        &node_ctx,
        &ref_ref,
        &Subresource::Status,
        PatchBody::merge_patch(br#"{"status":{"phase":"Pending"}}"#.to_vec()),
        &PatchOptions::default(),
    )
    .await
    .expect("referenced PVC /status patch must be allowed for live non-terminal Pod");

    // 4. Terminal Pods (`Succeeded` and `Failed`) bound to `pvc-node` MUST NOT authorize
    // `get`, `update`, or `patch` on `persistentvolumeclaims/status`!
    for terminal_phase in ["Succeeded", "Failed"] {
        let lower = terminal_phase.to_ascii_lowercase();
        let pvc_name = format!("terminal-{lower}-pvc");
        let pod_name = format!("terminal-{lower}-pod");
        let mut reqs = BTreeMap::new();
        reqs.insert(
            "storage".to_owned(),
            Quantity::new(1 << 30, Format::BinarySI),
        );
        let term_pvc = PvcObj(PersistentVolumeClaim {
            type_meta: PersistentVolumeClaim::type_meta(),
            metadata: ObjectMeta {
                name: pvc_name.clone(),
                namespace: "default".to_owned(),
                ..ObjectMeta::default()
            },
            spec: PersistentVolumeClaimSpec {
                access_modes: vec!["ReadWriteOnce".to_owned()],
                resources: VolumeResourceRequirements {
                    requests: Some(reqs),
                    ..VolumeResourceRequirements::default()
                },
                ..PersistentVolumeClaimSpec::default()
            },
            ..PersistentVolumeClaim::default()
        });
        let created_pvc = remote
            .create_typed(&admin_ctx, &term_pvc, &CreateOptions::default())
            .await
            .unwrap();

        // Persist the Pod already in its terminal phase (`Succeeded` / `Failed`) bound
        // to `pvc-node` (matching a completed Job Pod in storage that kubelet never
        // restarts or mutates).
        let mut term_pod = sample_pod("default", &pod_name).0;
        term_pod.metadata.uid = format!("terminal-{lower}-pod-uid");
        term_pod.spec.node_name = "pvc-node".to_owned();
        term_pod.spec.restart_policy = "Never".to_owned();
        term_pod.spec.volumes = vec![Volume {
            name: "data".to_owned(),
            volume_source: VolumeSource {
                persistent_volume_claim: Some(Box::new(PersistentVolumeClaimVolumeSource {
                    claim_name: pvc_name.clone(),
                    read_only: false,
                })),
                ..VolumeSource::default()
            },
        }];
        term_pod.status.phase = terminal_phase.to_owned();
        let mut encoded_pod = Vec::new();
        rk_wire::encode_protobuf(&term_pod, &mut encoded_pod).unwrap();
        handle
            .store()
            .txn(TxnRequest::create(
                format!("/registry/pods/default/{pod_name}"),
                encoded_pod,
            ))
            .await
            .unwrap();

        let term_ref = ObjectRef::new(
            PvcObj::gvr(),
            NamespaceScope::Namespaced("default".to_owned()),
            &pvc_name,
        );
        assert_eq!(
            lb.get_subresource(
                &node_ctx,
                &term_ref,
                &Subresource::Status,
                &GetOptions::default(),
            )
            .await
            .unwrap_err()
            .status_code(),
            Some(403),
            "GET persistentvolumeclaims/status MUST be denied when referencing Pod is {terminal_phase}"
        );
        assert_eq!(
            lb.update_subresource(
                &node_ctx,
                &term_ref,
                &Subresource::Status,
                created_pvc.encode(ContentFormat::Protobuf).unwrap(),
                &UpdateOptions::default(),
            )
            .await
            .unwrap_err()
            .status_code(),
            Some(403),
            "UPDATE persistentvolumeclaims/status MUST be denied when referencing Pod is {terminal_phase}"
        );
        assert_eq!(
            lb.patch_subresource(
                &node_ctx,
                &term_ref,
                &Subresource::Status,
                PatchBody::merge_patch(br#"{"status":{"phase":"Pending"}}"#.to_vec()),
                &PatchOptions::default(),
            )
            .await
            .unwrap_err()
            .status_code(),
            Some(403),
            "PATCH persistentvolumeclaims/status MUST be denied when referencing Pod is {terminal_phase}"
        );
    }

    handle.shutdown().await.unwrap();
}

/// [R2 P1-5] Restart of a previously-Ready durable node MUST require live
/// current-process kubelet health AND a fresh `nodes/status` publication before
/// becoming Ready (never satisfied by stale persisted `Ready=True`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p1_5_restart_requires_live_kubelet_health_and_fresh_status_publication() {
    let dir = TempDir::new().unwrap();
    let mut cfg1 = ServerConfig::for_tests(dir.path());
    cfg1.storage = StorageMode::Durable;
    cfg1.node_name = "stale-ready-node".to_owned();
    let handle1 = SingleNodeServer::start(cfg1).await.unwrap();

    // Strip `nodes/status` update/patch from `ClusterRole/system:node` so on
    // restart the persisted Node STILL has `Ready=True` and no taint, AND
    // the new kubelet cannot publish a fresh `nodes/status` update.
    let remote1 = RemoteClient::from_kubeconfig_file(handle1.kubeconfig_path()).unwrap();
    let admin_ctx = RequestContext::new(Identity::default());
    let mut node_cr = remote1
        .get_typed::<CrObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:node",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    if let Some(rules) = &mut node_cr.0.rules {
        for r in rules.iter_mut() {
            r.resources.retain(|res| res != "nodes/status");
        }
        rules.retain(|r| !r.resources.is_empty() || !r.non_resource_urls.is_empty());
    }
    remote1
        .update_typed(&admin_ctx, &node_cr, &UpdateOptions::default())
        .await
        .unwrap();
    handle1.shutdown().await.unwrap();

    // Case A: Unavailable runtime socket + denied node-status writes with stale persisted Ready=True.
    let mut cfg_unhealthy = ServerConfig::for_tests(dir.path());
    cfg_unhealthy.storage = StorageMode::Durable;
    cfg_unhealthy.node_name = "stale-ready-node".to_owned();
    cfg_unhealthy.runtime = RuntimeMode::Rt {
        socket: dir.path().join("missing-runtime.sock"),
    };
    cfg_unhealthy.startup_timeout = Duration::from_millis(700);
    let err_rt = SingleNodeServer::start(cfg_unhealthy).await.expect_err(
        "restart with unavailable runtime must NOT report Ready from stale persisted Ready=True",
    );
    assert_eq!(err_rt.kind(), ErrorKind::Kubelet);

    // Case B: Even with healthy Fake runtime, denied `nodes/status` writes must fail readiness!
    let mut cfg_denied_status = ServerConfig::for_tests(dir.path());
    cfg_denied_status.storage = StorageMode::Durable;
    cfg_denied_status.node_name = "stale-ready-node".to_owned();
    cfg_denied_status.startup_timeout = Duration::from_millis(700);
    let err_status = SingleNodeServer::start(cfg_denied_status).await.expect_err(
        "restart when current kubelet cannot publish nodes/status must NOT report Ready",
    );
    assert_eq!(err_status.kind(), ErrorKind::Kubelet);

    // Case C: Rapid same-second restart of a healthy durable node MUST advance the
    // persisted Node `resource_version` (forcing a real storage commit, never elided
    // as a byte-identical no-op) before `Ready` succeeds!
    let dir_fast = TempDir::new().unwrap();
    let mut cfg_fast1 = ServerConfig::for_tests(dir_fast.path());
    cfg_fast1.storage = StorageMode::Durable;
    cfg_fast1.node_name = "same-second-node".to_owned();
    let h_fast1 = SingleNodeServer::start(cfg_fast1).await.unwrap();
    let r_fast1 = RemoteClient::from_kubeconfig_file(h_fast1.kubeconfig_path()).unwrap();
    let node1 = r_fast1
        .get_typed::<NodeObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "same-second-node",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    let rv1: u64 = node1.0.metadata.resource_version.parse().unwrap();
    let hb1 = node1
        .0
        .status
        .conditions
        .iter()
        .find(|c| c.type_ == "Ready")
        .unwrap()
        .last_heartbeat_time
        .unix_seconds();
    h_fast1.shutdown().await.unwrap();

    // Immediately restart in the same wall-clock second.
    let mut cfg_fast2 = ServerConfig::for_tests(dir_fast.path());
    cfg_fast2.storage = StorageMode::Durable;
    cfg_fast2.node_name = "same-second-node".to_owned();
    let h_fast2 = SingleNodeServer::start(cfg_fast2).await.unwrap();
    let r_fast2 = RemoteClient::from_kubeconfig_file(h_fast2.kubeconfig_path()).unwrap();
    let node2 = r_fast2
        .get_typed::<NodeObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "same-second-node",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    let rv2: u64 = node2.0.metadata.resource_version.parse().unwrap();
    let hb2 = node2
        .0
        .status
        .conditions
        .iter()
        .find(|c| c.type_ == "Ready")
        .unwrap()
        .last_heartbeat_time
        .unix_seconds();
    assert!(
        rv2 > rv1,
        "rapid same-second restart MUST advance persisted Node resourceVersion (rv1={rv1}, rv2={rv2})"
    );
    assert!(
        hb2 > hb1,
        "rapid same-second restart MUST monotonically advance Ready lastHeartbeatTime (hb1={hb1}, hb2={hb2})"
    );
    h_fast2.shutdown().await.unwrap();
}

/// [R2 P1-6] Never unlink `ca.key` if `ca.crt` is missing while any issued cert,
/// kubeconfig, or store data already exists: fail closed and preserve `ca.key`
/// byte-for-byte.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p1_6_never_unlinks_ca_key_when_cluster_artifacts_exist() {
    // 1. Initialized durable cluster with leaves + kubeconfig + store.
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Durable;
    let handle = SingleNodeServer::start(cfg.clone()).await.unwrap();
    handle.shutdown().await.unwrap();

    let ca_key_path = cfg.pki_dir().join("ca.key");
    let ca_crt_path = cfg.pki_dir().join("ca.crt");
    let ca_key_bytes = std::fs::read(&ca_key_path).unwrap();
    std::fs::remove_file(&ca_crt_path).unwrap();

    let err = SingleNodeServer::start(cfg.clone())
        .await
        .expect_err("missing ca.crt on initialized cluster must fail closed");
    assert_eq!(err.kind(), ErrorKind::Pki);
    assert!(ca_key_path.is_file(), "ca.key must NOT be deleted");
    assert_eq!(
        std::fs::read(&ca_key_path).unwrap(),
        ca_key_bytes,
        "ca.key must remain byte-for-byte identical"
    );
    assert!(!ca_crt_path.exists(), "must not generate a brand-new CA");

    // 2. Isolated artifact cases: issued leaf only, default kubeconfig, custom kubeconfig
    // under data_dir, and store file only.
    #[derive(Clone, Copy, Debug)]
    enum ArtifactCase {
        Leaf,
        Kubeconfig,
        CustomKubeconfigUnderDataDir,
        Store,
    }
    for case in [
        ArtifactCase::Leaf,
        ArtifactCase::Kubeconfig,
        ArtifactCase::CustomKubeconfigUnderDataDir,
        ArtifactCase::Store,
    ] {
        let d = TempDir::new().unwrap();
        let c = ServerConfig::for_tests(d.path());
        std::fs::create_dir_all(c.pki_dir()).unwrap();
        std::fs::set_permissions(c.pki_dir(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let key_path = c.pki_dir().join("ca.key");
        let sentinel = format!("original-ca-key-{case:?}").into_bytes();
        std::fs::write(&key_path, &sentinel).unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        match case {
            ArtifactCase::Leaf => {
                std::fs::write(c.pki_dir().join("apiserver.crt"), b"cert").unwrap();
            }
            ArtifactCase::Kubeconfig => {
                std::fs::write(c.kubeconfig_path(), b"kubeconfig").unwrap();
            }
            ArtifactCase::CustomKubeconfigUnderDataDir => {
                std::fs::write(d.path().join("ops-admin.kubeconfig"), b"custom-kubeconfig")
                    .unwrap();
            }
            ArtifactCase::Store => {
                let wal = c.store_dir().join("wal");
                std::fs::create_dir_all(&wal).unwrap();
                std::fs::write(wal.join("000000.wal"), b"wal-bytes").unwrap();
            }
        }

        let err = ClusterPki::load_or_bootstrap(&c)
            .expect_err("missing ca.crt with existing artifact must fail closed");
        assert_eq!(err.kind(), ErrorKind::Pki, "case={case:?}: {err}");
        assert_eq!(
            std::fs::read(&key_path).unwrap(),
            sentinel,
            "case={case:?}: ca.key must remain untouched and byte-for-byte identical"
        );
    }

    // 3. True interrupted first CA init (ONLY ca.key + .init.lock + empty subdirs): recovers cleanly!
    let clean_dir = TempDir::new().unwrap();
    let clean_cfg = ServerConfig::for_tests(clean_dir.path());
    std::fs::create_dir_all(clean_cfg.pki_dir()).unwrap();
    std::fs::set_permissions(clean_cfg.pki_dir(), std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::create_dir_all(clean_cfg.store_dir().join("wal")).unwrap();
    let orphan_key = clean_cfg.pki_dir().join("ca.key");
    std::fs::write(&orphan_key, b"orphan-ca-key").unwrap();
    std::fs::set_permissions(&orphan_key, std::fs::Permissions::from_mode(0o600)).unwrap();
    ClusterPki::load_or_bootstrap(&clean_cfg)
        .expect("true orphan ca.key with no other files must recover cleanly");
    assert!(clean_cfg.pki_dir().join("ca.crt").is_file());
}

/// [R2 P2-7] Non-blocking cancellable `.init.lock` acquisition returns
/// immediately on shutdown cancellation even while another holder holds `.init.lock`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p2_7_nonblocking_cancellable_init_lock_acquisition() {
    let dir = TempDir::new().unwrap();
    let lock_path = dir.path().join(".init.lock");
    let lock_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap();
    std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    rustix::fs::flock(&lock_file, rustix::fs::FlockOperation::LockExclusive).unwrap();

    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.startup_timeout = Duration::from_secs(30);

    let ctl = ShutdownController::new();
    let cancel_ctl = ctl.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        cancel_ctl.shutdown();
    });

    let started = Instant::now();
    let err = SingleNodeServer::start_with_shutdown(cfg, ctl.signal())
        .await
        .expect_err("cancelled startup waiting on .init.lock must return Err");
    let elapsed = started.elapsed();
    assert_eq!(err.kind(), ErrorKind::Cancelled);
    assert!(
        elapsed < Duration::from_millis(500),
        "cancellation while blocked on .init.lock took {elapsed:?} (must be < 500ms)"
    );

    drop(lock_file);
}

/// [R2 P2-8] `create_dir_all_durable` walks every component and `fsync`s
/// `parent(a)` even when `a` already exists (crash-between-mkdir-and-fsync recovery).
#[test]
fn r2_p2_8_create_dir_all_durable_fsyncs_existing_ancestor_parents() {
    let root = TempDir::new().unwrap();
    let dir_a = root.path().join("a");
    let dir_ab = dir_a.join("b");

    // Simulate crash between `mkdir(a)` and `fsync(parent(a))`: `a` already exists.
    std::fs::create_dir(&dir_a).unwrap();

    let mut synced: Vec<PathBuf> = Vec::new();
    create_dir_all_durable_with_sync(&dir_ab, 0o700, &mut |p| {
        synced.push(p.to_path_buf());
        Ok(())
    })
    .unwrap();

    assert!(dir_ab.is_dir());
    assert!(
        synced.iter().any(|p| p == root.path()),
        "parent(a) ({}) MUST be fsynced even when `a` already existed; synced={synced:?}",
        root.path().display()
    );
    assert!(
        synced.iter().any(|p| p == &dir_a),
        "parent(b) ({}) MUST be fsynced; synced={synced:?}",
        dir_a.display()
    );

    // Calling again when BOTH `a` and `b` exist must still sync both `parent(a)` and `parent(b)`.
    let mut synced_again: Vec<PathBuf> = Vec::new();
    create_dir_all_durable_with_sync(&dir_ab, 0o700, &mut |p| {
        synced_again.push(p.to_path_buf());
        Ok(())
    })
    .unwrap();
    assert!(synced_again.iter().any(|p| p == root.path()));
    assert!(synced_again.iter().any(|p| p == &dir_a));
}

/// [R2 P2-9] `AuditingLoopback` preserves the real HTTP status code returned by
/// `ApiPipeline` (including `201 Created` on create-on-update of an absent Lease)
/// and keeps the top-level request verb (`update`) without letting nested
/// internal `create` authorization checks overwrite it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p2_9_loopback_audit_preserves_top_level_verb_and_201_create_on_update() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let lb = handle.loopback();
    let admin_ctx = RequestContext::new(Identity::apiserver());

    let lease_name = "create-on-update-audit-lease";
    let lease = LeaseObj(Lease {
        type_meta: Lease::type_meta(),
        metadata: ObjectMeta {
            name: lease_name.to_owned(),
            namespace: "kube-node-lease".to_owned(),
            ..ObjectMeta::default()
        },
        spec: rk_api_coordination::LeaseSpec {
            holder_identity: Some("holder-1".to_owned()),
            lease_duration_seconds: Some(40),
            ..rk_api_coordination::LeaseSpec::default()
        },
    });

    // 1. PUT on an absent Lease -> create-on-update -> HTTP 201, verb == "update"!
    let mut created = lb
        .update_typed(&admin_ctx, &lease, &UpdateOptions::default())
        .await
        .unwrap();

    let records = handle.audit().snapshot();
    let cou_rec = records
        .iter()
        .find(|r| r.resource == "leases" && r.name == lease_name)
        .expect("audit record for create-on-update Lease must exist");
    assert_eq!(
        cou_rec.verb, "update",
        "nested internal create authz check must NOT overwrite top-level update verb"
    );
    assert_eq!(cou_rec.decision, AuditDecision::Allow);
    assert_eq!(
        cou_rec.status_code, 201,
        "create-on-update over AuditingLoopback must record real HTTP status 201"
    );

    // 2. Subsequent PUT on the existing Lease -> HTTP 200, verb == "update".
    created.0.spec.holder_identity = Some("holder-2".to_owned());
    lb.update_typed(&admin_ctx, &created, &UpdateOptions::default())
        .await
        .unwrap();

    let records2 = handle.audit().snapshot();
    let lease_recs: Vec<_> = records2
        .iter()
        .filter(|r| r.resource == "leases" && r.name == lease_name)
        .collect();
    assert_eq!(lease_recs.len(), 2);
    assert_eq!(lease_recs[1].verb, "update");
    assert_eq!(lease_recs[1].decision, AuditDecision::Allow);
    assert_eq!(lease_recs[1].status_code, 200);

    // 3. RBAC Role + RoleBinding creation authorized via held-permission coverage
    // (where optional `escalate` / `bind` probes return Deny but coverage succeeds
    // with 201) -> audit records MUST show `Allow` + `201` (NEVER poisoned to `Deny`)!
    let alice_cr = CrObj(ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: ObjectMeta {
            name: "alice-rbac-delegate".to_owned(),
            ..ObjectMeta::default()
        },
        rules: Some(vec![
            rk_api_rbac::PolicyRule {
                verbs: Some(vec!["create".to_owned(), "get".to_owned()]),
                api_groups: vec!["rbac.authorization.k8s.io".to_owned()],
                resources: vec!["roles".to_owned(), "rolebindings".to_owned()],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
            rk_api_rbac::PolicyRule {
                verbs: Some(vec!["get".to_owned(), "list".to_owned()]),
                api_groups: vec![String::new()],
                resources: vec!["configmaps".to_owned()],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
        ]),
        aggregation_rule: None,
    });
    lb.create_typed(&admin_ctx, &alice_cr, &CreateOptions::default())
        .await
        .unwrap();
    let alice_crb = CrbObj(ClusterRoleBinding {
        type_meta: ClusterRoleBinding::type_meta(),
        metadata: ObjectMeta {
            name: "alice-rbac-delegate".to_owned(),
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
            name: "alice-rbac-delegate".to_owned(),
        },
    });
    lb.create_typed(&admin_ctx, &alice_crb, &CreateOptions::default())
        .await
        .unwrap();

    let alice_ctx = RequestContext::new(Identity::new("alice").with_group("system:authenticated"));
    let deadline = Instant::now() + Duration::from_secs(2);
    while lb
        .list_typed::<CmObj>(
            &alice_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            &ListOptions::default(),
        )
        .await
        .is_err()
    {
        assert!(Instant::now() < deadline, "alice RBAC grant did not sync");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let alice_role = RoleObj(Role {
        type_meta: Role::type_meta(),
        metadata: ObjectMeta {
            name: "alice-covered-role".to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        },
        rules: Some(vec![rk_api_rbac::PolicyRule {
            verbs: Some(vec!["get".to_owned()]),
            api_groups: vec![String::new()],
            resources: vec!["configmaps".to_owned()],
            resource_names: Vec::new(),
            non_resource_urls: Vec::new(),
        }]),
    });
    lb.create_typed(&alice_ctx, &alice_role, &CreateOptions::default())
        .await
        .expect("alice must create Role via permission coverage without escalate");

    let alice_rb = RoleBindingObj(RoleBinding {
        type_meta: RoleBinding::type_meta(),
        metadata: ObjectMeta {
            name: "alice-covered-binding".to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        },
        subjects: vec![rk_api_rbac::Subject {
            kind: "User".to_owned(),
            api_group: "rbac.authorization.k8s.io".to_owned(),
            name: "bob".to_owned(),
            namespace: String::new(),
        }],
        role_ref: rk_api_rbac::RoleRef {
            api_group: "rbac.authorization.k8s.io".to_owned(),
            kind: "Role".to_owned(),
            name: "alice-covered-role".to_owned(),
        },
    });
    lb.create_typed(&alice_ctx, &alice_rb, &CreateOptions::default())
        .await
        .expect("alice must create RoleBinding via permission coverage without bind");

    let rbac_recs = handle.audit().snapshot();
    let role_rec = rbac_recs
        .iter()
        .find(|r| r.username == "alice" && r.resource == "roles" && r.verb == "create")
        .expect("audit record for alice Role create must exist");
    assert_eq!(
        role_rec.decision,
        AuditDecision::Allow,
        "denied optional escalate probe must NOT poison audit decision when Role create succeeds"
    );
    assert_eq!(role_rec.status_code, 201);

    let rb_rec = rbac_recs
        .iter()
        .find(|r| r.username == "alice" && r.resource == "rolebindings" && r.verb == "create")
        .expect("audit record for alice RoleBinding create must exist");
    assert_eq!(
        rb_rec.decision,
        AuditDecision::Allow,
        "denied optional bind probe must NOT poison audit decision when RoleBinding create succeeds"
    );
    assert_eq!(rb_rec.status_code, 201);

    // 4. Pending delete on an object carrying a finalizer -> audit record MUST show 202!
    let fin_cm = CmObj(ConfigMap {
        type_meta: ConfigMap::type_meta(),
        metadata: ObjectMeta {
            name: "finalizer-pending-del".to_owned(),
            namespace: "default".to_owned(),
            finalizers: vec!["example.com/hold".to_owned()],
            ..ObjectMeta::default()
        },
        ..ConfigMap::default()
    });
    lb.create_typed(&admin_ctx, &fin_cm, &CreateOptions::default())
        .await
        .unwrap();
    lb.delete_typed::<CmObj>(
        &admin_ctx,
        NamespaceScope::Namespaced("default".to_owned()),
        "finalizer-pending-del",
        &DeleteOptions {
            orphan_dependents: Some(false),
            ..DeleteOptions::default()
        },
    )
    .await
    .unwrap();
    let del_recs = handle.audit().snapshot();
    let del_rec = del_recs
        .iter()
        .find(|r| {
            r.resource == "configmaps" && r.name == "finalizer-pending-del" && r.verb == "delete"
        })
        .expect("audit record for pending delete must exist");
    assert_eq!(del_rec.decision, AuditDecision::Allow);
    assert_eq!(
        del_rec.status_code, 202,
        "pending delete on object with finalizer must record HTTP 202 in audit"
    );

    handle.shutdown().await.unwrap();
}

/// [R2 P2-10 / R3 F7] Single-node rename taints abandoned former Node(s) with
/// `node.kubernetes.io/not-ready:NoSchedule` BEFORE starting `rk-scheduler` so
/// even a pending Pod already persisted in storage before restart is scheduled
/// ONLY onto the new active Node (never onto the abandoned former Node).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p2_10_taints_abandoned_former_node_on_rename_blocking_scheduling() {
    let dir = TempDir::new().unwrap();
    let mut cfg1 = ServerConfig::for_tests(dir.path());
    cfg1.storage = StorageMode::Durable;
    cfg1.node_name = "alpha".to_owned();
    let handle1 = SingleNodeServer::start(cfg1).await.unwrap();
    handle1.shutdown().await.unwrap();

    // Persist an unscheduled pending Pod directly into durable storage while
    // abandoned Node `alpha` is still stored as Ready=True and untainted!
    {
        let store_dir = dir.path().join("store");
        let mut wal_cfg = LinuxStoreConfig::new(store_dir.join("wal"));
        wal_cfg.geometry = Geometry {
            segment_len: 4 << 20,
            slots: 4,
        };
        wal_cfg.sync = SyncChoice::Fixed(SyncMode::BufferedFdatasync);
        wal_cfg.allow_volatile = true;
        let (store, _) = RaftStore::open_linux(
            wal_cfg,
            store_dir.join("checkpoints"),
            RaftConfig::default(),
        )
        .unwrap();
        let mut pending_pod = sample_pod("default", "persisted-pending-pod").0;
        pending_pod.metadata.uid = "persisted-pending-pod-uid".to_owned();
        pending_pod.spec.node_name.clear();
        pending_pod.status.phase = "Pending".to_owned();
        let mut encoded = Vec::new();
        rk_wire::encode_protobuf(&pending_pod, &mut encoded).unwrap();
        store
            .txn(TxnRequest::create(
                "/registry/pods/default/persisted-pending-pod",
                encoded,
            ))
            .await
            .unwrap();

        // [R4 P1-3] A persisted pending Pod that tolerates `not-ready:NoSchedule`
        // (AND every taint via a blanket `operator: Exists`) AND selects the
        // abandoned node's hostname must NEVER bind to `alpha` after rename.
        let mut tolerant_pod = sample_pod("default", "persisted-tolerant-alpha").0;
        tolerant_pod.metadata.uid = "persisted-tolerant-alpha-uid".to_owned();
        tolerant_pod.spec.node_name.clear();
        tolerant_pod.status.phase = "Pending".to_owned();
        let mut sel = BTreeMap::new();
        sel.insert("kubernetes.io/hostname".to_owned(), "alpha".to_owned());
        tolerant_pod.spec.node_selector = Some(sel);
        tolerant_pod.spec.tolerations = vec![
            Toleration {
                key: "node.kubernetes.io/not-ready".to_owned(),
                operator: "Exists".to_owned(),
                effect: "NoSchedule".to_owned(),
                ..Toleration::default()
            },
            Toleration {
                operator: "Exists".to_owned(),
                ..Toleration::default()
            },
        ];
        let mut encoded = Vec::new();
        rk_wire::encode_protobuf(&tolerant_pod, &mut encoded).unwrap();
        store
            .txn(TxnRequest::create(
                "/registry/pods/default/persisted-tolerant-alpha",
                encoded,
            ))
            .await
            .unwrap();
        tokio::task::spawn_blocking(move || store.shutdown())
            .await
            .unwrap();
    }

    let mut cfg2 = ServerConfig::for_tests(dir.path());
    cfg2.storage = StorageMode::Durable;
    cfg2.node_name = "beta".to_owned();
    let handle2 = SingleNodeServer::start(cfg2).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle2.kubeconfig_path()).unwrap();
    let admin_ctx = RequestContext::new(Identity::default());

    // Persisted pending Pod MUST be scheduled ONLY onto `beta` (never onto `alpha`)!
    let scheduled_persisted = wait_for_pod_running(
        &remote,
        &admin_ctx,
        "default",
        "persisted-pending-pod",
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(
        scheduled_persisted.spec.node_name, "beta",
        "persisted pending Pod must be scheduled ONLY onto new active node `beta`, never abandoned `alpha`"
    );

    // Abandoned `alpha` MUST carry `node.kubernetes.io/not-ready:NoSchedule`.
    let alpha_node = remote
        .get_typed::<NodeObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "alpha",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert!(
        rustkube_server_single::controllers::node_has_not_ready_taint(&alpha_node.0),
        "abandoned former node `alpha` must be tainted with not-ready:NoSchedule"
    );
    assert!(
        alpha_node.0.spec.unschedulable,
        "abandoned former node `alpha` must be cordoned (`spec.unschedulable = true`)"
    );

    // Active `beta` is Ready=True without `not-ready` taint.
    let beta_node = remote
        .get_typed::<NodeObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "beta",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert!(node_is_ready(&beta_node.0));
    assert!(!rustkube_server_single::controllers::node_has_not_ready_taint(&beta_node.0));

    // Submit a Pod selecting ONLY `alpha` -> MUST NOT be scheduled onto `alpha`!
    let mut alpha_only = sample_pod("default", "pinned-to-alpha");
    let mut selector = BTreeMap::new();
    selector.insert("kubernetes.io/hostname".to_owned(), "alpha".to_owned());
    alpha_only.0.spec.node_selector = Some(selector);
    remote
        .create_typed(&admin_ctx, &alpha_only, &CreateOptions::default())
        .await
        .unwrap();

    // Submit a normal Pod -> scheduled to `beta` and becomes Running (proving scheduler is active).
    remote
        .create_typed(
            &admin_ctx,
            &sample_pod("default", "sched-to-beta"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let running_beta = wait_for_pod_running(
        &remote,
        &admin_ctx,
        "default",
        "sched-to-beta",
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(running_beta.spec.node_name, "beta");

    tokio::time::sleep(Duration::from_millis(250)).await;
    let still_pending = remote
        .get_typed::<PodObj>(
            &admin_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "pinned-to-alpha",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert!(
        still_pending.0.spec.node_name.is_empty(),
        "scheduler MUST NOT bind Pod to tainted abandoned node `alpha` (got nodeName={:?})",
        still_pending.0.spec.node_name
    );
    // Poll until the scheduler reports `PodScheduled=False`, asserting on EVERY
    // observation that the tolerant alpha-pinned Pod was never bound.
    let unsched_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let tolerant_pending = remote
            .get_typed::<PodObj>(
                &admin_ctx,
                NamespaceScope::Namespaced("default".to_owned()),
                "persisted-tolerant-alpha",
                &GetOptions::default(),
            )
            .await
            .unwrap();
        assert!(
            tolerant_pending.0.spec.node_name.is_empty(),
            "persisted Pod tolerating not-ready (and all taints) + selecting `alpha` MUST stay Unscheduled (got nodeName={:?})",
            tolerant_pending.0.spec.node_name
        );
        if tolerant_pending
            .0
            .status
            .conditions
            .iter()
            .any(|c| c.type_ == "PodScheduled" && c.status == "False")
        {
            break;
        }
        assert!(
            Instant::now() < unsched_deadline,
            "tolerant alpha-pinned Pod must report PodScheduled=False: {:?}",
            tolerant_pending.0.status.conditions
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    handle2.shutdown().await.unwrap();
}

/// Opens the durable `RaftStore` under `<data-dir>/store` directly (server stopped).
fn open_durable_store_direct(data_dir: &std::path::Path) -> RaftStore {
    let store_dir = data_dir.join("store");
    let mut wal_cfg = LinuxStoreConfig::new(store_dir.join("wal"));
    wal_cfg.geometry = Geometry {
        segment_len: 4 << 20,
        slots: 4,
    };
    wal_cfg.sync = SyncChoice::Fixed(SyncMode::BufferedFdatasync);
    wal_cfg.allow_volatile = true;
    RaftStore::open_linux(
        wal_cfg,
        store_dir.join("checkpoints"),
        RaftConfig::default(),
    )
    .unwrap()
    .0
}

fn durable_cfg(data_dir: &std::path::Path, node: &str) -> ServerConfig {
    let mut cfg = ServerConfig::for_tests(data_dir);
    cfg.storage = StorageMode::Durable;
    node.clone_into(&mut cfg.node_name);
    cfg
}

/// [R5 P1-1] Pre-marker upgrade narrows the PERSISTED `ClusterRole/system:node`
/// rules in place (stripping `secrets` + `persistentvolumeclaims/status`) and
/// never restores an admin-revoked grant from compiled defaults.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_p1_1_pre_marker_narrows_persisted_system_node_without_restoring_revoked_grants() {
    let dir = TempDir::new().unwrap();
    let handle1 = SingleNodeServer::start(durable_cfg(dir.path(), "narrow-node"))
        .await
        .unwrap();
    let remote1 = RemoteClient::from_kubeconfig_file(handle1.kubeconfig_path()).unwrap();
    let admin_ctx = RequestContext::new(Identity::default());
    let has = |rules: &[rk_api_rbac::PolicyRule], res: &str, verb: &str| {
        rules.iter().any(|r| {
            r.resources.iter().any(|x| x == res)
                && r.verbs
                    .as_ref()
                    .is_some_and(|v| v.iter().any(|x| x == verb))
        })
    };

    // Broad upstream rules (with `secrets` + `persistentvolumeclaims/status`) where an
    // admin REVOKED `delete` on `pods`.
    let mut rules = rk_authz::bootstrap::node_rules();
    for r in &mut rules {
        if r.resources.iter().any(|x| x == "pods") {
            if let Some(v) = r.verbs.as_mut() {
                v.retain(|x| x != "delete");
            }
        }
    }
    assert!(has(&rules, "secrets", "get") && has(&rules, "persistentvolumeclaims/status", "get"));
    assert!(has(&rules, "pods", "create") && !has(&rules, "pods", "delete"));
    let mut node_cr = remote1
        .get_typed::<CrObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:node",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    node_cr.0.rules = Some(rules);
    remote1
        .update_typed(&admin_ctx, &node_cr, &UpdateOptions::default())
        .await
        .unwrap();
    handle1
        .store()
        .txn(TxnRequest::delete(KEY_BOOTSTRAP_MARKER, None))
        .await
        .unwrap();
    assert_eq!(
        load_rbac_from_store_consistent(handle1.store())
            .await
            .unwrap()
            .1,
        BootstrapPlan::UpgradePreMarker
    );
    handle1.shutdown().await.unwrap();

    let handle2 = SingleNodeServer::start(durable_cfg(dir.path(), "narrow-node"))
        .await
        .unwrap();
    let remote2 = RemoteClient::from_kubeconfig_file(handle2.kubeconfig_path()).unwrap();
    let narrowed = remote2
        .get_typed::<CrObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:node",
            &GetOptions::default(),
        )
        .await
        .unwrap()
        .0
        .rules
        .unwrap_or_default();
    for res in [
        "secrets",
        "configmaps",
        "persistentvolumeclaims",
        "persistentvolumes",
    ] {
        assert!(
            !narrowed.iter().any(|r| r
                .resources
                .iter()
                .any(|x| x == res || x.starts_with(&format!("{res}/")))),
            "pre-marker upgrade must strip `{res}` (and `{res}/*`) from persisted system:node: {narrowed:?}"
        );
    }
    assert!(
        !has(&narrowed, "pods", "delete"),
        "pre-marker upgrade must NEVER restore the admin-revoked `delete pods` grant"
    );
    assert!(has(&narrowed, "pods", "create") && has(&narrowed, "nodes/status", "patch"));
    assert!(
        narrowed
            .iter()
            .all(|r| !r.resources.is_empty() || !r.non_resource_urls.is_empty())
    );
    let (marker, _) = handle2
        .store()
        .get(KEY_BOOTSTRAP_MARKER, None)
        .await
        .unwrap();
    assert_eq!(marker.unwrap().value.as_ref(), MARKER_V3_COMPLETE);
    handle2.shutdown().await.unwrap();
}

/// [agent-join R2 P1-4] A store whose bootstrap completed under R1
/// (`v2-complete`) still carries the R1 default `ClusterRole/system:node`
/// rules granting `get` on EVERY ServiceAccount. Booting it runs the
/// versioned v3 migration: exactly those rules are removed in place
/// (an unrelated admin edit survives), `v3-complete` is committed, and the
/// node's `GET` of an unrelated ServiceAccount is `403`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agent_join_r2_p1_4_v3_migration_narrows_r1_system_node_service_accounts() {
    let dir = TempDir::new().unwrap();
    let node = "mig-node";
    let handle1 = SingleNodeServer::start(durable_cfg(dir.path(), node))
        .await
        .unwrap();
    let remote1 = RemoteClient::from_kubeconfig_file(handle1.kubeconfig_path()).unwrap();
    let admin_ctx = RequestContext::new(Identity::default());
    remote1
        .create_typed(
            &admin_ctx,
            &SaObj(ServiceAccount {
                metadata: ObjectMeta {
                    name: "unrelated".to_owned(),
                    namespace: "default".to_owned(),
                    ..ObjectMeta::default()
                },
                ..ServiceAccount::default()
            }),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let node_cert = handle1
        .pki()
        .issue_client_cert(
            &format!("system:node:{node}"),
            vec!["system:nodes".to_owned(), "system:authenticated".to_owned()],
        )
        .unwrap();
    let ca = handle1.pki().ca_cert_pem().to_owned();
    let creds = (node_cert.cert_pem.clone(), node_cert.key_pem.to_string());
    let sa_path = "/api/v1/namespaces/default/serviceaccounts/unrelated";
    let (code, body) = raw_https_get(
        handle1.local_addr(),
        sa_path,
        &ca,
        Some((&creds.0, &creds.1)),
    )
    .await;
    assert_eq!(code, 403, "a fresh v3 store never grants it: {body}");

    // Recreate the R1 state: the R1 default ServiceAccount rules plus an
    // unrelated admin edit, under the R1 `v2-complete` marker.
    let admin_edit = rk_api_rbac::PolicyRule {
        verbs: Some(vec!["get".to_owned()]),
        api_groups: vec!["example.com".to_owned()],
        resources: vec!["widgets".to_owned()],
        resource_names: Vec::new(),
        non_resource_urls: Vec::new(),
    };
    let mut node_cr = remote1
        .get_typed::<CrObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:node",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    let rules = node_cr.0.rules.get_or_insert_with(Vec::new);
    rules.extend(r1_service_account_rules());
    rules.push(admin_edit.clone());
    let r1_rules = rules.clone();
    remote1
        .update_typed(&admin_ctx, &node_cr, &UpdateOptions::default())
        .await
        .unwrap();
    let addr1 = handle1.local_addr();
    wait_until("R1 system:node grants the unrelated SA", || {
        let (ca, creds) = (ca.clone(), creds.clone());
        async move {
            raw_https_get(addr1, sa_path, &ca, Some((&creds.0, &creds.1)))
                .await
                .0
                == 200
        }
    })
    .await;
    handle1
        .store()
        .txn(TxnRequest::put(
            KEY_BOOTSTRAP_MARKER,
            MARKER_V2_COMPLETE.to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(
        load_rbac_from_store_consistent(handle1.store())
            .await
            .unwrap()
            .1,
        BootstrapPlan::MigrateV3
    );
    handle1.shutdown().await.unwrap();

    let handle2 = SingleNodeServer::start(durable_cfg(dir.path(), node))
        .await
        .unwrap();
    let (code, body) = raw_https_get(
        handle2.local_addr(),
        sa_path,
        &ca,
        Some((&creds.0, &creds.1)),
    )
    .await;
    assert_eq!(
        code, 403,
        "migrated store must deny the unrelated SA: {body}"
    );
    let remote2 = RemoteClient::from_kubeconfig_file(handle2.kubeconfig_path()).unwrap();
    let migrated = remote2
        .get_typed::<CrObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:node",
            &GetOptions::default(),
        )
        .await
        .unwrap()
        .0
        .rules
        .unwrap_or_default();
    for r1 in r1_service_account_rules() {
        assert!(!migrated.contains(&r1), "R1 rule {r1:?} must be removed");
    }
    assert!(migrated.contains(&admin_edit), "unrelated admin edit kept");
    let expected: Vec<_> = r1_rules
        .into_iter()
        .filter(|r| !r1_service_account_rules().contains(r))
        .collect();
    assert_eq!(migrated, expected, "only the R1 rules are removed");
    let (marker, _) = handle2
        .store()
        .get(KEY_BOOTSTRAP_MARKER, None)
        .await
        .unwrap();
    assert_eq!(marker.unwrap().value.as_ref(), MARKER_V3_COMPLETE);
    handle2.shutdown().await.unwrap();
}

/// [R5 P1-2] Restarting with an undecodable RBAC entry on disk still binds HTTPS
/// (degraded: `/readyz` `503`, non-admin RBAC `403`) so `system:masters` can
/// break-glass delete it, after which bringup completes and `/readyz` is `200`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_p1_2_restart_with_corrupt_rbac_serves_https_for_masters_repair() {
    let dir = TempDir::new().unwrap();
    let handle1 = SingleNodeServer::start(durable_cfg(dir.path(), "degraded-node"))
        .await
        .unwrap();
    let remote1 = RemoteClient::from_kubeconfig_file(handle1.kubeconfig_path()).unwrap();
    let admin_ctx = RequestContext::new(Identity::default());
    remote1
        .create_typed(
            &admin_ctx,
            &CrObj(ClusterRole {
                type_meta: ClusterRole::type_meta(),
                metadata: ObjectMeta {
                    name: "carol-cm".to_owned(),
                    ..ObjectMeta::default()
                },
                rules: Some(vec![rk_api_rbac::PolicyRule {
                    verbs: Some(vec!["list".to_owned()]),
                    api_groups: vec![String::new()],
                    resources: vec!["configmaps".to_owned()],
                    resource_names: Vec::new(),
                    non_resource_urls: Vec::new(),
                }]),
                aggregation_rule: None,
            }),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    remote1
        .create_typed(
            &admin_ctx,
            &CrbObj(ClusterRoleBinding {
                type_meta: ClusterRoleBinding::type_meta(),
                metadata: ObjectMeta {
                    name: "carol-cm".to_owned(),
                    ..ObjectMeta::default()
                },
                subjects: vec![rk_api_rbac::Subject {
                    kind: "User".to_owned(),
                    api_group: "rbac.authorization.k8s.io".to_owned(),
                    name: "carol".to_owned(),
                    namespace: String::new(),
                }],
                role_ref: rk_api_rbac::RoleRef {
                    api_group: "rbac.authorization.k8s.io".to_owned(),
                    kind: "ClusterRole".to_owned(),
                    name: "carol-cm".to_owned(),
                },
            }),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    handle1.shutdown().await.unwrap();

    let corrupt_key = b"/registry/clusterroles/corrupt-rbac-entry";
    let inject_corrupt = |data_dir: PathBuf| async move {
        let store = open_durable_store_direct(&data_dir);
        store
            .txn(TxnRequest::put(
                corrupt_key.as_slice(),
                b"\xff\xff\xff\xff\x00corrupt-protobuf".as_slice(),
            ))
            .await
            .unwrap();
        tokio::task::spawn_blocking(move || store.shutdown())
            .await
            .unwrap();
    };
    inject_corrupt(dir.path().to_path_buf()).await;

    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "degraded-node"))
        .await
        .expect("corrupt persisted RBAC must NOT abort startup (HTTPS repair must stay reachable)");
    assert!(!handle.is_ready(), "degraded boot must not report Ready");
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let (code, body) = raw_https_get(handle.local_addr(), "/readyz", &kc.ca_cert_pem, creds).await;
    assert_eq!(
        code, 503,
        "/readyz must be 503 while corrupt RBAC is on disk: {body}"
    );

    let lb = handle.loopback();
    let carol_ctx = RequestContext::new(Identity::new("carol").with_group("system:authenticated"));
    let ns_default = NamespaceScope::Namespaced("default".to_owned());
    let denied = lb
        .list_typed::<CmObj>(&carol_ctx, ns_default.clone(), &ListOptions::default())
        .await
        .expect_err("non-admin RBAC must fail closed during degraded boot");
    assert_eq!(denied.status_code(), Some(403));
    assert!(format!("{denied:?}").contains(RBAC_UNHEALTHY_DENY_REASON));

    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    remote
        .delete_typed::<CrObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "corrupt-rbac-entry",
            &DeleteOptions {
                ignore_store_read_error_with_cluster_breaking_potential: Some(true),
                ..DeleteOptions::default()
            },
        )
        .await
        .expect("system:masters must break-glass delete the corrupt entry over HTTPS");

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (code, _) = raw_https_get(handle.local_addr(), "/readyz", &kc.ca_cert_pem, creds).await;
        if code == 200 && handle.is_ready() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "/readyz must recover to 200 after repair (got {code})"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    lb.list_typed::<CmObj>(&carol_ctx, ns_default, &ListOptions::default())
        .await
        .expect("persisted carol grant must be enforced again after recovery");
    remote
        .create_typed(
            &admin_ctx,
            &sample_pod("default", "after-repair"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let pod = wait_for_pod_running(
        &remote,
        &admin_ctx,
        "default",
        "after-repair",
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(pod.spec.node_name, "degraded-node");
    handle.shutdown().await.unwrap();

    // Shutting down while still degraded cancels the background bringup cleanly
    // and releases the WAL lock.
    inject_corrupt(dir.path().to_path_buf()).await;
    let degraded = SingleNodeServer::start(durable_cfg(dir.path(), "degraded-node"))
        .await
        .unwrap();
    assert!(!degraded.is_ready());
    tokio::time::timeout(Duration::from_secs(5), degraded.shutdown())
        .await
        .expect("degraded shutdown must not hang")
        .unwrap();
    drop(open_durable_store_direct(dir.path()));
}

/// [R6 P1-1/P1-2] Shared driver: corrupts `ClusterRoleBinding/system:node`
/// (`corrupt_binding`) or `ClusterRole/system:node` on a `v2-complete` store,
/// restarts (HTTPS MUST bind degraded: bootstrap is deferred), break-glass
/// deletes it, waits until the syncer's clean snapshot WITHOUT it made the
/// kubelet's Node registration `403`, then recreates it and asserts
/// `degraded_bringup` retries to `/readyz` `200` + a Running Pod with NO restart.
#[allow(clippy::cognitive_complexity)]
async fn degraded_recovery_through_missing_system_node(node: &str, corrupt_binding: bool) {
    let dir = TempDir::new().unwrap();
    SingleNodeServer::start(durable_cfg(dir.path(), node))
        .await
        .unwrap()
        .shutdown()
        .await
        .unwrap();
    let key: &[u8] = if corrupt_binding {
        b"/registry/clusterrolebindings/system:node"
    } else {
        b"/registry/clusterroles/system:node"
    };
    let store = open_durable_store_direct(dir.path());
    store
        .txn(TxnRequest::put(
            key,
            b"\xff\xff\xff\xff\x00corrupt-protobuf".as_slice(),
        ))
        .await
        .unwrap();
    tokio::task::spawn_blocking(move || store.shutdown())
        .await
        .unwrap();

    let handle = SingleNodeServer::start(durable_cfg(dir.path(), node))
        .await
        .expect("corrupt system:node RBAC must NOT abort startup (bootstrap is deferred)");
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let readyz = || raw_https_get(handle.local_addr(), "/readyz", &kc.ca_cert_pem, creds);
    let (code, body) = readyz().await;
    assert_eq!(
        code, 503,
        "degraded HTTPS must be reachable with /readyz 503: {body}"
    );
    let carol = RequestContext::new(Identity::new("carol").with_group("system:authenticated"));
    let denied = handle
        .loopback()
        .list_typed::<CmObj>(
            &carol,
            NamespaceScope::Namespaced("default".to_owned()),
            &ListOptions::default(),
        )
        .await
        .expect_err("non-admin RBAC must fail closed while degraded");
    assert_eq!(denied.status_code(), Some(403));

    let admin = RequestContext::new(Identity::default());
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let break_glass = DeleteOptions {
        ignore_store_read_error_with_cluster_breaking_potential: Some(true),
        ..DeleteOptions::default()
    };
    let scope = NamespaceScope::Cluster;
    let deleted = if corrupt_binding {
        remote
            .delete_typed::<CrbObj>(&admin, scope, "system:node", &break_glass)
            .await
            .map(drop)
    } else {
        remote
            .delete_typed::<CrObj>(&admin, scope, "system:node", &break_glass)
            .await
            .map(drop)
    };
    deleted.expect("system:masters must break-glass delete the corrupt entry");

    // Clean snapshot WITHOUT the object -> deferred bootstrap succeeds, but the
    // kubelet's Node registration is denied: bringup must keep retrying.
    let node_user = format!("system:node:{node}");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !handle.audit().any(|r| {
        r.username == node_user
            && r.resource == "nodes"
            && r.verb == "create"
            && r.status_code == 403
    }) {
        assert!(
            Instant::now() < deadline,
            "kubelet Node registration must hit 403"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        !handle.is_ready(),
        "cannot be Ready while system:node RBAC is missing"
    );
    assert_eq!(readyz().await.0, 503);

    let created = if corrupt_binding {
        let crb = bootstrap_cluster_role_bindings(node)
            .into_iter()
            .find(|b| b.metadata.name == "system:node")
            .unwrap();
        remote
            .create_typed(&admin, &CrbObj(crb), &CreateOptions::default())
            .await
            .map(drop)
    } else {
        let cr = bootstrap_cluster_roles()
            .into_iter()
            .find(|r| r.metadata.name == "system:node")
            .unwrap();
        remote
            .create_typed(&admin, &CrObj(cr), &CreateOptions::default())
            .await
            .map(drop)
    };
    created.expect("admin must recreate system:node RBAC");

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (code, _) = readyz().await;
        if code == 200 && handle.is_ready() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "degraded_bringup must retry to /readyz 200 with NO restart (got {code})"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    remote
        .create_typed(
            &admin,
            &sample_pod("default", "r6-pod"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let pod =
        wait_for_pod_running(&remote, &admin, "default", "r6-pod", Duration::from_secs(5)).await;
    assert_eq!(pod.spec.node_name, node);
    handle.shutdown().await.unwrap();
    drop(open_durable_store_direct(dir.path()));
}

/// [R6 P1-1] Corrupt `ClusterRoleBinding/system:node` (read by bootstrap) on a
/// `v2-complete` store no longer aborts startup before HTTPS binds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r6_p1_1_corrupt_system_node_binding_defers_bootstrap_and_recovers() {
    Box::pin(degraded_recovery_through_missing_system_node(
        "r6-binding-node",
        true,
    ))
    .await;
}

/// [R6 P1-2] Deleting corrupt `ClusterRole/system:node` then recreating it after
/// the kubelet's Node registration was denied `403` recovers with NO restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r6_p1_2_corrupt_system_node_role_retries_bringup_after_403() {
    Box::pin(degraded_recovery_through_missing_system_node(
        "r6-role-node",
        false,
    ))
    .await;
}

async fn set_admin_cordon<C: RkClient>(client: &C, ctx: &RequestContext, node: &str) {
    for _ in 0..20 {
        let mut n = client
            .get_typed::<NodeObj>(ctx, NamespaceScope::Cluster, node, &GetOptions::default())
            .await
            .unwrap();
        n.0.spec.unschedulable = true;
        match client
            .update_typed(ctx, &n, &UpdateOptions::default())
            .await
        {
            Ok(_) => return,
            Err(e) if e.is_conflict() => {}
            Err(e) => panic!("cordon {node}: {e:?}"),
        }
    }
    panic!("cordon {node}: too many conflicts");
}

/// [R5 P1-3] `alpha -> beta -> alpha`: the controller-applied abandoned-node
/// cordon is lifted on rename back (ordinary Pods schedule onto `alpha`), while an
/// administrator's own cordon (no controller annotation) is preserved.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_p1_3_rename_back_lifts_controller_cordon_but_preserves_admin_cordon() {
    use rustkube_server_single::controllers::ANNOTATION_ABANDONED_CORDON;
    let dir = TempDir::new().unwrap();
    let admin_ctx = RequestContext::new(Identity::default());
    let cordon_annotated = |n: &Node| {
        n.metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(ANNOTATION_ABANDONED_CORDON))
            .is_some_and(|v| v == "true")
    };
    let get_alpha = |h: &rustkube_server_single::ServerHandle| {
        let lb = h.loopback();
        let ctx = RequestContext::new(Identity::apiserver());
        async move {
            lb.get_typed::<NodeObj>(
                &ctx,
                NamespaceScope::Cluster,
                "alpha",
                &GetOptions::default(),
            )
            .await
            .unwrap()
            .0
        }
    };

    // (a) Controller cordon round trip.
    SingleNodeServer::start(durable_cfg(dir.path(), "alpha"))
        .await
        .unwrap()
        .shutdown()
        .await
        .unwrap();
    let beta = SingleNodeServer::start(durable_cfg(dir.path(), "beta"))
        .await
        .unwrap();
    let alpha = get_alpha(&beta).await;
    assert!(
        alpha.spec.unschedulable && cordon_annotated(&alpha),
        "abandoned alpha must carry the controller cordon"
    );
    beta.shutdown().await.unwrap();

    let back = SingleNodeServer::start(durable_cfg(dir.path(), "alpha"))
        .await
        .unwrap();
    let alpha = get_alpha(&back).await;
    assert!(
        !alpha.spec.unschedulable && !cordon_annotated(&alpha),
        "renaming back must lift the controller-applied cordon: {:?}",
        alpha.metadata.annotations
    );
    let remote = RemoteClient::from_kubeconfig_file(back.kubeconfig_path()).unwrap();
    remote
        .create_typed(
            &admin_ctx,
            &sample_pod("default", "back-on-alpha"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let pod = wait_for_pod_running(
        &remote,
        &admin_ctx,
        "default",
        "back-on-alpha",
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(pod.spec.node_name, "alpha");

    // (b) Admin cordon survives alpha -> beta -> alpha.
    set_admin_cordon(&remote, &admin_ctx, "alpha").await;
    back.shutdown().await.unwrap();
    let beta = SingleNodeServer::start(durable_cfg(dir.path(), "beta"))
        .await
        .unwrap();
    let alpha = get_alpha(&beta).await;
    assert!(
        alpha.spec.unschedulable && !cordon_annotated(&alpha),
        "admin cordon must not be claimed by the controller"
    );
    beta.shutdown().await.unwrap();
    let back = SingleNodeServer::start(durable_cfg(dir.path(), "alpha"))
        .await
        .unwrap();
    let alpha = get_alpha(&back).await;
    assert!(
        alpha.spec.unschedulable,
        "admin cordon on the active node must be preserved"
    );
    back.shutdown().await.unwrap();
}

// ---------------------------------------------------------------------------
// Astra 6.2 R7 P1 regressions
// ---------------------------------------------------------------------------

const CORRUPT_PROTOBUF: &[u8] = b"\xff\xff\xff\xff\x00corrupt-protobuf";

/// Writes `key = CORRUPT_PROTOBUF` directly into the (closed) durable store.
async fn inject_corrupt_key(data_dir: &std::path::Path, key: &'static [u8]) {
    let store = open_durable_store_direct(data_dir);
    store
        .txn(TxnRequest::put(key, CORRUPT_PROTOBUF))
        .await
        .unwrap();
    tokio::task::spawn_blocking(move || store.shutdown())
        .await
        .unwrap();
}

/// `RemoteClient` over HTTPS authenticating with `cert` (instead of the admin cert).
fn remote_for_cert(handle: &ServerHandle, cert: &rk_authn::SignedCertificate) -> RemoteClient {
    let mut kc = handle.pki().admin_kubeconfig(handle.server_url());
    kc.client_cert_pem.clone_from(&cert.cert_pem);
    kc.client_key_pem = cert.key_pem.clone();
    RemoteClient::from_kubeconfig_yaml(&kc.to_yaml().unwrap()).unwrap()
}

fn rule(
    verbs: &[&str],
    group: &str,
    resources: &[&str],
    names: &[&str],
) -> rk_api_rbac::PolicyRule {
    rk_api_rbac::PolicyRule {
        verbs: Some(verbs.iter().map(|v| (*v).to_owned()).collect()),
        api_groups: vec![group.to_owned()],
        resources: resources.iter().map(|r| (*r).to_owned()).collect(),
        resource_names: names.iter().map(|n| (*n).to_owned()).collect(),
        non_resource_urls: Vec::new(),
    }
}

fn user_binding(name: &str, user: &str, role: &str) -> CrbObj {
    CrbObj(ClusterRoleBinding {
        type_meta: ClusterRoleBinding::type_meta(),
        metadata: ObjectMeta {
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        subjects: vec![rk_api_rbac::Subject {
            kind: "User".to_owned(),
            api_group: "rbac.authorization.k8s.io".to_owned(),
            name: user.to_owned(),
            namespace: String::new(),
        }],
        role_ref: rk_api_rbac::RoleRef {
            api_group: "rbac.authorization.k8s.io".to_owned(),
            kind: "ClusterRole".to_owned(),
            name: role.to_owned(),
        },
    })
}

fn break_glass() -> DeleteOptions {
    DeleteOptions {
        ignore_store_read_error_with_cluster_breaking_potential: Some(true),
        ..DeleteOptions::default()
    }
}

/// Polls `cond` every 10ms until it holds, panicking with `what` after 10s.
async fn wait_until<F, Fut>(what: &str, mut cond: F)
where
    F: FnMut() -> Fut,
    Fut: core::future::Future<Output = bool>,
{
    let deadline = Instant::now() + Duration::from_secs(10);
    while !cond().await {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// [R7 P1-1] The startup-only `BootstrapPhaseAuthorizer` (which grants RBAC
/// `create`/`update`/`bind`/`escalate` to `system:rk-bootstrap`) lives ONLY
/// in the internal bootstrap pipeline: even with its gate raised (exactly
/// what every deferred bootstrap attempt does) an HTTPS caller impersonating
/// `system:rk-bootstrap`, or presenting a `system:rk-bootstrap` client cert,
/// and the shared in-process `Loopback` are all denied its grants. The RAII
/// guard lowers the gate on drop, panic unwind, and future cancellation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_p1_1_https_bootstrap_impersonation_denied_during_deferred_bootstrap() {
    // (a) RAII guard: scope exit, panic unwind, and future cancellation.
    let gate = BootstrapPhaseGate::new();
    assert!(!gate.is_active());
    {
        let _active = gate.activate();
        assert!(gate.is_active());
    }
    assert!(!gate.is_active(), "guard drop must lower the gate");
    let unwind_gate = gate.clone();
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _active = unwind_gate.activate();
        panic!("simulated panic inside a bootstrap attempt");
    }));
    assert!(unwound.is_err());
    assert!(!gate.is_active(), "panic unwind must lower the gate");
    let cancel_gate = gate.clone();
    let stuck_attempt = async move {
        let _active = cancel_gate.activate();
        core::future::pending::<()>().await;
    };
    assert!(
        tokio::time::timeout(Duration::from_millis(20), stuck_attempt)
            .await
            .is_err()
    );
    assert!(
        !gate.is_active(),
        "dropping a cancelled attempt future must lower the gate"
    );

    // (b) HTTPS never holds the bootstrap authorizer.
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(ServerConfig::for_tests(dir.path()))
        .await
        .unwrap();
    let admin = RequestContext::new(Identity::default());
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    remote
        .create_typed(
            &admin,
            &CrObj(ClusterRole {
                type_meta: ClusterRole::type_meta(),
                metadata: ObjectMeta {
                    name: "r7-impersonate-bootstrap".to_owned(),
                    ..ObjectMeta::default()
                },
                rules: Some(vec![
                    rule(&["impersonate"], "", &["users"], &["system:rk-bootstrap"]),
                    rule(&["impersonate"], "", &["groups"], &["system:authenticated"]),
                ]),
                aggregation_rule: None,
            }),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    remote
        .create_typed(
            &admin,
            &user_binding(
                "r7-impersonate-bootstrap",
                "mallory",
                "r7-impersonate-bootstrap",
            ),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let mallory_cert = handle
        .pki()
        .issue_client_cert("mallory", vec!["system:authenticated".to_owned()])
        .unwrap();
    let mallory = remote_for_cert(&handle, &mallory_cert);
    let as_bootstrap =
        RequestContext::new(Identity::default()).with_impersonate(bootstrap_identity());
    let bootstrap_cert = handle
        .pki()
        .issue_client_cert(
            "system:rk-bootstrap",
            vec!["system:authenticated".to_owned()],
        )
        .unwrap();
    let bootstrap_direct = remote_for_cert(&handle, &bootstrap_cert);
    let plain = RequestContext::new(Identity::default());

    // Impersonation itself is accepted: the persisted narrow
    // `ClusterRole/system:rk-bootstrap` grants `get namespaces`.
    wait_until("impersonated rk-bootstrap get namespace", || async {
        mallory
            .get_typed::<NsObj>(
                &as_bootstrap,
                NamespaceScope::Cluster,
                "default",
                &GetOptions::default(),
            )
            .await
            .is_ok()
    })
    .await;

    let active = handle.bootstrap_phase_gate().activate();
    assert!(handle.bootstrap_phase_gate().is_active());
    let escalated = CrObj(ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: ObjectMeta {
            name: "r7-escalated".to_owned(),
            ..ObjectMeta::default()
        },
        rules: Some(vec![rule(&["*"], "*", &["*"], &[])]),
        aggregation_rule: None,
    });
    let grab = user_binding("r7-mallory-admin", "mallory", "cluster-admin");
    for (who, client, ctx) in [
        ("impersonated", &mallory, &as_bootstrap),
        ("client-cert", &bootstrap_direct, &plain),
    ] {
        let listed = client
            .list_typed::<CrObj>(ctx, NamespaceScope::Cluster, &ListOptions::default())
            .await
            .expect_err("bootstrap-phase `list clusterroles` must never reach HTTPS");
        assert_eq!(listed.status_code(), Some(403), "{who}: {listed:?}");
        let bound = client
            .create_typed(ctx, &grab, &CreateOptions::default())
            .await
            .expect_err("bootstrap-phase `bind` must never reach HTTPS");
        assert_eq!(bound.status_code(), Some(403), "{who}: {bound:?}");
        let esc = client
            .create_typed(ctx, &escalated, &CreateOptions::default())
            .await
            .expect_err("bootstrap-phase `escalate` must never reach HTTPS");
        assert_eq!(esc.status_code(), Some(403), "{who}: {esc:?}");
    }
    // The shared in-process Loopback (scheduler/kubelet/controllers) never holds it either.
    let lb_denied = handle
        .loopback()
        .create_typed(
            &RequestContext::new(bootstrap_identity()),
            &grab,
            &CreateOptions::default(),
        )
        .await
        .expect_err("shared Loopback must never hold the bootstrap authorizer");
    assert_eq!(lb_denied.status_code(), Some(403));
    drop(active);
    assert!(!handle.bootstrap_phase_gate().is_active());

    for name in ["r7-mallory-admin"] {
        let err = remote
            .get_typed::<CrbObj>(
                &admin,
                NamespaceScope::Cluster,
                name,
                &GetOptions::default(),
            )
            .await
            .expect_err("no privileged binding may have been created");
        assert_eq!(err.status_code(), Some(404));
    }
    let err = remote
        .get_typed::<CrObj>(
            &admin,
            NamespaceScope::Cluster,
            "r7-escalated",
            &GetOptions::default(),
        )
        .await
        .expect_err("no escalated role may have been created");
    assert_eq!(err.status_code(), Some(404));
    assert!(handle.is_ready());
    handle.shutdown().await.unwrap();
}

/// [R7 P1-2] `v2-complete` store restarted under a NEW node name with an
/// unrelated corrupt RBAC entry: after the admin repairs it, the syncer
/// publishes the persisted `ClusterRoleBinding/system:node` still binding the
/// OLD node -- external RBAC must stay fail-closed until deferred bootstrap
/// stripped that subject and the post-bootstrap snapshot is published.
/// Deferred bootstrap is held deterministically by a `default/kubernetes`
/// Service with a mismatched clusterIP until the admin deletes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_p1_2_renamed_node_with_corrupt_rbac_stays_denied_until_bootstrap_reconciles() {
    let (old, new) = ("r7-old-node", "r7-new-node");
    let dir = TempDir::new().unwrap();
    let admin = RequestContext::new(Identity::default());
    let default_ns = NamespaceScope::Namespaced("default".to_owned());
    {
        let h1 = SingleNodeServer::start(durable_cfg(dir.path(), old))
            .await
            .unwrap();
        let r1 = RemoteClient::from_kubeconfig_file(h1.kubeconfig_path()).unwrap();
        let svc = r1
            .get_typed::<SvcObj>(
                &admin,
                default_ns.clone(),
                "kubernetes",
                &GetOptions::default(),
            )
            .await
            .unwrap();
        r1.delete_typed::<SvcObj>(
            &admin,
            default_ns.clone(),
            "kubernetes",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
        let mut mismatched = svc.clone();
        mismatched.0.metadata = ObjectMeta {
            name: "kubernetes".to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        };
        mismatched.0.spec.cluster_ip = "10.96.0.50".to_owned();
        mismatched.0.spec.cluster_ips = vec!["10.96.0.50".to_owned()];
        r1.create_typed(&admin, &mismatched, &CreateOptions::default())
            .await
            .unwrap();
        h1.shutdown().await.unwrap();
    }
    inject_corrupt_key(dir.path(), b"/registry/clusterroles/r7-corrupt-unrelated").await;

    let handle = SingleNodeServer::start(durable_cfg(dir.path(), new))
        .await
        .expect("corrupt RBAC must boot degraded");
    assert!(!handle.is_ready() && !handle.bootstrap_reconciled());
    let ca = handle.pki().ca_cert_pem().to_owned();
    let node_cert = |n: &str| {
        handle
            .pki()
            .issue_client_cert(
                &format!("system:node:{n}"),
                vec!["system:nodes".to_owned(), "system:authenticated".to_owned()],
            )
            .unwrap()
    };
    let (old_cert, new_cert) = (node_cert(old), node_cert(new));
    let old_creds = Some((old_cert.cert_pem.as_str(), old_cert.key_pem.as_str()));
    let new_creds = Some((new_cert.cert_pem.as_str(), new_cert.key_pem.as_str()));
    let addr = handle.local_addr();
    let (code, _) = raw_https_get(addr, "/api/v1/nodes", &ca, old_creds).await;
    assert_eq!(code, 403, "old node denied while RBAC is corrupt");

    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    remote
        .delete_typed::<CrObj>(
            &admin,
            NamespaceScope::Cluster,
            "r7-corrupt-unrelated",
            &break_glass(),
        )
        .await
        .expect("system:masters must break-glass delete the corrupt entry");
    let healthy = Arc::clone(handle.rbac_syncer_healthy());
    wait_until("RBAC syncer publishes the repaired snapshot", || {
        let healthy = Arc::clone(&healthy);
        async move { healthy.load(Ordering::Acquire) }
    })
    .await;

    // The published snapshot still binds the OLD node (bootstrap is held) ...
    let crb = remote
        .get_typed::<CrbObj>(
            &admin,
            NamespaceScope::Cluster,
            "system:node",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert!(
        crb.0
            .subjects
            .iter()
            .any(|s| s.name == format!("system:node:{old}")),
        "precondition: stale subject still persisted while deferred bootstrap is held"
    );
    // ... yet external RBAC stays fail-closed for every non-masters caller.
    let bootstrap_cert = handle
        .pki()
        .issue_client_cert(
            "system:rk-bootstrap",
            vec!["system:authenticated".to_owned()],
        )
        .unwrap();
    let bootstrap_creds = Some((
        bootstrap_cert.cert_pem.as_str(),
        bootstrap_cert.key_pem.as_str(),
    ));
    for _ in 0..10 {
        assert!(!handle.bootstrap_reconciled() && !handle.is_ready());
        let (code, body) = raw_https_get(addr, "/api/v1/nodes", &ca, old_creds).await;
        assert_eq!(code, 403, "renamed-away node must stay denied: {body}");
        assert!(body.contains(RBAC_AWAITING_BOOTSTRAP_DENY_REASON), "{body}");
        let (code, _) = raw_https_get(addr, "/api/v1/nodes", &ca, new_creds).await;
        assert_eq!(code, 403, "no non-masters RBAC before reconciliation");
        // [R7 P1-1] during a REAL deferred bootstrap retry, with the gate held
        // raised, a `system:rk-bootstrap` client cert still gets nothing.
        let active = handle.bootstrap_phase_gate().activate();
        let (code, _) = raw_https_get(
            addr,
            "/apis/rbac.authorization.k8s.io/v1/clusterroles",
            &ca,
            bootstrap_creds,
        )
        .await;
        drop(active);
        assert_eq!(code, 403, "bootstrap grants never reach HTTPS");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Release deferred bootstrap: it recreates the Service, strips the stale
    // subject, publishes the post-bootstrap snapshot, then lifts the gate.
    remote
        .delete_typed::<SvcObj>(&admin, default_ns, "kubernetes", &DeleteOptions::default())
        .await
        .unwrap();
    wait_until("/readyz 200 after deferred bootstrap", || async {
        raw_https_get(addr, "/readyz", &ca, new_creds).await.0 == 200 && handle.is_ready()
    })
    .await;
    assert!(handle.bootstrap_reconciled());
    let (code, body) = raw_https_get(addr, "/api/v1/nodes", &ca, old_creds).await;
    assert_eq!(
        code, 403,
        "old node must stay denied after convergence: {body}"
    );
    let (code, body) = raw_https_get(addr, "/api/v1/nodes", &ca, new_creds).await;
    assert_eq!(code, 200, "active node allowed after convergence: {body}");
    let crb = remote
        .get_typed::<CrbObj>(
            &admin,
            NamespaceScope::Cluster,
            "system:node",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert!(
        crb.0
            .subjects
            .iter()
            .any(|s| s.name == format!("system:node:{new}"))
    );
    assert!(
        !crb.0
            .subjects
            .iter()
            .any(|s| s.name == format!("system:node:{old}"))
    );
    handle.shutdown().await.unwrap();
}

/// [R7 P1-3] A pre-marker store whose ONLY persisted RBAC entry is corrupt
/// boots with plan `UpgradePreMarker`; break-glass deleting that entry must
/// NOT re-plan `Full` on the now-empty store (which would recreate every
/// default role/binding the admin deleted).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_p1_3_pre_marker_corrupt_last_rbac_delete_keeps_upgrade_plan_not_full() {
    let node = "r7-premarker-node";
    let dir = TempDir::new().unwrap();
    SingleNodeServer::start(durable_cfg(dir.path(), node))
        .await
        .unwrap()
        .shutdown()
        .await
        .unwrap();
    // Pre-marker store: drop the marker and EVERY RBAC object, keep one corrupt entry.
    let store = open_durable_store_direct(dir.path());
    store
        .txn(TxnRequest::delete(KEY_BOOTSTRAP_MARKER, None))
        .await
        .unwrap();
    for prefix in [
        b"/registry/clusterroles/".as_slice(),
        b"/registry/clusterrolebindings/".as_slice(),
        b"/registry/roles/".as_slice(),
        b"/registry/rolebindings/".as_slice(),
    ] {
        loop {
            let page = store.list_page(prefix, None, 256, None).await.unwrap();
            if page.entries.is_empty() {
                break;
            }
            for e in &page.entries {
                store
                    .txn(TxnRequest::delete(e.key.to_vec(), None))
                    .await
                    .unwrap();
            }
        }
    }
    store
        .txn(TxnRequest::put(
            b"/registry/clusterrolebindings/r7-only-corrupt".as_slice(),
            CORRUPT_PROTOBUF,
        ))
        .await
        .unwrap();
    tokio::task::spawn_blocking(move || store.shutdown())
        .await
        .unwrap();

    let handle = SingleNodeServer::start(durable_cfg(dir.path(), node))
        .await
        .expect("corrupt-only pre-marker store must boot degraded");
    assert!(!handle.is_ready() && !handle.bootstrap_reconciled());
    let admin = RequestContext::new(Identity::default());
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    remote
        .delete_typed::<CrbObj>(
            &admin,
            NamespaceScope::Cluster,
            "r7-only-corrupt",
            &break_glass(),
        )
        .await
        .expect("break-glass delete of the only RBAC entry");

    let store = handle.store().clone();
    wait_until(
        "deferred UpgradePreMarker bootstrap commits v2-complete",
        || {
            let store = store.clone();
            async move {
                matches!(
                    store.get(KEY_BOOTSTRAP_MARKER, None).await,
                    Ok((Some(e), _)) if e.value.as_ref() == MARKER_V3_COMPLETE
                )
            }
        },
    )
    .await;
    wait_until("post-bootstrap RBAC reconciled", || async {
        handle.bootstrap_reconciled()
    })
    .await;
    let (cache, _) = load_rbac_from_store_consistent(handle.store())
        .await
        .unwrap();
    let crs = remote
        .list_typed::<CrObj>(&admin, NamespaceScope::Cluster, &ListOptions::default())
        .await
        .unwrap();
    let crbs = remote
        .list_typed::<CrbObj>(&admin, NamespaceScope::Cluster, &ListOptions::default())
        .await
        .unwrap();
    assert!(
        crs.items.is_empty() && crbs.items.is_empty(),
        "UpgradePreMarker must never recreate admin-deleted RBAC (got {} roles, {} bindings: {cache:?})",
        crs.items.len(),
        crbs.items.len()
    );
    // Bootstrap still ensured the non-RBAC objects.
    remote
        .get_typed::<NsObj>(
            &admin,
            NamespaceScope::Cluster,
            "kube-system",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert!(
        !handle.is_ready(),
        "no node RBAC: the node can never become Ready"
    );
    tokio::time::timeout(Duration::from_secs(5), handle.shutdown())
        .await
        .expect("shutdown must not hang while bringup retries")
        .unwrap();
}

/// [R8 P1-3] The `UpgradePreMarker` plan is DURABLE across restarts: a
/// pre-marker store whose only RBAC entry is corrupt persists
/// `"v2-upgrade-pending"` before HTTPS accepts; after the admin break-glass
/// deletes that entry and the server restarts BEFORE deferred bootstrap
/// commits `"v2-complete"` (held by a mismatched `default/kubernetes`
/// Service), the now-empty store must still plan `UpgradePreMarker` (never
/// `Full`, which would recreate every admin-deleted default role/binding).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_p1_3_pre_marker_restart_after_deleting_last_corrupt_rbac_before_v2_complete_stays_upgrade_not_full()
 {
    const SVC_KEY: &[u8] = b"/registry/services/specs/default/kubernetes";
    let node = "r8-premarker-node";
    let dir = TempDir::new().unwrap();
    let admin = RequestContext::new(Identity::default());
    let default_ns = NamespaceScope::Namespaced("default".to_owned());
    {
        // Blocker: a `default/kubernetes` Service with a mismatched clusterIP
        // makes every (deferred) bootstrap attempt fail before `v2-complete`.
        let h1 = SingleNodeServer::start(durable_cfg(dir.path(), node))
            .await
            .unwrap();
        let r1 = RemoteClient::from_kubeconfig_file(h1.kubeconfig_path()).unwrap();
        let svc = r1
            .get_typed::<SvcObj>(
                &admin,
                default_ns.clone(),
                "kubernetes",
                &GetOptions::default(),
            )
            .await
            .unwrap();
        r1.delete_typed::<SvcObj>(
            &admin,
            default_ns.clone(),
            "kubernetes",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
        let mut mismatched = svc.clone();
        mismatched.0.metadata = ObjectMeta {
            name: "kubernetes".to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        };
        mismatched.0.spec.cluster_ip = "10.96.0.51".to_owned();
        mismatched.0.spec.cluster_ips = vec!["10.96.0.51".to_owned()];
        r1.create_typed(&admin, &mismatched, &CreateOptions::default())
            .await
            .unwrap();
        h1.shutdown().await.unwrap();
    }
    // Pre-marker store: drop the marker and EVERY RBAC object, keep one corrupt entry.
    let store = open_durable_store_direct(dir.path());
    store
        .txn(TxnRequest::delete(KEY_BOOTSTRAP_MARKER, None))
        .await
        .unwrap();
    for prefix in [
        b"/registry/clusterroles/".as_slice(),
        b"/registry/clusterrolebindings/".as_slice(),
        b"/registry/roles/".as_slice(),
        b"/registry/rolebindings/".as_slice(),
    ] {
        loop {
            let page = store.list_page(prefix, None, 256, None).await.unwrap();
            if page.entries.is_empty() {
                break;
            }
            for e in &page.entries {
                store
                    .txn(TxnRequest::delete(e.key.to_vec(), None))
                    .await
                    .unwrap();
            }
        }
    }
    store
        .txn(TxnRequest::put(
            b"/registry/clusterrolebindings/r8-only-corrupt".as_slice(),
            CORRUPT_PROTOBUF,
        ))
        .await
        .unwrap();
    tokio::task::spawn_blocking(move || store.shutdown())
        .await
        .unwrap();

    // Boot #2 (degraded): plan `UpgradePreMarker` is persisted pre-HTTPS.
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), node))
        .await
        .expect("corrupt-only pre-marker store must boot degraded");
    assert!(!handle.is_ready() && !handle.bootstrap_reconciled());
    let marker = handle
        .store()
        .get(KEY_BOOTSTRAP_MARKER, None)
        .await
        .unwrap()
        .0;
    assert_eq!(
        marker.map(|e| e.value.to_vec()),
        Some(MARKER_UPGRADE_PENDING.to_vec()),
        "UpgradePreMarker plan must be persisted before HTTPS accepts"
    );
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    remote
        .delete_typed::<CrbObj>(
            &admin,
            NamespaceScope::Cluster,
            "r8-only-corrupt",
            &break_glass(),
        )
        .await
        .expect("break-glass delete of the only RBAC entry");
    let healthy = Arc::clone(handle.rbac_syncer_healthy());
    wait_until(
        "RBAC syncer publishes the repaired (empty) snapshot",
        || {
            let healthy = Arc::clone(&healthy);
            async move { healthy.load(Ordering::Acquire) }
        },
    )
    .await;
    // Let several deferred bootstrap attempts run against the blocker.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let marker = handle
        .store()
        .get(KEY_BOOTSTRAP_MARKER, None)
        .await
        .unwrap()
        .0;
    assert_eq!(
        marker.map(|e| e.value.to_vec()),
        Some(MARKER_UPGRADE_PENDING.to_vec()),
        "deferred bootstrap is held: v2-complete must NOT be committed yet"
    );
    assert!(!handle.bootstrap_reconciled());
    tokio::time::timeout(Duration::from_secs(5), handle.shutdown())
        .await
        .expect("shutdown must not hang while bringup retries")
        .unwrap();

    // Remove the blocker offline; the RBAC store is now completely EMPTY.
    let store = open_durable_store_direct(dir.path());
    store.txn(TxnRequest::delete(SVC_KEY, None)).await.unwrap();
    let mut rbac_left = 0;
    for prefix in [
        b"/registry/clusterroles/".as_slice(),
        b"/registry/clusterrolebindings/".as_slice(),
        b"/registry/roles/".as_slice(),
        b"/registry/rolebindings/".as_slice(),
    ] {
        rbac_left += store
            .list_page(prefix, None, 256, None)
            .await
            .unwrap()
            .entries
            .len();
    }
    assert_eq!(rbac_left, 0, "precondition: zero persisted RBAC objects");
    tokio::task::spawn_blocking(move || store.shutdown())
        .await
        .unwrap();

    // Boot #3 on the SAME data dir: must stay `UpgradePreMarker`, never `Full`.
    // `UpgradePreMarker` bootstrap runs pre-HTTPS (as `system:rk-bootstrap`)
    // and commits `v2-complete`, but with ZERO RBAC (the admin deleted it all)
    // the node controller can never be authorized, so startup itself fails
    // closed -- exactly like R7 P1-3's never-Ready node. Under the old
    // in-memory-only plan this boot re-planned `Full`, recreated every default
    // role/binding, and started successfully.
    // (`v2-complete` commits pre-HTTPS, BEFORE the startup deadline starts.)
    let mut cfg3 = durable_cfg(dir.path(), node);
    cfg3.startup_timeout = Duration::from_secs(2);
    let boot3 = SingleNodeServer::start(cfg3).await;
    assert!(
        boot3.is_err(),
        "zero-RBAC store must never be silently re-bootstrapped with default RBAC"
    );
    let store = open_durable_store_direct(dir.path());
    let marker = store.get(KEY_BOOTSTRAP_MARKER, None).await.unwrap().0;
    assert_eq!(
        marker.map(|e| e.value.to_vec()),
        Some(MARKER_V3_COMPLETE.to_vec()),
        "UpgradePreMarker bootstrap converges to v3-complete"
    );
    let (cache, _) = load_rbac_from_store_consistent(&store).await.unwrap();
    let mut rbac_after = Vec::new();
    for prefix in [
        b"/registry/clusterroles/".as_slice(),
        b"/registry/clusterrolebindings/".as_slice(),
        b"/registry/roles/".as_slice(),
        b"/registry/rolebindings/".as_slice(),
    ] {
        for e in store
            .list_page(prefix, None, 256, None)
            .await
            .unwrap()
            .entries
        {
            rbac_after.push(String::from_utf8_lossy(&e.key).into_owned());
        }
    }
    assert!(
        rbac_after.is_empty(),
        "restart must never re-plan Full and recreate admin-deleted RBAC (got {rbac_after:?}: {cache:?})"
    );
    // Bootstrap still re-ensured the (blocker-free) `default/kubernetes` Service.
    assert!(
        store.get(SVC_KEY, None).await.unwrap().0.is_some(),
        "UpgradePreMarker bootstrap recreates default/kubernetes"
    );
    tokio::task::spawn_blocking(move || store.shutdown())
        .await
        .unwrap();
}

/// [R7 P1-4] Shutdown readiness is TERMINAL: once `begin_shutdown()` ran (the
/// first step of `ServerHandle::shutdown`), a degraded bringup that completes
/// `wait_node_schedulable` afterwards can never flip `/readyz` back to `200`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_p1_4_shutdown_readiness_is_terminal_against_concurrent_bringup() {
    let node = "r7-drain-node";
    let dir = TempDir::new().unwrap();
    SingleNodeServer::start(durable_cfg(dir.path(), node))
        .await
        .unwrap()
        .shutdown()
        .await
        .unwrap();
    inject_corrupt_key(dir.path(), b"/registry/clusterroles/r7-drain-corrupt").await;
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), node))
        .await
        .unwrap();
    assert!(!handle.is_ready());

    // Shutdown begins while the degraded bringup is still pending.
    handle.pipeline().begin_shutdown();
    let admin = RequestContext::new(Identity::default());
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    remote
        .delete_typed::<CrObj>(
            &admin,
            NamespaceScope::Cluster,
            "r7-drain-corrupt",
            &break_glass(),
        )
        .await
        .unwrap();

    // Bringup runs to completion: the Node becomes Ready and untainted, i.e.
    // `wait_node_schedulable` succeeds and bringup attempts `mark_ready()`.
    wait_until("node Ready=True and schedulable", || async {
        remote
            .get_typed::<NodeObj>(
                &admin,
                NamespaceScope::Cluster,
                node,
                &GetOptions::default(),
            )
            .await
            .is_ok_and(|n| {
                node_is_ready(&n.0)
                    && !n
                        .0
                        .spec
                        .taints
                        .iter()
                        .any(|t| t.key == "node.kubernetes.io/not-ready")
            })
    })
    .await;
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let end = Instant::now() + Duration::from_millis(400);
    while Instant::now() < end {
        let (code, body) =
            raw_https_get(handle.local_addr(), "/readyz", &kc.ca_cert_pem, creds).await;
        assert_eq!(
            code, 503,
            "/readyz must stay 503 once shutdown began: {body}"
        );
        assert!(!handle.is_ready());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!handle.pipeline().mark_ready(), "SHUTTING_DOWN is terminal");
    assert!(handle.pipeline().readiness().is_shutting_down());
    tokio::time::timeout(Duration::from_secs(5), handle.shutdown())
        .await
        .expect("shutdown must not hang")
        .unwrap();
}

// ---------------------------------------------------------------------------
// first-pod-single-node: the HTTPS layer forwards the pipeline's response
// headers (`Content-Encoding`, `ETag`, ...) with rk-apiserver's 304 / HEAD
// semantics, so real `kubectl` can download and decode gzip-coded OpenAPI
// documents (`kubectl apply` client-side validation).
// ---------------------------------------------------------------------------

/// HTTP/2 over mTLS with ALPN `h2`: `HEAD` returns the response head and
/// whether the stream ended with the HEADERS frame (zero DATA frames).
async fn h2_head_exchange(
    addr: SocketAddr,
    path: &str,
    ca_pem: &str,
    client_cert_pem: (&str, &str),
) -> (u16, hyper::HeaderMap, bool, Bytes) {
    use http_body::Body as _;
    let mut roots = rustls::RootCertStore::empty();
    for der in rk_authn::decode_pem_all(ca_pem, "CERTIFICATE").unwrap() {
        roots.add(CertificateDer::from(der)).unwrap();
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let certs: Vec<CertificateDer<'static>> =
        rk_authn::decode_pem_all(client_cert_pem.0, "CERTIFICATE")
            .unwrap()
            .into_iter()
            .map(CertificateDer::from)
            .collect();
    let key = rk_authn::decode_pem_single_secret(client_cert_pem.1, "PRIVATE KEY").unwrap();
    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(
            certs,
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
        )
        .unwrap();
    tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = Box::pin(hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        TokioIo::new(tls),
    ))
    .await
    .unwrap();
    tokio::spawn(async move {
        let _ignored = conn.await;
    });
    let req = Request::builder()
        .method("HEAD")
        .uri(format!("https://localhost:{}{path}", addr.port()))
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = tokio::time::timeout(Duration::from_secs(10), sender.send_request(req))
        .await
        .expect("HEAD response head")
        .unwrap();
    assert_eq!(resp.version(), http::Version::HTTP_2);
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let ended_with_headers = resp.body().is_end_stream();
    let body = tokio::time::timeout(Duration::from_secs(5), resp.into_body().collect())
        .await
        .expect("HEAD body must end immediately, never stream")
        .unwrap()
        .to_bytes();
    (status, headers, ended_with_headers, body)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn first_pod_https_h2_head_watch_sends_headers_only_and_never_streams() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "head-watch-node".to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());
    let addr = handle.local_addr();

    for _ in 0..3 {
        let (code, headers, ended_with_headers, body) = Box::pin(h2_head_exchange(
            addr,
            "/api/v1/namespaces/default/configmaps?watch=true",
            &kc.ca_cert_pem,
            creds,
        ))
        .await;
        assert_eq!(code, 200, "{headers:?}");
        let ct = headers
            .get("content-type")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        assert!(ct.starts_with("application/json"), "content-type {ct:?}");
        assert_eq!(
            headers.get("cache-control").map(|v| v.to_str().unwrap()),
            Some("no-cache, private")
        );
        assert!(
            ended_with_headers,
            "HEAD watch must END_STREAM on HEADERS (zero DATA frames): {headers:?}"
        );
        assert!(body.is_empty());
        assert!(headers.get("content-length").is_none(), "{headers:?}");
    }
    // A real GET watch over the same server still streams.
    let (code, _) = raw_https_get(
        addr,
        "/api/v1/namespaces/default/configmaps?watch=true&timeoutSeconds=1",
        &kc.ca_cert_pem,
        Some(creds),
    )
    .await;
    assert_eq!(code, 200);

    handle.shutdown().await.unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn first_pod_https_forwards_content_encoding_etag_304_and_head() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "openapi-node".to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let addr = handle.local_addr();
    let proto = "application/com.github.proto-openapi.spec.v2@v1.0+protobuf";

    let (code, headers, gz) = raw_https_exchange(
        addr,
        "GET",
        "/openapi/v2",
        &kc.ca_cert_pem,
        creds,
        &[("accept", proto), ("accept-encoding", "gzip")],
    )
    .await
    .unwrap();
    assert_eq!(code, 200);
    assert_eq!(
        headers.get("content-encoding").map(|v| v.to_str().unwrap()),
        Some("gzip"),
        "gzip-coded body must carry Content-Encoding: gzip ({headers:?})"
    );
    assert_eq!(gz.get(..2), Some(&[0x1f_u8, 0x8b][..]), "body must be gzip");
    let etag_of = |h: &hyper::HeaderMap| {
        h.get("etag")
            .expect("OpenAPI document must carry an ETag")
            .to_str()
            .unwrap()
            .to_owned()
    };
    let gzip_etag = etag_of(&headers);

    // Identity coding without Accept-Encoding: the raw protobuf document,
    // with its own strong ETag (RFC 9110 §8.8.3).
    let (code, headers, plain) = raw_https_exchange(
        addr,
        "GET",
        "/openapi/v2",
        &kc.ca_cert_pem,
        creds,
        &[("accept", proto)],
    )
    .await
    .unwrap();
    assert_eq!(code, 200);
    assert!(headers.get("content-encoding").is_none());
    assert!(plain.len() > gz.len());
    let etag = etag_of(&headers);
    assert_ne!(etag, gzip_etag);

    // Conditional GET: 304, no body, no Content-Type.
    let (code, headers, body) = raw_https_exchange(
        addr,
        "GET",
        "/openapi/v2",
        &kc.ca_cert_pem,
        creds,
        &[("accept", proto), ("if-none-match", etag.as_str())],
    )
    .await
    .unwrap();
    assert_eq!(code, 304);
    assert!(body.is_empty());
    assert!(headers.get("content-type").is_none());

    // HEAD: GET's Content-Length, no body.
    let (code, headers, body) = raw_https_exchange(
        addr,
        "HEAD",
        "/openapi/v2",
        &kc.ca_cert_pem,
        creds,
        &[("accept", proto)],
    )
    .await
    .unwrap();
    assert_eq!(code, 200);
    assert!(body.is_empty());
    assert_eq!(
        headers
            .get("content-length")
            .map(|v| v.to_str().unwrap().parse::<usize>().unwrap()),
        Some(plain.len())
    );

    handle.shutdown().await.unwrap();
}

/// Fake `rustkube-anchor` / `rustkube-rt` (Python via an absolute-path
/// shebang, so `comm` is the script name) + empty `rustkube-launch`; `None`
/// without `python3`. The fake rt serves `<run-dir>/rt.sock`.
fn fake_runtime_bin_dir(dir: &std::path::Path) -> Option<PathBuf> {
    let py = ["/usr/bin/python3", "/usr/local/bin/python3", "/bin/python3"]
        .into_iter()
        .map(std::path::Path::new)
        .find(|p| p.is_file())?;
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let anchor = format!(
        "#!{}\nimport subprocess, sys, time\n\
         subprocess.Popen(sys.argv[sys.argv.index('--') + 1:])\n\
         while True:\n    time.sleep(3600)\n",
        py.display()
    );
    let rt = format!(
        "#!{}\nimport os, socket, sys\n\
         path = os.path.join(sys.argv[sys.argv.index('--run-dir') + 1], 'rt.sock')\n\
         try:\n    os.unlink(path)\nexcept FileNotFoundError:\n    pass\n\
         s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)\n\
         s.bind(path)\ns.listen(16)\n\
         while True:\n    c, _ = s.accept()\n    c.close()\n",
        py.display()
    );
    for (name, body) in [
        ("rustkube-anchor", anchor.as_str()),
        ("rustkube-rt", rt.as_str()),
        ("rustkube-launch", ""),
    ] {
        let p = bin.join(name);
        std::fs::write(&p, body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    Some(bin)
}

/// P1-5 (first-pod R1): `rustkube-server-single --spawn-runtime` supervises
/// its anchor continuously — killing the anchor after the runtime came up
/// makes the server shut down in order and exit NON-zero, with the owned
/// cgroup subtree reaped and no runtime process left behind.
#[test]
fn spawn_runtime_server_exits_nonzero_when_its_anchor_dies() {
    use std::io::{BufRead as _, BufReader};
    use std::process::{Command, Stdio};

    let dir = TempDir::new().unwrap();
    let Some(bin) = fake_runtime_bin_dir(dir.path()) else {
        return;
    };
    let cg_parent = dir.path().join("cg");
    std::fs::create_dir_all(cg_parent.join("sibling")).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_rustkube-server-single"))
        .args([
            "server",
            "--single-node",
            "--spawn-runtime",
            "--ephemeral",
            "--no-metrics",
        ])
        .arg("--bind-addr=127.0.0.1:0")
        .arg(format!("--data-dir={}", dir.path().join("data").display()))
        .arg(format!(
            "--runtime-socket={}",
            dir.path().join("run/rt.sock").display()
        ))
        .arg(format!("--runtime-bin-dir={}", bin.display()))
        .arg(format!("--rt-cgroup-parent={}", cg_parent.display()))
        .arg(format!(
            "--cni-conf-dir={}",
            dir.path().join("cni").display()
        ))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    let ready = loop {
        line.clear();
        if out.read_line(&mut line).unwrap() == 0 {
            child.kill().ok();
            panic!(
                "server exited before the runtime was ready: {:?}",
                child.wait_with_output()
            );
        }
        if line.contains("runtime ready") {
            break line.clone();
        }
    };
    let field = |k: &str| {
        ready
            .split_whitespace()
            .find_map(|w| w.strip_prefix(k))
            .unwrap_or_else(|| panic!("{k} missing in {ready:?}"))
            .to_owned()
    };
    let anchor: i32 = field("pid=").parse().unwrap();
    let rt_pid: i32 = ready
        .split("rustkube-rt pid=")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .unwrap()
        .parse()
        .unwrap();
    let owned = PathBuf::from(field("cgroup="));
    assert_eq!(owned.parent(), Some(cg_parent.as_path()));
    assert!(owned.is_dir());

    rustix::process::kill_process(
        rustix::process::Pid::from_raw(anchor).unwrap(),
        rustix::process::Signal::KILL,
    )
    .unwrap();
    let started = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "server did not shut down after its anchor died"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut stderr = String::new();
    std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut stderr).unwrap();
    assert!(
        !status.success(),
        "must exit non-zero: {status:?}\n{stderr}"
    );
    assert!(
        stderr.contains("rustkube-anchor") && stderr.contains("exited unexpectedly"),
        "{stderr}"
    );
    let rt_alive = std::fs::read_to_string(format!("/proc/{rt_pid}/stat")).is_ok_and(|s| {
        s.rfind(')')
            .and_then(|i| s.get(i + 2..i + 3))
            .is_some_and(|st| st != "Z" && st != "X")
    });
    assert!(!rt_alive, "rustkube-rt {rt_pid} outlived the server");
    assert!(!owned.exists(), "owned cgroup subtree reaped");
    assert!(
        cg_parent.join("sibling").is_dir(),
        "sibling under the shared parent untouched"
    );
}

/// [R3 P1-3] `SingleNodeServer` enables `authentication.k8s.io/v1` and
/// `authorization.k8s.io/v1` review APIs plus `serviceaccounts/token` so all 6
/// review routes return `201 Created` (never `404 Not Found`) over HTTPS.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn auth_and_authz_review_endpoints_return_201_on_single_node_server() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "r3-auth-review-node"))
        .await
        .unwrap();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let addr = handle.local_addr();

    // 1. SelfSubjectReview (authentication.k8s.io/v1)
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/authentication.k8s.io/v1/selfsubjectreviews",
        &kc.ca_cert_pem,
        creds,
        r#"{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview"}"#,
    )
    .await;
    assert_eq!(code, 201, "SelfSubjectReview must return 201: {body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["status"]["userInfo"]["username"], "kubernetes-admin");

    // 2. SelfSubjectAccessReview (authorization.k8s.io/v1)
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
        &kc.ca_cert_pem,
        creds,
        r#"{"apiVersion":"authorization.k8s.io/v1","kind":"SelfSubjectAccessReview","spec":{"resourceAttributes":{"namespace":"default","verb":"list","resource":"pods"}}}"#,
    )
    .await;
    assert_eq!(code, 201, "SelfSubjectAccessReview must return 201: {body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["status"]["allowed"], true);

    // 3. SelfSubjectRulesReview (authorization.k8s.io/v1) — P1-2 regression:
    //    `AuditingAuthorizer` forwards `rules_for` & `explain_authz`, so
    //    `SelfSubjectRulesReview` over HTTPS returns `incomplete == false` and
    //    non-empty `resourceRules` containing the admin wildcard grant.
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews",
        &kc.ca_cert_pem,
        creds,
        r#"{"apiVersion":"authorization.k8s.io/v1","kind":"SelfSubjectRulesReview","spec":{"namespace":"default"}}"#,
    )
    .await;
    assert_eq!(code, 201, "SelfSubjectRulesReview must return 201: {body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["kind"], "SelfSubjectRulesReview");
    assert!(
        !v["status"]["incomplete"].as_bool().unwrap_or(false),
        "SelfSubjectRulesReview must be complete (incomplete == false): {v}"
    );
    assert!(
        v["status"]["evaluationError"]
            .as_str()
            .unwrap_or("")
            .is_empty(),
        "SelfSubjectRulesReview must have no evaluationError: {v}"
    );
    let rules = v["status"]["resourceRules"]
        .as_array()
        .expect("SelfSubjectRulesReview must include resourceRules");
    assert!(
        !rules.is_empty(),
        "SelfSubjectRulesReview resourceRules must be non-empty: {v}"
    );
    assert!(
        rules.iter().any(|r| {
            r["verbs"]
                .as_array()
                .is_some_and(|a| a.iter().any(|x| x == "*"))
                && r["resources"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|x| x == "*"))
                && r["apiGroups"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|x| x == "*"))
        }),
        "expected admin wildcard grant in SelfSubjectRulesReview resourceRules: {v}"
    );

    // 4. SubjectAccessReview & LocalSubjectAccessReview (authorization.k8s.io/v1)
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/authorization.k8s.io/v1/subjectaccessreviews",
        &kc.ca_cert_pem,
        creds,
        r#"{"apiVersion":"authorization.k8s.io/v1","kind":"SubjectAccessReview","spec":{"user":"nobody","resourceAttributes":{"namespace":"default","verb":"delete","resource":"secrets"}}}"#,
    )
    .await;
    assert_eq!(code, 201, "SubjectAccessReview must return 201: {body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["status"]["allowed"], false);

    let (code, body) = raw_https_post_json(
        addr,
        "/apis/authorization.k8s.io/v1/namespaces/default/localsubjectaccessreviews",
        &kc.ca_cert_pem,
        creds,
        r#"{"apiVersion":"authorization.k8s.io/v1","kind":"LocalSubjectAccessReview","metadata":{"namespace":"default"},"spec":{"user":"nobody","resourceAttributes":{"namespace":"default","verb":"delete","resource":"secrets"}}}"#,
    )
    .await;
    assert_eq!(
        code, 201,
        "LocalSubjectAccessReview must return 201: {body}"
    );
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["status"]["allowed"], false);

    // 5. TokenRequest + TokenReview (authentication.k8s.io/v1)
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/default/serviceaccounts/default/token",
        &kc.ca_cert_pem,
        creds,
        r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":600}}"#,
    )
    .await;
    assert_eq!(code, 201, "TokenRequest must return 201: {body}");
    let tr: serde_json::Value = serde_json::from_str(&body).unwrap();
    let token = tr["status"]["token"].as_str().expect("issued SA JWT");

    let rev_req = serde_json::json!({
        "apiVersion": "authentication.k8s.io/v1",
        "kind": "TokenReview",
        "spec": { "token": token }
    })
    .to_string();
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/authentication.k8s.io/v1/tokenreviews",
        &kc.ca_cert_pem,
        creds,
        &rev_req,
    )
    .await;
    assert_eq!(code, 201, "TokenReview must return 201: {body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["status"]["authenticated"], true, "{v}");
    assert_eq!(
        v["status"]["user"]["username"],
        "system:serviceaccount:default:default"
    );

    // P1-3 regression: verify no `ApiPipeline <-> ChainAuthenticator` Arc cycle
    // leaks the external pipeline on `SingleNodeServer` shutdown.
    let weak_pipeline = std::sync::Arc::downgrade(handle.pipeline());
    handle.shutdown().await.unwrap();
    assert!(
        weak_pipeline.upgrade().is_none(),
        "external ApiPipeline must be completely dropped after SingleNodeServer shutdown"
    );
}

/// coredns-stock R1 P1-4: a cluster bootstrapped by an older server
/// (`v2-complete`, no `system:rk-controller-manager` RBAC, no migration
/// marker) receives the controller-manager ClusterRole + ClusterRoleBinding
/// exactly once on upgrade (`MigrateV3` plan, which also commits
/// `v3-complete`); an admin who later deletes them keeps that decision
/// across restarts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn coredns_r1_p1_4_v2_complete_store_gets_controller_manager_rbac_once() {
    Box::pin(controller_manager_rbac_is_granted_once_on_upgrade_from(
        MARKER_V2_COMPLETE,
    ))
    .await;
}

/// Same guarantee for a store bootstrapped by the agent-join release:
/// already `v3-complete` (`Steady` plan), but still without the
/// controller-manager RBAC and its migration marker.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn coredns_v3_complete_store_gets_controller_manager_rbac_once() {
    Box::pin(controller_manager_rbac_is_granted_once_on_upgrade_from(
        MARKER_V3_COMPLETE,
    ))
    .await;
}

/// Whether the controller-manager ClusterRole / ClusterRoleBinding exist.
async fn controller_manager_rbac_exists(remote: &RemoteClient) -> (bool, bool) {
    use rustkube_server_single::authz::ROLE_CONTROLLER_MANAGER;
    let ctx = RequestContext::new(Identity::apiserver());
    let cr = remote
        .get_typed::<CrObj>(
            &ctx,
            NamespaceScope::Cluster,
            ROLE_CONTROLLER_MANAGER,
            &GetOptions::default(),
        )
        .await
        .is_ok();
    let crb = remote
        .get_typed::<CrbObj>(
            &ctx,
            NamespaceScope::Cluster,
            ROLE_CONTROLLER_MANAGER,
            &GetOptions::default(),
        )
        .await
        .is_ok();
    (cr, crb)
}

/// Deletes the controller-manager ClusterRoleBinding and ClusterRole.
async fn delete_controller_manager_rbac(remote: &RemoteClient) {
    use rustkube_server_single::authz::ROLE_CONTROLLER_MANAGER;
    let ctx = RequestContext::new(Identity::apiserver());
    remote
        .delete_typed::<CrbObj>(
            &ctx,
            NamespaceScope::Cluster,
            ROLE_CONTROLLER_MANAGER,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    remote
        .delete_typed::<CrObj>(
            &ctx,
            NamespaceScope::Cluster,
            ROLE_CONTROLLER_MANAGER,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
}

/// The raw value stored at `key`, if any.
async fn stored_value(store: &RaftStore, key: &[u8]) -> Option<Vec<u8>> {
    let (entry, _) = store.get(key, None).await.unwrap();
    entry.map(|e| e.value.to_vec())
}

/// The stored `(bootstrap marker, RBAC migration marker)` pair.
async fn bootstrap_and_migration_markers(store: &RaftStore) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    use rustkube_server_single::authz::KEY_RBAC_MIGRATION_MARKER;
    (
        stored_value(store, KEY_BOOTSTRAP_MARKER).await,
        stored_value(store, KEY_RBAC_MIGRATION_MARKER).await,
    )
}

/// Boots fresh, rewinds the store to a pre-upgrade one carrying
/// `pre_upgrade_marker` (no controller-manager RBAC, no migration marker),
/// then checks the grant happens exactly once across restarts.
async fn controller_manager_rbac_is_granted_once_on_upgrade_from(
    pre_upgrade_marker: &'static [u8],
) {
    use rustkube_server_single::authz::{
        KEY_RBAC_MIGRATION_MARKER, MIGRATION_V7_CONTROLLER_MANAGER,
    };
    let dir = TempDir::new().unwrap();
    let durable = || {
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Durable;
        cfg
    };
    let upgraded = (
        Some(MARKER_V3_COMPLETE.to_vec()),
        Some(MIGRATION_V7_CONTROLLER_MANAGER.to_vec()),
    );

    // 1. Fresh boot: full bootstrap creates both, records the migration and
    //    commits the current bootstrap marker.
    let h = SingleNodeServer::start(durable()).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert_eq!(controller_manager_rbac_exists(&remote).await, (true, true));
    assert_eq!(bootstrap_and_migration_markers(h.store()).await, upgraded);

    // 2. Turn it into a pre-upgrade store: no controller-manager RBAC, no
    //    migration marker, and the older release's bootstrap marker.
    delete_controller_manager_rbac(&remote).await;
    h.store()
        .txn(TxnRequest::delete(KEY_RBAC_MIGRATION_MARKER, None))
        .await
        .unwrap();
    h.store()
        .txn(TxnRequest::put(
            KEY_BOOTSTRAP_MARKER,
            pre_upgrade_marker.to_vec(),
        ))
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    // 3. Upgrade boot (`MigrateV3` or `Steady` plan): granted once, both
    //    markers committed.
    let h = SingleNodeServer::start(durable()).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert_eq!(
        controller_manager_rbac_exists(&remote).await,
        (true, true),
        "upgrade of an older store must grant the controller-manager RBAC"
    );
    assert_eq!(bootstrap_and_migration_markers(h.store()).await, upgraded);

    // 4. Admin revokes both; the next restarts never recreate them.
    delete_controller_manager_rbac(&remote).await;
    h.shutdown().await.unwrap();
    for _ in 0..2 {
        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        assert_eq!(
            controller_manager_rbac_exists(&remote).await,
            (false, false),
            "admin-revoked controller-manager RBAC must never be recreated"
        );
        h.shutdown().await.unwrap();
    }
}

/// coredns-stock R2 P1-5: a store bootstrapped by the first coredns-stock
/// release carries the **exact** R1 `system:rk-controller-manager` role
/// (broad create grants, no namespace-cleanup grants) and no migration
/// marker. The upgrade replaces its rules in place (resourceVersion-guarded)
/// before the marker is written; a role an administrator customised is
/// preserved untouched (and the marker is still written).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn coredns_r2_p1_5_r1_controller_manager_role_is_migrated_custom_role_preserved() {
    use rk_api_rbac::PolicyRule;
    use rustkube_server_single::authz::{
        KEY_RBAC_MIGRATION_MARKER, MIGRATION_V7_CONTROLLER_MANAGER, ROLE_CONTROLLER_MANAGER,
        controller_manager_cluster_role, controller_manager_cluster_role_r1,
    };
    let dir = TempDir::new().unwrap();
    let durable = || {
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Durable;
        cfg
    };
    let admin_ctx = RequestContext::new(Identity::apiserver());
    let get_role = |remote: RemoteClient| async move {
        remote
            .get_typed::<CrObj>(
                &RequestContext::new(Identity::apiserver()),
                NamespaceScope::Cluster,
                ROLE_CONTROLLER_MANAGER,
                &GetOptions::default(),
            )
            .await
            .unwrap()
    };
    let r1 = controller_manager_cluster_role_r1();
    let current = controller_manager_cluster_role();
    assert_ne!(r1.rules, current.rules, "R1 and current rules must differ");
    let mut custom_rules = r1.rules.clone().unwrap();
    custom_rules.push(PolicyRule {
        verbs: Some(vec!["get".to_owned()]),
        api_groups: vec!["example.com".to_owned()],
        resources: vec!["widgets".to_owned()],
        resource_names: Vec::new(),
        non_resource_urls: Vec::new(),
    });

    for (rules, want, what) in [
        (r1.rules.clone(), current.rules.clone(), "exact R1 role"),
        (
            Some(custom_rules.clone()),
            Some(custom_rules.clone()),
            "customised role",
        ),
    ] {
        // Make the store look like an R1 (`127db85`) cluster.
        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        let mut role = get_role(remote.clone()).await;
        role.0.rules = rules;
        remote
            .update_typed(&admin_ctx, &role, &UpdateOptions::default())
            .await
            .unwrap();
        h.store()
            .txn(TxnRequest::delete(KEY_RBAC_MIGRATION_MARKER, None))
            .await
            .unwrap();
        h.shutdown().await.unwrap();

        // Upgrade boot.
        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        let role = get_role(remote.clone()).await;
        assert_eq!(role.0.rules, want, "{what}");
        let (m, _) = h
            .store()
            .get(KEY_RBAC_MIGRATION_MARKER, None)
            .await
            .unwrap();
        assert_eq!(
            m.map(|e| e.value.to_vec()),
            Some(MIGRATION_V7_CONTROLLER_MANAGER.to_vec()),
            "{what}"
        );
        h.shutdown().await.unwrap();

        // Once migrated, restarts never touch it again.
        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        assert_eq!(get_role(remote).await.0.rules, want, "{what} after restart");
        h.shutdown().await.unwrap();
    }
}

/// coredns-stock R3 P1-4: a store that already passed through `12500f7`
/// carries the `v3-controller-manager` marker — written *without* the R1
/// role upgrade. The fresh `v4-controller-manager` repair still upgrades an
/// exact R1 role in place (resourceVersion-guarded), while a role the admin
/// deleted (with its binding) or customised is preserved; restarts after
/// the v4 marker never touch it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn coredns_r3_p1_4_v3_marker_store_still_upgrades_exact_r1_role() {
    use rk_api_rbac::PolicyRule;
    use rustkube_server_single::authz::{
        KEY_RBAC_MIGRATION_MARKER, MIGRATION_V3_CONTROLLER_MANAGER,
        MIGRATION_V7_CONTROLLER_MANAGER, ROLE_CONTROLLER_MANAGER, controller_manager_cluster_role,
        controller_manager_cluster_role_r1,
    };
    #[derive(Clone, Copy, Debug)]
    enum Prior {
        ExactR1,
        Custom,
        Deleted,
    }
    let admin_ctx = RequestContext::new(Identity::apiserver());
    let r1 = controller_manager_cluster_role_r1();
    let current = controller_manager_cluster_role();
    let mut custom_rules = r1.rules.clone().unwrap();
    custom_rules.push(PolicyRule {
        verbs: Some(vec!["list".to_owned()]),
        api_groups: vec!["example.com".to_owned()],
        resources: vec!["gadgets".to_owned()],
        resource_names: Vec::new(),
        non_resource_urls: Vec::new(),
    });
    for prior in [Prior::ExactR1, Prior::Custom, Prior::Deleted] {
        let dir = TempDir::new().unwrap();
        let durable = || {
            let mut cfg = ServerConfig::for_tests(dir.path());
            cfg.storage = StorageMode::Durable;
            cfg
        };
        let get = |remote: RemoteClient| async move {
            let ctx = RequestContext::new(Identity::apiserver());
            let cr = remote
                .get_typed::<CrObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    ROLE_CONTROLLER_MANAGER,
                    &GetOptions::default(),
                )
                .await
                .ok();
            let crb = remote
                .get_typed::<CrbObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    ROLE_CONTROLLER_MANAGER,
                    &GetOptions::default(),
                )
                .await
                .is_ok();
            (cr.map(|r| r.0.rules), crb)
        };
        // Make the store look like R1 -> `12500f7`: `v3` marker + the role
        // in the prior state.
        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        match prior {
            Prior::ExactR1 | Prior::Custom => {
                let mut role = remote
                    .get_typed::<CrObj>(
                        &admin_ctx,
                        NamespaceScope::Cluster,
                        ROLE_CONTROLLER_MANAGER,
                        &GetOptions::default(),
                    )
                    .await
                    .unwrap();
                role.0.rules = if matches!(prior, Prior::ExactR1) {
                    r1.rules.clone()
                } else {
                    Some(custom_rules.clone())
                };
                remote
                    .update_typed(&admin_ctx, &role, &UpdateOptions::default())
                    .await
                    .unwrap();
            }
            Prior::Deleted => {
                remote
                    .delete_typed::<CrbObj>(
                        &admin_ctx,
                        NamespaceScope::Cluster,
                        ROLE_CONTROLLER_MANAGER,
                        &DeleteOptions::default(),
                    )
                    .await
                    .unwrap();
                remote
                    .delete_typed::<CrObj>(
                        &admin_ctx,
                        NamespaceScope::Cluster,
                        ROLE_CONTROLLER_MANAGER,
                        &DeleteOptions::default(),
                    )
                    .await
                    .unwrap();
            }
        }
        h.store()
            .txn(TxnRequest::put(
                KEY_RBAC_MIGRATION_MARKER,
                MIGRATION_V3_CONTROLLER_MANAGER.to_vec(),
            ))
            .await
            .unwrap();
        h.shutdown().await.unwrap();

        let want = match prior {
            Prior::ExactR1 => (Some(current.rules.clone()), true),
            Prior::Custom => (Some(Some(custom_rules.clone())), true),
            Prior::Deleted => (None, false),
        };
        // Upgrade boot, then a restart: same outcome, v4 marker recorded.
        for boot in ["upgrade", "restart"] {
            let h = SingleNodeServer::start(durable()).await.unwrap();
            let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
            let (rules, crb) = get(remote).await;
            assert_eq!((rules, crb), want, "{prior:?} after {boot}");
            let (m, _) = h
                .store()
                .get(KEY_RBAC_MIGRATION_MARKER, None)
                .await
                .unwrap();
            assert_eq!(
                m.map(|e| e.value.to_vec()),
                Some(MIGRATION_V7_CONTROLLER_MANAGER.to_vec()),
                "{prior:?} after {boot}"
            );
            h.shutdown().await.unwrap();
        }
    }
}

/// coredns-stock R1 P1-6: with the in-process controller manager running,
/// exactly one controller (the server's own) creates `default`
/// ServiceAccounts, so every new namespace consistently gets the configured
/// `automountServiceAccountToken: false` opt-out — never a racing default.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn coredns_r1_p1_6_single_default_sa_owner_applies_automount_policy() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    cfg.automount_default_sa_token = false;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let names: Vec<String> = (0..12).map(|i| format!("sa-owner-{i}")).collect();
    for n in &names {
        let ns = NsObj(Namespace {
            type_meta: Namespace::type_meta(),
            metadata: ObjectMeta {
                name: n.clone(),
                ..ObjectMeta::default()
            },
            ..Namespace::default()
        });
        remote
            .create_typed(&ctx, &ns, &CreateOptions::default())
            .await
            .unwrap();
    }
    let mut uids = BTreeMap::new();
    for n in &names {
        let deadline = Instant::now() + Duration::from_secs(10);
        let sa = loop {
            if let Ok(sa) = remote
                .get_typed::<SaObj>(
                    &ctx,
                    NamespaceScope::Namespaced(n.clone()),
                    "default",
                    &GetOptions::default(),
                )
                .await
            {
                break sa;
            }
            assert!(Instant::now() < deadline, "{n}: default SA never created");
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert_eq!(
            sa.0.automount_service_account_token,
            Some(false),
            "{n}: default SA must carry the configured automount opt-out"
        );
        uids.insert(n.clone(), sa.0.metadata.uid.clone());
    }
    // No second creator: the objects stay exactly as created.
    tokio::time::sleep(Duration::from_millis(800)).await;
    for n in &names {
        let sa = remote
            .get_typed::<SaObj>(
                &ctx,
                NamespaceScope::Namespaced(n.clone()),
                "default",
                &GetOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(sa.0.automount_service_account_token, Some(false), "{n}");
        assert_eq!(uids.get(n), Some(&sa.0.metadata.uid), "{n}: recreated");
    }
    handle.shutdown().await.unwrap();
}

/// R1 P2: `EndpointSlice/default/kubernetes` advertises `--node-ip` only while
/// the apiserver listener is reachable on it, and a loopback-only restart
/// deletes the stale apiserver-managed slice instead of keeping it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn coredns_r1_p2_kubernetes_slice_tracks_listener_reachability() {
    use rk_proxy::EndpointSliceResource;
    let dir = TempDir::new().unwrap();
    let cfg = |wildcard: bool| {
        let mut c = durable_cfg(dir.path(), "slice-node");
        c.node_ip = "192.0.2.10".parse().unwrap();
        if wildcard {
            c.bind_addr = "0.0.0.0:0".parse().unwrap();
        }
        c
    };
    let ctx = RequestContext::new(Identity::apiserver());
    let get = |remote: RemoteClient| {
        let ctx = ctx.clone();
        async move {
            remote
                .get_typed::<EndpointSliceResource>(
                    &ctx,
                    NamespaceScope::Namespaced("default".to_owned()),
                    "kubernetes",
                    &GetOptions::default(),
                )
                .await
        }
    };

    // Wildcard listener: reachable on the node IP -> advertised.
    let h = SingleNodeServer::start(cfg(true)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let slice = get(remote).await.expect("slice published").0;
    let addrs: Vec<String> = slice
        .endpoints
        .iter()
        .flatten()
        .flat_map(|e| e.addresses.clone().unwrap_or_default())
        .collect();
    assert_eq!(addrs, ["192.0.2.10"]);
    h.shutdown().await.unwrap();

    // Loopback-only restart: the node IP is NOT reachable -> stale slice deleted.
    let h = SingleNodeServer::start(cfg(false)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let err = get(remote).await.expect_err("stale slice must be deleted");
    assert!(err.is_not_found(), "{err}");
    h.shutdown().await.unwrap();
}

/// Whether the additive `rk-controllers-rest` ClusterRole / binding exist.
async fn rest_rbac_exists(remote: &RemoteClient) -> (bool, bool) {
    use rustkube_server_single::authz::ROLE_CONTROLLER_MANAGER_REST;
    let ctx = RequestContext::new(Identity::apiserver());
    let cr = remote
        .get_typed::<CrObj>(
            &ctx,
            NamespaceScope::Cluster,
            ROLE_CONTROLLER_MANAGER_REST,
            &GetOptions::default(),
        )
        .await
        .is_ok();
    let crb = remote
        .get_typed::<CrbObj>(
            &ctx,
            NamespaceScope::Cluster,
            ROLE_CONTROLLER_MANAGER_REST,
            &GetOptions::default(),
        )
        .await
        .is_ok();
    (cr, crb)
}

async fn delete_rest_rbac(remote: &RemoteClient) {
    use rustkube_server_single::authz::ROLE_CONTROLLER_MANAGER_REST;
    let ctx = RequestContext::new(Identity::apiserver());
    remote
        .delete_typed::<CrbObj>(
            &ctx,
            NamespaceScope::Cluster,
            ROLE_CONTROLLER_MANAGER_REST,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    remote
        .delete_typed::<CrObj>(
            &ctx,
            NamespaceScope::Cluster,
            ROLE_CONTROLLER_MANAGER_REST,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
}

/// rk-controllers-rest: the additive controller-manager grants
/// (`system:rk-controller-manager:controllers-rest`) are created by a fresh
/// bootstrap, granted exactly once to a store that recorded the previous
/// (`v4-controller-manager`) migration, never rewrite the main role, and
/// are never recreated after an administrator deletes them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rest_v5_migration_grants_the_additive_role_exactly_once() {
    use rustkube_server_single::authz::{
        KEY_RBAC_MIGRATION_MARKER, MIGRATION_V4_CONTROLLER_MANAGER,
        MIGRATION_V7_CONTROLLER_MANAGER, ROLE_CONTROLLER_MANAGER, controller_manager_cluster_role,
        controller_manager_rest_cluster_role,
    };
    let dir = TempDir::new().unwrap();
    let durable = || {
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Durable;
        cfg
    };
    let ctx = RequestContext::new(Identity::apiserver());

    // 1. Fresh boot: both objects, the exact compiled rules, marker v6.
    let h = SingleNodeServer::start(durable()).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert_eq!(rest_rbac_exists(&remote).await, (true, true));
    let role = remote
        .get_typed::<CrObj>(
            &ctx,
            NamespaceScope::Cluster,
            rustkube_server_single::authz::ROLE_CONTROLLER_MANAGER_REST,
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(role.0.rules, controller_manager_rest_cluster_role().rules);
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
        Some(MIGRATION_V7_CONTROLLER_MANAGER.to_vec())
    );

    // 2. Rewind to a store of the previous release: no additive objects,
    //    marker v4, and a main role an administrator narrowed.
    delete_rest_rbac(&remote).await;
    let mut main = remote
        .get_typed::<CrObj>(
            &ctx,
            NamespaceScope::Cluster,
            ROLE_CONTROLLER_MANAGER,
            &GetOptions::default(),
        )
        .await
        .unwrap();
    let mut narrowed = controller_manager_cluster_role().rules.unwrap();
    narrowed.truncate(2);
    main.0.rules = Some(narrowed.clone());
    remote
        .update_typed(&ctx, &main, &UpdateOptions::default())
        .await
        .unwrap();
    h.store()
        .txn(TxnRequest::put(
            KEY_RBAC_MIGRATION_MARKER,
            MIGRATION_V4_CONTROLLER_MANAGER.to_vec(),
        ))
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    // 3. Upgrade boot: granted once; the administrator's main role is kept.
    let h = SingleNodeServer::start(durable()).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert_eq!(rest_rbac_exists(&remote).await, (true, true));
    let main = remote
        .get_typed::<CrObj>(
            &ctx,
            NamespaceScope::Cluster,
            ROLE_CONTROLLER_MANAGER,
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        main.0.rules,
        Some(narrowed),
        "main role must not be rewritten"
    );
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
        Some(MIGRATION_V7_CONTROLLER_MANAGER.to_vec())
    );

    // 4. An administrator's deletion survives every later restart.
    delete_rest_rbac(&remote).await;
    h.shutdown().await.unwrap();
    for _ in 0..2 {
        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        assert_eq!(rest_rbac_exists(&remote).await, (false, false));
        h.shutdown().await.unwrap();
    }
}

type JobObj = rk_controller_manager::Kube<rk_api_batch::Job>;
type CronJobObj = rk_controller_manager::Kube<rk_api_batch::CronJob>;
type PvObj = rk_controller_manager::Kube<rk_api_core::PersistentVolume>;

async fn eventually<T, F, Fut>(what: &str, timeout: Duration, mut probe: F) -> T
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Option<T>>,
{
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(v) = probe().await {
            return v;
        }
        assert!(Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// rk-controllers-rest (data safety): in the shipped server a
/// PersistentVolumeClaim carries `kubernetes.io/pvc-protection` from its
/// first revision (admission), a claim used by a scheduled pod survives
/// `delete` (it only gets a `deletionTimestamp`) until that pod is gone,
/// and only then the protection controller releases it. A PersistentVolume
/// gets `kubernetes.io/pv-protection` the same way and an unbound one is
/// released on delete.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rest_pvc_in_use_survives_delete_until_its_pod_is_gone() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    let node = cfg.node_name.clone();
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let ns = || NamespaceScope::Namespaced("default".to_owned());
    let storage = || {
        let mut m = BTreeMap::new();
        m.insert(
            "storage".to_owned(),
            Quantity::new(1 << 30, Format::BinarySI),
        );
        m
    };

    let pvc = PvcObj(PersistentVolumeClaim {
        type_meta: PersistentVolumeClaim::type_meta(),
        metadata: ObjectMeta {
            name: "data".to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        },
        spec: PersistentVolumeClaimSpec {
            access_modes: vec!["ReadWriteOnce".to_owned()],
            resources: VolumeResourceRequirements {
                requests: Some(storage()),
                ..VolumeResourceRequirements::default()
            },
            ..PersistentVolumeClaimSpec::default()
        },
        ..PersistentVolumeClaim::default()
    });
    let created = remote
        .create_typed(&ctx, &pvc, &CreateOptions::default())
        .await
        .unwrap();
    assert_eq!(
        created.0.metadata.finalizers,
        ["kubernetes.io/pvc-protection"],
        "admission must add the finalizer on create"
    );

    // A pod bound to the node that mounts the claim.
    let mut pod = sample_pod("default", "consumer");
    pod.0.spec.node_name.clone_from(&node);
    pod.0.spec.volumes = vec![Volume {
        name: "data".to_owned(),
        volume_source: VolumeSource {
            persistent_volume_claim: Some(Box::new(PersistentVolumeClaimVolumeSource {
                claim_name: "data".to_owned(),
                read_only: false,
            })),
            ..VolumeSource::default()
        },
    }];
    remote
        .create_typed(&ctx, &pod, &CreateOptions::default())
        .await
        .unwrap();
    // Let the protection controller's pod informer see the consumer first.
    tokio::time::sleep(Duration::from_millis(500)).await;

    remote
        .delete_typed::<PvcObj>(&ctx, ns(), "data", &DeleteOptions::default())
        .await
        .unwrap();
    // In use: it stays, terminating, for as long as the pod exists.
    for _ in 0..15 {
        let cur = remote
            .get_typed::<PvcObj>(&ctx, ns(), "data", &GetOptions::default())
            .await
            .expect("a PVC in use must survive delete");
        assert!(cur.0.metadata.deletion_timestamp.is_some());
        assert_eq!(cur.0.metadata.finalizers, ["kubernetes.io/pvc-protection"]);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Pod gone (force delete) => the claim is released.
    let force = DeleteOptions {
        grace_period_seconds: Some(0),
        ..DeleteOptions::default()
    };
    remote
        .delete_typed::<PodObj>(&ctx, ns(), "consumer", &force)
        .await
        .unwrap();
    eventually(
        "PVC released after its pod is gone",
        Duration::from_secs(20),
        || async {
            match remote
                .get_typed::<PvcObj>(&ctx, ns(), "data", &GetOptions::default())
                .await
            {
                Err(e) if e.is_not_found() => Some(()),
                _ => None,
            }
        },
    )
    .await;

    // PersistentVolume: finalizer from admission, released when unbound.
    let mut pv = rk_api_core::PersistentVolume::default();
    pv.metadata.name = "pv-a".to_owned();
    pv.spec.capacity = Some(storage());
    pv.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
    pv.spec.persistent_volume_source.host_path =
        Some(Box::new(rk_api_core::HostPathVolumeSource {
            path: "/tmp/pv-a".to_owned(),
            type_: None,
        }));
    let created = remote
        .create_typed(
            &ctx,
            &rk_controller_manager::Kube::new(pv),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        created.0.metadata.finalizers,
        ["kubernetes.io/pv-protection"]
    );
    remote
        .delete_typed::<PvObj>(
            &ctx,
            NamespaceScope::Cluster,
            "pv-a",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    eventually("unbound PV released", Duration::from_secs(20), || async {
        match remote
            .get_typed::<PvObj>(
                &ctx,
                NamespaceScope::Cluster,
                "pv-a",
                &GetOptions::default(),
            )
            .await
        {
            Err(e) if e.is_not_found() => Some(()),
            _ => None,
        }
    })
    .await;
    h.shutdown().await.unwrap();
}

/// rk-controllers-rest: the shipped server runs the Job and CronJob
/// controllers under the controller-manager identity (RBAC from the
/// additive role): a Job gets its pod and status, and a CronJob creates its
/// first Job at the next schedule time and records it in its status.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rest_cronjob_and_job_controllers_run_in_the_shipped_server() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let ns = || NamespaceScope::Namespaced("default".to_owned());
    let template = || {
        let mut t = rk_api_core::PodTemplateSpec::default();
        t.spec.restart_policy = "Never".to_owned();
        t.spec.containers = Some(vec![Container {
            name: "c".to_owned(),
            image: "busybox:1.36".to_owned(),
            ..Container::default()
        }]);
        t
    };

    let mut job = rk_api_batch::Job::default();
    job.metadata.name = "one".to_owned();
    job.metadata.namespace = "default".to_owned();
    job.spec.template = template();
    let created = remote
        .create_typed(
            &ctx,
            &rk_controller_manager::Kube::new(job),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let uid = created.0.metadata.uid.clone();
    assert_eq!(
        created
            .0
            .spec
            .selector
            .as_ref()
            .and_then(|s| s.match_labels.as_ref()),
        Some(&BTreeMap::from([(
            "batch.kubernetes.io/controller-uid".to_owned(),
            uid
        )])),
        "the apiserver generates the Job selector"
    );
    eventually(
        "Job controller starts the Job",
        Duration::from_secs(20),
        || async {
            let j = remote
                .get_typed::<JobObj>(&ctx, ns(), "one", &GetOptions::default())
                .await
                .ok()?;
            j.0.status.start_time.is_some().then_some(())
        },
    )
    .await;

    let mut cj = rk_api_batch::CronJob::default();
    cj.metadata.name = "tick".to_owned();
    cj.metadata.namespace = "default".to_owned();
    cj.spec.schedule = "* * * * *".to_owned();
    cj.spec.job_template.spec.template = template();
    remote
        .create_typed(
            &ctx,
            &rk_controller_manager::Kube::new(cj),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let active = eventually(
        "CronJob creates a Job at its next schedule time",
        Duration::from_secs(80),
        || async {
            let cj = remote
                .get_typed::<CronJobObj>(&ctx, ns(), "tick", &GetOptions::default())
                .await
                .ok()?;
            cj.0.status.last_schedule_time?;
            cj.0.status.active.first().cloned()
        },
    )
    .await;
    assert!(active.name.starts_with("tick-"), "{}", active.name);
    let job = remote
        .get_typed::<JobObj>(&ctx, ns(), &active.name, &GetOptions::default())
        .await
        .unwrap();
    assert_eq!(job.0.metadata.uid, active.uid);
    let owner = &job.0.metadata.owner_references[0];
    assert_eq!(
        (owner.kind.as_str(), owner.name.as_str()),
        ("CronJob", "tick")
    );
    assert_eq!(owner.controller, Some(true));
    h.shutdown().await.unwrap();
}

type CsrObj = rk_controller_manager::Kube<rk_api_certificates::CertificateSigningRequest>;

/// A PEM PKCS#10 request for `system:node:<node>` / `system:nodes`,
/// optionally asking for the SANs `DNS:node-a, IP:10.0.0.5`.
fn node_csr_pem(node: &str, with_sans: bool) -> Vec<u8> {
    // Extension { 2.5.29.17, OCTET STRING { GeneralNames { [2] "node-a",
    // [7] 10.0.0.5 } } }
    const SAN: &[u8] = &[
        0x30, 0x17, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x10, 0x30, 0x0e, 0x82, 0x06, b'n', b'o',
        b'd', b'e', b'-', b'a', 0x87, 0x04, 10, 0, 0, 5,
    ];
    let extensions = if with_sans {
        vec![SAN.to_vec()]
    } else {
        Vec::new()
    };
    rk_authn::generate_csr_with_extensions(
        &format!("system:node:{node}"),
        &["system:nodes".to_owned()],
        &extensions,
    )
    .unwrap()
    .csr_pem
    .into_bytes()
}

fn csr_object(name: &str, signer: &str, usages: &[&str], request: Vec<u8>) -> CsrObj {
    let mut csr = rk_api_certificates::CertificateSigningRequest::default();
    csr.metadata.name = name.to_owned();
    csr.spec.signer_name = signer.to_owned();
    csr.spec.usages = usages.iter().map(|u| (*u).to_owned()).collect();
    csr.spec.request = Some(request);
    rk_controller_manager::Kube::new(csr)
}

/// rk-controllers-rest (exit criterion "CSR approval for kubelet serving
/// certs"), in the shipped server without agent-join:
///
/// * an approved `kubernetes.io/kubelet-serving` request is signed by the
///   cluster CA (upstream `csrsigning`);
/// * an approved serving request that is not a valid kubelet serving CSR
///   (no SAN) gets `Failed` and no certificate;
/// * a `kube-apiserver-client-kubelet` request created by somebody who is
///   neither the node itself nor a bootstrap token is left unapproved by
///   the approver (upstream `csrapproving`: no recognizer matches);
/// * `CertificateSubjectRestriction` refuses a `kube-apiserver-client`
///   request for `system:masters` at create.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rest_kubelet_serving_csr_is_signed_once_approved() {
    use rk_api_certificates::CertificateSigningRequestCondition;
    const SERVING: &str = "kubernetes.io/kubelet-serving";
    const SERVING_USAGES: &[&str] = &["digital signature", "server auth"];
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let get = |name: &'static str| {
        let (remote, ctx) = (remote.clone(), ctx.clone());
        async move {
            remote
                .get_typed::<CsrObj>(&ctx, NamespaceScope::Cluster, name, &GetOptions::default())
                .await
                .unwrap()
        }
    };
    let approve = |mut csr: CsrObj| {
        let (remote, ctx) = (remote.clone(), ctx.clone());
        async move {
            csr.0
                .status
                .conditions
                .push(CertificateSigningRequestCondition {
                    type_: "Approved".to_owned(),
                    status: "True".to_owned(),
                    reason: "KubectlApprove".to_owned(),
                    message: "This CSR was approved by kubectl certificate approve.".to_owned(),
                    ..CertificateSigningRequestCondition::default()
                });
            let target = ObjectRef::cluster(CsrObj::gvr(), csr.0.metadata.name.clone());
            remote
                .update_subresource_typed(
                    &ctx,
                    &target,
                    &Subresource::Custom("approval".to_owned()),
                    &csr,
                    &UpdateOptions::default(),
                )
                .await
                .unwrap()
        }
    };

    // 1. Valid serving request: approved by the admin, signed by the signer.
    let created = remote
        .create_typed(
            &ctx,
            &csr_object(
                "serving",
                SERVING,
                SERVING_USAGES,
                node_csr_pem("node-a", true),
            ),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        get("serving").await.0.status.conditions.is_empty(),
        "serving requests are never auto-approved"
    );
    approve(created).await;
    let pem = eventually(
        "serving certificate issued",
        Duration::from_secs(20),
        || async { get("serving").await.0.status.certificate },
    )
    .await;
    let cert = rk_authn::parse_certificate(
        &rk_authn::decode_pem_all(core::str::from_utf8(&pem).unwrap(), "CERTIFICATE").unwrap()[0],
    )
    .unwrap();
    assert_eq!(cert.subject_cn.as_deref(), Some("system:node:node-a"));

    // 2. Approved but not a kubelet serving CSR (no SAN): Failed, unsigned.
    let created = remote
        .create_typed(
            &ctx,
            &csr_object(
                "no-san",
                SERVING,
                SERVING_USAGES,
                node_csr_pem("node-a", false),
            ),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    approve(created).await;
    let failed = eventually(
        "invalid serving request fails",
        Duration::from_secs(20),
        || async {
            let c = get("no-san").await;
            c.0.status
                .conditions
                .iter()
                .any(|c| c.type_ == "Failed")
                .then_some(c)
        },
    )
    .await;
    assert!(failed.0.status.certificate.is_none());

    // 3. A node client request by a requester WITHOUT `nodeclient` /
    //    `selfnodeclient` RBAC permission: SAR denies it and the approver
    //    leaves it pending.
    let mut cr_csr = rk_api_rbac::ClusterRole::default();
    cr_csr.metadata.name = "test-csr-only".to_owned();
    cr_csr.rules = Some(vec![rk_api_rbac::PolicyRule {
        verbs: Some(vec!["create".to_owned(), "get".to_owned()]),
        api_groups: vec!["certificates.k8s.io".to_owned()],
        resources: vec!["certificatesigningrequests".to_owned()],
        ..rk_api_rbac::PolicyRule::default()
    }]);
    remote
        .create_typed(&ctx, &CrObj(cr_csr), &CreateOptions::default())
        .await
        .unwrap();
    let mut crb_csr = rk_api_rbac::ClusterRoleBinding::default();
    crb_csr.metadata.name = "test-csr-only".to_owned();
    crb_csr.role_ref = rk_api_rbac::RoleRef {
        api_group: "rbac.authorization.k8s.io".to_owned(),
        kind: "ClusterRole".to_owned(),
        name: "test-csr-only".to_owned(),
    };
    crb_csr.subjects = vec![rk_api_rbac::Subject {
        kind: "User".to_owned(),
        api_group: "rbac.authorization.k8s.io".to_owned(),
        name: "unprivileged-csr-user".to_owned(),
        namespace: String::new(),
    }];
    remote
        .create_typed(&ctx, &CrbObj(crb_csr), &CreateOptions::default())
        .await
        .unwrap();
    let unpriv_leaf = h
        .pki()
        .issue_client_cert("unprivileged-csr-user", Vec::new())
        .unwrap();
    let unpriv_kc = rk_authn::AdminKubeconfig {
        cluster_name: "rk".to_owned(),
        server_url: h.server_url().to_owned(),
        context_name: "ctx".to_owned(),
        user_name: "unprivileged-csr-user".to_owned(),
        ca_cert_pem: h.pki().ca_cert_pem().to_owned(),
        client_cert_pem: unpriv_leaf.cert_pem,
        client_key_pem: unpriv_leaf.key_pem,
    };
    let unpriv_kc_path = dir.path().join("unpriv.kubeconfig");
    std::fs::write(&unpriv_kc_path, unpriv_kc.to_yaml().unwrap()).unwrap();
    let unpriv = RemoteClient::from_kubeconfig_file(&unpriv_kc_path).unwrap();
    eventually(
        "RBAC syncs unprivileged CSR role",
        Duration::from_secs(10),
        || async {
            unpriv
                .create_typed(
                    &ctx,
                    &csr_object(
                        "not-the-node",
                        "kubernetes.io/kube-apiserver-client-kubelet",
                        &["digital signature", "client auth"],
                        node_csr_pem("node-a", false),
                    ),
                    &CreateOptions::default(),
                )
                .await
                .ok()
        },
    )
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let pending = get("not-the-node").await;
    assert!(
        pending.0.status.conditions.is_empty(),
        "{:?}",
        pending.0.status
    );
    assert!(pending.0.status.certificate.is_none());

    // 4. CertificateSubjectRestriction.
    let masters = rk_authn::generate_csr("root", &["system:masters".to_owned()])
        .unwrap()
        .csr_pem
        .into_bytes();
    let err = remote
        .create_typed(
            &ctx,
            &csr_object(
                "masters",
                "kubernetes.io/kube-apiserver-client",
                &["digital signature", "client auth"],
                masters,
            ),
            &CreateOptions::default(),
        )
        .await
        .expect_err("system:masters client CSR must be refused");
    assert!(err.is_forbidden(), "{err}");
    assert!(
        err.to_string()
            .contains("system:masters group is not allowed"),
        "{err}"
    );
    h.shutdown().await.unwrap();
}

/// rk-controllers-rest (exit criterion: HPA scales on resource and external
/// metrics): the HPA controller of the shipped server scales a Deployment
/// up and down through the real `/scale` subresource — first on a CPU
/// utilization target, then (after a spec update) on an external metric —
/// and records `desiredReplicas`, `currentMetrics` and its conditions. The
/// metrics APIs are fed through [`ServerConfig::hpa_metrics`]; everything
/// else (the `autoscaling/v2` kind, RBAC of the controller identity,
/// Deployment / ReplicaSet controllers, kubelet readiness) is the server's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rest_hpa_scales_a_deployment_on_resource_and_external_metrics() {
    use rk_api_autoscaling::autoscaling_v2 as v2;
    use rk_controller_manager::Kube;
    use rk_controller_manager::podautoscaler::metrics::{
        MetricsFetch, MetricsFetchFuture, MetricsQuery,
    };

    #[derive(Default)]
    struct Feed {
        pods: Vec<String>,
        cpu_milli: i64,
        external_milli: i64,
        queries: Vec<MetricsQuery>,
    }
    let feed = Arc::new(std::sync::Mutex::new(Feed::default()));
    let fetch = {
        let feed = Arc::clone(&feed);
        MetricsFetch::new(move |q: MetricsQuery| {
            let feed = Arc::clone(&feed);
            let fut: MetricsFetchFuture = Box::pin(async move {
                let mut feed = feed.lock().unwrap();
                feed.queries.push(q.clone());
                // Samples newer than any readiness transition: a pod inside
                // its CPU initialisation period is not discounted.
                let secs = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let ts = rk_api_meta::Time::from_unix_seconds(i64::try_from(secs).unwrap() + 120)
                    .to_string();
                match (q.group, q.path.as_str()) {
                    ("metrics.k8s.io", "pods") => Ok(feed
                        .pods
                        .iter()
                        .map(|name| {
                            serde_json::json!({
                                "metadata": {"name": name, "namespace": q.namespace},
                                "timestamp": ts,
                                "window": "30s",
                                "containers": [{
                                    "name": "c",
                                    "usage": {"cpu": format!("{}m", feed.cpu_milli)},
                                }],
                            })
                        })
                        .collect()),
                    ("external.metrics.k8s.io", "queue-depth") => Ok(vec![serde_json::json!({
                        "metricName": "queue-depth",
                        "timestamp": ts,
                        "value": format!("{}m", feed.external_milli),
                    })]),
                    other => Err(format!("unexpected metrics query {other:?}")),
                }
            });
            fut
        })
    };

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    cfg.hpa_metrics = Some(fetch);
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let ns = || NamespaceScope::Namespaced("default".to_owned());

    let labels = BTreeMap::from([("app".to_owned(), "web".to_owned())]);
    let mut dep = rk_api_apps::Deployment::default();
    dep.metadata.name = "web".to_owned();
    dep.metadata.namespace = "default".to_owned();
    dep.spec.replicas = Some(1);
    dep.spec.selector = Some(Box::new(rk_api_meta::LabelSelector {
        match_labels: Some(labels.clone()),
        ..rk_api_meta::LabelSelector::default()
    }));
    dep.spec.template.metadata.labels = Some(labels);
    let mut c = Container {
        name: "c".to_owned(),
        image: "busybox:1.36".to_owned(),
        ..Container::default()
    };
    c.resources.requests = Some(BTreeMap::from([(
        "cpu".to_owned(),
        Quantity::new_milli(100, Format::DecimalSI),
    )]));
    dep.spec.template.spec.containers = Some(vec![c]);
    remote
        .create_typed(&ctx, &Kube::new(dep), &CreateOptions::default())
        .await
        .unwrap();

    // Keeps the feed's pod list equal to the Deployment's Ready pods and
    // returns (spec.replicas, ready pods).
    let observe = || async {
        let pods = remote
            .list_typed::<PodObj>(&ctx, ns(), &ListOptions::default())
            .await
            .unwrap();
        let ready: Vec<String> = pods
            .items
            .iter()
            .filter(|p| p.0.status.phase == "Running" && pod_is_ready(&p.0))
            .filter(|p| p.0.metadata.deletion_timestamp.is_none())
            .map(|p| p.0.metadata.name.clone())
            .collect();
        let n = ready.len();
        feed.lock().unwrap().pods = ready;
        let dep = remote
            .get_typed::<Kube<rk_api_apps::Deployment>>(&ctx, ns(), "web", &GetOptions::default())
            .await
            .unwrap();
        (dep.0.spec.replicas.unwrap_or(0), n)
    };
    let get_hpa = || async {
        remote
            .get_typed::<Kube<v2::HorizontalPodAutoscaler>>(
                &ctx,
                ns(),
                "web",
                &GetOptions::default(),
            )
            .await
            .unwrap()
            .0
    };
    let condition = |hpa: &v2::HorizontalPodAutoscaler, type_: &str| {
        hpa.status
            .conditions
            .iter()
            .find(|c| c.type_ == type_)
            .map(|c| (c.status.clone(), c.reason.clone()))
    };
    eventually(
        "the first pod is Ready",
        Duration::from_secs(30),
        || async { (observe().await == (1, 1)).then_some(()) },
    )
    .await;

    // --- resource metric: 200m used of a 100m request, 50% target -> 4.
    feed.lock().unwrap().cpu_milli = 200;
    let mut hpa = v2::HorizontalPodAutoscaler::default();
    hpa.metadata.name = "web".to_owned();
    hpa.metadata.namespace = "default".to_owned();
    hpa.spec.scale_target_ref = v2::CrossVersionObjectReference {
        api_version: "apps/v1".to_owned(),
        kind: "Deployment".to_owned(),
        name: "web".to_owned(),
    };
    hpa.spec.min_replicas = Some(1);
    hpa.spec.max_replicas = 4;
    hpa.spec.metrics = vec![v2::MetricSpec {
        type_: "Resource".to_owned(),
        resource: Some(Box::new(v2::ResourceMetricSource {
            name: "cpu".to_owned(),
            target: v2::MetricTarget {
                type_: "Utilization".to_owned(),
                average_utilization: Some(50),
                ..v2::MetricTarget::default()
            },
        })),
        ..v2::MetricSpec::default()
    }];
    // Scale down without the 5 minute stabilisation window.
    hpa.spec.behavior = Some(Box::new(v2::HorizontalPodAutoscalerBehavior {
        scale_up: None,
        scale_down: Some(Box::new(v2::HPAScalingRules {
            stabilization_window_seconds: Some(0),
            ..v2::HPAScalingRules::default()
        })),
    }));
    let created = remote
        .create_typed(&ctx, &Kube::new(hpa), &CreateOptions::default())
        .await
        .unwrap();
    assert_eq!(
        created
            .0
            .spec
            .behavior
            .as_ref()
            .unwrap()
            .scale_up
            .as_ref()
            .unwrap()
            .policies
            .len(),
        2,
        "the apiserver defaults behavior.scaleUp"
    );
    eventually("HPA scales up on CPU", Duration::from_secs(40), || async {
        (observe().await.0 == 4).then_some(())
    })
    .await;
    let got = eventually(
        "HPA status after the scale-up",
        Duration::from_secs(20),
        || async {
            let hpa = get_hpa().await;
            (hpa.status.desired_replicas == 4).then_some(hpa)
        },
    )
    .await;
    assert_eq!(
        condition(&got, "ScalingActive"),
        Some(("True".to_owned(), "ValidMetricFound".to_owned()))
    );
    assert_eq!(
        condition(&got, "AbleToScale").map(|c| c.0),
        Some("True".to_owned())
    );
    assert!(got.status.last_scale_time.is_some());
    let metric = got.status.current_metrics.as_ref().unwrap()[0]
        .resource
        .clone()
        .unwrap();
    assert_eq!(metric.current.average_utilization, Some(200));
    eventually("four Ready pods", Duration::from_secs(40), || async {
        (observe().await == (4, 4)).then_some(())
    })
    .await;

    // --- 10m used: 10% of the request -> back to minReplicas.
    feed.lock().unwrap().cpu_milli = 10;
    eventually(
        "HPA scales down on CPU",
        Duration::from_secs(60),
        || async { (observe().await.0 == 1).then_some(()) },
    )
    .await;
    eventually("one Ready pod", Duration::from_secs(40), || async {
        (observe().await == (1, 1)).then_some(())
    })
    .await;

    // --- external metric (AverageValue 10): 35 -> 4 replicas, 5 -> 1.
    feed.lock().unwrap().external_milli = 35_000;
    let mut hpa = get_hpa().await;
    hpa.spec.metrics = vec![v2::MetricSpec {
        type_: "External".to_owned(),
        external: Some(Box::new(v2::ExternalMetricSource {
            metric: v2::MetricIdentifier {
                name: "queue-depth".to_owned(),
                selector: None,
            },
            target: v2::MetricTarget {
                type_: "AverageValue".to_owned(),
                average_value: Some(Quantity::new_milli(10_000, Format::DecimalSI)),
                ..v2::MetricTarget::default()
            },
        })),
        ..v2::MetricSpec::default()
    }];
    remote
        .update_typed(&ctx, &Kube::new(hpa), &UpdateOptions::default())
        .await
        .unwrap();
    eventually(
        "HPA scales up on the external metric",
        Duration::from_secs(40),
        || async { (observe().await.0 == 4).then_some(()) },
    )
    .await;
    let got = eventually(
        "HPA status for the external metric",
        Duration::from_secs(20),
        || async {
            let hpa = get_hpa().await;
            hpa.status
                .current_metrics
                .as_ref()
                .is_some_and(|m| m.first().is_some_and(|m| m.type_ == "External"))
                .then_some(hpa)
        },
    )
    .await;
    let external = got.status.current_metrics.as_ref().unwrap()[0]
        .external
        .clone()
        .unwrap();
    assert_eq!(external.metric.name, "queue-depth");
    assert!(external.current.average_value.is_some());
    feed.lock().unwrap().external_milli = 5_000;
    eventually(
        "HPA scales down on the external metric",
        Duration::from_secs(60),
        || async { (observe().await.0 == 1).then_some(()) },
    )
    .await;

    // The controller queried exactly the two metrics APIs, in the HPA's
    // namespace, with the Deployment's selector.
    let queries = std::mem::take(&mut feed.lock().unwrap().queries);
    assert!(queries.iter().any(|q| q.group == "metrics.k8s.io"
        && q.namespace == "default"
        && q.path == "pods"
        && q.label_selector == "app=web"));
    assert!(
        queries
            .iter()
            .any(|q| q.group == "external.metrics.k8s.io" && q.path == "queue-depth")
    );
    h.shutdown().await.unwrap();
}

/// rk-controllers-rest: the shipped server runs the ResourceQuota
/// controller under the controller-manager identity (`update
/// resourcequotas/status` from the additive role). A new quota gets
/// `status.hard` and the namespace's current usage; creating and deleting
/// counted objects moves `status.used` — pods and their requests, a legacy
/// object count (`configmaps`), and a `count/<resource>.<group>` of a kind
/// the controller has no cache for (`count/replicasets.apps`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rest_resourcequota_status_tracks_usage() {
    use rk_controller_manager::Kube;
    type QuotaObj = Kube<rk_api_core::ResourceQuota>;
    type CmObj = Kube<rk_api_core::ConfigMap>;

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let ns = || NamespaceScope::Namespaced("default".to_owned());
    let q = |s: &str| rk_api_meta::Quantity::parse(s).unwrap();

    let mut quota = rk_api_core::ResourceQuota::default();
    quota.metadata.name = "team".to_owned();
    quota.metadata.namespace = "default".to_owned();
    quota.spec.hard = Some(BTreeMap::from([
        ("pods".to_owned(), q("10")),
        ("requests.cpu".to_owned(), q("4")),
        ("configmaps".to_owned(), q("20")),
        ("count/replicasets.apps".to_owned(), q("5")),
    ]));
    remote
        .create_typed(&ctx, &Kube::new(quota), &CreateOptions::default())
        .await
        .unwrap();
    let used = || async {
        let rq = remote
            .get_typed::<QuotaObj>(&ctx, ns(), "team", &GetOptions::default())
            .await
            .ok()?;
        (rq.0.status.hard == rq.0.spec.hard).then_some(())?;
        let used = rq.0.status.used?;
        let get = |name: &str| used.get(name).map(|v| v.as_str().to_owned());
        Some((
            get("pods")?,
            get("requests.cpu")?,
            get("configmaps")?,
            get("count/replicasets.apps")?,
        ))
    };
    let (pods, cpu, base_cms, rss) = eventually(
        "the quota gets its first status",
        Duration::from_secs(20),
        used,
    )
    .await;
    assert_eq!((pods.as_str(), cpu.as_str(), rss.as_str()), ("0", "0", "0"));
    let base_cms: i64 = base_cms.parse().unwrap();

    let mut cm = rk_api_core::ConfigMap::default();
    cm.metadata.name = "counted".to_owned();
    cm.metadata.namespace = "default".to_owned();
    remote
        .create_typed(&ctx, &Kube::new(cm), &CreateOptions::default())
        .await
        .unwrap();
    let mut pod = rk_api_core::Pod::default();
    pod.metadata.name = "counted".to_owned();
    pod.metadata.namespace = "default".to_owned();
    let mut c = Container {
        name: "c".to_owned(),
        image: "busybox:1.36".to_owned(),
        ..Container::default()
    };
    c.resources.requests = Some(BTreeMap::from([("cpu".to_owned(), q("500m"))]));
    pod.spec.containers = Some(vec![c.clone()]);
    remote
        .create_typed(&ctx, &Kube::new(pod), &CreateOptions::default())
        .await
        .unwrap();
    let labels = BTreeMap::from([("app".to_owned(), "counted".to_owned())]);
    let mut rs = rk_api_apps::ReplicaSet::default();
    rs.metadata.name = "counted".to_owned();
    rs.metadata.namespace = "default".to_owned();
    rs.spec.replicas = Some(0);
    rs.spec.selector = Some(Box::new(rk_api_meta::LabelSelector {
        match_labels: Some(labels.clone()),
        ..Default::default()
    }));
    rs.spec.template.metadata.labels = Some(labels);
    rs.spec.template.spec.containers = Some(vec![c]);
    remote
        .create_typed(&ctx, &Kube::new(rs), &CreateOptions::default())
        .await
        .unwrap();
    let want = (
        "1".to_owned(),
        "500m".to_owned(),
        (base_cms + 1).to_string(),
        "1".to_owned(),
    );
    eventually(
        "status.used counts the new pod, config map and replica set",
        Duration::from_secs(40),
        || async { (used().await? == want).then_some(()) },
    )
    .await;

    remote
        .delete_typed::<CmObj>(&ctx, ns(), "counted", &DeleteOptions::default())
        .await
        .unwrap();
    eventually(
        "deleting the config map replenishes the quota",
        Duration::from_secs(20),
        || async { (used().await?.2 == base_cms.to_string()).then_some(()) },
    )
    .await;
    h.shutdown().await.unwrap();
}

/// R2 P1-4: v5 migration must verify existing role rules and binding
/// roleRef/subjects before creating any missing counterpart; a broader
/// admin-edited role must NOT be bound, both objects stay untouched, and
/// the conflict is reported before recording v5.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p1_4_v5_migration_refuses_conflicting_existing_role_without_binding() {
    use rk_api_rbac::PolicyRule;
    use rustkube_server_single::authz::{
        KEY_RBAC_MIGRATION_MARKER, MIGRATION_V4_CONTROLLER_MANAGER,
        MIGRATION_V7_CONTROLLER_MANAGER, ROLE_CONTROLLER_MANAGER_REST,
    };

    let dir = TempDir::new().unwrap();
    let durable = || {
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Durable;
        cfg
    };
    let ctx = RequestContext::new(Identity::apiserver());

    let h = SingleNodeServer::start(durable()).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    // Delete the binding and replace the role with broader admin rules, then
    // rewind the migration marker to v4.
    remote
        .delete_typed::<CrbObj>(
            &ctx,
            NamespaceScope::Cluster,
            ROLE_CONTROLLER_MANAGER_REST,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    let mut role = remote
        .get_typed::<CrObj>(
            &ctx,
            NamespaceScope::Cluster,
            ROLE_CONTROLLER_MANAGER_REST,
            &GetOptions::default(),
        )
        .await
        .unwrap();
    let broader = vec![PolicyRule {
        verbs: Some(vec!["*".to_owned()]),
        api_groups: vec![String::new()],
        resources: vec!["secrets".to_owned()],
        resource_names: Vec::new(),
        non_resource_urls: Vec::new(),
    }];
    role.0.rules = Some(broader.clone());
    remote
        .update_typed(&ctx, &role, &UpdateOptions::default())
        .await
        .unwrap();
    h.store()
        .txn(TxnRequest::put(
            KEY_RBAC_MIGRATION_MARKER,
            MIGRATION_V4_CONTROLLER_MANAGER.to_vec(),
        ))
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    // Upgrade boot MUST fail reporting the conflict instead of binding the broader role.
    let err = SingleNodeServer::start(durable())
        .await
        .expect_err("v5 migration must refuse to bind a conflicting admin-edited role");
    let msg = err.to_string();
    assert!(
        msg.contains(ROLE_CONTROLLER_MANAGER_REST) || msg.contains("conflict"),
        "error should explain the v5 conflict: {msg}"
    );

    // Inspect durable store directly: v5 marker must NOT be recorded and the
    // missing binding must NOT have been created.
    let store_dir = dir.path().join("store");
    let mut wal_cfg = rk_wal::LinuxStoreConfig::new(store_dir.join("wal"));
    wal_cfg.allow_volatile = true;
    wal_cfg.sync = rk_wal::SyncChoice::Fixed(rk_wal::SyncMode::BufferedFdatasync);
    wal_cfg.geometry = rk_wal::Geometry {
        segment_len: 4 << 20,
        slots: 4,
    };
    let (store, _) = rk_raft_store::RaftStore::open_linux(
        wal_cfg,
        store_dir.join("checkpoints"),
        rk_raft_store::RaftConfig::default(),
    )
    .unwrap();
    assert_ne!(
        stored_value(&store, KEY_RBAC_MIGRATION_MARKER).await,
        Some(MIGRATION_V7_CONTROLLER_MANAGER.to_vec()),
        "v6 marker must not be recorded on conflict"
    );
    let binding_key = format!("/registry/clusterrolebindings/{ROLE_CONTROLLER_MANAGER_REST}");
    assert!(
        stored_value(&store, binding_key.as_bytes()).await.is_none(),
        "missing ClusterRoleBinding must not be created for a conflicting role"
    );
    store.shutdown();
}

/// R2 P1-5: CSR auto-approval evaluates `nodeclient` / `selfnodeclient` via
/// SubjectAccessReview: a user granted `create certificatesigningrequests/nodeclient`
/// is auto-approved and issued, whereas a user with only `create certificatesigningrequests`
/// stays pending.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p1_5_csr_approver_evaluates_subject_access_review() {
    use rk_api_rbac::{ClusterRole, ClusterRoleBinding, PolicyRule, RoleRef, Subject};

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let admin = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());

    // Create RBAC for two non-bootstrap users:
    // - `sar-allowed`: create CSRs + create certificatesigningrequests/nodeclient
    // - `sar-denied`: create CSRs ONLY (no nodeclient/selfnodeclient)
    let mut cr_csr = ClusterRole::default();
    cr_csr.metadata.name = "test-create-csr".to_owned();
    cr_csr.rules = Some(vec![PolicyRule {
        verbs: Some(vec!["create".to_owned(), "get".to_owned()]),
        api_groups: vec!["certificates.k8s.io".to_owned()],
        resources: vec!["certificatesigningrequests".to_owned()],
        ..PolicyRule::default()
    }]);
    admin
        .create_typed(&ctx, &CrObj(cr_csr), &CreateOptions::default())
        .await
        .unwrap();
    let mut crb_csr = ClusterRoleBinding::default();
    crb_csr.metadata.name = "test-create-csr".to_owned();
    crb_csr.role_ref = RoleRef {
        api_group: "rbac.authorization.k8s.io".to_owned(),
        kind: "ClusterRole".to_owned(),
        name: "test-create-csr".to_owned(),
    };
    crb_csr.subjects = vec![
        Subject {
            kind: "User".to_owned(),
            api_group: "rbac.authorization.k8s.io".to_owned(),
            name: "sar-allowed".to_owned(),
            namespace: String::new(),
        },
        Subject {
            kind: "User".to_owned(),
            api_group: "rbac.authorization.k8s.io".to_owned(),
            name: "sar-denied".to_owned(),
            namespace: String::new(),
        },
        Subject {
            kind: "User".to_owned(),
            api_group: "rbac.authorization.k8s.io".to_owned(),
            name: "system:node:sar-revoked-node".to_owned(),
            namespace: String::new(),
        },
    ];
    admin
        .create_typed(&ctx, &CrbObj(crb_csr), &CreateOptions::default())
        .await
        .unwrap();

    let mut crb_nodeclient = ClusterRoleBinding::default();
    crb_nodeclient.metadata.name = "test-allow-nodeclient".to_owned();
    crb_nodeclient.role_ref = RoleRef {
        api_group: "rbac.authorization.k8s.io".to_owned(),
        kind: "ClusterRole".to_owned(),
        name: "system:certificates.k8s.io:certificatesigningrequests:nodeclient".to_owned(),
    };
    crb_nodeclient.subjects = vec![Subject {
        kind: "User".to_owned(),
        api_group: "rbac.authorization.k8s.io".to_owned(),
        name: "sar-allowed".to_owned(),
        namespace: String::new(),
    }];
    admin
        .create_typed(&ctx, &CrbObj(crb_nodeclient), &CreateOptions::default())
        .await
        .unwrap();

    let client_for = |user: &str| {
        let leaf = h.pki().issue_client_cert(user, Vec::new()).unwrap();
        let kc = rk_authn::AdminKubeconfig {
            cluster_name: "rk".to_owned(),
            server_url: h.server_url().to_owned(),
            context_name: "ctx".to_owned(),
            user_name: user.to_owned(),
            ca_cert_pem: h.pki().ca_cert_pem().to_owned(),
            client_cert_pem: leaf.cert_pem,
            client_key_pem: leaf.key_pem,
        };
        let p = dir.path().join(format!("{user}.kubeconfig"));
        std::fs::write(&p, kc.to_yaml().unwrap()).unwrap();
        RemoteClient::from_kubeconfig_file(&p).unwrap()
    };
    let allowed_client = client_for("sar-allowed");
    let denied_client = client_for("sar-denied");

    // Wait until RBAC syncer publishes the new bindings.
    eventually(
        "RBAC syncs test bindings",
        Duration::from_secs(10),
        || async {
            let req = csr_object(
                "sar-allowed-csr",
                "kubernetes.io/kube-apiserver-client-kubelet",
                &["digital signature", "client auth"],
                node_csr_pem("sar-worker-ok", false),
            );
            allowed_client
                .create_typed(&ctx, &req, &CreateOptions::default())
                .await
                .ok()
        },
    )
    .await;

    denied_client
        .create_typed(
            &ctx,
            &csr_object(
                "sar-denied-csr",
                "kubernetes.io/kube-apiserver-client-kubelet",
                &["digital signature", "client auth"],
                node_csr_pem("sar-worker-no", false),
            ),
            &CreateOptions::default(),
        )
        .await
        .unwrap();

    // Allowed requester MUST be auto-approved and issued.
    let issued = eventually(
        "SAR-allowed kubelet client CSR is auto-approved and issued",
        Duration::from_secs(15),
        || async {
            let c = admin
                .get_typed::<CsrObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    "sar-allowed-csr",
                    &GetOptions::default(),
                )
                .await
                .unwrap();
            c.0.status.certificate.clone()
        },
    )
    .await;
    assert!(!issued.is_empty());

    // Denied requester MUST remain pending with no conditions and no cert.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let denied = admin
        .get_typed::<CsrObj>(
            &ctx,
            NamespaceScope::Cluster,
            "sar-denied-csr",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert!(
        denied.0.status.conditions.is_empty(),
        "SAR-denied requester must stay pending: {:?}",
        denied.0.status
    );
    assert!(denied.0.status.certificate.is_none());

    // Revoking `selfnodeclient` RBAC stops an otherwise eligible node renewal!
    admin
        .delete_typed::<CrbObj>(
            &ctx,
            NamespaceScope::Cluster,
            rustkube_server_single::authz::BINDING_NODE_AUTOAPPROVE_ROTATION,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    let node_leaf = h
        .pki()
        .issue_client_cert(
            "system:node:sar-revoked-node",
            vec!["system:nodes".to_owned()],
        )
        .unwrap();
    let node_kc = rk_authn::AdminKubeconfig {
        cluster_name: "rk".to_owned(),
        server_url: h.server_url().to_owned(),
        context_name: "ctx".to_owned(),
        user_name: "system:node:sar-revoked-node".to_owned(),
        ca_cert_pem: h.pki().ca_cert_pem().to_owned(),
        client_cert_pem: node_leaf.cert_pem,
        client_key_pem: node_leaf.key_pem,
    };
    let node_kc_path = dir.path().join("node-revoked.kubeconfig");
    std::fs::write(&node_kc_path, node_kc.to_yaml().unwrap()).unwrap();
    let node_client = RemoteClient::from_kubeconfig_file(&node_kc_path).unwrap();
    // Wait until RBAC syncer observes deletion of selfnodeclient binding, then submit CSR.
    tokio::time::sleep(Duration::from_millis(600)).await;
    node_client
        .create_typed(
            &ctx,
            &csr_object(
                "sar-revoked-self-csr",
                "kubernetes.io/kube-apiserver-client-kubelet",
                &["digital signature", "client auth"],
                node_csr_pem("sar-revoked-node", false),
            ),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let revoked_csr = admin
        .get_typed::<CsrObj>(
            &ctx,
            NamespaceScope::Cluster,
            "sar-revoked-self-csr",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert!(
        revoked_csr.0.status.conditions.is_empty(),
        "revoking selfnodeclient permission must stop node self-renewal auto-approval: {:?}",
        revoked_csr.0.status
    );
    assert!(revoked_csr.0.status.certificate.is_none());

    h.shutdown().await.unwrap();
}

/// R2 P1-8 (end-to-end): a malformed `200 OK` metrics adapter response (wrong
/// JSON shape or invalid quantity) must cause HPA to mark `ScalingActive=False`
/// and HOLD replicas rather than scaling down to `minReplicas`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p1_8_hpa_holds_replicas_on_malformed_adapter_response() {
    use http_body_util::Full;
    use hyper::body::Bytes;
    use rk_api_autoscaling::autoscaling_v2::{
        CrossVersionObjectReference, ExternalMetricSource, HPAScalingRules,
        HorizontalPodAutoscaler, HorizontalPodAutoscalerBehavior, HorizontalPodAutoscalerSpec,
        MetricIdentifier, MetricSpec, MetricTarget,
    };
    use rk_api_meta::wellknown::Quantity;
    use rk_controller_manager::resource::Kube;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::net::IpAddr;
    use std::sync::atomic::AtomicU8;

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let kc = h.pki().admin_kubeconfig(h.server_url());
    let addr: SocketAddr = h
        .server_url()
        .strip_prefix("https://")
        .unwrap()
        .parse()
        .unwrap();

    let front_ca_pem = eventually(
        "front-proxy CA published",
        Duration::from_secs(15),
        || async {
            let cm = remote
                .get_typed::<CmObj>(
                    &ctx,
                    NamespaceScope::namespaced("kube-system"),
                    "extension-apiserver-authentication",
                    &GetOptions::default(),
                )
                .await
                .ok()?;
            cm.0.data
                .as_ref()?
                .get("requestheader-client-ca-file")
                .cloned()
        },
    )
    .await;

    // Mode 0: healthy external metric (30 -> scale to 3). Mode 1: malformed 200 OK JSON.
    let mode = Arc::new(AtomicU8::new(0));
    let ext_ca = rk_authn::ClusterCa::generate(
        &rk_authn::CaBootstrapConfig {
            common_name: "malformed-ext-ca".to_owned(),
            ..rk_authn::CaBootstrapConfig::default()
        },
        &rk_authn::SystemClock,
    )
    .unwrap();
    let ext_ip = discover_non_loopback_ipv4();
    let ext_leaf = ext_ca
        .sign_leaf(
            &rk_authn::LeafCertSpec::server(
                "malformed-ext.kube-system.svc",
                vec![
                    "malformed-ext.kube-system.svc".to_owned(),
                    "localhost".to_owned(),
                ],
                vec![IpAddr::V4(ext_ip)],
            ),
            &rk_authn::SystemClock,
        )
        .unwrap();
    let front_ca_der = rk_authn::decode_pem_all(&front_ca_pem, "CERTIFICATE")
        .unwrap()
        .remove(0);
    let mut client_roots = rustls::RootCertStore::empty();
    client_roots
        .add(CertificateDer::from(front_ca_der))
        .unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(client_roots),
        Arc::clone(&provider),
    )
    .build()
    .unwrap();
    let srv_tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![CertificateDer::from(ext_leaf.cert_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ext_leaf.key_pkcs8_der.to_vec())),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_tls));
    let listener = tokio::net::TcpListener::bind(SocketAddr::new(IpAddr::V4(ext_ip), 0))
        .await
        .unwrap();
    let ext_port = listener.local_addr().unwrap().port();
    let mode_srv = Arc::clone(&mode);
    let adapter_task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let mode_conn = Arc::clone(&mode_srv);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let svc = hyper::service::service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| {
                        let m = mode_conn.load(Ordering::Acquire);
                        async move {
                            let path = req.uri().path().trim_end_matches('/');
                            let body = if path == "/apis/external.metrics.k8s.io/v1beta1" {
                                serde_json::json!({
                                    "kind": "APIResourceList",
                                    "apiVersion": "v1",
                                    "groupVersion": "external.metrics.k8s.io/v1beta1",
                                    "resources": [{
                                        "name": "*",
                                        "singularName": "",
                                        "namespaced": true,
                                        "kind": "ExternalMetricValueList",
                                        "verbs": ["get", "list"]
                                    }]
                                })
                            } else if m == 0 {
                                serde_json::json!({
                                    "kind": "ExternalMetricValueList",
                                    "apiVersion": "external.metrics.k8s.io/v1beta1",
                                    "metadata": {},
                                    "items": [{
                                        "metricName": "depth",
                                        "metricLabels": {},
                                        "timestamp": "2026-01-01T00:00:00Z",
                                        "value": "30"
                                    }]
                                })
                            } else {
                                // Malformed 200 OK response (wrong kind / missing items array).
                                serde_json::json!({ "status": "broken-adapter" })
                            };
                            Ok::<_, core::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(200)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from(body.to_string())))
                                    .unwrap(),
                            )
                        }
                    },
                );
                let _served = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), svc)
                    .await;
            });
        }
    });

    for (path, doc) in [
        (
            "/api/v1/namespaces/kube-system/services",
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": { "name": "malformed-ext", "namespace": "kube-system" },
                "spec": { "ports": [{ "name": "https", "port": 443, "targetPort": ext_port, "protocol": "TCP" }] }
            }),
        ),
        (
            "/apis/discovery.k8s.io/v1/namespaces/kube-system/endpointslices",
            serde_json::json!({
                "apiVersion": "discovery.k8s.io/v1",
                "kind": "EndpointSlice",
                "metadata": {
                    "name": "malformed-ext-1",
                    "namespace": "kube-system",
                    "labels": { "kubernetes.io/service-name": "malformed-ext" }
                },
                "addressType": "IPv4",
                "ports": [{ "name": "https", "port": ext_port, "protocol": "TCP" }],
                "endpoints": [{ "addresses": [ext_ip.to_string()], "conditions": { "ready": true } }]
            }),
        ),
        (
            "/apis/apiregistration.k8s.io/v1/apiservices",
            serde_json::json!({
                "apiVersion": "apiregistration.k8s.io/v1",
                "kind": "APIService",
                "metadata": { "name": "v1beta1.external.metrics.k8s.io" },
                "spec": {
                    "group": "external.metrics.k8s.io",
                    "version": "v1beta1",
                    "groupPriorityMinimum": 100,
                    "versionPriority": 100,
                    "caBundle": base64_std(ext_ca.cert_pem().as_bytes()),
                    "service": { "namespace": "kube-system", "name": "malformed-ext", "port": 443 }
                }
            }),
        ),
    ] {
        let (st, b) = raw_https_post_json(
            addr,
            path,
            &kc.ca_cert_pem,
            Some((&kc.client_cert_pem, &kc.client_key_pem)),
            &doc.to_string(),
        )
        .await;
        assert_eq!(st, 201, "{path}: {b}");
    }

    eventually(
        "external metrics APIService ready",
        Duration::from_secs(20),
        || async {
            let (s, _) = raw_https_get(
                addr,
                "/apis/external.metrics.k8s.io/v1beta1/namespaces/default/depth",
                &kc.ca_cert_pem,
                Some((&kc.client_cert_pem, &kc.client_key_pem)),
            )
            .await;
            (s == 200).then_some(())
        },
    )
    .await;

    // Create Deployment (1 replica) + HPA (min=1, max=5, stabilization=0, External AverageValue 10).
    let labels = BTreeMap::from([("app".to_owned(), "hold-web".to_owned())]);
    let mut dep = rk_api_apps::Deployment::default();
    dep.metadata.name = "hold-web".to_owned();
    dep.metadata.namespace = "default".to_owned();
    dep.spec.replicas = Some(1);
    dep.spec.selector = Some(Box::new(rk_api_meta::LabelSelector {
        match_labels: Some(labels.clone()),
        ..Default::default()
    }));
    dep.spec.template.metadata.labels = Some(labels);
    dep.spec.template.spec.containers = Some(vec![Container {
        name: "c".to_owned(),
        image: "busybox:1.36".to_owned(),
        ..Container::default()
    }]);
    remote
        .create_typed(&ctx, &Kube::new(dep), &CreateOptions::default())
        .await
        .unwrap();

    let mut hpa = HorizontalPodAutoscaler::default();
    hpa.metadata.name = "hold-web".to_owned();
    hpa.metadata.namespace = "default".to_owned();
    hpa.spec = HorizontalPodAutoscalerSpec {
        scale_target_ref: CrossVersionObjectReference {
            api_version: "apps/v1".to_owned(),
            kind: "Deployment".to_owned(),
            name: "hold-web".to_owned(),
        },
        min_replicas: Some(1),
        max_replicas: 5,
        metrics: vec![MetricSpec {
            type_: "External".to_owned(),
            external: Some(Box::new(ExternalMetricSource {
                metric: MetricIdentifier {
                    name: "depth".to_owned(),
                    selector: None,
                },
                target: MetricTarget {
                    type_: "AverageValue".to_owned(),
                    average_value: Some(Quantity::parse("10").unwrap()),
                    ..MetricTarget::default()
                },
            })),
            ..MetricSpec::default()
        }],
        behavior: Some(Box::new(HorizontalPodAutoscalerBehavior {
            scale_down: Some(Box::new(HPAScalingRules {
                stabilization_window_seconds: Some(0),
                ..HPAScalingRules::default()
            })),
            ..HorizontalPodAutoscalerBehavior::default()
        })),
    };
    remote
        .create_typed(&ctx, &Kube::new(hpa), &CreateOptions::default())
        .await
        .unwrap();

    // Scales up to 3 on valid metric (30 / 10 = 3).
    eventually(
        "Deployment scales to 3",
        Duration::from_secs(30),
        || async {
            let d = remote
                .get_typed::<Kube<rk_api_apps::Deployment>>(
                    &ctx,
                    NamespaceScope::namespaced("default"),
                    "hold-web",
                    &GetOptions::default(),
                )
                .await
                .ok()?;
            (d.0.spec.replicas == Some(3)).then_some(())
        },
    )
    .await;

    // Now switch adapter to malformed 200 OK JSON: HPA MUST report ScalingActive=False
    // and HOLD at 3 replicas (never scale down to 1!).
    mode.store(1, Ordering::Release);
    eventually(
        "HPA records ScalingActive=False on malformed adapter response",
        Duration::from_secs(30),
        || async {
            let o = remote
                .get_typed::<Kube<HorizontalPodAutoscaler>>(
                    &ctx,
                    NamespaceScope::namespaced("default"),
                    "hold-web",
                    &GetOptions::default(),
                )
                .await
                .ok()?;
            o.0.status
                .conditions
                .iter()
                .any(|c| c.type_ == "ScalingActive" && c.status == "False")
                .then_some(())
        },
    )
    .await;
    // Wait across another sync window and verify replicas never drop below 3.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let d = remote
        .get_typed::<Kube<rk_api_apps::Deployment>>(
            &ctx,
            NamespaceScope::namespaced("default"),
            "hold-web",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        d.0.spec.replicas,
        Some(3),
        "malformed adapter response must hold replicas at 3, not scale down"
    );

    adapter_task.abort();
    h.shutdown().await.unwrap();
}

/// R2 P1-10: a fresh shipped server serves the built-in `metrics.k8s.io/v1beta1`
/// provider (`rk-metrics-api`) without installing any external APIService override.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p1_10_shipped_server_serves_builtin_metrics_api_without_override() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let kc = h.pki().admin_kubeconfig(h.server_url());
    let addr: SocketAddr = h
        .server_url()
        .strip_prefix("https://")
        .unwrap()
        .parse()
        .unwrap();

    let (status, body) = raw_https_get(
        addr,
        "/apis/metrics.k8s.io/v1beta1/namespaces/default/pods",
        &kc.ca_cert_pem,
        Some((&kc.client_cert_pem, &kc.client_key_pem)),
    )
    .await;
    assert_eq!(
        status, 200,
        "built-in metrics.k8s.io/v1beta1 must be wired on shipped server: {body}"
    );
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["kind"], "PodMetricsList", "{body}");

    let (nstatus, nbody) = raw_https_get(
        addr,
        "/apis/metrics.k8s.io/v1beta1/nodes",
        &kc.ca_cert_pem,
        Some((&kc.client_cert_pem, &kc.client_key_pem)),
    )
    .await;
    assert_eq!(
        nstatus, 200,
        "built-in NodeMetricsList must return 200: {nbody}"
    );
    let nparsed: serde_json::Value = serde_json::from_str(&nbody).unwrap();
    assert_eq!(nparsed["kind"], "NodeMetricsList", "{nbody}");

    h.shutdown().await.unwrap();
}

/// R2 P1-11: durable-server restart persists the front-proxy CA on disk so an
/// already-running mTLS extension adapter (pinned to the first boot's CA)
/// continues accepting authenticated requests after server restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p1_11_durable_server_restart_preserves_front_proxy_ca_for_running_adapter() {
    use http_body_util::Full;
    use hyper::body::Bytes;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::net::IpAddr;

    let dir = TempDir::new().unwrap();
    let durable = || {
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Durable;
        cfg.enable_controllers = true;
        cfg
    };

    // Boot 1: wait for kube-system/extension-apiserver-authentication ConfigMap.
    let h1 = SingleNodeServer::start(durable()).await.unwrap();
    let remote1 = RemoteClient::from_kubeconfig_file(h1.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let front_ca_pem = eventually(
        "extension-apiserver-authentication ConfigMap published",
        Duration::from_secs(15),
        || async {
            let cm = remote1
                .get_typed::<CmObj>(
                    &ctx,
                    NamespaceScope::namespaced("kube-system"),
                    "extension-apiserver-authentication",
                    &GetOptions::default(),
                )
                .await
                .ok()?;
            cm.0.data
                .as_ref()?
                .get("requestheader-client-ca-file")
                .cloned()
        },
    )
    .await;

    // Stand up an mTLS extension server pinned to Boot 1's front-proxy CA ONLY.
    let ext_ca = rk_authn::ClusterCa::generate(
        &rk_authn::CaBootstrapConfig {
            common_name: "ext-ca".to_owned(),
            ..rk_authn::CaBootstrapConfig::default()
        },
        &rk_authn::SystemClock,
    )
    .unwrap();
    let ext_ip = discover_non_loopback_ipv4();
    let ext_leaf = ext_ca
        .sign_leaf(
            &rk_authn::LeafCertSpec::server(
                "ext-adapter.kube-system.svc",
                vec![
                    "ext-adapter.kube-system.svc".to_owned(),
                    "localhost".to_owned(),
                ],
                vec![IpAddr::V4(ext_ip)],
            ),
            &rk_authn::SystemClock,
        )
        .unwrap();
    let front_ca_der = rk_authn::decode_pem_all(&front_ca_pem, "CERTIFICATE")
        .unwrap()
        .remove(0);
    let mut client_roots = rustls::RootCertStore::empty();
    client_roots
        .add(CertificateDer::from(front_ca_der))
        .unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let client_verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(client_roots),
        Arc::clone(&provider),
    )
    .build()
    .unwrap();
    let srv_tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(
            vec![CertificateDer::from(ext_leaf.cert_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ext_leaf.key_pkcs8_der.to_vec())),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_tls));
    let listener = tokio::net::TcpListener::bind(SocketAddr::new(IpAddr::V4(ext_ip), 0))
        .await
        .unwrap();
    let ext_port = listener.local_addr().unwrap().port();
    let adapter_task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let svc = hyper::service::service_fn(
                    |req: hyper::Request<hyper::body::Incoming>| async move {
                        let path = req.uri().path().trim_end_matches('/');
                        let body = if path == "/apis/external.metrics.k8s.io/v1beta1" {
                            serde_json::json!({
                                "kind": "APIResourceList",
                                "apiVersion": "v1",
                                "groupVersion": "external.metrics.k8s.io/v1beta1",
                                "resources": [{
                                    "name": "*",
                                    "singularName": "",
                                    "namespaced": true,
                                    "kind": "ExternalMetricValueList",
                                    "verbs": ["get", "list"]
                                }]
                            })
                        } else {
                            serde_json::json!({
                                "kind": "ExternalMetricValueList",
                                "apiVersion": "external.metrics.k8s.io/v1beta1",
                                "metadata": {},
                                "items": [{
                                    "metricName": "depth",
                                    "metricLabels": {},
                                    "timestamp": "2026-01-01T00:00:00Z",
                                    "value": "5"
                                }]
                            })
                        };
                        Ok::<_, core::convert::Infallible>(
                            hyper::Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(body.to_string())))
                                .unwrap(),
                        )
                    },
                );
                let _served = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), svc)
                    .await;
            });
        }
    });

    // Register Service + EndpointSlice + APIService on Boot 1.
    let kc1 = h1.pki().admin_kubeconfig(h1.server_url());
    let addr1: SocketAddr = h1
        .server_url()
        .strip_prefix("https://")
        .unwrap()
        .parse()
        .unwrap();
    let svc_doc = serde_json::json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": { "name": "ext-adapter", "namespace": "kube-system" },
        "spec": { "ports": [{ "name": "https", "port": 443, "targetPort": ext_port, "protocol": "TCP" }] }
    });
    let (st, b) = raw_https_post_json(
        addr1,
        "/api/v1/namespaces/kube-system/services",
        &kc1.ca_cert_pem,
        Some((&kc1.client_cert_pem, &kc1.client_key_pem)),
        &svc_doc.to_string(),
    )
    .await;
    assert_eq!(st, 201, "{b}");
    let slice_doc = serde_json::json!({
        "apiVersion": "discovery.k8s.io/v1",
        "kind": "EndpointSlice",
        "metadata": {
            "name": "ext-adapter-1",
            "namespace": "kube-system",
            "labels": { "kubernetes.io/service-name": "ext-adapter" }
        },
        "addressType": "IPv4",
        "ports": [{ "name": "https", "port": ext_port, "protocol": "TCP" }],
        "endpoints": [{ "addresses": [ext_ip.to_string()], "conditions": { "ready": true } }]
    });
    let (st, b) = raw_https_post_json(
        addr1,
        "/apis/discovery.k8s.io/v1/namespaces/kube-system/endpointslices",
        &kc1.ca_cert_pem,
        Some((&kc1.client_cert_pem, &kc1.client_key_pem)),
        &slice_doc.to_string(),
    )
    .await;
    assert_eq!(st, 201, "{b}");
    let ca_b64 = base64_std(ext_ca.cert_pem().as_bytes());
    let api_svc_doc = serde_json::json!({
        "apiVersion": "apiregistration.k8s.io/v1",
        "kind": "APIService",
        "metadata": { "name": "v1beta1.external.metrics.k8s.io" },
        "spec": {
            "group": "external.metrics.k8s.io",
            "version": "v1beta1",
            "groupPriorityMinimum": 100,
            "versionPriority": 100,
            "caBundle": ca_b64,
            "service": { "namespace": "kube-system", "name": "ext-adapter", "port": 443 }
        }
    });
    let (st, b) = raw_https_post_json(
        addr1,
        "/apis/apiregistration.k8s.io/v1/apiservices",
        &kc1.ca_cert_pem,
        Some((&kc1.client_cert_pem, &kc1.client_key_pem)),
        &api_svc_doc.to_string(),
    )
    .await;
    assert_eq!(st, 201, "{b}");

    eventually(
        "APIService serves on Boot 1",
        Duration::from_secs(20),
        || async {
            let (s, _) = raw_https_get(
                addr1,
                "/apis/external.metrics.k8s.io/v1beta1/namespaces/default/depth",
                &kc1.ca_cert_pem,
                Some((&kc1.client_cert_pem, &kc1.client_key_pem)),
            )
            .await;
            (s == 200).then_some(())
        },
    )
    .await;

    // Restart the durable server while the adapter keeps running with Boot 1's CA!
    h1.shutdown().await.unwrap();
    let h2 = SingleNodeServer::start(durable()).await.unwrap();
    let kc2 = h2.pki().admin_kubeconfig(h2.server_url());
    let addr2: SocketAddr = h2
        .server_url()
        .strip_prefix("https://")
        .unwrap()
        .parse()
        .unwrap();
    let remote2 = RemoteClient::from_kubeconfig_file(h2.kubeconfig_path()).unwrap();
    let front_ca_pem_2 = eventually(
        "ConfigMap available after restart",
        Duration::from_secs(15),
        || async {
            let cm = remote2
                .get_typed::<CmObj>(
                    &ctx,
                    NamespaceScope::namespaced("kube-system"),
                    "extension-apiserver-authentication",
                    &GetOptions::default(),
                )
                .await
                .ok()?;
            cm.0.data
                .as_ref()?
                .get("requestheader-client-ca-file")
                .cloned()
        },
    )
    .await;
    assert_eq!(
        front_ca_pem_2, front_ca_pem,
        "front-proxy CA must persist unchanged across durable server restart"
    );

    eventually(
        "already-running adapter continues accepting requests after server restart",
        Duration::from_secs(20),
        || async {
            let (s, _) = raw_https_get(
                addr2,
                "/apis/external.metrics.k8s.io/v1beta1/namespaces/default/depth",
                &kc2.ca_cert_pem,
                Some((&kc2.client_cert_pem, &kc2.client_key_pem)),
            )
            .await;
            (s == 200).then_some(())
        },
    )
    .await;

    adapter_task.abort();
    h2.shutdown().await.unwrap();
}

fn discover_non_loopback_ipv4() -> std::net::Ipv4Addr {
    for target in ["192.0.2.1:80", "10.255.255.1:80"] {
        if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
            if sock.connect(target).is_ok() {
                if let Ok(SocketAddr::V4(v4)) = sock.local_addr() {
                    if !v4.ip().is_loopback() && !v4.ip().is_unspecified() {
                        return *v4.ip();
                    }
                }
            }
        }
    }
    panic!("no non-loopback IPv4 interface available for EndpointSlice test")
}

fn base64_std(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(TABLE[((n >> 18) & 0x3F) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 0x3F) as usize]));
        out.push(if chunk.len() > 1 {
            char::from(TABLE[((n >> 6) & 0x3F) as usize])
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            char::from(TABLE[(n & 0x3F) as usize])
        } else {
            '='
        });
    }
    out
}

/// R3a P1-1(a) / R5 P1-1:
/// 1. Upgrading a `v5` store with an untouched R1 `controllers-rest` role and
///    absent CSR auto-approval bindings (indistinguishable from an R1-fixes
///    `64ed21a6` store where both CSR bindings were revoked) upgrades the rest
///    role in place to R2's `endpoints` + `replicationcontrollers/status`
///    grants while preserving BOTH CSR binding absences and recording `v6`.
/// 2. Upgrading a durably pre-`v5` (`v4`) store upgrades/installs the R2 rest
///    role + both CSR auto-approval bindings + `v6`, and later admin
///    revocations survive restarts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3a_p1_1_stock_r1_v5_store_upgrades_rest_role_and_adds_csr_bindings() {
    use rustkube_server_single::authz::{
        BINDING_NODE_AUTOAPPROVE_BOOTSTRAP, BINDING_NODE_AUTOAPPROVE_ROTATION,
        KEY_RBAC_MIGRATION_MARKER, MIGRATION_V4_CONTROLLER_MANAGER,
        MIGRATION_V5_CONTROLLER_MANAGER, MIGRATION_V7_CONTROLLER_MANAGER,
        ROLE_CONTROLLER_MANAGER_REST, controller_manager_rest_cluster_role,
        controller_manager_rest_cluster_role_r1,
    };

    let ctx = RequestContext::new(Identity::apiserver());
    let r1 = controller_manager_rest_cluster_role_r1();
    let r2 = controller_manager_rest_cluster_role();
    assert_ne!(r1.rules, r2.rules);

    // Part 1: v5 store with R1 rest role and both CSR bindings absent ->
    // rest role upgrades to R2, BOTH absent CSR bindings stay absent (no
    // durable pre-grant history), and v6 marker is recorded.
    {
        let dir = TempDir::new().unwrap();
        let durable = || {
            let mut cfg = ServerConfig::for_tests(dir.path());
            cfg.storage = StorageMode::Durable;
            cfg
        };
        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        let mut role = remote
            .get_typed::<CrObj>(
                &ctx,
                NamespaceScope::Cluster,
                ROLE_CONTROLLER_MANAGER_REST,
                &GetOptions::default(),
            )
            .await
            .unwrap();
        role.0.rules = r1.rules.clone();
        remote
            .update_typed(&ctx, &role, &UpdateOptions::default())
            .await
            .unwrap();
        for b in [
            BINDING_NODE_AUTOAPPROVE_ROTATION,
            BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
        ] {
            remote
                .delete_typed::<CrbObj>(&ctx, NamespaceScope::Cluster, b, &DeleteOptions::default())
                .await
                .unwrap();
        }
        h.store()
            .txn(TxnRequest::put(
                KEY_RBAC_MIGRATION_MARKER,
                MIGRATION_V5_CONTROLLER_MANAGER.to_vec(),
            ))
            .await
            .unwrap();
        h.shutdown().await.unwrap();

        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        let upgraded_role = remote
            .get_typed::<CrObj>(
                &ctx,
                NamespaceScope::Cluster,
                ROLE_CONTROLLER_MANAGER_REST,
                &GetOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            upgraded_role.0.rules, r2.rules,
            "stock R1 rest role on v5 store must upgrade to include R2 grants"
        );
        for b in [
            BINDING_NODE_AUTOAPPROVE_ROTATION,
            BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
        ] {
            assert!(
                remote
                    .get_typed::<CrbObj>(&ctx, NamespaceScope::Cluster, b, &GetOptions::default())
                    .await
                    .is_err(),
                "CSR auto-approval binding {b} must NOT be recreated on v5 store without durable pre-grant history"
            );
        }
        assert_eq!(
            stored_value(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
            Some(MIGRATION_V7_CONTROLLER_MANAGER.to_vec())
        );
        h.shutdown().await.unwrap();
    }

    // Part 2: Durably pre-v5 (`v4`) store -> receives R2 rules + both CSR
    // bindings + v6 marker, and subsequent admin revocations survive restarts.
    {
        let dir = TempDir::new().unwrap();
        let durable = || {
            let mut cfg = ServerConfig::for_tests(dir.path());
            cfg.storage = StorageMode::Durable;
            cfg
        };
        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        let mut role = remote
            .get_typed::<CrObj>(
                &ctx,
                NamespaceScope::Cluster,
                ROLE_CONTROLLER_MANAGER_REST,
                &GetOptions::default(),
            )
            .await
            .unwrap();
        role.0.rules = r1.rules.clone();
        remote
            .update_typed(&ctx, &role, &UpdateOptions::default())
            .await
            .unwrap();
        for b in [
            BINDING_NODE_AUTOAPPROVE_ROTATION,
            BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
        ] {
            remote
                .delete_typed::<CrbObj>(&ctx, NamespaceScope::Cluster, b, &DeleteOptions::default())
                .await
                .unwrap();
        }
        h.store()
            .txn(TxnRequest::put(
                KEY_RBAC_MIGRATION_MARKER,
                MIGRATION_V4_CONTROLLER_MANAGER.to_vec(),
            ))
            .await
            .unwrap();
        h.shutdown().await.unwrap();

        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        let upgraded_role = remote
            .get_typed::<CrObj>(
                &ctx,
                NamespaceScope::Cluster,
                ROLE_CONTROLLER_MANAGER_REST,
                &GetOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(upgraded_role.0.rules, r2.rules);
        for b in [
            BINDING_NODE_AUTOAPPROVE_ROTATION,
            BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
        ] {
            assert!(
                remote
                    .get_typed::<CrbObj>(&ctx, NamespaceScope::Cluster, b, &GetOptions::default())
                    .await
                    .is_ok(),
                "CSR auto-approval binding {b} must be created on durably pre-v5 upgrade"
            );
        }
        assert_eq!(
            stored_value(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
            Some(MIGRATION_V7_CONTROLLER_MANAGER.to_vec())
        );

        // Admin revokes CSR bindings after v6; restarts never resurrect them.
        for b in [
            BINDING_NODE_AUTOAPPROVE_ROTATION,
            BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
        ] {
            remote
                .delete_typed::<CrbObj>(&ctx, NamespaceScope::Cluster, b, &DeleteOptions::default())
                .await
                .unwrap();
        }
        h.shutdown().await.unwrap();

        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        for b in [
            BINDING_NODE_AUTOAPPROVE_ROTATION,
            BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
        ] {
            assert!(
                remote
                    .get_typed::<CrbObj>(&ctx, NamespaceScope::Cluster, b, &GetOptions::default())
                    .await
                    .is_err(),
                "admin-deleted CSR binding {b} must stay deleted after v6"
            );
        }
        h.shutdown().await.unwrap();
    }
}

/// R3a P1-1(b): An interrupted R1 migration (v4 marker, exact R1
/// `controllers-rest` role already created, binding and CSR bindings absent)
/// must complete cleanly instead of failing with a custom-role conflict.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3a_p1_1_interrupted_r1_migration_completes_cleanly() {
    use rustkube_server_single::authz::{
        BINDING_NODE_AUTOAPPROVE_BOOTSTRAP, BINDING_NODE_AUTOAPPROVE_ROTATION,
        KEY_RBAC_MIGRATION_MARKER, MIGRATION_V4_CONTROLLER_MANAGER,
        MIGRATION_V7_CONTROLLER_MANAGER, ROLE_CONTROLLER_MANAGER_REST,
        controller_manager_rest_cluster_role, controller_manager_rest_cluster_role_r1,
    };

    let dir = TempDir::new().unwrap();
    let durable = || {
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Durable;
        cfg
    };
    let ctx = RequestContext::new(Identity::apiserver());

    let h = SingleNodeServer::start(durable()).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    // Leave exact R1 role present, delete its binding and CSR bindings, rewind marker to v4.
    let mut role = remote
        .get_typed::<CrObj>(
            &ctx,
            NamespaceScope::Cluster,
            ROLE_CONTROLLER_MANAGER_REST,
            &GetOptions::default(),
        )
        .await
        .unwrap();
    role.0.rules = controller_manager_rest_cluster_role_r1().rules;
    remote
        .update_typed(&ctx, &role, &UpdateOptions::default())
        .await
        .unwrap();
    for b in [
        ROLE_CONTROLLER_MANAGER_REST,
        BINDING_NODE_AUTOAPPROVE_ROTATION,
        BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
    ] {
        remote
            .delete_typed::<CrbObj>(&ctx, NamespaceScope::Cluster, b, &DeleteOptions::default())
            .await
            .unwrap();
    }
    h.store()
        .txn(TxnRequest::put(
            KEY_RBAC_MIGRATION_MARKER,
            MIGRATION_V4_CONTROLLER_MANAGER.to_vec(),
        ))
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    // Upgrade boot must succeed and finish migrating everything.
    let h = SingleNodeServer::start(durable()).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let upgraded_role = remote
        .get_typed::<CrObj>(
            &ctx,
            NamespaceScope::Cluster,
            ROLE_CONTROLLER_MANAGER_REST,
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        upgraded_role.0.rules,
        controller_manager_rest_cluster_role().rules
    );
    for b in [
        ROLE_CONTROLLER_MANAGER_REST,
        BINDING_NODE_AUTOAPPROVE_ROTATION,
        BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
    ] {
        assert!(
            remote
                .get_typed::<CrbObj>(&ctx, NamespaceScope::Cluster, b, &GetOptions::default())
                .await
                .is_ok(),
            "missing binding {b} must be created when finishing interrupted R1 migration"
        );
    }
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
        Some(MIGRATION_V7_CONTROLLER_MANAGER.to_vec())
    );
    h.shutdown().await.unwrap();
}

/// R3a P1-1(c): On a `v5` store where an administrator narrowed/customized OR
/// deleted `system:rk-controller-manager:controllers-rest`, the `v6` upgrade
/// strictly preserves those admin revocations/customizations without
/// overwriting or recreating them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3a_p1_1_v5_admin_revocations_and_customizations_preserved() {
    use rustkube_server_single::authz::{
        KEY_RBAC_MIGRATION_MARKER, MIGRATION_V5_CONTROLLER_MANAGER,
        MIGRATION_V7_CONTROLLER_MANAGER, ROLE_CONTROLLER_MANAGER_REST,
        controller_manager_rest_cluster_role_r1,
    };

    // Case 1: Admin narrowed the R1 rest role (removed batch/jobs create) on a v5 store.
    {
        let dir = TempDir::new().unwrap();
        let durable = || {
            let mut cfg = ServerConfig::for_tests(dir.path());
            cfg.storage = StorageMode::Durable;
            cfg
        };
        let ctx = RequestContext::new(Identity::apiserver());
        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        let mut role = remote
            .get_typed::<CrObj>(
                &ctx,
                NamespaceScope::Cluster,
                ROLE_CONTROLLER_MANAGER_REST,
                &GetOptions::default(),
            )
            .await
            .unwrap();
        let mut narrowed = controller_manager_rest_cluster_role_r1().rules.unwrap();
        narrowed.remove(0); // admin revoked batch/jobs create
        role.0.rules = Some(narrowed.clone());
        remote
            .update_typed(&ctx, &role, &UpdateOptions::default())
            .await
            .unwrap();
        h.store()
            .txn(TxnRequest::put(
                KEY_RBAC_MIGRATION_MARKER,
                MIGRATION_V5_CONTROLLER_MANAGER.to_vec(),
            ))
            .await
            .unwrap();
        h.shutdown().await.unwrap();

        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        let after = remote
            .get_typed::<CrObj>(
                &ctx,
                NamespaceScope::Cluster,
                ROLE_CONTROLLER_MANAGER_REST,
                &GetOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            after.0.rules,
            Some(narrowed),
            "admin-narrowed rest role must be preserved untouched across v5->v6 upgrade"
        );
        assert_eq!(
            stored_value(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
            Some(MIGRATION_V7_CONTROLLER_MANAGER.to_vec())
        );
        h.shutdown().await.unwrap();
    }

    // Case 2: Admin deleted the rest role and binding on a v5 store.
    {
        let dir = TempDir::new().unwrap();
        let durable = || {
            let mut cfg = ServerConfig::for_tests(dir.path());
            cfg.storage = StorageMode::Durable;
            cfg
        };
        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        delete_rest_rbac(&remote).await;
        h.store()
            .txn(TxnRequest::put(
                KEY_RBAC_MIGRATION_MARKER,
                MIGRATION_V5_CONTROLLER_MANAGER.to_vec(),
            ))
            .await
            .unwrap();
        h.shutdown().await.unwrap();

        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        assert_eq!(
            rest_rbac_exists(&remote).await,
            (false, false),
            "admin-deleted rest role/binding on v5 store must NOT be recreated by v6"
        );
        assert_eq!(
            stored_value(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
            Some(MIGRATION_V7_CONTROLLER_MANAGER.to_vec())
        );
        h.shutdown().await.unwrap();
    }
}

/// R3a P1-2: Before creating each CSR auto-approval `ClusterRoleBinding`, the
/// migration must verify the referenced `ClusterRole`'s live `rules` match the
/// exact stock rules AND `aggregationRule` is absent. A widened target role or
/// an `aggregationRule`-bearing target role must cause that binding to be
/// skipped rather than widening permissions for all nodes or bootstrappers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3a_p1_2_csr_binding_migration_skips_widened_or_aggregated_target_roles() {
    use rk_api_meta::LabelSelector;
    use rk_api_rbac::{AggregationRule, PolicyRule};
    use rustkube_server_single::authz::{
        BINDING_NODE_AUTOAPPROVE_BOOTSTRAP, BINDING_NODE_AUTOAPPROVE_ROTATION,
        KEY_RBAC_MIGRATION_MARKER, MIGRATION_V4_CONTROLLER_MANAGER,
        MIGRATION_V7_CONTROLLER_MANAGER, ROLE_CONTROLLER_MANAGER_REST,
        controller_manager_rest_cluster_role_r1,
    };

    const ROLE_NODECLIENT: &str =
        "system:certificates.k8s.io:certificatesigningrequests:nodeclient";
    const ROLE_SELFNODECLIENT: &str =
        "system:certificates.k8s.io:certificatesigningrequests:selfnodeclient";

    // Subtest 1: `nodeclient` has widened rules (secrets access), and
    // `selfnodeclient` has an `aggregationRule` -> NEITHER binding is created.
    {
        let dir = TempDir::new().unwrap();
        let durable = || {
            let mut cfg = ServerConfig::for_tests(dir.path());
            cfg.storage = StorageMode::Durable;
            cfg
        };
        let ctx = RequestContext::new(Identity::apiserver());
        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

        // Simulate a durably pre-v5 (`v4`) store with widened/aggregated
        // target roles so v6 genuinely attempts CSR binding installation.
        let mut rest_role = remote
            .get_typed::<CrObj>(
                &ctx,
                NamespaceScope::Cluster,
                ROLE_CONTROLLER_MANAGER_REST,
                &GetOptions::default(),
            )
            .await
            .unwrap();
        rest_role.0.rules = controller_manager_rest_cluster_role_r1().rules;
        remote
            .update_typed(&ctx, &rest_role, &UpdateOptions::default())
            .await
            .unwrap();
        for b in [
            BINDING_NODE_AUTOAPPROVE_ROTATION,
            BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
        ] {
            remote
                .delete_typed::<CrbObj>(&ctx, NamespaceScope::Cluster, b, &DeleteOptions::default())
                .await
                .unwrap();
        }

        // Widen `nodeclient` rules.
        let mut nc = remote
            .get_typed::<CrObj>(
                &ctx,
                NamespaceScope::Cluster,
                ROLE_NODECLIENT,
                &GetOptions::default(),
            )
            .await
            .unwrap();
        nc.0.rules.get_or_insert_with(Vec::new).push(PolicyRule {
            verbs: Some(vec!["get".to_owned(), "list".to_owned()]),
            api_groups: vec![String::new()],
            resources: vec!["secrets".to_owned()],
            resource_names: Vec::new(),
            non_resource_urls: Vec::new(),
        });
        remote
            .update_typed(&ctx, &nc, &UpdateOptions::default())
            .await
            .unwrap();

        // Add `aggregationRule` to `selfnodeclient` while keeping stock rules.
        let mut snc = remote
            .get_typed::<CrObj>(
                &ctx,
                NamespaceScope::Cluster,
                ROLE_SELFNODECLIENT,
                &GetOptions::default(),
            )
            .await
            .unwrap();
        let mut match_labels = BTreeMap::new();
        match_labels.insert("rbac.example.com/aggregate".to_owned(), "true".to_owned());
        snc.0.aggregation_rule = Some(Box::new(AggregationRule {
            cluster_role_selectors: vec![LabelSelector {
                match_labels: Some(match_labels),
                match_expressions: Vec::new(),
            }],
        }));
        remote
            .update_typed(&ctx, &snc, &UpdateOptions::default())
            .await
            .unwrap();

        h.store()
            .txn(TxnRequest::put(
                KEY_RBAC_MIGRATION_MARKER,
                MIGRATION_V4_CONTROLLER_MANAGER.to_vec(),
            ))
            .await
            .unwrap();
        h.shutdown().await.unwrap();

        // Upgrade boot must skip BOTH bindings rather than granting widened/aggregated roles.
        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        assert!(
            remote
                .get_typed::<CrbObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
                    &GetOptions::default(),
                )
                .await
                .is_err(),
            "must NOT bind widened nodeclient ClusterRole to system:bootstrappers"
        );
        assert!(
            remote
                .get_typed::<CrbObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    BINDING_NODE_AUTOAPPROVE_ROTATION,
                    &GetOptions::default(),
                )
                .await
                .is_err(),
            "must NOT bind aggregationRule-bearing selfnodeclient ClusterRole to system:nodes"
        );
        assert_eq!(
            stored_value(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
            Some(MIGRATION_V7_CONTROLLER_MANAGER.to_vec())
        );
        h.shutdown().await.unwrap();
    }

    // Subtest 2: Only `nodeclient` is widened while `selfnodeclient` remains
    // stock -> bootstrap binding is skipped, rotation binding IS created.
    {
        let dir = TempDir::new().unwrap();
        let durable = || {
            let mut cfg = ServerConfig::for_tests(dir.path());
            cfg.storage = StorageMode::Durable;
            cfg
        };
        let ctx = RequestContext::new(Identity::apiserver());
        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

        // Simulate a durably pre-v5 (`v4`) store with widened/aggregated
        // target roles so v6 genuinely attempts CSR binding installation.
        let mut rest_role = remote
            .get_typed::<CrObj>(
                &ctx,
                NamespaceScope::Cluster,
                ROLE_CONTROLLER_MANAGER_REST,
                &GetOptions::default(),
            )
            .await
            .unwrap();
        rest_role.0.rules = controller_manager_rest_cluster_role_r1().rules;
        remote
            .update_typed(&ctx, &rest_role, &UpdateOptions::default())
            .await
            .unwrap();
        for b in [
            BINDING_NODE_AUTOAPPROVE_ROTATION,
            BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
        ] {
            remote
                .delete_typed::<CrbObj>(&ctx, NamespaceScope::Cluster, b, &DeleteOptions::default())
                .await
                .unwrap();
        }
        let mut nc = remote
            .get_typed::<CrObj>(
                &ctx,
                NamespaceScope::Cluster,
                ROLE_NODECLIENT,
                &GetOptions::default(),
            )
            .await
            .unwrap();
        nc.0.rules.get_or_insert_with(Vec::new).push(PolicyRule {
            verbs: Some(vec!["*".to_owned()]),
            api_groups: vec![String::new()],
            resources: vec!["pods".to_owned()],
            resource_names: Vec::new(),
            non_resource_urls: Vec::new(),
        });
        remote
            .update_typed(&ctx, &nc, &UpdateOptions::default())
            .await
            .unwrap();
        h.store()
            .txn(TxnRequest::put(
                KEY_RBAC_MIGRATION_MARKER,
                MIGRATION_V4_CONTROLLER_MANAGER.to_vec(),
            ))
            .await
            .unwrap();
        h.shutdown().await.unwrap();

        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        assert!(
            remote
                .get_typed::<CrbObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
                    &GetOptions::default(),
                )
                .await
                .is_err(),
            "widened nodeclient binding must be skipped"
        );
        assert!(
            remote
                .get_typed::<CrbObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    BINDING_NODE_AUTOAPPROVE_ROTATION,
                    &GetOptions::default(),
                )
                .await
                .is_ok(),
            "unmodified stock selfnodeclient binding must still be created"
        );
        h.shutdown().await.unwrap();
    }
}
