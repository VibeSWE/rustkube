//! Consolidated integration test suite for `rustkube-server-single` (1 binary).
//!
//! Covers every build-graph exit criterion:
//! 1. Boot-to-Ready + Lease in `< 2.0s` on durable `RaftStore` + HTTPS `/healthz` `/livez` `/readyz` `/metrics`.
//! 2. Bootstrap namespaces, default ServiceAccounts, `kubernetes` Service, RBAC, and `0600` `admin.kubeconfig` over real mTLS HTTPS.
//! 3. Loopback authz + admission (`NodeRestriction`, `NamespaceLifecycle`, `ServiceAccount`) + structured audit enforcement.
//! 4. End-to-end single-node Pod lifecycle over HTTPS (`admin.kubeconfig`) -> `rk-scheduler` -> `rk-kubelet` -> `Running` + `Ready=True`.
//! 5. Restart durability & idempotency on durable `RaftStore` with unchanged PKI/kubeconfig and preserved `resourceVersion`.
//! 6. `server --ha-voter`: three real voter processes form a Raft quorum ([`ha_voter`]).

#![allow(clippy::unwrap_used, clippy::too_many_lines, clippy::panic)]

mod admission_n4_w5;
mod compaction;
mod conformance_controllers;
mod ha_server;
mod ha_voter;
mod large_objects;
mod regress_rest_r7;
mod regress_rest_r8;
mod service_cidr_bootstrap;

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

mod aggregation;
/// `--features cri`: the shipped server's CRI staging gate (Astra R6 P1).
#[cfg(feature = "cri")]
mod cri_gate;
mod rbac_migration;
mod served_r2;
mod served_surface;
mod stats_summary;
mod workloads;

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

// Uses `test_obj!` (above) and the helpers below.
mod controllers_storage;
// Uses `test_obj!` (above) and the helpers below.
mod csi_local;
mod csi_node_sync;
// DeviceTaintRules (KEP-5055) over HTTPS; uses the helpers below.
mod dra_device_taints;
// StorageVersionMigrations (KEP-4192) over HTTPS; uses the helpers below.
mod storage_version_migrations;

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
            // `ServerConfig::for_tests` disables `RootCaPublisher` (`enable_controllers: false`),
            // so hermetic controller-less pod tests opt out of projected `kube-root-ca.crt` mounts.
            automount_service_account_token: Some(false),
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

/// Like [`raw_https_request`], sending `body`.
async fn raw_https_request_body(
    addr: SocketAddr,
    method: &str,
    path: &str,
    ca_pem: &str,
    client_cert_pem: Option<(&str, &str)>,
    extra_headers: &[(&str, &str)],
    body: Bytes,
) -> Result<(u16, String), String> {
    let (status, _headers, body) = raw_https_exchange_body(
        addr,
        method,
        path,
        ca_pem,
        client_cert_pem,
        extra_headers,
        body,
    )
    .await?;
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
    raw_https_exchange_body(
        addr,
        method,
        path,
        ca_pem,
        client_cert_pem,
        extra_headers,
        Bytes::new(),
    )
    .await
}

/// [`raw_https_exchange`] with a request body.
async fn raw_https_exchange_body(
    addr: SocketAddr,
    method: &str,
    path: &str,
    ca_pem: &str,
    client_cert_pem: Option<(&str, &str)>,
    extra_headers: &[(&str, &str)],
    body: Bytes,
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
        .body(http_body_util::Full::new(body))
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
    raw_https_http1_write(
        addr,
        "POST",
        path,
        "application/json",
        ca_pem,
        client_cert_pem,
        body,
    )
    .await
}

async fn raw_https_http1_write(
    addr: SocketAddr,
    method: &str,
    path: &str,
    content_type: &str,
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
        .method(method)
        .uri(path)
        .header("host", format!("127.0.0.1:{}", addr.port()))
        .header("accept", "application/json")
        .header("content-type", content_type)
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

    // Verify HTTPS /healthz, /livez, /readyz, /version, /metrics with admin mTLS cert,
    // anonymous probes 200, anonymous API 403, and invalid bearer token 401.
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();

    let (anon_code, _) =
        raw_https_get(handle.local_addr(), "/api/v1/nodes", &kc.ca_cert_pem, None).await;
    assert_eq!(
        anon_code, 403,
        "anonymous HTTPS API requests must be authenticated as system:anonymous and denied by RBAC with 403"
    );
    let (bad_tok_code, _) = raw_https_request(
        handle.local_addr(),
        "GET",
        "/api/v1/nodes",
        &kc.ca_cert_pem,
        None,
        &[("authorization", "Bearer invalid.token.here")],
    )
    .await
    .unwrap();
    assert_eq!(
        bad_tok_code, 401,
        "invalid bearer token must fail closed with 401"
    );

    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    for ep in ["/healthz", "/livez", "/readyz"] {
        let (code, body) = raw_https_get(handle.local_addr(), ep, &kc.ca_cert_pem, None).await;
        assert_eq!(code, 200, "anonymous {ep} should return 200");
        assert_eq!(body, "ok", "anonymous {ep} body");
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
        assert_eq!(sa.0.automount_service_account_token, None);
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

    let (code_401, _) = raw_https_request(
        handle.local_addr(),
        "GET",
        "/api/v1/nodes",
        &ca_pem,
        None,
        &[("authorization", "Bearer invalid.token.here")],
    )
    .await
    .unwrap();
    assert_eq!(code_401, 401);

    let (anon_403, _) = raw_https_get(handle.local_addr(), "/api/v1/nodes", &ca_pem, None).await;
    assert_eq!(anon_403, 403);

    let (code_405, _) = raw_https_request(
        handle.local_addr(),
        "POST",
        "/version",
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
        records.iter().any(|r| r.username.is_empty()
            && r.groups.is_empty()
            && r.path == "/api/v1/nodes"
            && r.decision == AuditDecision::NotEvaluated
            && r.status_code == 401),
        "invalid-credential 401 must be audited with empty user and groups"
    );
    assert!(
        records.iter().any(|r| r.username == "system:anonymous"
            && r.path == "/api/v1/nodes"
            && r.decision == AuditDecision::Deny
            && r.status_code == 403),
        "anonymous RBAC-denied 403 must be audited"
    );
    assert!(
        records.iter().any(|r| r.path == "/version"
            && r.decision == AuditDecision::Allow
            && r.status_code == 405),
        "/version 405 must be audited after authorization"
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
                && r.decision == AuditDecision::Allow
                && r.status_code == 413),
        "oversized-body 413 must be audited after route authorization"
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
        uid: String::new(),
        groups: Vec::new(),
        extra: std::collections::BTreeMap::new(),
        verb: "get".to_owned(),
        resource_request: false,
        api_group: String::new(),
        api_version: String::new(),
        resource: String::new(),
        subresource: String::new(),
        namespace: String::new(),
        name: String::new(),
        path: "/healthz".to_owned(),
        field_selector: String::new(),
        label_selector: String::new(),
        decision: AuditDecision::Allow,
        status_code: 200,
        duration: Duration::from_micros(42),
        reason: String::new(),
        access_review: None,
        annotations: BTreeMap::new(),
        impersonated_user: None,
        impersonation_constraint: String::new(),
    });
    assert_eq!(
        err_sink.write_errors(),
        1,
        "audit file write errors must be counted and surfaced"
    );
    assert!(err_sink.last_write_error().is_some());

    handle.shutdown().await.unwrap();
}

/// `--service-cidr` selects the range the API server's ClusterIP allocator
/// serves: `default/kubernetes` takes its first host, auto-allocation and
/// explicit ClusterIPs follow the configured range, and an address of the
/// default `10.96.0.0/12` range is rejected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_cidr_flag_configures_the_cluster_ip_allocator() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.service_cidr = "10.43.0.0/16".parse().unwrap();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let default_ns = || NamespaceScope::Namespaced("default".to_owned());

    let kubernetes = remote
        .get_typed::<SvcObj>(&ctx, default_ns(), "kubernetes", &GetOptions::default())
        .await
        .unwrap();
    assert_eq!(kubernetes.0.spec.cluster_ip, "10.43.0.1");

    let svc = |name: &str, ip: &str| {
        let mut s = kubernetes.clone();
        s.0.metadata = ObjectMeta {
            name: name.to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        };
        s.0.spec.cluster_ip = ip.to_owned();
        s.0.spec.cluster_ips = if ip.is_empty() {
            Vec::new()
        } else {
            vec![ip.to_owned()]
        };
        s
    };
    let dns = remote
        .create_typed(&ctx, &svc("dns", "10.43.0.10"), &CreateOptions::default())
        .await
        .expect("an explicit ClusterIP of the configured range is accepted");
    assert_eq!(dns.0.spec.cluster_ip, "10.43.0.10");
    let auto = remote
        .create_typed(&ctx, &svc("auto", ""), &CreateOptions::default())
        .await
        .unwrap();
    assert!(
        auto.0.spec.cluster_ip.starts_with("10.43."),
        "auto-allocated from the configured range: {}",
        auto.0.spec.cluster_ip
    );
    let err = remote
        .create_typed(&ctx, &svc("other", "10.96.0.10"), &CreateOptions::default())
        .await
        .expect_err("an address of the default range is outside the configured one");
    assert!(err.is_invalid(), "{err}");
    assert!(
        err.to_string()
            .contains("The range of valid IPs is 10.43.0.0/16"),
        "{err}"
    );
    handle.shutdown().await.unwrap();
}

/// The `--service-cidr` ARGUMENT of the shipped entry point reaches the
/// ClusterIP allocator (shadow-mirror R18 P1-15): a `rustkube-server-single`
/// SUBPROCESS started with `--service-cidr 10.43.0.0/16` allocates and
/// accepts addresses of that range only. (The in-process test above assigns
/// `ServerConfig::service_cidr` directly and would stay green without the
/// argument-parser arm.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_cidr_argument_of_the_server_binary_configures_the_allocator() {
    use std::io::{BufRead as _, BufReader};
    use std::process::{Command, Stdio};

    struct ChildGuard(Option<std::process::Child>);
    impl ChildGuard {
        fn kill_and_reap(&mut self) {
            if let Some(mut child) = self.0.take() {
                drop(child.kill());
                drop(child.wait());
            }
        }
    }
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            self.kill_and_reap();
        }
    }

    let dir = TempDir::new().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_rustkube-server-single"))
        .args([
            "server",
            "--single-node",
            "--fake-runtime",
            "--ephemeral",
            "--no-metrics",
            "--bind-addr=127.0.0.1:0",
            "--service-cidr",
            "10.43.0.0/16",
        ])
        .arg(format!("--data-dir={}", dir.path().join("data").display()))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut guard = ChildGuard(Some(child));
    let ready = match tokio::time::timeout(
        Duration::from_secs(30),
        tokio::task::spawn_blocking(move || {
            let mut out = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                if out.read_line(&mut line).unwrap() == 0 {
                    return None;
                }
                if line.contains("kubeconfig=") {
                    return Some(line);
                }
            }
        }),
    )
    .await
    {
        Ok(joined) => joined.unwrap(),
        Err(_elapsed) => {
            guard.kill_and_reap();
            panic!("rustkube-server-single did not print readiness line within 30s");
        }
    };
    let Some(ready) = ready else {
        let mut child = guard.0.take().unwrap();
        child.kill().ok();
        panic!(
            "server exited before it was ready: {:?}",
            child.wait_with_output()
        );
    };
    let kubeconfig = ready
        .split_whitespace()
        .find_map(|w| w.strip_prefix("kubeconfig="))
        .unwrap_or_else(|| panic!("kubeconfig= missing in {ready:?}"))
        .to_owned();
    let remote = RemoteClient::from_kubeconfig_file(&kubeconfig).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let default_ns = || NamespaceScope::Namespaced("default".to_owned());

    let kubernetes = remote
        .get_typed::<SvcObj>(&ctx, default_ns(), "kubernetes", &GetOptions::default())
        .await
        .unwrap();
    assert_eq!(kubernetes.0.spec.cluster_ip, "10.43.0.1");
    let svc = |name: &str, ip: &str| {
        let mut s = kubernetes.clone();
        s.0.metadata = ObjectMeta {
            name: name.to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        };
        s.0.spec.cluster_ip = ip.to_owned();
        s.0.spec.cluster_ips = if ip.is_empty() {
            Vec::new()
        } else {
            vec![ip.to_owned()]
        };
        s
    };
    let auto = remote
        .create_typed(&ctx, &svc("auto", ""), &CreateOptions::default())
        .await
        .unwrap();
    assert!(
        auto.0.spec.cluster_ip.starts_with("10.43."),
        "auto-allocated from the --service-cidr range: {}",
        auto.0.spec.cluster_ip
    );
    let explicit = remote
        .create_typed(&ctx, &svc("dns", "10.43.0.10"), &CreateOptions::default())
        .await
        .expect("an explicit ClusterIP of the --service-cidr range is accepted");
    assert_eq!(explicit.0.spec.cluster_ip, "10.43.0.10");
    let err = remote
        .create_typed(&ctx, &svc("other", "10.96.0.10"), &CreateOptions::default())
        .await
        .expect_err("an address of the default range is outside --service-cidr");
    assert!(err.is_invalid(), "{err}");
    assert!(
        err.to_string()
            .contains("The range of valid IPs is 10.43.0.0/16"),
        "{err}"
    );
    guard.kill_and_reap();
}

/// A restart with a `--service-cidr` that no longer contains a persisted
/// Service ClusterIP is refused, naming the Service and the range — also
/// when the narrower range keeps the same first host, so the
/// `default/kubernetes` check alone would pass (shadow-mirror R18 P1-8).
/// The previous range still starts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persisted_service_outside_a_narrowed_service_cidr_refuses_startup() {
    let dir = TempDir::new().unwrap();
    let durable = |cidr: &str| {
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Durable;
        cfg.service_cidr = cidr.parse().unwrap();
        cfg
    };
    let ctx = RequestContext::new(Identity::default());
    let default_ns = || NamespaceScope::Namespaced("default".to_owned());

    let handle = SingleNodeServer::start(durable("10.96.0.0/12"))
        .await
        .unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let mut wide = remote
        .get_typed::<SvcObj>(&ctx, default_ns(), "kubernetes", &GetOptions::default())
        .await
        .unwrap();
    wide.0.metadata = ObjectMeta {
        name: "wide".to_owned(),
        namespace: "default".to_owned(),
        ..ObjectMeta::default()
    };
    wide.0.spec.cluster_ip = "10.100.0.10".to_owned();
    wide.0.spec.cluster_ips = vec!["10.100.0.10".to_owned()];
    let _created = remote
        .create_typed(&ctx, &wide, &CreateOptions::default())
        .await
        .unwrap();
    handle.shutdown().await.unwrap();

    // Same first host (10.96.0.1): only the new check can refuse it.
    let Err(err) = SingleNodeServer::start(durable("10.96.0.0/16")).await else {
        panic!("a range that excludes a persisted ClusterIP must refuse startup");
    };
    let text = err.to_string();
    assert!(
        text.contains("default/wide")
            && text.contains("10.100.0.10")
            && text.contains("outside --service-cidr 10.96.0.0/16"),
        "{text}"
    );

    let handle = SingleNodeServer::start(durable("10.96.0.0/12"))
        .await
        .unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let kept = remote
        .get_typed::<SvcObj>(&ctx, default_ns(), "wide", &GetOptions::default())
        .await
        .unwrap();
    assert_eq!(kept.0.spec.cluster_ip, "10.100.0.10");

    // R19 P2-1: remove `wide` and create a Service at `10.96.255.255`, which is
    // a valid host in `10.96.0.0/12` but becomes the broadcast address of the
    // narrowed `10.96.0.0/16`. Restart under `/16` MUST refuse it, while `/12`
    // recovers cleanly.
    remote
        .delete_typed::<SvcObj>(&ctx, default_ns(), "wide", &DeleteOptions::default())
        .await
        .unwrap();
    let mut bcast = kept;
    bcast.0.metadata = ObjectMeta {
        name: "bcast".to_owned(),
        namespace: "default".to_owned(),
        ..ObjectMeta::default()
    };
    bcast.0.spec.cluster_ip = "10.96.255.255".to_owned();
    bcast.0.spec.cluster_ips = vec!["10.96.255.255".to_owned()];
    let _created = remote
        .create_typed(&ctx, &bcast, &CreateOptions::default())
        .await
        .unwrap();
    handle.shutdown().await.unwrap();

    let Err(err) = SingleNodeServer::start(durable("10.96.0.0/16")).await else {
        panic!("a host that becomes the narrowed CIDR's broadcast address must refuse startup");
    };
    let text = err.to_string();
    assert!(
        text.contains("default/bcast")
            && text.contains("10.96.255.255")
            && text.contains("outside --service-cidr 10.96.0.0/16"),
        "{text}"
    );

    let handle = SingleNodeServer::start(durable("10.96.0.0/12"))
        .await
        .unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let kept_bcast = remote
        .get_typed::<SvcObj>(&ctx, default_ns(), "bcast", &GetOptions::default())
        .await
        .unwrap();
    assert_eq!(kept_bcast.0.spec.cluster_ip, "10.96.255.255");
    handle.shutdown().await.unwrap();
}

/// A restart that replaces or removes the secondary IPv6 `--service-cidr`
/// while a persisted dual-stack (`RequireDualStack`) Service holds an IPv6
/// ClusterIP is refused on startup, while restoring the original IPv6 range
/// starts cleanly.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persisted_dual_stack_ipv6_service_outside_or_missing_secondary_cidr_refuses_startup() {
    use rk_api_core::{ServicePort, ServiceSpec};
    use rk_api_meta::IntOrString;

    let dir = TempDir::new().unwrap();
    let durable = |v6: Option<&str>| {
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Durable;
        cfg.service_cidr = "10.96.0.0/12".parse().unwrap();
        cfg.secondary_service_cidr = v6.map(|c| c.parse().unwrap());
        cfg
    };
    let ctx = RequestContext::new(Identity::default());
    let default_ns = || NamespaceScope::Namespaced("default".to_owned());

    let handle = SingleNodeServer::start(durable(Some("fd00:10:100::/112")))
        .await
        .unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let dual = SvcObj(Service {
        type_meta: Service::type_meta(),
        metadata: ObjectMeta {
            name: "dual".to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "ClusterIP".to_owned(),
            ip_family_policy: Some("RequireDualStack".to_owned()),
            ports: vec![ServicePort {
                port: 80,
                protocol: "TCP".to_owned(),
                target_port: IntOrString::from_int(80),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    });
    let created = remote
        .create_typed(&ctx, &dual, &CreateOptions::default())
        .await
        .unwrap();
    assert_eq!(created.0.spec.cluster_ips.len(), 2, "{:?}", created.0.spec);
    let v6_ip = created.0.spec.cluster_ips[1].clone();
    assert!(
        v6_ip.starts_with("fd00:10:100::"),
        "expected allocated IPv6 address in fd00:10:100::/112, got {v6_ip}"
    );
    handle.shutdown().await.unwrap();

    // Case 1: same IPv4 CIDR, replaced secondary IPv6 CIDR -> startup refused.
    let Err(err) = SingleNodeServer::start(durable(Some("fd00:10:200::/112"))).await else {
        panic!("a replaced secondary IPv6 CIDR must refuse startup for persisted IPv6 ClusterIPs");
    };
    let text = err.to_string();
    assert!(
        text.contains("default/dual")
            && text.contains(&v6_ip)
            && text.contains("outside --service-cidr fd00:10:200::/112"),
        "{text}"
    );

    // Case 2: same IPv4 CIDR, removed secondary IPv6 CIDR -> startup refused.
    let Err(err) = SingleNodeServer::start(durable(None)).await else {
        panic!(
            "removing the secondary IPv6 CIDR must refuse startup for persisted IPv6 ClusterIPs"
        );
    };
    let text = err.to_string();
    assert!(
        text.contains("default/dual")
            && text.contains(&v6_ip)
            && text.contains("no IPv6 Service CIDR is configured"),
        "{text}"
    );

    // Restoring the original IPv4 + IPv6 ranges recovers cleanly.
    let handle = SingleNodeServer::start(durable(Some("fd00:10:100::/112")))
        .await
        .unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let kept = remote
        .get_typed::<SvcObj>(&ctx, default_ns(), "dual", &GetOptions::default())
        .await
        .unwrap();
    assert_eq!(kept.0.spec.cluster_ips, created.0.spec.cluster_ips);
    handle.shutdown().await.unwrap();
}

/// [P2-5 / P1-4] `--service-cidr` validates upstream CIDR size rules (`>= 8`
/// addresses), and persisted `default/kubernetes` Service `clusterIP`, `port`,
/// `targetPort`, and `protocol` are validated/reconciled on restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2_5_service_cidr_validation_and_persisted_kubernetes_service_check() {
    let dir = TempDir::new().unwrap();
    let mut bad_cfg = ServerConfig::for_tests(dir.path());
    bad_cfg.service_cidr = "10.100.0.0/30".parse().unwrap();
    assert_eq!(
        bad_cfg.validate().unwrap_err().kind(),
        ErrorKind::Config,
        "CIDR smaller than /29 (< 8 addresses) must be rejected at config validation"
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

/// [P1-4] Shipped server accepts custom Service CIDRs (`/28`, dual-stack `v4,v6`)
/// and `--service-node-port-range`, threads them into the API pipeline, and
/// serves both explicit and auto-allocated Services in those ranges.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_4_configured_service_cidr_node_port_range_and_dual_stack_end_to_end() {
    use rk_api_core::{Service, ServicePort, ServiceSpec};
    use rk_api_meta::{IntOrString, ObjectMeta};
    use rustkube_server_single::cli::{Command, parse_args};

    let dir = TempDir::new().unwrap();
    let Command::RunSingleNode(mut cfg) = parse_args([
        "server",
        "--single-node",
        "--ephemeral",
        "--fake-runtime",
        "--no-controllers",
        "--no-proxy",
        "--bind-addr",
        "127.0.0.1:0",
        "--metrics-bind-addr",
        "127.0.0.1:0",
        "--data-dir",
        dir.path().to_str().unwrap(),
        "--service-cidr",
        "10.100.0.0/28,fd00:10:100::/112",
        "--service-node-port-range",
        "31000-31031",
    ])
    .unwrap() else {
        panic!("expected RunSingleNode");
    };
    cfg.startup_timeout = Duration::from_secs(5);

    let handle = SingleNodeServer::start(*cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());

    // `default/kubernetes` gets first host of `10.100.0.0/28` (`10.100.0.1`).
    let k8s_svc = remote
        .get_typed::<SvcObj>(
            &ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "kubernetes",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(k8s_svc.0.spec.cluster_ip, "10.100.0.1");

    // Explicit ClusterIP 10.100.0.5 and NodePort 31001 succeed.
    let explicit = SvcObj(Service {
        type_meta: Service::type_meta(),
        metadata: ObjectMeta {
            name: "p1-4-np".to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "NodePort".to_owned(),
            cluster_ip: "10.100.0.5".to_owned(),
            ports: vec![ServicePort {
                port: 80,
                node_port: 31001,
                protocol: "TCP".to_owned(),
                target_port: IntOrString::from_int(80),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    });
    let created = remote
        .create_typed(&ctx, &explicit, &CreateOptions::default())
        .await
        .unwrap();
    assert_eq!(created.0.spec.cluster_ip, "10.100.0.5");
    assert_eq!(created.0.spec.ports[0].node_port, 31001);

    // Dual-stack `RequireDualStack` allocates both IPv4 (`10.100.0.0/28`) and IPv6 (`fd00:10:100::/112`).
    let dual = SvcObj(Service {
        type_meta: Service::type_meta(),
        metadata: ObjectMeta {
            name: "p1-4-dual".to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "ClusterIP".to_owned(),
            ip_family_policy: Some("RequireDualStack".to_owned()),
            ports: vec![ServicePort {
                port: 80,
                protocol: "TCP".to_owned(),
                target_port: IntOrString::from_int(80),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    });
    let dual_out = remote
        .create_typed(&ctx, &dual, &CreateOptions::default())
        .await
        .unwrap();
    assert_eq!(dual_out.0.spec.ip_families, vec!["IPv4", "IPv6"]);
    assert_eq!(dual_out.0.spec.cluster_ips.len(), 2);
    let v4_cidr: rk_apiserver::alloc::IpCidr = "10.100.0.0/28".parse().unwrap();
    let v6_cidr: rk_apiserver::alloc::IpCidr = "fd00:10:100::/112".parse().unwrap();
    assert!(v4_cidr.contains_usable(dual_out.0.spec.cluster_ips[0].parse().unwrap()));
    assert!(v6_cidr.contains_usable(dual_out.0.spec.cluster_ips[1].parse().unwrap()));

    // Out-of-range NodePort (30001 outside 31000-31031) is rejected with 422.
    let mut bad_np = explicit.clone();
    bad_np.0.metadata.name = "p1-4-bad-np".to_owned();
    bad_np.0.spec.cluster_ip.clear();
    bad_np.0.spec.ports[0].node_port = 30001;
    let err = remote
        .create_typed(&ctx, &bad_np, &CreateOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.status().map(|s| s.code), Some(422), "{err}");

    // Out-of-range ClusterIP (10.96.0.5 outside 10.100.0.0/28) is rejected with 422.
    let mut bad_ip = explicit;
    bad_ip.0.metadata.name = "p1-4-bad-ip".to_owned();
    bad_ip.0.spec.cluster_ip = "10.96.0.5".to_owned();
    bad_ip.0.spec.ports[0].node_port = 31002;
    let err = remote
        .create_typed(&ctx, &bad_ip, &CreateOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.status().map(|s| s.code), Some(422), "{err}");

    handle.shutdown().await.unwrap();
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

    // Upstream v1.37.3 (`pkg/registry/rbac/clusterrole/policybased/storage.go`
    // + `endpoints/handlers/delete.go:147`): neither plain DELETE nor
    // `ignoreStoreReadErrorWithClusterBreakingPotential` removes a corrupt
    // ClusterRole over HTTP (the policybased RBAC wrapper does not implement
    // `CorruptObjectDeleterProvider`, so unsafe delete returns 500 before
    // touching storage); repairing a corrupt RBAC key uses direct store removal.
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
    let unsafe_err = remote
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
        .expect_err("ClusterRole lacks upstream CorruptObjectDeleterProvider");
    assert_eq!(unsafe_err.status_code(), Some(500));
    assert!(
        format!("{unsafe_err:?}")
            .contains("no unsafe deleter provided, can not honor ignoreStoreReadErrorWithClusterBreakingPotential"),
        "{unsafe_err:?}"
    );
    assert!(
        handle
            .store()
            .get(corrupt_key.as_slice(), None)
            .await
            .unwrap()
            .0
            .is_some(),
        "corrupt ClusterRole entry must remain untouched by API unsafe delete"
    );
    handle
        .store()
        .txn(TxnRequest::delete(corrupt_key.as_slice(), None))
        .await
        .unwrap();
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

    // 3. Create a Pod referencing `referenced-pvc`, bound to `pvc-node`
    //    directly: the claim is never bound to a volume, so the scheduler's
    //    `VolumeBinding` plugin (rk-controllers-storage) rightly refuses to
    //    schedule it ("unbound immediate PersistentVolumeClaims").
    let mut pod = sample_pod("default", "pvc-consumer");
    pod.0.spec.node_name = "pvc-node".to_owned();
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

struct SpawnedSingleNode {
    child: Option<std::process::Child>,
    stdout_drain: Option<std::thread::JoinHandle<()>>,
    stderr_drain: Option<std::thread::JoinHandle<()>>,
    stdout_buf: Arc<std::sync::Mutex<String>>,
    stderr_buf: Arc<std::sync::Mutex<String>>,
    api_addr: SocketAddr,
    banner: String,
}

impl SpawnedSingleNode {
    async fn start(bin: &std::path::Path, data_dir: &std::path::Path, node: &str) -> Self {
        Self::start_with_wal(bin, data_dir, node, 4, 4).await
    }

    async fn start_with_wal(
        bin: &std::path::Path,
        data_dir: &std::path::Path,
        node: &str,
        wal_seg_mib: u64,
        wal_slots: u32,
    ) -> Self {
        use std::io::{BufRead as _, BufReader};
        use std::process::{Command, Stdio};

        let mut child = Command::new(bin)
            .args([
                "server",
                "--single-node",
                "--fake-runtime",
                "--no-metrics",
                "--no-proxy",
                "--bind-addr=127.0.0.1:0",
                "--advertise-host=127.0.0.1",
                "--wal-fdatasync",
                "--allow-volatile-wal",
            ])
            .arg(format!("--wal-segment-mib={wal_seg_mib}"))
            .arg(format!("--wal-slots={wal_slots}"))
            .arg(format!("--node-name={node}"))
            .arg(format!("--data-dir={}", data_dir.display()))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("spawn {}: {e}", bin.display()));
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();
        let stdout_buf = Arc::new(std::sync::Mutex::new(String::new()));
        let stderr_buf = Arc::new(std::sync::Mutex::new(String::new()));
        let (banner_tx, banner_rx) = tokio::sync::oneshot::channel::<String>();

        let out_cap = Arc::clone(&stdout_buf);
        let stdout_drain = std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            let mut tx = Some(banner_tx);
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if let Ok(mut buf) = out_cap.lock() {
                            if buf.len() < 64 * 1024 {
                                buf.push_str(&line);
                            }
                        }
                        if line.starts_with("rustkube-server-single ")
                            && line.contains(" api=https://")
                        {
                            if let Some(ch) = tx.take() {
                                let _ignored = ch.send(line.clone());
                            }
                        }
                    }
                }
            }
        });
        let err_cap = Arc::clone(&stderr_buf);
        let stderr_drain = std::thread::spawn(move || {
            let mut reader = BufReader::new(stderr);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if let Ok(mut buf) = err_cap.lock() {
                            if buf.len() < 64 * 1024 {
                                buf.push_str(&line);
                            }
                        }
                    }
                }
            }
        });

        let mut proc_guard = Self {
            child: Some(child),
            stdout_drain: Some(stdout_drain),
            stderr_drain: Some(stderr_drain),
            stdout_buf,
            stderr_buf,
            api_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            banner: String::new(),
        };
        let banner = match tokio::time::timeout(Duration::from_secs(30), banner_rx).await {
            Ok(Ok(line)) => line,
            other => {
                let out = proc_guard.stdout_buf.lock().unwrap().clone();
                let err = proc_guard.stderr_buf.lock().unwrap().clone();
                panic!("server banner wait failed ({other:?})\nstdout:\n{out}\nstderr:\n{err}");
            }
        };
        let api_str = banner
            .split_whitespace()
            .find_map(|tok| tok.strip_prefix("api=https://"))
            .unwrap_or_else(|| panic!("banner missing api=https://...: {banner}"));
        proc_guard.api_addr = api_str
            .parse::<SocketAddr>()
            .unwrap_or_else(|e| panic!("parse api addr {api_str:?}: {e}"));
        proc_guard.banner = banner;
        proc_guard
    }

    async fn stop_gracefully(mut self) {
        let mut child = self.child.take().unwrap();
        let pid = child.id().to_string();
        let _sig = std::process::Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .expect("send SIGTERM to rustkube-server-single");
        let deadline = Instant::now() + Duration::from_secs(20);
        let status = loop {
            if let Some(st) = child.try_wait().unwrap() {
                break st;
            }
            if Instant::now() >= deadline {
                let _ignored = child.kill();
                let _ignored = child.wait();
                let out = self.stdout_buf.lock().unwrap().clone();
                let err = self.stderr_buf.lock().unwrap().clone();
                panic!("server did not exit within 20s of SIGTERM\nstdout:\n{out}\nstderr:\n{err}");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        if let Some(t) = self.stdout_drain.take() {
            let _ignored = t.join();
        }
        if let Some(t) = self.stderr_drain.take() {
            let _ignored = t.join();
        }
        assert!(
            status.success(),
            "server exited non-zero after SIGTERM ({status})\nstdout:\n{}\nstderr:\n{}",
            self.stdout_buf.lock().unwrap(),
            self.stderr_buf.lock().unwrap()
        );
    }
}

impl Drop for SpawnedSingleNode {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ignored = child.kill();
            let _ignored = child.wait();
        }
        if let Some(t) = self.stdout_drain.take() {
            let _ignored = t.join();
        }
        if let Some(t) = self.stderr_drain.take() {
            let _ignored = t.join();
        }
    }
}

/// [R5 P1-2 / A2-B1 R6] End-to-end operator repair gate exercising the shipped
/// `rustkube-server-single` binary (overrideable via `RUSTKUBE_SERVER_SINGLE_BIN`
/// for release-binary verification) with zero in-process server or store repair:
/// 1. Boot durable server, seed a `ServiceAccount` + `ClusterRole`/`ClusterRoleBinding`
///    granting `list` on `configmaps` (but not `secrets`), mint its SA token, stop.
/// 2. Inject undecodable bytes at `/registry/clusterroles/corrupt-rbac-entry`.
/// 3. Restart -> degraded banner + `/readyz` `503` + non-admin RBAC `403` fail-closed.
/// 4. `system:masters` API unsafe-delete returns `500` (upstream v1.37.3 parity);
///    offline `store delete-key` refuses while the running server holds the lock.
/// 5. Stop server -> run `store delete-key --dry-run` (prints key + byte size, keeps key)
///    -> run `store delete-key` (deletes single key durably via WAL).
/// 6. Restart -> `/readyz` `200`, allowed request (`configmaps`) `200`, denied request
///    (`secrets`) `403`, and new Pod reaches `Running`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn r5_p1_2_restart_with_corrupt_rbac_serves_https_for_masters_repair() {
    let bin = std::env::var_os("RUSTKUBE_SERVER_SINGLE_BIN").map_or_else(
        || PathBuf::from(env!("CARGO_BIN_EXE_rustkube-server-single")),
        PathBuf::from,
    );
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path();
    let kubeconfig_path = data_dir.join("admin.kubeconfig");
    let corrupt_key = "/registry/clusterroles/corrupt-rbac-entry";
    let corrupt_bytes = b"\xff\xff\xff\xff\x00corrupt-protobuf";

    // 1. Boot 1 (healthy): seed SA `default/carol` + RBAC grant for `configmaps` only.
    let boot1 = SpawnedSingleNode::start(&bin, data_dir, "degraded-node").await;
    assert!(
        boot1.banner.contains("ready in"),
        "expected healthy boot1 banner: {}",
        boot1.banner
    );
    let kc_yaml = std::fs::read_to_string(&kubeconfig_path).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin_creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    let (code, body) = raw_https_post_json(
        boot1.api_addr,
        "/api/v1/namespaces/default/serviceaccounts",
        &kc.ca_cert_pem,
        admin_creds,
        r#"{"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"carol","namespace":"default"}}"#,
    )
    .await;
    assert_eq!(code, 201, "create SA carol: {body}");
    let (code, body) = raw_https_post_json(
        boot1.api_addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterroles",
        &kc.ca_cert_pem,
        admin_creds,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"carol-cm"},"rules":[{"apiGroups":[""],"resources":["configmaps"],"verbs":["list"]}]}"#,
    )
    .await;
    assert_eq!(code, 201, "create ClusterRole carol-cm: {body}");
    let (code, body) = raw_https_post_json(
        boot1.api_addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
        &kc.ca_cert_pem,
        admin_creds,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"carol-cm"},"subjects":[{"kind":"ServiceAccount","name":"carol","namespace":"default"}],"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"carol-cm"}}"#,
    )
    .await;
    assert_eq!(code, 201, "create ClusterRoleBinding carol-cm: {body}");

    let (code, body) = raw_https_post_json(
        boot1.api_addr,
        "/api/v1/namespaces/default/serviceaccounts/carol/token",
        &kc.ca_cert_pem,
        admin_creds,
        r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":3600}}"#,
    )
    .await;
    assert_eq!(code, 201, "mint carol token: {body}");
    let carol_token = serde_json::from_str::<serde_json::Value>(&body).unwrap()["status"]["token"]
        .as_str()
        .expect("carol TokenRequest status.token")
        .to_owned();
    let carol_auth = format!("Bearer {carol_token}");
    let carol_hdr = [("authorization", carol_auth.as_str())];

    // Sanity check before corruption: allowed `configmaps` (200), denied `secrets` (403).
    let (code, body) = raw_https_request(
        boot1.api_addr,
        "GET",
        "/api/v1/namespaces/default/configmaps",
        &kc.ca_cert_pem,
        None,
        &carol_hdr,
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "pre-corruption carol configmaps: {body}");
    let (code, body) = raw_https_request(
        boot1.api_addr,
        "GET",
        "/api/v1/namespaces/default/secrets",
        &kc.ca_cert_pem,
        None,
        &carol_hdr,
    )
    .await
    .unwrap();
    assert_eq!(
        code, 403,
        "pre-corruption carol secrets must be 403: {body}"
    );
    boot1.stop_gracefully().await;

    // 2. Offline test fault injection: write undecodable bytes at a ClusterRole key.
    {
        let inject_dir = data_dir.to_path_buf();
        let store = open_durable_store_direct(&inject_dir);
        store
            .txn(TxnRequest::put(
                corrupt_key.as_bytes(),
                corrupt_bytes.as_slice(),
            ))
            .await
            .unwrap();
        tokio::task::spawn_blocking(move || store.shutdown())
            .await
            .unwrap();
    }

    // 3. Boot 2 (degraded restart): observe degraded `/readyz` 503 and fail-closed RBAC.
    let boot2 = SpawnedSingleNode::start(&bin, data_dir, "degraded-node").await;
    assert!(
        boot2.banner.contains("DEGRADED"),
        "expected DEGRADED boot2 banner: {}",
        boot2.banner
    );
    let (code, body) = raw_https_get(boot2.api_addr, "/readyz", &kc.ca_cert_pem, admin_creds).await;
    assert_eq!(code, 503, "/readyz must be 503 while degraded: {body}");
    let (code, body) = raw_https_request(
        boot2.api_addr,
        "GET",
        "/api/v1/namespaces/default/configmaps",
        &kc.ca_cert_pem,
        None,
        &carol_hdr,
    )
    .await
    .unwrap();
    assert_eq!(code, 403, "carol must fail closed while degraded: {body}");
    assert!(
        body.contains(RBAC_UNHEALTHY_DENY_REASON),
        "expected {RBAC_UNHEALTHY_DENY_REASON} in degraded 403 body: {body}"
    );

    // 4. API unsafe-delete as `system:masters` returns upstream 500 before storage.
    let (code, body) = raw_https_request(
        boot2.api_addr,
        "DELETE",
        "/apis/rbac.authorization.k8s.io/v1/clusterroles/corrupt-rbac-entry?ignoreStoreReadErrorWithClusterBreakingPotential=true",
        &kc.ca_cert_pem,
        admin_creds,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 500,
        "ClusterRole API unsafe-delete must return upstream 500: {body}"
    );
    assert!(
        body.contains("no unsafe deleter provided, can not honor ignoreStoreReadErrorWithClusterBreakingPotential"),
        "unexpected 500 body: {body}"
    );

    // Offline repair CLI MUST refuse while Boot 2 holds the data-dir lock.
    for extra in [&["--dry-run"][..], &[][..]] {
        let out = std::process::Command::new(&bin)
            .args([
                "store",
                "delete-key",
                "--wal-segment-mib=4",
                "--wal-fdatasync",
                "--allow-volatile-wal",
            ])
            .arg(format!("--data-dir={}", data_dir.display()))
            .args(extra)
            .arg(corrupt_key)
            .output()
            .expect("run store delete-key while server holds lock");
        assert!(
            !out.status.success(),
            "store delete-key ({extra:?}) must refuse while server runs; stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.to_ascii_lowercase().contains("lock"),
            "expected lock refusal in stderr ({extra:?}): {stderr}"
        );
    }

    // Stop Boot 2 cleanly (proves degraded shutdown releases the WAL lock).
    boot2.stop_gracefully().await;

    // 5. Operator repair via offline `rustkube-server-single store delete-key`.
    // Explicit mismatched geometry (--wal-segment-mib=64 on this 4 MiB store) is refused.
    let bad_geo = std::process::Command::new(&bin)
        .args([
            "store",
            "delete-key",
            "--wal-segment-mib=64",
            "--wal-fdatasync",
            "--allow-volatile-wal",
            "--dry-run",
        ])
        .arg(format!("--data-dir={}", data_dir.display()))
        .arg(corrupt_key)
        .output()
        .expect("run store delete-key with mismatched geometry");
    assert!(
        !bad_geo.status.success(),
        "explicit --wal-segment-mib=64 must be refused on a 4 MiB store"
    );

    let dry = std::process::Command::new(&bin)
        .args([
            "store",
            "delete-key",
            "--wal-fdatasync",
            "--allow-volatile-wal",
            "--dry-run",
        ])
        .arg(format!("--data-dir={}", data_dir.display()))
        .arg(corrupt_key)
        .output()
        .expect("run store delete-key --dry-run");
    assert!(
        dry.status.success(),
        "store delete-key --dry-run failed: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_out = String::from_utf8_lossy(&dry.stdout);
    assert!(
        dry_out.contains("dry-run:")
            && dry_out.contains(corrupt_key)
            && dry_out.contains(&format!("value_bytes={}", corrupt_bytes.len())),
        "unexpected --dry-run output: {dry_out}"
    );

    let del = std::process::Command::new(&bin)
        .args([
            "store",
            "delete-key",
            "--wal-fdatasync",
            "--allow-volatile-wal",
        ])
        .arg(format!("--data-dir={}", data_dir.display()))
        .arg(corrupt_key)
        .output()
        .expect("run store delete-key");
    assert!(
        del.status.success(),
        "store delete-key failed: {}",
        String::from_utf8_lossy(&del.stderr)
    );
    let del_out = String::from_utf8_lossy(&del.stdout);
    assert!(
        del_out.contains("deleted:")
            && del_out.contains(corrupt_key)
            && del_out.contains(&format!("value_bytes={}", corrupt_bytes.len())),
        "unexpected delete output: {del_out}"
    );

    // Repeating delete on the already-deleted key fails with key not found.
    let second = std::process::Command::new(&bin)
        .args([
            "store",
            "delete-key",
            "--wal-segment-mib=4",
            "--wal-fdatasync",
            "--allow-volatile-wal",
        ])
        .arg(format!("--data-dir={}", data_dir.display()))
        .arg(corrupt_key)
        .output()
        .expect("run second store delete-key");
    assert!(!second.status.success());
    assert!(
        String::from_utf8_lossy(&second.stderr).contains("key not found"),
        "expected key not found: {}",
        String::from_utf8_lossy(&second.stderr)
    );

    // 6. Boot 3 (recovered restart): `/readyz` 200 and full RBAC enforcement restored.
    let boot3 = SpawnedSingleNode::start(&bin, data_dir, "degraded-node").await;
    assert!(
        boot3.banner.contains("ready in"),
        "expected healthy boot3 banner after repair: {}",
        boot3.banner
    );
    let (code, body) = raw_https_get(boot3.api_addr, "/readyz", &kc.ca_cert_pem, admin_creds).await;
    assert_eq!(
        code, 200,
        "/readyz must return 200 after operator repair: {body}"
    );

    // Allowed request succeeds (`200`) and denied request is still denied (`403`).
    let (code, body) = raw_https_request(
        boot3.api_addr,
        "GET",
        "/api/v1/namespaces/default/configmaps",
        &kc.ca_cert_pem,
        None,
        &carol_hdr,
    )
    .await
    .unwrap();
    assert_eq!(
        code, 200,
        "persisted carol configmaps grant must be restored after repair: {body}"
    );
    let (code, body) = raw_https_request(
        boot3.api_addr,
        "GET",
        "/api/v1/namespaces/default/secrets",
        &kc.ca_cert_pem,
        None,
        &carol_hdr,
    )
    .await
    .unwrap();
    assert_eq!(
        code, 403,
        "RBAC must still deny unauthorized carol secrets list after repair: {body}"
    );

    // Healthy control-plane write + scheduling smoke after recovery.
    let (code, body) = raw_https_post_json(
        boot3.api_addr,
        "/api/v1/namespaces/default/pods",
        &kc.ca_cert_pem,
        admin_creds,
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"after-repair","namespace":"default"},"spec":{"containers":[{"name":"c","image":"busybox"}]}}"#,
    )
    .await;
    assert_eq!(code, 201, "create pod after repair: {body}");
    let pod_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (c, b) = raw_https_get(
            boot3.api_addr,
            "/api/v1/namespaces/default/pods/after-repair",
            &kc.ca_cert_pem,
            admin_creds,
        )
        .await;
        if c == 200 {
            let v: serde_json::Value = serde_json::from_str(&b).unwrap();
            if v["status"]["phase"] == "Running" && v["spec"]["nodeName"] == "degraded-node" {
                break;
            }
        }
        assert!(
            Instant::now() < pod_deadline,
            "pod after-repair did not reach Running on degraded-node (last {c}: {b})"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    boot3.stop_gracefully().await;
}

fn snapshot_tree_sha256(
    root: &std::path::Path,
) -> std::collections::BTreeMap<PathBuf, (u64, String)> {
    fn walk(
        base: &std::path::Path,
        dir: &std::path::Path,
        out: &mut std::collections::BTreeMap<PathBuf, (u64, String)>,
    ) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap())
            .collect();
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path).unwrap();
            if meta.file_type().is_dir() {
                walk(base, &path, out);
            } else {
                let bytes = std::fs::read(&path).unwrap();
                let digest = ring::digest::digest(&ring::digest::SHA256, &bytes);
                let mut hex = String::with_capacity(digest.as_ref().len() * 2);
                for b in digest.as_ref() {
                    use core::fmt::Write as _;
                    write!(hex, "{b:02x}").unwrap();
                }
                let rel = path.strip_prefix(base).unwrap().to_path_buf();
                out.insert(rel, (meta.len(), hex));
            }
        }
    }
    let mut map = std::collections::BTreeMap::new();
    walk(root, root, &mut map);
    map
}

/// [A2-B1 R7 P0] Removing the final WAL segment (`seg-0003.wal`) from a real
/// 4-slot store whose history has reached slot 3 must cause `store delete-key`
/// (both `--dry-run` and real delete) to refuse before opening or writing
/// anything, leaving `seg-0003.wal` absent and every remaining byte untouched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_p0_store_delete_key_refuses_missing_final_wal_segment_without_writing() {
    let bin = std::env::var_os("RUSTKUBE_SERVER_SINGLE_BIN").map_or_else(
        || PathBuf::from(env!("CARGO_BIN_EXE_rustkube-server-single")),
        PathBuf::from,
    );
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path();
    let store_dir = data_dir.join("store");
    let wal_dir = store_dir.join("wal");
    let ckpt_dir = store_dir.join("checkpoints");
    std::fs::create_dir_all(&wal_dir).unwrap();
    std::fs::create_dir_all(&ckpt_dir).unwrap();

    // Boot 1 writes the authoritative `<data-dir>/store/wal-geometry` sidecar
    // (4 slots x 1 MiB) and activates slot 0; 3 more opens activate slots 1, 2, 3.
    let seg_len = 1u64 << 20;
    let slots = 4u32;
    let boot1 = SpawnedSingleNode::start_with_wal(&bin, data_dir, "slot4-node", 1, slots).await;
    boot1.stop_gracefully().await;
    for round in 1..4u32 {
        let mut wal_cfg = LinuxStoreConfig::new(&wal_dir);
        wal_cfg.geometry = Geometry {
            segment_len: seg_len,
            slots,
        };
        wal_cfg.sync = SyncChoice::Fixed(SyncMode::BufferedFdatasync);
        wal_cfg.allow_volatile = true;
        let (store, _rep) =
            RaftStore::open_linux(wal_cfg, &ckpt_dir, RaftConfig::default()).unwrap();
        let key = format!("/registry/clusterroles/slot-{round}");
        store
            .txn(TxnRequest::put(
                bytes::Bytes::from(key),
                bytes::Bytes::from_static(b"\xff\xff\xff\xff\x00corrupt-slot-payload"),
            ))
            .await
            .unwrap();
        tokio::task::spawn_blocking(move || store.shutdown())
            .await
            .unwrap();
    }

    // Confirm slot 3 (`seg-0003.wal`) has a valid active SegmentHeader before removing it.
    let seg3_path = wal_dir.join("seg-0003.wal");
    let seg3_bytes = std::fs::read(&seg3_path).unwrap();
    assert_eq!(seg3_bytes.len() as u64, seg_len);
    let hdr = rk_wal::frame::decode_segment_header(seg3_bytes.get(..rk_wal::frame::BLOCK).unwrap())
        .expect("seg-0003.wal must hold an active WAL segment header");
    assert_eq!(hdr.slot, 3);
    assert!(
        hdr.epoch >= 4,
        "expected epoch >= 4 on slot 3, got {}",
        hdr.epoch
    );

    // Remove the final segment and capture exact bytes of every remaining segment + store/.
    std::fs::remove_file(&seg3_path).unwrap();
    assert!(!seg3_path.exists());
    let seg0_before = std::fs::read(wal_dir.join("seg-0000.wal")).unwrap();
    let seg1_before = std::fs::read(wal_dir.join("seg-0001.wal")).unwrap();
    let seg2_before = std::fs::read(wal_dir.join("seg-0002.wal")).unwrap();
    let tree_before = snapshot_tree_sha256(&store_dir);

    for extra in [&["--dry-run"][..], &[][..]] {
        let out = std::process::Command::new(&bin)
            .args([
                "store",
                "delete-key",
                "--wal-segment-mib=1",
                "--wal-slots=4",
                "--wal-fdatasync",
                "--allow-volatile-wal",
            ])
            .arg(format!("--data-dir={}", data_dir.display()))
            .args(extra)
            .arg("/registry/clusterroles/slot-0")
            .output()
            .expect("run store delete-key with seg-0003.wal missing");
        assert!(
            !out.status.success(),
            "store delete-key ({extra:?}) must refuse when seg-0003.wal is missing; stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("seg-0003.wal") && stderr.contains("missing"),
            "expected missing seg-0003.wal error ({extra:?}): {stderr}"
        );
    }

    // Nothing was created or written anywhere in `store/`; remaining segments are byte-identical.
    assert!(
        !seg3_path.exists(),
        "CLI must never recreate missing seg-0003.wal"
    );
    assert_eq!(snapshot_tree_sha256(&store_dir), tree_before);
    assert_eq!(
        std::fs::read(wal_dir.join("seg-0000.wal")).unwrap(),
        seg0_before
    );
    assert_eq!(
        std::fs::read(wal_dir.join("seg-0001.wal")).unwrap(),
        seg1_before
    );
    assert_eq!(
        std::fs::read(wal_dir.join("seg-0002.wal")).unwrap(),
        seg2_before
    );
}

/// [A2-B1 R7 P1] Repeated `--dry-run` invocations (`N = 8` on a 4-slot ring,
/// enough to wrap the ring twice under the old writable path) must leave every
/// byte of `store/` unchanged (verified by recursive SHA-256) and keep watches
/// from an old revision working (`200`, not `410 Gone`) after reboot. A single
/// real delete appends only the minimum 2 entries (`Noop` + `Delete`) with zero
/// forced checkpoints and preserves the old watch revision as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn r7_p1_store_delete_key_dry_run_is_readonly_and_preserves_old_watch_revision() {
    let bin = std::env::var_os("RUSTKUBE_SERVER_SINGLE_BIN").map_or_else(
        || PathBuf::from(env!("CARGO_BIN_EXE_rustkube-server-single")),
        PathBuf::from,
    );
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path();
    let store_dir = data_dir.join("store");
    let kubeconfig_path = data_dir.join("admin.kubeconfig");
    let target_key = "/registry/clusterroles/dryrun-target";

    // Boot 1: create cm-old (capture rv_old), cm-later, and target ClusterRole, then stop.
    let boot1 = SpawnedSingleNode::start_with_wal(&bin, data_dir, "dryrun-node", 1, 4).await;
    assert!(boot1.banner.contains("ready in"), "{}", boot1.banner);
    let kc_yaml = std::fs::read_to_string(&kubeconfig_path).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin_creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    let (code, body) = raw_https_post_json(
        boot1.api_addr,
        "/api/v1/namespaces/default/configmaps",
        &kc.ca_cert_pem,
        admin_creds,
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-old","namespace":"default"},"data":{"k":"v1"}}"#,
    )
    .await;
    assert_eq!(code, 201, "create cm-old: {body}");
    let rv_old =
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["metadata"]["resourceVersion"]
            .as_str()
            .expect("cm-old resourceVersion")
            .to_owned();

    let (code, body) = raw_https_post_json(
        boot1.api_addr,
        "/api/v1/namespaces/default/configmaps",
        &kc.ca_cert_pem,
        admin_creds,
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-later","namespace":"default"},"data":{"k":"v2"}}"#,
    )
    .await;
    assert_eq!(code, 201, "create cm-later: {body}");

    let (code, body) = raw_https_post_json(
        boot1.api_addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterroles",
        &kc.ca_cert_pem,
        admin_creds,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"dryrun-target"},"rules":[]}"#,
    )
    .await;
    assert_eq!(code, 201, "create dryrun-target: {body}");
    boot1.stop_gracefully().await;

    // Snapshot exact recursive SHA-256 of `store/` before N = 8 dry-runs (2x the 4-slot ring).
    let hashes_before = snapshot_tree_sha256(&store_dir);
    assert_eq!(
        hashes_before.len(),
        5,
        "expected 4 WAL segments + wal-geometry sidecar and 0 checkpoints initially: {hashes_before:?}"
    );

    for run in 0..8usize {
        let out = std::process::Command::new(&bin)
            .args([
                "store",
                "delete-key",
                "--wal-segment-mib=1",
                "--wal-slots=4",
                "--wal-fdatasync",
                "--allow-volatile-wal",
                "--dry-run",
            ])
            .arg(format!("--data-dir={}", data_dir.display()))
            .arg(target_key)
            .output()
            .expect("run store delete-key --dry-run");
        assert!(
            out.status.success(),
            "dry-run #{run} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("dry-run:")
                && stdout.contains(target_key)
                && stdout.contains("value_bytes="),
            "dry-run #{run} unexpected output: {stdout}"
        );
    }

    let hashes_after = snapshot_tree_sha256(&store_dir);
    assert_eq!(
        hashes_after, hashes_before,
        "8 dry-runs must leave every byte of store/ bit-for-bit identical"
    );

    // Boot 2: watch from `rv_old` must still succeed (HTTP 200, not 410 Gone) and deliver cm-later.
    let boot2 = SpawnedSingleNode::start_with_wal(&bin, data_dir, "dryrun-node", 1, 4).await;
    assert!(boot2.banner.contains("ready in"), "{}", boot2.banner);
    let watch_path = format!(
        "/api/v1/namespaces/default/configmaps?watch=true&resourceVersion={rv_old}&timeoutSeconds=1"
    );
    let (code, body) = raw_https_request(
        boot2.api_addr,
        "GET",
        &watch_path,
        &kc.ca_cert_pem,
        admin_creds,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 200,
        "watch from old rev after 8 dry-runs failed: {body}"
    );
    assert!(
        body.contains("\"cm-later\"")
            && !body.contains("\"code\":410")
            && !body.contains("Expired"),
        "watch from old rev must deliver cm-later without 410 Gone: {body}"
    );
    boot2.stop_gracefully().await;

    // Real delete appends only term-start Noop + 1 Delete (delta == 2) and writes 0 checkpoints.
    let geo = Geometry {
        segment_len: 1 << 20,
        slots: 4,
    };
    let idx_before_del =
        rustkube_server_single::store_repair::read_only_durable_index(data_dir, geo).unwrap();
    let ckpts_before: Vec<_> = std::fs::read_dir(store_dir.join("checkpoints"))
        .unwrap()
        .collect();
    let del = std::process::Command::new(&bin)
        .args([
            "store",
            "delete-key",
            "--wal-segment-mib=1",
            "--wal-slots=4",
            "--wal-fdatasync",
            "--allow-volatile-wal",
        ])
        .arg(format!("--data-dir={}", data_dir.display()))
        .arg(target_key)
        .output()
        .expect("run real store delete-key");
    assert!(
        del.status.success(),
        "real store delete-key failed: {}",
        String::from_utf8_lossy(&del.stderr)
    );
    let idx_after_del =
        rustkube_server_single::store_repair::read_only_durable_index(data_dir, geo).unwrap();
    assert_eq!(
        idx_after_del,
        idx_before_del + 2,
        "single real delete must append only term-start Noop + 1 Delete"
    );
    let ckpts_after: Vec<_> = std::fs::read_dir(store_dir.join("checkpoints"))
        .unwrap()
        .collect();
    assert_eq!(
        ckpts_after.len(),
        ckpts_before.len(),
        "single real delete with a free WAL slot must not force a checkpoint"
    );

    // Boot 3: target ClusterRole is gone (404), and watch from `rv_old` STILL works (200).
    let boot3 = SpawnedSingleNode::start_with_wal(&bin, data_dir, "dryrun-node", 1, 4).await;
    assert!(boot3.banner.contains("ready in"), "{}", boot3.banner);
    let (code, body) = raw_https_get(
        boot3.api_addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterroles/dryrun-target",
        &kc.ca_cert_pem,
        admin_creds,
    )
    .await;
    assert_eq!(code, 404, "deleted ClusterRole must be 404: {body}");
    let (code, body) = raw_https_request(
        boot3.api_addr,
        "GET",
        &watch_path,
        &kc.ca_cert_pem,
        admin_creds,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 200,
        "watch from old rev after real delete failed: {body}"
    );
    assert!(
        body.contains("\"cm-later\"")
            && !body.contains("\"code\":410")
            && !body.contains("Expired"),
        "watch from old rev must survive real delete without 410 Gone: {body}"
    );
    boot3.stop_gracefully().await;
}

/// [A2-B1 R8 P0] A 5-slot store whose newest slot 4 (`seg-0004.wal`) is removed
/// must refuse repair under default CLI flags (using the persisted sidecar),
/// leaving `store/` byte-identical.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_p0_five_slot_store_missing_slot_4_refuses_under_default_flags() {
    let bin = std::env::var_os("RUSTKUBE_SERVER_SINGLE_BIN").map_or_else(
        || PathBuf::from(env!("CARGO_BIN_EXE_rustkube-server-single")),
        PathBuf::from,
    );
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path();
    let store_dir = data_dir.join("store");
    let wal_dir = store_dir.join("wal");
    let ckpt_dir = store_dir.join("checkpoints");

    // Boot 1 with 5 slots x 1 MiB (records `<data-dir>/store/wal-geometry`).
    let boot1 = SpawnedSingleNode::start_with_wal(&bin, data_dir, "five-slot-node", 1, 5).await;
    let kc_yaml = std::fs::read_to_string(data_dir.join("admin.kubeconfig")).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin_creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let (code, body) = raw_https_post_json(
        boot1.api_addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterroles",
        &kc.ca_cert_pem,
        admin_creds,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"slot5-target"},"rules":[]}"#,
    )
    .await;
    assert_eq!(code, 201, "create slot5-target: {body}");
    boot1.stop_gracefully().await;

    // Activate slots 1, 2, 3, 4 so seg-0004.wal holds live history.
    let seg_len = 1u64 << 20;
    for round in 1..5u32 {
        let mut wal_cfg = LinuxStoreConfig::new(&wal_dir);
        wal_cfg.geometry = Geometry {
            segment_len: seg_len,
            slots: 5,
        };
        wal_cfg.sync = SyncChoice::Fixed(SyncMode::BufferedFdatasync);
        wal_cfg.allow_volatile = true;
        let (store, _rep) =
            RaftStore::open_linux(wal_cfg, &ckpt_dir, RaftConfig::default()).unwrap();
        let key = format!("/registry/clusterroles/slot5-round-{round}");
        store
            .txn(TxnRequest::put(
                bytes::Bytes::from(key),
                bytes::Bytes::from_static(b"payload"),
            ))
            .await
            .unwrap();
        tokio::task::spawn_blocking(move || store.shutdown())
            .await
            .unwrap();
    }

    let seg4_path = wal_dir.join("seg-0004.wal");
    let seg4_bytes = std::fs::read(&seg4_path).unwrap();
    let hdr = rk_wal::frame::decode_segment_header(seg4_bytes.get(..rk_wal::frame::BLOCK).unwrap())
        .expect("seg-0004.wal must have an active WAL segment header");
    assert_eq!(hdr.slot, 4);
    assert!(hdr.epoch >= 5, "expected epoch >= 5, got {}", hdr.epoch);

    // Remove newest slot 4, then invoke CLI with default flags (no --wal-slots / --wal-segment-mib)
    // and also with only --wal-segment-mib=1 (default --wal-slots).
    std::fs::remove_file(&seg4_path).unwrap();
    let tree_before = snapshot_tree_sha256(&store_dir);

    for extra in [&[][..], &["--wal-segment-mib=1"][..], &["--dry-run"][..]] {
        let out = std::process::Command::new(&bin)
            .args([
                "store",
                "delete-key",
                "--wal-fdatasync",
                "--allow-volatile-wal",
            ])
            .arg(format!("--data-dir={}", data_dir.display()))
            .args(extra)
            .arg("/registry/clusterroles/slot5-target")
            .output()
            .expect("run store delete-key with slot 4 missing");
        assert!(
            !out.status.success(),
            "store delete-key ({extra:?}) must refuse missing seg-0004.wal; stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("seg-0004.wal") && stderr.contains("missing"),
            "expected missing seg-0004.wal error ({extra:?}): {stderr}"
        );
    }

    assert!(!seg4_path.exists(), "seg-0004.wal must not be recreated");
    assert_eq!(snapshot_tree_sha256(&store_dir), tree_before);
}

/// [A2-B1 R8 P0] A legacy store without `<data-dir>/store/wal-geometry` must
/// refuse writable `store delete-key` (while allowing read-only `--dry-run`
/// with an unverified-geometry warning), then one server start records the
/// sidecar and writable repair succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_p0_legacy_store_without_sidecar_refuses_write_until_server_start_records_it() {
    let bin = std::env::var_os("RUSTKUBE_SERVER_SINGLE_BIN").map_or_else(
        || PathBuf::from(env!("CARGO_BIN_EXE_rustkube-server-single")),
        PathBuf::from,
    );
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path();
    let store_dir = data_dir.join("store");
    let sidecar = store_dir.join(rustkube_server_single::store_repair::WAL_GEOMETRY_SIDECAR);

    let boot1 = SpawnedSingleNode::start_with_wal(&bin, data_dir, "legacy-node", 1, 4).await;
    let kc_yaml = std::fs::read_to_string(data_dir.join("admin.kubeconfig")).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin_creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let (code, body) = raw_https_post_json(
        boot1.api_addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterroles",
        &kc.ca_cert_pem,
        admin_creds,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"legacy-target"},"rules":[]}"#,
    )
    .await;
    assert_eq!(code, 201, "create legacy-target: {body}");
    boot1.stop_gracefully().await;

    // Simulate a legacy pre-R8 store by removing the sidecar.
    assert!(sidecar.exists(), "server start must write sidecar");
    std::fs::remove_file(&sidecar).unwrap();
    let tree_before = snapshot_tree_sha256(&store_dir);

    // Writable repair MUST refuse without sidecar.
    let refused = std::process::Command::new(&bin)
        .args([
            "store",
            "delete-key",
            "--wal-segment-mib=1",
            "--wal-slots=4",
            "--wal-fdatasync",
            "--allow-volatile-wal",
        ])
        .arg(format!("--data-dir={}", data_dir.display()))
        .arg("/registry/clusterroles/legacy-target")
        .output()
        .expect("run writable store delete-key without sidecar");
    assert!(!refused.status.success());
    let refused_err = String::from_utf8_lossy(&refused.stderr);
    assert!(
        refused_err.contains("start the server once to record WAL geometry, then retry"),
        "unexpected refusal message: {refused_err}"
    );
    assert_eq!(snapshot_tree_sha256(&store_dir), tree_before);

    // Dry-run is allowed without sidecar, reports geometry is unverified, and touches nothing.
    let dry = std::process::Command::new(&bin)
        .args([
            "store",
            "delete-key",
            "--wal-segment-mib=1",
            "--wal-slots=4",
            "--wal-fdatasync",
            "--allow-volatile-wal",
            "--dry-run",
        ])
        .arg(format!("--data-dir={}", data_dir.display()))
        .arg("/registry/clusterroles/legacy-target")
        .output()
        .expect("run dry-run store delete-key without sidecar");
    assert!(
        dry.status.success(),
        "dry-run without sidecar failed: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    assert!(
        String::from_utf8_lossy(&dry.stderr).contains("geometry is unverified")
            && String::from_utf8_lossy(&dry.stdout).contains("geometry=unverified")
    );
    assert_eq!(snapshot_tree_sha256(&store_dir), tree_before);

    // One server start records the sidecar (also verifies shipped discovery + real client GET).
    let boot2 = SpawnedSingleNode::start_with_wal(&bin, data_dir, "legacy-node", 1, 4).await;
    let (disc_code, disc_body) =
        raw_https_get(boot2.api_addr, "/api/v1", &kc.ca_cert_pem, admin_creds).await;
    assert_eq!(disc_code, 200, "discovery /api/v1: {disc_body}");
    assert!(disc_body.contains("\"configmaps\""));
    let (get_code, get_body) = raw_https_get(
        boot2.api_addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterroles/legacy-target",
        &kc.ca_cert_pem,
        admin_creds,
    )
    .await;
    assert_eq!(get_code, 200, "GET legacy-target: {get_body}");
    boot2.stop_gracefully().await;
    assert!(
        sidecar.exists(),
        "server start must backfill missing sidecar"
    );

    // Now writable repair works without passing geometry flags.
    let del = std::process::Command::new(&bin)
        .args([
            "store",
            "delete-key",
            "--wal-fdatasync",
            "--allow-volatile-wal",
        ])
        .arg(format!("--data-dir={}", data_dir.display()))
        .arg("/registry/clusterroles/legacy-target")
        .output()
        .expect("run writable store delete-key after sidecar backfill");
    assert!(
        del.status.success(),
        "writable repair after sidecar backfill failed: {}",
        String::from_utf8_lossy(&del.stderr)
    );
    assert!(String::from_utf8_lossy(&del.stdout).contains("deleted:"));
}

/// [A2-B1 R8 P0] Starting the server with WAL geometry flags that disagree with
/// `<data-dir>/store/wal-geometry` must be refused before opening/mutating WAL.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_p0_mismatched_sidecar_refuses_server_start() {
    let bin = std::env::var_os("RUSTKUBE_SERVER_SINGLE_BIN").map_or_else(
        || PathBuf::from(env!("CARGO_BIN_EXE_rustkube-server-single")),
        PathBuf::from,
    );
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path();
    let store_dir = data_dir.join("store");

    let boot1 = SpawnedSingleNode::start_with_wal(&bin, data_dir, "sidecar-node", 1, 4).await;
    boot1.stop_gracefully().await;
    let tree_before = snapshot_tree_sha256(&store_dir);

    for bad_args in [
        &["--wal-segment-mib=1", "--wal-slots=5"][..],
        &["--wal-segment-mib=2", "--wal-slots=4"][..],
    ] {
        let out = std::process::Command::new(&bin)
            .args([
                "server",
                "--single-node",
                "--fake-runtime",
                "--no-metrics",
                "--no-proxy",
                "--bind-addr=127.0.0.1:0",
                "--advertise-host=127.0.0.1",
                "--wal-fdatasync",
                "--allow-volatile-wal",
                "--node-name=sidecar-node",
            ])
            .args(bad_args)
            .arg(format!("--data-dir={}", data_dir.display()))
            .output()
            .expect("run server with mismatched WAL geometry");
        assert!(
            !out.status.success(),
            "server must refuse start with mismatched geometry {bad_args:?}"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("WAL geometry sidecar") && stderr.contains("disagrees"),
            "expected sidecar mismatch error ({bad_args:?}): {stderr}"
        );
    }

    assert_eq!(snapshot_tree_sha256(&store_dir), tree_before);
}

/// [A2-B1 R8 P1] When all 4 WAL slots are pinned with uncheckpointed history,
/// writable `store delete-key` must refuse in read-only preflight (avoiding a
/// forced `RingFull` checkpoint at `raft.rs:802`), leaving `store/` hashes
/// unchanged so an old-revision watch still returns `200` on the next boot.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn r8_p1_store_delete_key_refuses_when_all_slots_pinned_preserving_old_watch() {
    let bin = std::env::var_os("RUSTKUBE_SERVER_SINGLE_BIN").map_or_else(
        || PathBuf::from(env!("CARGO_BIN_EXE_rustkube-server-single")),
        PathBuf::from,
    );
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path();
    let store_dir = data_dir.join("store");
    let wal_dir = store_dir.join("wal");
    let ckpt_dir = store_dir.join("checkpoints");

    // Boot 1 (slot 0): create cm-old (capture rv_old), cm-later, and pinned-target.
    let boot1 = SpawnedSingleNode::start_with_wal(&bin, data_dir, "pinned-node", 1, 4).await;
    let kc_yaml = std::fs::read_to_string(data_dir.join("admin.kubeconfig")).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin_creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    let (code, body) = raw_https_post_json(
        boot1.api_addr,
        "/api/v1/namespaces/default/configmaps",
        &kc.ca_cert_pem,
        admin_creds,
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-old","namespace":"default"},"data":{"k":"v1"}}"#,
    )
    .await;
    assert_eq!(code, 201, "create cm-old: {body}");
    let rv_old =
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["metadata"]["resourceVersion"]
            .as_str()
            .expect("cm-old resourceVersion")
            .to_owned();

    let (code, body) = raw_https_post_json(
        boot1.api_addr,
        "/api/v1/namespaces/default/configmaps",
        &kc.ca_cert_pem,
        admin_creds,
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-later","namespace":"default"},"data":{"k":"v2"}}"#,
    )
    .await;
    assert_eq!(code, 201, "create cm-later: {body}");

    let (code, body) = raw_https_post_json(
        boot1.api_addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterroles",
        &kc.ca_cert_pem,
        admin_creds,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"pinned-target"},"rules":[]}"#,
    )
    .await;
    assert_eq!(code, 201, "create pinned-target: {body}");
    boot1.stop_gracefully().await;

    // Pin slots 1, 2, 3 with 3 more boots (each open seals prior slot and activates next;
    // zero checkpoints written because entry count << checkpoint_every_entries).
    for _ in 0..3 {
        let b = SpawnedSingleNode::start_with_wal(&bin, data_dir, "pinned-node", 1, 4).await;
        b.stop_gracefully().await;
    }

    // Confirm 0 checkpoints and all 4 segments active.
    assert_eq!(
        std::fs::read_dir(&ckpt_dir).unwrap().count(),
        0,
        "expected 0 checkpoints so all 4 WAL slots are pinned"
    );
    for slot in 0..4u32 {
        let bytes = std::fs::read(wal_dir.join(format!("seg-{slot:04}.wal"))).unwrap();
        let hdr = rk_wal::frame::decode_segment_header(bytes.get(..rk_wal::frame::BLOCK).unwrap())
            .unwrap_or_else(|| panic!("seg-{slot:04}.wal must be active"));
        assert_eq!(hdr.slot, slot);
    }

    let hashes_before = snapshot_tree_sha256(&store_dir);

    // Writable `store delete-key` MUST refuse before opening RaftStore, leaving store/ untouched.
    let refused = std::process::Command::new(&bin)
        .args([
            "store",
            "delete-key",
            "--wal-fdatasync",
            "--allow-volatile-wal",
        ])
        .arg(format!("--data-dir={}", data_dir.display()))
        .arg("/registry/clusterroles/pinned-target")
        .output()
        .expect("run store delete-key on all-slots-pinned store");
    assert!(
        !refused.status.success(),
        "store delete-key must refuse when all 4 WAL slots are pinned; stdout={}",
        String::from_utf8_lossy(&refused.stdout)
    );
    let err_text = String::from_utf8_lossy(&refused.stderr);
    assert!(
        err_text.contains("start the server once so it checkpoints, then retry"),
        "unexpected pinned-ring refusal: {err_text}"
    );
    assert_eq!(
        snapshot_tree_sha256(&store_dir),
        hashes_before,
        "refused pinned-ring delete must leave every byte of store/ unchanged"
    );

    // Reboot server: because no checkpoint was forced by the CLI, server replays slots 0..3
    // into MvccCacher and an old-rv watch from `rv_old` STILL returns 200 with cm-later.
    let boot_watch = SpawnedSingleNode::start_with_wal(&bin, data_dir, "pinned-node", 1, 4).await;
    let watch_path = format!(
        "/api/v1/namespaces/default/configmaps?watch=true&resourceVersion={rv_old}&timeoutSeconds=1"
    );
    let (code, body) = raw_https_request(
        boot_watch.api_addr,
        "GET",
        &watch_path,
        &kc.ca_cert_pem,
        admin_creds,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 200,
        "watch from old rev after pinned-ring CLI refusal must return 200: {body}"
    );
    assert!(
        body.contains("\"cm-later\"")
            && !body.contains("\"code\":410")
            && !body.contains("Expired"),
        "watch from old rev must deliver cm-later without 410 Gone: {body}"
    );
    boot_watch.stop_gracefully().await;

    // Now that the server boot checkpointed and freed slots, writable `store delete-key` succeeds.
    let del = std::process::Command::new(&bin)
        .args([
            "store",
            "delete-key",
            "--wal-fdatasync",
            "--allow-volatile-wal",
        ])
        .arg(format!("--data-dir={}", data_dir.display()))
        .arg("/registry/clusterroles/pinned-target")
        .output()
        .expect("run store delete-key after server checkpoint");
    assert!(
        del.status.success(),
        "store delete-key after server checkpoint failed: {}",
        String::from_utf8_lossy(&del.stderr)
    );
    assert!(String::from_utf8_lossy(&del.stdout).contains("deleted:"));
}

/// Extra in-process unit test for live `degraded_bringup` polling after a
/// corrupt RBAC key is removed directly from the store (the shipped-binary
/// operator repair gate is [`r5_p1_2_restart_with_corrupt_rbac_serves_https_for_masters_repair`]).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_p1_2_in_process_degraded_bringup_recovers_after_corrupt_rbac_removed() {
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
    // Upstream v1.37.3: ClusterRole lacks `CorruptObjectDeleterProvider`, so API
    // unsafe delete returns 500 before storage; remove the corrupt RBAC key directly.
    let err = remote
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
        .expect_err("ClusterRole lacks upstream CorruptObjectDeleterProvider");
    assert_eq!(err.status_code(), Some(500), "{err:?}");
    handle
        .store()
        .txn(TxnRequest::delete(corrupt_key.as_slice(), None))
        .await
        .unwrap();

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
    let api_err = if corrupt_binding {
        remote
            .delete_typed::<CrbObj>(&admin, scope, "system:node", &break_glass)
            .await
            .expect_err("ClusterRoleBinding lacks upstream CorruptObjectDeleterProvider")
    } else {
        remote
            .delete_typed::<CrObj>(&admin, scope, "system:node", &break_glass)
            .await
            .expect_err("ClusterRole lacks upstream CorruptObjectDeleterProvider")
    };
    assert_eq!(api_err.status_code(), Some(500), "{api_err:?}");
    handle
        .store()
        .txn(TxnRequest::delete(key, None))
        .await
        .unwrap();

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
    let err = remote
        .delete_typed::<CrObj>(
            &admin,
            NamespaceScope::Cluster,
            "r7-corrupt-unrelated",
            &break_glass(),
        )
        .await
        .expect_err("ClusterRole lacks upstream CorruptObjectDeleterProvider");
    assert_eq!(err.status_code(), Some(500), "{err:?}");
    handle
        .store()
        .txn(TxnRequest::delete(
            b"/registry/clusterroles/r7-corrupt-unrelated".as_slice(),
            None,
        ))
        .await
        .unwrap();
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
    let err = remote
        .delete_typed::<CrbObj>(
            &admin,
            NamespaceScope::Cluster,
            "r7-only-corrupt",
            &break_glass(),
        )
        .await
        .expect_err("ClusterRoleBinding lacks upstream CorruptObjectDeleterProvider");
    assert_eq!(err.status_code(), Some(500), "{err:?}");
    handle
        .store()
        .txn(TxnRequest::delete(
            b"/registry/clusterrolebindings/r7-only-corrupt".as_slice(),
            None,
        ))
        .await
        .unwrap();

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
    let err = remote
        .delete_typed::<CrbObj>(
            &admin,
            NamespaceScope::Cluster,
            "r8-only-corrupt",
            &break_glass(),
        )
        .await
        .expect_err("ClusterRoleBinding lacks upstream CorruptObjectDeleterProvider");
    assert_eq!(err.status_code(), Some(500), "{err:?}");
    handle
        .store()
        .txn(TxnRequest::delete(
            b"/registry/clusterrolebindings/r8-only-corrupt".as_slice(),
            None,
        ))
        .await
        .unwrap();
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
    let err = remote
        .delete_typed::<CrObj>(
            &admin,
            NamespaceScope::Cluster,
            "r7-drain-corrupt",
            &break_glass(),
        )
        .await
        .expect_err("ClusterRole lacks upstream CorruptObjectDeleterProvider");
    assert_eq!(err.status_code(), Some(500), "{err:?}");
    handle
        .store()
        .txn(TxnRequest::delete(
            b"/registry/clusterroles/r7-drain-corrupt".as_slice(),
            None,
        ))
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

/// Fetches an `https://<host>:<port><path>` URL directly by connecting to the
/// advertised `<host>:<port>` and verifying the server TLS certificate against
/// `<host>` (IP or DNS SAN) and `ca_pem`.
async fn raw_https_fetch_url(
    url: &str,
    ca_pem: &str,
    extra_headers: &[(&str, &str)],
) -> Result<(u16, hyper::HeaderMap, Bytes), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| format!("expected https:// URL, got {url:?}"))?;
    let (authority, path) = rest.find('/').map_or((rest, "/"), |idx| rest.split_at(idx));
    let (host, port_str) = if let Some(after_open) = authority.strip_prefix('[') {
        let (v6, tail) = after_open
            .split_once(']')
            .ok_or_else(|| format!("unclosed IPv6 host in {url:?}"))?;
        let port = tail
            .strip_prefix(':')
            .ok_or_else(|| format!("missing port in {url:?}"))?;
        (v6, port)
    } else {
        authority
            .rsplit_once(':')
            .ok_or_else(|| format!("missing port in {url:?}"))?
    };
    let port: u16 = port_str
        .parse()
        .map_err(|e| format!("invalid port in {url:?}: {e}"))?;
    let ip: std::net::IpAddr = host
        .parse()
        .map_err(|e| format!("expected IP host in {url:?}: {e}"))?;

    let ca_ders = rk_authn::decode_pem_all(ca_pem, "CERTIFICATE").map_err(|e| e.to_string())?;
    let mut roots = rustls::RootCertStore::empty();
    for der in ca_ders {
        roots
            .add(CertificateDer::from(der))
            .map_err(|e| e.to_string())?;
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
    let tcp = TcpStream::connect(SocketAddr::new(ip, port))
        .await
        .map_err(|e| format!("connect {ip}:{port} for {url}: {e}"))?;
    let server_name =
        ServerName::try_from(host.to_owned()).map_err(|e| format!("server_name {host:?}: {e}"))?;
    let tls = connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| format!("TLS handshake to {url}: {e}"))?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        let _ignored = conn.await;
    });
    let mut req_b = Request::builder()
        .method("GET")
        .uri(path)
        .header("host", authority);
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

/// Audit round 2 DO1: the shipped server serves ServiceAccount issuer
/// discovery (upstream `pkg/routes/openidmetadata.go`) to a ServiceAccount
/// token holder over HTTPS, honours `--service-account-issuer` /
/// `--service-account-jwks-uri`, advertises a reachable TLS-verifiable
/// `jwks_uri` (P1-4), publishes the operations in `/openapi/v2` and
/// `/openapi/v3` (P1-5), verifies tokens minted with its SPKI-sha256 `kid`
/// (and second accepted issuer), and rejects tokens with an unknown legacy
/// RFC 7638 thumbprint `kid` with 401 (P0-1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn do1_service_account_issuer_discovery_over_https() {
    let dir = TempDir::new().unwrap();
    let mut cfg = durable_cfg(dir.path(), "do1-oidc-node");
    cfg.service_account_issuers = vec![
        "https://kubernetes.default.svc".to_owned(),
        "https://old-issuer.example".to_owned(),
    ];
    let external_host = cfg.external_host();
    assert_eq!(
        external_host, "127.0.0.1",
        "loopback bind must advertise 127.0.0.1, never an unbound host IP"
    );
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let addr = handle.local_addr();

    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/default/serviceaccounts/default/token",
        &kc.ca_cert_pem,
        creds,
        r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":600}}"#,
    )
    .await;
    assert_eq!(code, 201, "TokenRequest: {body}");
    let tr: serde_json::Value = serde_json::from_str(&body).unwrap();
    let token = tr["status"]["token"].as_str().unwrap().to_owned();
    let bearer = format!("Bearer {token}");
    let auth = [("authorization", bearer.as_str())];

    // Discovery document, as the ServiceAccount.
    let (code, hdrs, body) = raw_https_exchange(
        addr,
        "GET",
        "/.well-known/openid-configuration",
        &kc.ca_cert_pem,
        None,
        &auth,
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!(hdrs["content-type"], "application/json");
    assert_eq!(hdrs["cache-control"], "public, max-age=3600");
    let disc: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let expected_jwks_uri = format!("https://{external_host}:{}/openid/v1/jwks", addr.port());
    assert_eq!(
        disc,
        serde_json::json!({
            "issuer": "https://kubernetes.default.svc",
            "jwks_uri": expected_jwks_uri,
            "response_types_supported": ["id_token"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["ES256"],
        })
    );

    // P1-4: Fetch the advertised `jwks_uri` itself over TLS (validating host + IP SAN).
    let advertised_jwks_uri = disc["jwks_uri"].as_str().unwrap();
    let (code, hdrs, body) = raw_https_fetch_url(advertised_jwks_uri, &kc.ca_cert_pem, &auth)
        .await
        .unwrap_or_else(|e| panic!("fetching advertised jwks_uri {advertised_jwks_uri}: {e}"));
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!(hdrs["content-type"], "application/jwk-set+json");
    assert_eq!(hdrs["cache-control"], "public, max-age=3600");
    let jwks = rk_authn::JwksDocument::from_json(std::str::from_utf8(&body).unwrap()).unwrap();
    assert_eq!(jwks.keys.len(), 1);
    let sa_pem = std::fs::read_to_string(dir.path().join("pki").join("sa.key")).unwrap();
    let on_disk = rk_authn::SigningKey::from_pem(&sa_pem, None).unwrap();
    assert_eq!(jwks.keys[0].kid, on_disk.kid());
    let verifier = rk_authn::ServiceAccountTokenAuthenticator::new(
        "https://kubernetes.default.svc",
        Arc::new(rk_authn::SigningKeyRing::new(
            rk_authn::SigningKey::generate().unwrap(),
        )),
    )
    .unwrap();
    for k in jwks.to_verification_keys().unwrap() {
        verifier.key_ring().add_verification_key(k).unwrap();
    }
    let verified = verifier
        .verify_token(
            &token,
            &[],
            &rk_authn::AllowAllBoundObjects,
            &rk_authn::SystemClock,
        )
        .unwrap();
    // The minted token's `kid` is the published one.
    assert_eq!(verified.kid, jwks.keys[0].kid);
    assert_eq!(verified.claims.iss, "https://kubernetes.default.svc");

    // P1-5: OpenAPI v2 and v3 expose both OIDC operations on the shipped server.
    let (code, v2_body) = raw_https_get(addr, "/openapi/v2", &kc.ca_cert_pem, creds).await;
    assert_eq!(code, 200);
    let v2: serde_json::Value = serde_json::from_str(&v2_body).unwrap();
    assert_eq!(
        v2["paths"]["/.well-known/openid-configuration/"]["get"]["operationId"],
        "getServiceAccountIssuerOpenIDConfiguration"
    );
    assert_eq!(
        v2["paths"]["/openid/v1/jwks/"]["get"]["operationId"],
        "getServiceAccountIssuerOpenIDKeyset"
    );
    let (code, v3_body) = raw_https_get(addr, "/openapi/v3", &kc.ca_cert_pem, creds).await;
    assert_eq!(code, 200);
    let v3_idx: serde_json::Value = serde_json::from_str(&v3_body).unwrap();
    assert!(
        v3_idx["paths"]
            .get(".well-known/openid-configuration")
            .is_some()
    );
    assert!(v3_idx["paths"].get("openid/v1/jwks").is_some());
    let (code, v3_jwks_body) =
        raw_https_get(addr, "/openapi/v3/openid/v1/jwks", &kc.ca_cert_pem, creds).await;
    assert_eq!(code, 200);
    let v3_jwks: serde_json::Value = serde_json::from_str(&v3_jwks_body).unwrap();
    assert_eq!(
        v3_jwks["paths"]["/openid/v1/jwks/"]["get"]["operationId"],
        "getServiceAccountIssuerOpenIDKeyset"
    );

    // Anonymous is not bound to system:service-account-issuer-discovery.
    let (code, _) = raw_https_get(addr, "/openid/v1/jwks", &kc.ca_cert_pem, None).await;
    assert_eq!(code, 403);

    // P0-1: A token carrying the old RFC 7638 thumbprint `kid` MUST be
    // rejected with 401 (upstream indexes only SPKI-sha256 key IDs).
    let sa_uid = verified.claims.kubernetes.serviceaccount.uid.as_str();
    let legacy_kid = on_disk.verification_key().jwk_thumbprint();
    let relabeled = rk_authn::SigningKey::from_pem(&sa_pem, Some(legacy_kid.clone())).unwrap();
    let legacy_issuer = rk_authn::ServiceAccountTokenAuthenticator::new(
        "https://old-issuer.example",
        Arc::new(rk_authn::SigningKeyRing::new(relabeled)),
    )
    .unwrap();
    let legacy = legacy_issuer
        .issue_token(
            &rk_authn::IssueTokenParams::new("default", "default", sa_uid),
            &rk_authn::SystemClock,
        )
        .unwrap();
    assert_eq!(legacy.kid, legacy_kid);
    let legacy_bearer = format!("Bearer {}", legacy.token);
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/.well-known/openid-configuration",
        &kc.ca_cert_pem,
        None,
        &[("authorization", legacy_bearer.as_str())],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 401,
        "legacy RFC 7638 kid must be rejected with 401 like upstream: {body}"
    );

    // A token with the canonical SPKI-sha256 `kid` and the second accepted
    // issuer still authenticates cleanly (200).
    let alt_key = rk_authn::SigningKey::from_pem(&sa_pem, None).unwrap();
    let alt_issuer = rk_authn::ServiceAccountTokenAuthenticator::new(
        "https://old-issuer.example",
        Arc::new(rk_authn::SigningKeyRing::new(alt_key)),
    )
    .unwrap();
    let alt_tok = alt_issuer
        .issue_token(
            &rk_authn::IssueTokenParams::new("default", "default", sa_uid),
            &rk_authn::SystemClock,
        )
        .unwrap();
    let alt_bearer = format!("Bearer {}", alt_tok.token);
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/.well-known/openid-configuration",
        &kc.ca_cert_pem,
        None,
        &[("authorization", alt_bearer.as_str())],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 200,
        "second accepted issuer with canonical kid must succeed: {body}"
    );
    handle.shutdown().await.unwrap();
}

/// Audit round 2 DO1 review P1-1..P1-3: non-URL issuer starts and disables
/// OIDC discovery (404 + omitted from OpenAPI); `--advertise-host host:port`
/// preserves the port; explicit `--service-account-jwks-uri` with fragment
/// bypasses external-address validation; invalid derived external address
/// skips OIDC routes without aborting startup.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn do1_review_p1_1_to_p1_3_issuer_and_external_address_over_https() {
    // 1. P1-1: Non-URL issuer (`legacy-cluster`) starts, mints & verifies tokens,
    //    returns 404 on OIDC endpoints, and omits them from OpenAPI.
    {
        let dir = TempDir::new().unwrap();
        let mut cfg = durable_cfg(dir.path(), "do1-legacy-iss");
        cfg.service_account_issuers = vec!["legacy-cluster".to_owned()];
        let handle = SingleNodeServer::start(cfg).await.unwrap();
        let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
        let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
        let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
        let addr = handle.local_addr();

        let (code, body) = raw_https_post_json(
            addr,
            "/api/v1/namespaces/default/serviceaccounts/default/token",
            &kc.ca_cert_pem,
            creds,
            r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":600}}"#,
        )
        .await;
        assert_eq!(code, 201, "TokenRequest: {body}");
        let tr: serde_json::Value = serde_json::from_str(&body).unwrap();
        let token = tr["status"]["token"].as_str().unwrap().to_owned();
        let bearer = format!("Bearer {token}");
        let auth = [("authorization", bearer.as_str())];

        // Token authenticates against the API server.
        let (code, _) = raw_https_request(addr, "GET", "/version", &kc.ca_cert_pem, None, &auth)
            .await
            .unwrap();
        assert_eq!(code, 200);
        // OIDC discovery endpoints are not installed (404).
        for p in ["/.well-known/openid-configuration", "/openid/v1/jwks"] {
            let (code, _) = raw_https_request(addr, "GET", p, &kc.ca_cert_pem, None, &auth)
                .await
                .unwrap();
            assert_eq!(code, 404, "{p} must be 404 for non-URL issuer");
        }
        let (code, v3_body) = raw_https_get(addr, "/openapi/v3", &kc.ca_cert_pem, creds).await;
        assert_eq!(code, 200);
        let v3: serde_json::Value = serde_json::from_str(&v3_body).unwrap();
        assert!(
            v3["paths"]
                .get(".well-known/openid-configuration")
                .is_none()
        );
        assert!(v3["paths"].get("openid/v1/jwks").is_none());
        handle.shutdown().await.unwrap();
    }

    // 2. P1-3: `--advertise-host api.example:9443` keeps `:9443` without appending listen port.
    {
        let dir = TempDir::new().unwrap();
        let mut cfg = durable_cfg(dir.path(), "do1-adv-port");
        cfg.advertise_host = Some("api.example:9443".to_owned());
        let handle = SingleNodeServer::start(cfg).await.unwrap();
        let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
        let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
        let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
        let addr = handle.local_addr();
        let (code, body) = raw_https_get(
            addr,
            "/.well-known/openid-configuration",
            &kc.ca_cert_pem,
            creds,
        )
        .await;
        assert_eq!(code, 200, "{body}");
        let disc: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(disc["jwks_uri"], "https://api.example:9443/openid/v1/jwks");
        handle.shutdown().await.unwrap();
    }

    // 3. P1-2 & P1-3: valid explicit jwks_uri with fragment ignores bad derived address.
    {
        let dir = TempDir::new().unwrap();
        let mut cfg = durable_cfg(dir.path(), "do1-explicit-jwks");
        cfg.advertise_host = Some("bad/host".to_owned());
        cfg.service_account_jwks_uri = Some("https://keys.example/keys#v1".to_owned());
        let handle = SingleNodeServer::start(cfg).await.unwrap();
        let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
        let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
        let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
        let addr = handle.local_addr();
        let (code, body) = raw_https_get(
            addr,
            "/.well-known/openid-configuration",
            &kc.ca_cert_pem,
            creds,
        )
        .await;
        assert_eq!(code, 200, "{body}");
        let disc: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(disc["jwks_uri"], "https://keys.example/keys#v1");
        handle.shutdown().await.unwrap();
    }

    // 4. P1-3: invalid derived external address without explicit jwks_uri skips
    //    OIDC routes (404) without aborting server startup.
    {
        let dir = TempDir::new().unwrap();
        let mut cfg = durable_cfg(dir.path(), "do1-bad-ext");
        cfg.advertise_host = Some("bad/host".to_owned());
        let handle = SingleNodeServer::start(cfg).await.unwrap();
        let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
        let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
        let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
        let addr = handle.local_addr();
        let (code, _) = raw_https_get(addr, "/version", &kc.ca_cert_pem, creds).await;
        assert_eq!(code, 200, "API server must still serve /version");
        for p in ["/.well-known/openid-configuration", "/openid/v1/jwks"] {
            let (code, _) = raw_https_get(addr, p, &kc.ca_cert_pem, creds).await;
            assert_eq!(
                code, 404,
                "{p} must be 404 when default jwks_uri cannot be built"
            );
        }
        handle.shutdown().await.unwrap();
    }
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
    use rustkube_server_single::authz::KEY_RBAC_MIGRATION_MARKER;
    use rustkube_server_single::rbac_migration::latest_marker;
    let dir = TempDir::new().unwrap();
    let durable = || {
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Durable;
        cfg
    };
    let upgraded = (
        Some(MARKER_V3_COMPLETE.to_vec()),
        Some(latest_marker().to_vec()),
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

/// R1 P2 + A7: `Endpoints/default/kubernetes` and `EndpointSlice/default/kubernetes`
/// advertise `--node-ip` while the wildcard listener is reachable on it; on a
/// loopback-only restart the stale unreachable `--node-ip` is replaced (never kept),
/// while both `Endpoints` and `EndpointSlice` remain present (matching upstream
/// `ResolveBindAddress` / `EndpointsAdapter`).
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

    // Wildcard listener: reachable on the node IP -> advertised in both Endpoints and EndpointSlice.
    let h = SingleNodeServer::start(cfg(true)).await.unwrap();
    let ca_pem = std::fs::read_to_string(dir.path().join("pki/ca.crt")).unwrap();
    let admin_cert = std::fs::read_to_string(dir.path().join("pki/admin.crt")).unwrap();
    let admin_key = std::fs::read_to_string(dir.path().join("pki/admin.key")).unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let slice = get(remote).await.expect("slice published").0;
    let addrs: Vec<String> = slice
        .endpoints
        .iter()
        .flatten()
        .flat_map(|e| e.addresses.clone().unwrap_or_default())
        .collect();
    assert_eq!(addrs, ["192.0.2.10"]);
    let (ep_status, ep_body) = raw_https_get(
        h.local_addr(),
        "/api/v1/namespaces/default/endpoints/kubernetes",
        &ca_pem,
        Some((&admin_cert, &admin_key)),
    )
    .await;
    assert_eq!(ep_status, 200, "Endpoints/default/kubernetes: {ep_body}");
    let ep_json: serde_json::Value = serde_json::from_str(&ep_body).unwrap();
    assert_eq!(
        ep_json["metadata"]["labels"]["endpointslice.kubernetes.io/skip-mirror"],
        "true"
    );
    assert_eq!(ep_json["subsets"][0]["addresses"][0]["ip"], "192.0.2.10");
    h.shutdown().await.unwrap();

    // Loopback-only restart: no reachable non-loopback IPv4 listener exists ->
    // stale `--node-ip` (192.0.2.10) is cleared and both Endpoints and EndpointSlice
    // stay present with empty backends (never publishing an unreachable host IP).
    let h = SingleNodeServer::start(cfg(false)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let slice = get(remote).await.expect("slice still published").0;
    let addrs: Vec<String> = slice
        .endpoints
        .iter()
        .flatten()
        .flat_map(|e| e.addresses.clone().unwrap_or_default())
        .collect();
    assert!(
        addrs.is_empty(),
        "loopback-only restart must leave EndpointSlice/default/kubernetes empty: {addrs:?}"
    );
    let (ep_status, ep_body) = raw_https_get(
        h.local_addr(),
        "/api/v1/namespaces/default/endpoints/kubernetes",
        &ca_pem,
        Some((&admin_cert, &admin_key)),
    )
    .await;
    assert_eq!(ep_status, 200, "Endpoints/default/kubernetes: {ep_body}");
    let ep_json: serde_json::Value = serde_json::from_str(&ep_body).unwrap();
    assert!(
        ep_json["subsets"].as_array().is_none_or(Vec::is_empty),
        "loopback-only restart must leave Endpoints/default/kubernetes subsets empty: {ep_body}"
    );
    h.shutdown().await.unwrap();
}

/// [N1] Upstream anonymous authentication parity:
/// - Default (`anonymous_auth: true`): credential-less `/healthz`, `/livez`,
///   `/readyz`, `/version`, `/version/` return `200`; RBAC-protected API paths
///   (`/api`, `/apis`, `/api/v1/secrets`, `/api/v1/nodes`), `/metrics`,
///   sub-probes (`/livez/ping`), and impersonation return `403 Forbidden` as
///   `system:anonymous`; presented invalid credentials (bad/malformed/duplicate
///   `Authorization` header) still fail closed with `401 Unauthorized`.
/// - Durable restart preserves admin deletion of
///   `ClusterRoleBinding/system:public-info-viewer` (a deliberate RustKube
///   persistence guarantee, unlike upstream `storage_rbac.go` which reconciles
///   missing bootstrap bindings on startup).
/// - `anonymous_auth: false` (`--anonymous-auth=false`) rejects all
///   credential-less requests with `401 Unauthorized`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n1_anonymous_auth_probes_rbac_and_flag() {
    let dir = TempDir::new().unwrap();
    let cfg = durable_cfg(dir.path(), "n1-anon-node");
    assert!(cfg.anonymous_auth, "anonymous_auth must default to true");

    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin_creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    // 1. Unauthenticated probes and /version succeed via system:public-info-viewer.
    for ep in ["/healthz", "/livez", "/readyz"] {
        let (code, body) = raw_https_get(handle.local_addr(), ep, &ca_pem, None).await;
        assert_eq!(code, 200, "anonymous GET {ep} must return 200, body={body}");
        assert_eq!(body, "ok", "anonymous GET {ep} body");
    }
    for ep in ["/version", "/version/"] {
        let (code, body) = raw_https_get(handle.local_addr(), ep, &ca_pem, None).await;
        assert_eq!(code, 200, "anonymous GET {ep} must return 200, body={body}");
        assert!(body.contains("\"gitVersion\""), "{ep}: {body}");
    }

    // 2. Unauthenticated RBAC-protected paths and sensitive resources return 403 Forbidden.
    for ep in [
        "/api",
        "/apis",
        "/api/v1/secrets",
        "/api/v1/nodes",
        "/api/v1/namespaces/default/pods",
        "/metrics",
        "/livez/ping",
        "/readyz/ping",
        "/healthz/ping",
    ] {
        let (code, body) = raw_https_get(handle.local_addr(), ep, &ca_pem, None).await;
        assert_eq!(
            code, 403,
            "anonymous GET {ep} must be denied with 403 Forbidden, body={body}"
        );
        assert!(
            body.contains("system:anonymous"),
            "403 body for {ep} must attribute denial to system:anonymous: {body}"
        );
    }
    let (post_code, _) =
        raw_https_request(handle.local_addr(), "POST", "/version", &ca_pem, None, &[])
            .await
            .unwrap();
    assert_eq!(post_code, 403, "anonymous POST /version must be 403");

    let (imp_code, _) = raw_https_request(
        handle.local_addr(),
        "GET",
        "/version",
        &ca_pem,
        None,
        &[("impersonate-user", "kubernetes-admin")],
    )
    .await
    .unwrap();
    assert_eq!(imp_code, 403, "anonymous impersonation must be 403");

    // 3. Invalid / malformed / duplicate bearer credentials MUST return 401 (never anonymous).
    for ep in ["/version", "/livez", "/api/v1/secrets"] {
        for (label, hdrs) in [
            (
                "bad bearer",
                &[("authorization", "Bearer invalid.token.here")][..],
            ),
            ("basic auth", &[("authorization", "Basic dXNlcjpwYXNz")][..]),
            ("empty bearer", &[("authorization", "Bearer ")][..]),
            (
                "duplicate authorization",
                &[
                    ("authorization", "Bearer first.bad.token"),
                    ("authorization", "Bearer second.bad.token"),
                ][..],
            ),
        ] {
            let (code, body) =
                raw_https_request(handle.local_addr(), "GET", ep, &ca_pem, None, hdrs)
                    .await
                    .unwrap();
            assert_eq!(
                code, 401,
                "{label} on {ep} must fail closed with 401 (never fall back to anonymous), body={body}"
            );
        }
    }

    // 4. Valid admin mTLS cert still authenticates normally (even with an extraneous bad header).
    let (admin_code, _) = raw_https_request(
        handle.local_addr(),
        "GET",
        "/api/v1/secrets",
        &ca_pem,
        admin_creds,
        &[("authorization", "Bearer ignored.when.mtls.valid")],
    )
    .await
    .unwrap();
    assert_eq!(admin_code, 200);

    // 5. Deliberate RustKube persistence guarantee: admin deletion of
    // ClusterRoleBinding/system:public-info-viewer stays deleted across
    // restart (unlike upstream storage_rbac.go bootstrap reconciliation).
    let lb = handle.loopback();
    let admin_ctx = RequestContext::new(Identity::apiserver());
    lb.delete_typed::<CrbObj>(
        &admin_ctx,
        NamespaceScope::Cluster,
        "system:public-info-viewer",
        &DeleteOptions::default(),
    )
    .await
    .unwrap();
    handle.shutdown().await.unwrap();

    let handle2 = SingleNodeServer::start(durable_cfg(dir.path(), "n1-anon-node"))
        .await
        .unwrap();
    for ep in ["/version", "/livez", "/readyz"] {
        let (code, body) = raw_https_get(handle2.local_addr(), ep, &ca_pem, None).await;
        assert_eq!(
            code, 403,
            "RustKube persistence guarantee: deleted system:public-info-viewer must stay deleted across restart ({ep}: {body})"
        );
    }
    handle2.shutdown().await.unwrap();

    // 6. `--anonymous-auth=false` rejects all credential-less requests with 401.
    let dir_off = TempDir::new().unwrap();
    let mut cfg_off = ServerConfig::for_tests(dir_off.path());
    cfg_off.storage = StorageMode::Ephemeral;
    cfg_off.anonymous_auth = false;
    let handle_off = SingleNodeServer::start(cfg_off).await.unwrap();
    let ca_off = handle_off.pki().ca_cert_pem().to_owned();
    let kc_off = rk_authn::AdminKubeconfig::parse_yaml(
        &std::fs::read_to_string(handle_off.kubeconfig_path()).unwrap(),
    )
    .unwrap();
    let admin_off = Some((
        kc_off.client_cert_pem.as_str(),
        kc_off.client_key_pem.as_str(),
    ));
    for ep in [
        "/healthz",
        "/livez",
        "/readyz",
        "/version",
        "/api/v1/secrets",
    ] {
        let (code, body) = raw_https_get(handle_off.local_addr(), ep, &ca_off, None).await;
        assert_eq!(
            code, 401,
            "anonymous_auth=false must return 401 for {ep}, body={body}"
        );
    }
    let (admin_ok, _) =
        raw_https_get(handle_off.local_addr(), "/version", &ca_off, admin_off).await;
    assert_eq!(admin_ok, 200);
    handle_off.shutdown().await.unwrap();
}

/// [N1] Shipped-binary end-to-end proof against `rustkube-server-single`:
/// unauthenticated `/livez`, `/readyz`, `/healthz`, `/version` -> `200`,
/// unauthenticated `/api/v1/secrets` & `/api` -> `403`, and invalid bearer
/// token -> `401`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n1_shipped_binary_anonymous_auth_end_to_end() {
    use std::io::{BufRead as _, BufReader};
    use std::process::{Child, Command, Stdio};

    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            drop(self.0.kill());
            drop(self.0.wait());
        }
    }

    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().join("data");
    let mut child = Command::new(env!("CARGO_BIN_EXE_rustkube-server-single"))
        .args([
            "server",
            "--single-node",
            "--ephemeral",
            "--fake-runtime",
            "--no-metrics",
            "--no-controllers",
            "--no-proxy",
            "--bind-addr=127.0.0.1:0",
        ])
        .arg(format!("--data-dir={}", data_dir.display()))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let guard = ChildGuard(child);

    let ready_line = tokio::task::spawn_blocking(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        loop {
            line.clear();
            if reader.read_line(&mut line).unwrap() == 0 {
                return None;
            }
            if line.contains("ready in") {
                return Some(line);
            }
        }
    })
    .await
    .unwrap()
    .expect("rustkube-server-single exited before printing ready line");

    let api_url = ready_line
        .split_whitespace()
        .find_map(|w| w.strip_prefix("api="))
        .unwrap_or_else(|| panic!("missing api= in {ready_line:?}"));
    let addr: SocketAddr = api_url
        .strip_prefix("https://")
        .unwrap_or_else(|| panic!("unexpected api url {api_url:?}"))
        .parse()
        .unwrap();

    let kc_yaml = std::fs::read_to_string(data_dir.join("admin.kubeconfig")).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin_creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    for ep in ["/healthz", "/livez", "/readyz"] {
        let (code, body) = raw_https_get(addr, ep, &kc.ca_cert_pem, None).await;
        assert_eq!(code, 200, "shipped binary anonymous {ep}: {body}");
        assert_eq!(body, "ok", "shipped binary anonymous {ep} body");
    }
    let (ver_code, ver_body) = raw_https_get(addr, "/version", &kc.ca_cert_pem, None).await;
    assert_eq!(
        ver_code, 200,
        "shipped binary anonymous /version: {ver_body}"
    );
    assert!(ver_body.contains("\"gitVersion\""), "{ver_body}");

    for ep in ["/api/v1/secrets", "/api"] {
        let (code, body) = raw_https_get(addr, ep, &kc.ca_cert_pem, None).await;
        assert_eq!(code, 403, "shipped binary anonymous {ep}: {body}");
        assert!(body.contains("system:anonymous"), "{ep}: {body}");
    }

    for ep in ["/version", "/api/v1/secrets"] {
        let (code, body) = raw_https_request(
            addr,
            "GET",
            ep,
            &kc.ca_cert_pem,
            None,
            &[("authorization", "Bearer invalid.token.here")],
        )
        .await
        .unwrap();
        assert_eq!(code, 401, "shipped binary invalid bearer {ep}: {body}");
    }

    let (admin_code, _) =
        raw_https_get(addr, "/api/v1/secrets", &kc.ca_cert_pem, admin_creds).await;
    assert_eq!(admin_code, 200, "shipped binary admin /api/v1/secrets");

    drop(guard);
}

/// Sends raw HTTP/1.1 bytes over TLS (keeping the write half open so the server
/// cannot wait for an unsent/incomplete request body) and reads the response
/// status code and raw response text within `timeout`.
async fn raw_tls_exchange_bytes(
    addr: SocketAddr,
    ca_pem: &str,
    client_cert_pem: Option<(&str, &str)>,
    raw_request: &[u8],
    timeout: Duration,
    read_to_eof: bool,
) -> Result<(u16, String), String> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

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
    let mut tls = connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| e.to_string())?;
    tls.write_all(raw_request)
        .await
        .map_err(|e| e.to_string())?;
    tls.flush().await.map_err(|e| e.to_string())?;

    let mut resp = Vec::new();
    let mut buf = vec![0_u8; 4096];
    let read_res = tokio::time::timeout(timeout, async {
        loop {
            match tls.read(&mut buf).await {
                Ok(0) => break Ok(()),
                Ok(n) => {
                    resp.extend_from_slice(&buf[..n]);
                    if !read_to_eof && resp.windows(4).any(|w| w == b"\r\n\r\n") {
                        break Ok(());
                    }
                }
                Err(e) => break Err(e),
            }
        }
    })
    .await
    .map_err(|_elapsed| "timed out waiting for HTTP response".to_owned())?;
    read_res.map_err(|e| e.to_string())?;

    let text = String::from_utf8_lossy(&resp).into_owned();
    let code = text
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((code, text))
}

/// [N1 R2 P1-1 / P1-2 / P2-1] Deferred TLS client-certificate trust & expiry
/// validation (matching Go `tls.RequestClientCert`), PKI helper fail-closed
/// default, and empty user/groups on 401 audit records:
/// - `ClusterPki::authenticator_chain()` defaults to fail-closed (`allow_anonymous == false`).
/// - Expired (cluster-CA signed) and untrusted (rogue-CA signed) client certs
///   complete TLS with CertificateVerify PoP and receive HTTP `401` (with empty
///   user/groups in audit) when no valid bearer token is presented.
/// - The same expired or untrusted client certs WITH a valid ServiceAccount
///   bearer token authenticate as the bearer user (`200`/`201`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n1_r2_deferred_client_cert_tls_401_and_bearer_fallback() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin_creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    // Issue a real bound ServiceAccount token for default/default via TokenRequest.
    let (tr_code, tr_body) = raw_https_post_json(
        handle.local_addr(),
        "/api/v1/namespaces/default/serviceaccounts/default/token",
        &ca_pem,
        admin_creds,
        r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":3600}}"#,
    )
    .await;
    assert_eq!(tr_code, 201, "TokenRequest failed: {tr_body}");
    let tr_json: serde_json::Value = serde_json::from_str(&tr_body).unwrap();
    let sa_token = tr_json["status"]["token"]
        .as_str()
        .expect("TokenRequest status.token")
        .to_owned();
    let auth_header = format!("Bearer {sa_token}");

    // 1. Expired client cert (signed by cluster CA within its notBefore skew,
    // with notAfter already in the past).
    let cluster_ca = handle.pki().signing_ca().unwrap();
    let now_unix = rk_authn::Clock::now_unix_secs(&rk_authn::SystemClock);
    let past_clock = rk_authn::FixedClock::new(now_unix - 240);
    let expired_cert = cluster_ca
        .sign_leaf(
            &rk_authn::LeafCertSpec::client("expired-admin", vec!["system:masters".to_owned()])
                .with_validity_secs(60)
                .with_not_before_skew_secs(0),
            &past_clock,
        )
        .unwrap();
    let expired_creds = Some((
        expired_cert.cert_pem.as_str(),
        expired_cert.key_pem.as_str(),
    ));

    // 2. Untrusted client cert (signed by an unrelated rogue CA).
    let rogue_ca = rk_authn::ClusterCa::generate(
        &rk_authn::CaBootstrapConfig::default(),
        &rk_authn::SystemClock,
    )
    .unwrap();
    let untrusted_cert = rogue_ca
        .sign_leaf(
            &rk_authn::LeafCertSpec::client("rogue-admin", vec!["system:masters".to_owned()]),
            &rk_authn::SystemClock,
        )
        .unwrap();
    let untrusted_creds = Some((
        untrusted_cert.cert_pem.as_str(),
        untrusted_cert.key_pem.as_str(),
    ));

    for (label, creds, probe_path) in [
        ("expired client cert", expired_creds, "/api/v1/secrets"),
        ("untrusted client cert", untrusted_creds, "/api/v1/nodes"),
    ] {
        // (a) Without bearer token: TLS completes and HTTP returns 401 (not handshake abort!).
        let (code, body) =
            raw_https_request(handle.local_addr(), "GET", probe_path, &ca_pem, creds, &[])
                .await
                .unwrap_or_else(|e| {
                    panic!("{label} must complete TLS and return HTTP 401, got: {e}")
                });
        assert_eq!(code, 401, "{label} without bearer must return 401: {body}");

        // Also check /version (must NOT downgrade invalid client cert to anonymous!).
        let (ver_code, ver_body) =
            raw_https_request(handle.local_addr(), "GET", "/version", &ca_pem, creds, &[])
                .await
                .unwrap_or_else(|e| {
                    panic!("{label} on /version must complete TLS and return HTTP 401, got: {e}")
                });
        assert_eq!(
            ver_code, 401,
            "{label} on /version must fail closed with 401: {ver_body}"
        );

        // Audit record for failed client-cert authn has empty username & groups (P2-1).
        let records = handle.audit().snapshot();
        assert!(
            records.iter().any(|r| r.path == probe_path
                && r.status_code == 401
                && r.decision == AuditDecision::NotEvaluated
                && r.username.is_empty()
                && r.groups.is_empty()),
            "{label} 401 must be audited with empty username & groups"
        );

        // (b) With valid ServiceAccount bearer token on the SAME invalid-cert TLS connection:
        // authenticates cleanly as the bearer user (`system:serviceaccount:default:default`).
        let (api_code, api_body) = raw_https_request(
            handle.local_addr(),
            "GET",
            "/api",
            &ca_pem,
            creds,
            &[("authorization", auth_header.as_str())],
        )
        .await
        .unwrap_or_else(|e| {
            panic!("{label} with valid bearer must complete TLS and return 200, got: {e}")
        });
        assert_eq!(
            api_code, 200,
            "{label} with valid SA bearer must authenticate for /api: {api_body}"
        );

        // Verify exact authenticated identity via SelfSubjectReview (requires system:authenticated).
        let ssr_body = r#"{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview"}"#;
        let raw_ssr = format!(
            "POST /apis/authentication.k8s.io/v1/selfsubjectreviews HTTP/1.1\r\n\
             Host: localhost\r\n\
             Accept: application/json\r\n\
             Content-Type: application/json\r\n\
             Authorization: {auth_header}\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{ssr_body}",
            ssr_body.len()
        );
        let (ssr_code, ssr_resp) = raw_tls_exchange_bytes(
            handle.local_addr(),
            &ca_pem,
            creds,
            raw_ssr.as_bytes(),
            Duration::from_secs(5),
            true,
        )
        .await
        .unwrap_or_else(|e| panic!("{label} SelfSubjectReview failed: {e}"));
        assert_eq!(
            ssr_code, 201,
            "{label} with valid SA bearer SelfSubjectReview must return 201: {ssr_resp}"
        );
        assert!(
            ssr_resp.contains("system:serviceaccount:default:default"),
            "{label} must authenticate as the SA bearer user, got: {ssr_resp}"
        );
    }

    // P1-1 PoP security check: presenting the valid admin certificate paired
    // with a DIFFERENT private key MUST be rejected during TLS CertificateVerify
    // (never accepted as admin or allowed to reach HTTP).
    #[derive(Debug)]
    struct MismatchedKeyResolver(Arc<rustls::sign::CertifiedKey>);
    impl rustls::client::ResolvesClientCert for MismatchedKeyResolver {
        fn resolve(
            &self,
            _root_hint_subjects: &[&[u8]],
            _sigschemes: &[rustls::SignatureScheme],
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(Arc::clone(&self.0))
        }
        fn has_certs(&self) -> bool {
            true
        }
    }
    {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        for der in rk_authn::decode_pem_all(&ca_pem, "CERTIFICATE").unwrap() {
            roots.add(CertificateDer::from(der)).unwrap();
        }
        let admin_chain: Vec<CertificateDer<'static>> =
            rk_authn::decode_pem_all(&kc.client_cert_pem, "CERTIFICATE")
                .unwrap()
                .into_iter()
                .map(CertificateDer::from)
                .collect();
        let wrong_key =
            rk_authn::decode_pem_single_secret(&untrusted_cert.key_pem, "PRIVATE KEY").unwrap();
        let wrong_signer = provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                wrong_key.to_vec(),
            )))
            .unwrap();
        let forged_ck = Arc::new(rustls::sign::CertifiedKey::new(admin_chain, wrong_signer));
        let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_client_cert_resolver(Arc::new(MismatchedKeyResolver(forged_ck)));
        tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
        let tcp = TcpStream::connect(handle.local_addr()).await.unwrap();
        let server_name = ServerName::try_from("localhost").unwrap();
        let handshake = connector.connect(server_name, tcp).await;
        // In TLS 1.3 the server rejects CertificateVerify immediately after the
        // client's Finished flight, so either connect() errors or the first HTTP
        // exchange fails with a TLS alert (never returns HTTP 200).
        if let Ok(tls) = handshake {
            let http_res: Result<u16, String> = async {
                let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
                    .await
                    .map_err(|e| e.to_string())?;
                tokio::spawn(async move {
                    let _ignored = conn.await;
                });
                let req = Request::builder()
                    .method("GET")
                    .uri("/api/v1/secrets")
                    .header("host", "localhost")
                    .body(Empty::<Bytes>::new())
                    .map_err(|e| e.to_string())?;
                let resp = sender.send_request(req).await.map_err(|e| e.to_string())?;
                Ok(resp.status().as_u16())
            }
            .await;
            assert!(
                http_res.is_err(),
                "forged CertificateVerify (admin cert + wrong key) must abort TLS, got HTTP {http_res:?}"
            );
        }
    }

    // P1-2: Public ClusterPki helper defaults to fail-closed (no anonymous fallback).
    assert!(
        !handle
            .pki()
            .authenticator_chain()
            .unwrap()
            .allows_anonymous(),
        "ClusterPki::authenticator_chain() must default to fail-closed (allow_anonymous=false)"
    );

    handle.shutdown().await.unwrap();
}

/// [N1 R2 P1-3 / P2-2] Pre-body authorization, body-skip on public probes,
/// and non-UTF-8 `Impersonate-*` header error ordering (never masks 401).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n1_r2_pre_body_authz_probe_skip_and_malformed_impersonate() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin_creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    // P1-3 (a): Unauthenticated POST with Content-Length (1 MiB < MAX_BODY_BYTES)
    // and NO body bytes sent must immediately return 403 Forbidden without waiting.
    let cl_req = b"POST /api/v1/namespaces/default/secrets HTTP/1.1\r\n\
                   Host: localhost\r\n\
                   Content-Type: application/json\r\n\
                   Content-Length: 1048576\r\n\r\n";
    let (cl_code, cl_resp) = raw_tls_exchange_bytes(
        handle.local_addr(),
        &ca_pem,
        None,
        cl_req,
        Duration::from_secs(3),
        false,
    )
    .await
    .expect("unauthenticated POST with unsent Content-Length body must not hang");
    assert_eq!(
        cl_code, 403,
        "unauthenticated POST /api/v1/namespaces/default/secrets must return 403 before reading body: {cl_resp}"
    );

    // P1-3 (b): Unauthenticated POST with incomplete chunked body must return 403 immediately.
    let chunked_req = b"POST /api/v1/namespaces/default/secrets HTTP/1.1\r\n\
                        Host: localhost\r\n\
                        Content-Type: application/json\r\n\
                        Transfer-Encoding: chunked\r\n\r\n\
                        5\r\nhello\r\n";
    let (ch_code, ch_resp) = raw_tls_exchange_bytes(
        handle.local_addr(),
        &ca_pem,
        None,
        chunked_req,
        Duration::from_secs(3),
        false,
    )
    .await
    .expect("unauthenticated POST with incomplete chunked body must not hang");
    assert_eq!(
        ch_code, 403,
        "unauthenticated chunked POST must return 403 before reading body: {ch_resp}"
    );

    // P1-3 (c) + R3 P1: Public probes (including percent-encoded paths) skip
    // body collection completely (even with unsent Content-Length).
    for ep in [
        "/healthz",
        "/livez",
        "/readyz",
        "/version",
        "/%68ealthz",
        "/%6civez",
        "/%72eadyz",
        "/%76ersion",
        "/%76ersion/",
    ] {
        let probe_req =
            format!("GET {ep} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1048576\r\n\r\n");
        let (code, resp) = raw_tls_exchange_bytes(
            handle.local_addr(),
            &ca_pem,
            None,
            probe_req.as_bytes(),
            Duration::from_secs(3),
            false,
        )
        .await
        .unwrap_or_else(|e| panic!("public probe {ep} must skip body collection: {e}"));
        assert_eq!(
            code, 200,
            "public probe {ep} must return 200 immediately: {resp}"
        );
    }

    // R3 P2-1: Named watch with invalid watch options returns 400 BadRequest
    // BEFORE read_body() even for a caller with ONLY `get` permission (no `watch`)
    // and an unsent body, as well as for admin.
    let get_only_role = r#"{
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": { "name": "cm-get-only", "namespace": "default" },
        "rules": [{ "apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"] }]
    }"#;
    let (r_code, r_body) = raw_https_post_json(
        handle.local_addr(),
        "/apis/rbac.authorization.k8s.io/v1/namespaces/default/roles",
        &ca_pem,
        admin_creds,
        get_only_role,
    )
    .await;
    assert_eq!(r_code, 201, "create cm-get-only Role: {r_body}");
    let get_only_rb = r#"{
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "RoleBinding",
        "metadata": { "name": "cm-get-only-binding", "namespace": "default" },
        "subjects": [{ "kind": "ServiceAccount", "name": "default", "namespace": "default" }],
        "roleRef": { "apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "cm-get-only" }
    }"#;
    let (rb_code, rb_body) = raw_https_post_json(
        handle.local_addr(),
        "/apis/rbac.authorization.k8s.io/v1/namespaces/default/rolebindings",
        &ca_pem,
        admin_creds,
        get_only_rb,
    )
    .await;
    assert_eq!(rb_code, 201, "create cm-get-only RoleBinding: {rb_body}");
    let (tr_code, tr_body) = raw_https_post_json(
        handle.local_addr(),
        "/api/v1/namespaces/default/serviceaccounts/default/token",
        &ca_pem,
        admin_creds,
        r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":3600}}"#,
    )
    .await;
    assert_eq!(tr_code, 201, "TokenRequest failed: {tr_body}");
    let sa_token = serde_json::from_str::<serde_json::Value>(&tr_body).unwrap()["status"]["token"]
        .as_str()
        .unwrap()
        .to_owned();

    for watch_ep in [
        "/api/v1/watch/namespaces/default/configmaps/cm1?timeoutSeconds=notanumber",
        "/api/v1/namespaces/default/configmaps?watch=true&timeoutSeconds=notanumber",
        "/api/v1/namespaces/default/configmaps?%77atch=true&timeoutSeconds=bad",
    ] {
        // Test with get-only SA bearer token (no watch permission): pre-body
        // authorization rejects with 403 before reading body (upstream order).
        let sa_watch_req = format!(
            "GET {watch_ep} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {sa_token}\r\nContent-Length: 1048576\r\n\r\n"
        );
        let (sa_code, sa_resp) = raw_tls_exchange_bytes(
            handle.local_addr(),
            &ca_pem,
            None,
            sa_watch_req.as_bytes(),
            Duration::from_secs(3),
            false,
        )
        .await
        .unwrap_or_else(|e| {
            panic!("invalid watch {watch_ep} as get-only SA must not hang in read_body: {e}")
        });
        assert_eq!(
            sa_code, 403,
            "invalid watch {watch_ep} as get-only SA must return 403 before reading body: {sa_resp}"
        );

        // Test with admin mTLS credentials: authorized pre-body, then 400 on
        // invalid watch options (wait: GET never needs body to fail 400).
        let bad_watch_req =
            format!("GET {watch_ep} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        let (w_code, w_resp) = raw_tls_exchange_bytes(
            handle.local_addr(),
            &ca_pem,
            admin_creds,
            bad_watch_req.as_bytes(),
            Duration::from_secs(3),
            false,
        )
        .await
        .unwrap_or_else(|e| panic!("invalid watch {watch_ep} must not hang: {e}"));
        assert_eq!(
            w_code, 400,
            "invalid watch {watch_ep} as admin must return 400: {w_resp}"
        );
    }

    // P2-2: Non-UTF-8 Impersonate-* header MUST NOT mask a 401 authentication failure,
    // and MUST still return 400 after authentication succeeds.
    let mut bad_imp_with_bad_bearer = b"GET /version HTTP/1.1\r\n\
        Host: localhost\r\n\
        Authorization: Bearer invalid.token.here\r\n\
        Impersonate-User: "
        .to_vec();
    bad_imp_with_bad_bearer.extend_from_slice(b"\xff\xfe\r\nConnection: close\r\n\r\n");
    let (code_401, resp_401) = raw_tls_exchange_bytes(
        handle.local_addr(),
        &ca_pem,
        None,
        &bad_imp_with_bad_bearer,
        Duration::from_secs(3),
        true,
    )
    .await
    .unwrap();
    assert_eq!(
        code_401, 401,
        "non-UTF-8 Impersonate-* must not mask invalid-bearer 401: {resp_401}"
    );

    let mut bad_imp_admin = b"GET /version HTTP/1.1\r\n\
        Host: localhost\r\n\
        Impersonate-User: "
        .to_vec();
    bad_imp_admin.extend_from_slice(b"\xff\xfe\r\nConnection: close\r\n\r\n");
    let (code_400, resp_400) = raw_tls_exchange_bytes(
        handle.local_addr(),
        &ca_pem,
        admin_creds,
        &bad_imp_admin,
        Duration::from_secs(3),
        true,
    )
    .await
    .unwrap();
    assert_eq!(
        code_400, 400,
        "authenticated non-UTF-8 Impersonate-* must still return 400: {resp_400}"
    );

    handle.shutdown().await.unwrap();

    // P2-2 with anonymous_auth=false: uncredentialed + non-UTF-8 Impersonate-* -> 401.
    let dir_off = TempDir::new().unwrap();
    let mut cfg_off = ServerConfig::for_tests(dir_off.path());
    cfg_off.storage = StorageMode::Ephemeral;
    cfg_off.anonymous_auth = false;
    let handle_off = SingleNodeServer::start(cfg_off).await.unwrap();
    let ca_off = handle_off.pki().ca_cert_pem().to_owned();
    let (code_off, resp_off) = raw_tls_exchange_bytes(
        handle_off.local_addr(),
        &ca_off,
        None,
        &bad_imp_admin,
        Duration::from_secs(3),
        true,
    )
    .await
    .unwrap();
    assert_eq!(
        code_off, 401,
        "anonymous_auth=false + non-UTF-8 Impersonate-* must return 401, not 400: {resp_off}"
    );
    handle_off.shutdown().await.unwrap();
}

/// [N1 R3 P2-3] TLS client-certificate parsing edge cases end-to-end:
/// - Well-formed leaf certificate carrying an unknown critical extension
///   completes TLS with valid CertificateVerify PoP -> HTTP `401` without
///   bearer token, and HTTP `200` with a valid ServiceAccount bearer token.
/// - Valid leaf paired with a malformed intermediate DER is rejected during TLS.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n1_r3_unknown_crit_ext_cert_and_malformed_intermediate() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin_creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    // Issue a real bound SA token for default/default.
    let (tr_code, tr_body) = raw_https_post_json(
        handle.local_addr(),
        "/api/v1/namespaces/default/serviceaccounts/default/token",
        &ca_pem,
        admin_creds,
        r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":3600}}"#,
    )
    .await;
    assert_eq!(tr_code, 201, "TokenRequest failed: {tr_body}");
    let tr_json: serde_json::Value = serde_json::from_str(&tr_body).unwrap();
    let sa_token = tr_json["status"]["token"]
        .as_str()
        .expect("TokenRequest status.token")
        .to_owned();
    let auth_header = format!("Bearer {sa_token}");

    // P2-3 (a): Well-formed client leaf cert with an unknown critical extension
    // MUST complete TLS with valid PoP -> 401 without bearer, 200 with valid bearer.
    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(body.len() + 4);
        out.push(tag);
        if body.len() < 0x80 {
            out.push(u8::try_from(body.len()).unwrap());
        } else if body.len() <= 0xFF {
            out.push(0x81);
            out.push(u8::try_from(body.len()).unwrap());
        } else {
            out.push(0x82);
            let [hi, lo] = u16::try_from(body.len()).unwrap().to_be_bytes();
            out.push(hi);
            out.push(lo);
        }
        out.extend_from_slice(body);
        out
    }
    fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        der_tlv(0x30, &body)
    }

    let (crit_cert_der, crit_key_pkcs8) = {
        use ring::rand::SystemRandom;
        use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};

        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();

        let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
        let serial = der_tlv(0x02, &[0x01]);
        let sig_alg = der_seq(&[&der_tlv(
            0x06,
            &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02],
        )]);
        let atv = der_seq(&[
            &der_tlv(0x06, &[0x55, 0x04, 0x03]),
            &der_tlv(0x0C, b"crit-ext-client"),
        ]);
        let name = der_seq(&[&der_tlv(0x31, &atv)]);
        let validity = der_seq(&[
            &der_tlv(0x17, b"200101000000Z"),
            &der_tlv(0x17, b"400101000000Z"),
        ]);
        let spki_alg = der_seq(&[
            &der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),
            &der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
        ]);
        let mut pub_bits = vec![0x00_u8];
        pub_bits.extend_from_slice(kp.public_key().as_ref());
        let spki = der_seq(&[&spki_alg, &der_tlv(0x03, &pub_bits)]);

        let unknown_oid = der_tlv(
            0x06,
            &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x86, 0x8D, 0x1F, 0x01],
        );
        let crit_ext = der_seq(&[
            &unknown_oid,
            &der_tlv(0x01, &[0xFF]),
            &der_tlv(0x04, &[0x05, 0x00]),
        ]);
        let exts = der_tlv(0xA3, &der_seq(&[&crit_ext]));
        let tbs = der_seq(&[
            &version, &serial, &sig_alg, &name, &validity, &name, &spki, &exts,
        ]);
        let sig = kp.sign(&rng, &tbs).unwrap();
        let mut sig_bits = vec![0x00_u8];
        sig_bits.extend_from_slice(sig.as_ref());
        let cert_der = der_seq(&[&tbs, &sig_alg, &der_tlv(0x03, &sig_bits)]);

        (cert_der, pkcs8.as_ref().to_vec())
    };

    #[derive(Debug)]
    struct RawClientCertResolver(Arc<rustls::sign::CertifiedKey>);
    impl rustls::client::ResolvesClientCert for RawClientCertResolver {
        fn resolve(
            &self,
            _root_hint_subjects: &[&[u8]],
            _sigschemes: &[rustls::SignatureScheme],
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(Arc::clone(&self.0))
        }
        fn has_certs(&self) -> bool {
            true
        }
    }

    async fn send_with_raw_client_chain(
        addr: SocketAddr,
        ca_pem: &str,
        chain: Vec<CertificateDer<'static>>,
        key_pkcs8: Vec<u8>,
        path: &str,
        extra_headers: &[(&str, &str)],
    ) -> Result<(u16, String), String> {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        for der in rk_authn::decode_pem_all(ca_pem, "CERTIFICATE").map_err(|e| e.to_string())? {
            roots
                .add(CertificateDer::from(der))
                .map_err(|e| e.to_string())?;
        }
        let signer = provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pkcs8)))
            .map_err(|e| e.to_string())?;
        let ck = Arc::new(rustls::sign::CertifiedKey::new(chain, signer));
        let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_client_cert_resolver(Arc::new(RawClientCertResolver(ck)));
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
            .method("GET")
            .uri(path)
            .header("host", format!("127.0.0.1:{}", addr.port()));
        for (k, v) in extra_headers {
            req_b = req_b.header(*k, *v);
        }
        let req = req_b
            .body(Empty::<Bytes>::new())
            .map_err(|e| e.to_string())?;
        let resp = sender.send_request(req).await.map_err(|e| e.to_string())?;
        let code = resp.status().as_u16();
        let body = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| e.to_string())?
            .to_bytes();
        Ok((code, String::from_utf8_lossy(&body).into_owned()))
    }

    let (crit_401, crit_401_body) = send_with_raw_client_chain(
        handle.local_addr(),
        &ca_pem,
        vec![CertificateDer::from(crit_cert_der.clone())],
        crit_key_pkcs8.clone(),
        "/api",
        &[],
    )
    .await
    .unwrap_or_else(|e| {
        panic!("well-formed leaf with unknown critical ext must complete TLS -> 401: {e}")
    });
    assert_eq!(
        crit_401, 401,
        "unknown-critical-ext leaf without bearer must return 401: {crit_401_body}"
    );

    let (crit_200, crit_200_body) = send_with_raw_client_chain(
        handle.local_addr(),
        &ca_pem,
        vec![CertificateDer::from(crit_cert_der)],
        crit_key_pkcs8,
        "/api",
        &[("authorization", auth_header.as_str())],
    )
    .await
    .unwrap_or_else(|e| {
        panic!("unknown-critical-ext leaf with valid bearer must complete TLS -> 200: {e}")
    });
    assert_eq!(
        crit_200, 200,
        "unknown-critical-ext leaf with valid bearer fallback must return 200: {crit_200_body}"
    );

    // P2-3 (b): Valid leaf + malformed intermediate DER MUST be rejected during TLS.
    let mut bad_inter_chain: Vec<CertificateDer<'static>> =
        rk_authn::decode_pem_all(&kc.client_cert_pem, "CERTIFICATE")
            .unwrap()
            .into_iter()
            .map(CertificateDer::from)
            .collect();
    bad_inter_chain.push(CertificateDer::from(vec![0x30_u8, 0x00]));
    let admin_key_pkcs8 =
        rk_authn::decode_pem_single_secret(&kc.client_key_pem, "PRIVATE KEY").unwrap();
    let bad_inter_res = send_with_raw_client_chain(
        handle.local_addr(),
        &ca_pem,
        bad_inter_chain,
        admin_key_pkcs8.to_vec(),
        "/api",
        &[],
    )
    .await;
    assert!(
        bad_inter_res.is_err(),
        "malformed intermediate DER must be rejected at TLS, got: {bad_inter_res:?}"
    );

    handle.shutdown().await.unwrap();
}

/// Upstream correctness audit Batch 1 (A2, A7, K1, A6): exercises the real
/// compiled `rustkube-server-single` binary (`CARGO_BIN_EXE_rustkube-server-single`)
/// so that:
/// - **K1**: debug builds do not stack-overflow on the first scheduled pod
///   (kubelet status write over loopback) or on HTTP/1.1 workload writes
///   (`POST`/`PATCH` Deployment, `PUT` ConfigMap);
/// - **A2**: bootstrapped and controller-created `default` ServiceAccounts omit
///   `automountServiceAccountToken`, so default pods receive the projected SA
///   token volume and mount;
/// - **A7**: `default/kubernetes` `Endpoints` (`skip-mirror: "true"`) and
///   `EndpointSlice` (`kubernetes.io/service-name: kubernetes`, ready `true`)
///   are both present with the apiserver port and non-loopback IP;
/// - **A6**: `scheduling.k8s.io/v1` discovery lists `priorityclasses` and both
///   built-in `system-cluster-critical` (`2000000000`) and `system-node-critical`
///   (`2000001000`, `PreemptLowerPriority`) exist and reject deletion.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_batch1_a2_a7_k1_a6_spawned_binary_and_http1_smoke() {
    use std::io::{BufRead as _, BufReader};
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::sync::Mutex;

    const MAX_CAPTURE_BYTES: usize = 64 * 1024;
    fn append_capped(buf: &Mutex<String>, line: &str) {
        let mut s = buf
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if s.len() < MAX_CAPTURE_BYTES {
            let rem = MAX_CAPTURE_BYTES - s.len();
            if line.len() <= rem {
                s.push_str(line);
            } else {
                let mut end = rem;
                while end > 0 && !line.is_char_boundary(end) {
                    end -= 1;
                }
                s.push_str(&line[..end]);
            }
        }
    }

    struct ChildGuard {
        child: Child,
        reaped: bool,
    }
    impl ChildGuard {
        fn new(child: Child) -> Self {
            Self {
                child,
                reaped: false,
            }
        }
        fn terminate_and_wait(&mut self) -> Option<ExitStatus> {
            if self.reaped {
                return None;
            }
            let _ignored = self.child.kill();
            let status = self.child.wait().ok();
            self.reaped = true;
            status
        }
    }
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.terminate_and_wait();
        }
    }

    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().join("data");
    let mut child = Command::new(env!("CARGO_BIN_EXE_rustkube-server-single"))
        .args([
            "server",
            "--single-node",
            "--ephemeral",
            "--fake-runtime",
            "--no-metrics",
            "--bind-addr=127.0.0.1:0",
            "--advertise-host=127.0.0.1",
        ])
        .arg(format!("--data-dir={}", data_dir.display()))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rustkube-server-single binary");
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let mut guard = ChildGuard::new(child);

    let stdout_buf = Arc::new(Mutex::new(String::new()));
    let stderr_buf = Arc::new(Mutex::new(String::new()));
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<String>();

    let out_cap = Arc::clone(&stdout_buf);
    let stdout_drain = std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let mut ready_tx = Some(ready_tx);
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    append_capped(&out_cap, &line);
                    if line.contains("ready in") {
                        if let Some(tx) = ready_tx.take() {
                            let _ignored = tx.send(line.clone());
                        }
                    }
                }
            }
        }
    });
    let err_cap = Arc::clone(&stderr_buf);
    let stderr_drain = std::thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => append_capped(&err_cap, &line),
            }
        }
    });

    let ready_line = match tokio::time::timeout(Duration::from_secs(30), ready_rx).await {
        Ok(Ok(line)) => line,
        Ok(Err(_)) => {
            let status = guard.terminate_and_wait();
            let _ignored = stdout_drain.join();
            let _ignored = stderr_drain.join();
            let out = stdout_buf.lock().unwrap().clone();
            let err = stderr_buf.lock().unwrap().clone();
            panic!(
                "rustkube-server-single exited before becoming ready (status={status:?})\n--- stdout ---\n{out}\n--- stderr ---\n{err}"
            );
        }
        Err(_) => {
            let status = guard.terminate_and_wait();
            let _ignored = stdout_drain.join();
            let _ignored = stderr_drain.join();
            let out = stdout_buf.lock().unwrap().clone();
            let err = stderr_buf.lock().unwrap().clone();
            panic!(
                "timed out waiting 30s for rustkube-server-single readiness (status={status:?})\n--- stdout ---\n{out}\n--- stderr ---\n{err}"
            );
        }
    };

    let api_url = ready_line
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("api="))
        .unwrap_or_else(|| panic!("missing api= in ready line: {ready_line:?}"));
    let addr: SocketAddr = api_url
        .strip_prefix("https://")
        .unwrap_or(api_url)
        .parse()
        .unwrap_or_else(|e| panic!("parse api addr from {api_url:?}: {e}"));
    let port = i64::from(addr.port());

    let ca_pem = std::fs::read_to_string(data_dir.join("pki/ca.crt")).unwrap();
    let admin_cert = std::fs::read_to_string(data_dir.join("pki/admin.crt")).unwrap();
    let admin_key = std::fs::read_to_string(data_dir.join("pki/admin.key")).unwrap();
    let auth = Some((admin_cert.as_str(), admin_key.as_str()));

    // --- A6: discovery + built-in system PriorityClasses ---
    let (st, body) = raw_https_get(addr, "/apis/scheduling.k8s.io/v1", &ca_pem, auth).await;
    assert_eq!(st, 200, "scheduling discovery: {body}");
    let disc: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(
        disc["resources"]
            .as_array()
            .is_some_and(|rs| rs.iter().any(|r| r["name"] == "priorityclasses")),
        "priorityclasses missing from discovery: {body}"
    );
    for (name, expected_value) in [
        ("system-cluster-critical", 2_000_000_000_i64),
        ("system-node-critical", 2_000_001_000_i64),
    ] {
        let (st, body) = raw_https_get(
            addr,
            &format!("/apis/scheduling.k8s.io/v1/priorityclasses/{name}"),
            &ca_pem,
            auth,
        )
        .await;
        assert_eq!(st, 200, "GET PriorityClass/{name}: {body}");
        let pc: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(pc["metadata"]["name"], name);
        assert_eq!(pc["value"], expected_value);
        assert_eq!(pc["preemptionPolicy"], "PreemptLowerPriority");
        assert!(
            pc.get("globalDefault").is_none() || pc["globalDefault"] == false,
            "system PriorityClass {name} must not be globalDefault: {body}"
        );
    }
    let (del_st, del_body) = raw_https_request(
        addr,
        "DELETE",
        "/apis/scheduling.k8s.io/v1/priorityclasses/system-cluster-critical",
        &ca_pem,
        auth,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(
        del_st, 403,
        "system PriorityClass must be undeletable: {del_body}"
    );

    // --- A7: default/kubernetes Endpoints and EndpointSlice ---
    let (st, ep_body) = raw_https_get(
        addr,
        "/api/v1/namespaces/default/endpoints/kubernetes",
        &ca_pem,
        auth,
    )
    .await;
    assert_eq!(st, 200, "GET Endpoints/default/kubernetes: {ep_body}");
    let ep: serde_json::Value = serde_json::from_str(&ep_body).unwrap();
    assert_eq!(
        ep["metadata"]["labels"]["endpointslice.kubernetes.io/skip-mirror"],
        "true"
    );

    let (st, es_body) = raw_https_get(
        addr,
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices?labelSelector=kubernetes.io%2Fservice-name%3Dkubernetes",
        &ca_pem,
        auth,
    )
    .await;
    assert_eq!(st, 200, "LIST EndpointSlice/default/kubernetes: {es_body}");
    let es_list: serde_json::Value = serde_json::from_str(&es_body).unwrap();
    let items = es_list["items"].as_array().unwrap();
    assert_eq!(
        items.len(),
        1,
        "expected 1 kubernetes EndpointSlice: {es_body}"
    );
    assert_eq!(items[0]["metadata"]["name"], "kubernetes");
    assert_eq!(items[0]["addressType"], "IPv4");
    assert_eq!(items[0]["ports"][0]["name"], "https");
    assert_eq!(items[0]["ports"][0]["protocol"], "TCP");
    assert_eq!(items[0]["ports"][0]["port"], port);
    // Bound to 127.0.0.1:0 with --advertise-host=127.0.0.1: no reachable non-loopback IPv4
    // listener exists, so both Endpoints.subsets and EndpointSlice.endpoints stay empty.
    assert!(
        ep["subsets"].as_array().is_none_or(Vec::is_empty),
        "loopback-bound binary must keep Endpoints.subsets empty: {ep_body}"
    );
    assert!(
        items[0]["endpoints"].as_array().is_none_or(Vec::is_empty),
        "loopback-bound binary must keep EndpointSlice.endpoints empty: {es_body}"
    );

    // --- A2: default ServiceAccount omits automountServiceAccountToken -> pods mount token ---
    let (st, sa_body) = raw_https_get(
        addr,
        "/api/v1/namespaces/default/serviceaccounts/default",
        &ca_pem,
        auth,
    )
    .await;
    assert_eq!(st, 200, "GET default SA: {sa_body}");
    let sa_json: serde_json::Value = serde_json::from_str(&sa_body).unwrap();
    assert!(
        sa_json.get("automountServiceAccountToken").is_none(),
        "default SA must omit automountServiceAccountToken (upstream nil): {sa_body}"
    );

    let (st, body) = raw_https_http1_write(
        addr,
        "POST",
        "/api/v1/namespaces",
        "application/json",
        &ca_pem,
        auth,
        r#"{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"audit-a2"}}"#,
    )
    .await;
    assert_eq!(st, 201, "create audit-a2 ns: {body}");
    // Wait for default SA controller to create audit-a2/default.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (st, body) = raw_https_get(
            addr,
            "/api/v1/namespaces/audit-a2/serviceaccounts/default",
            &ca_pem,
            auth,
        )
        .await;
        if st == 200 {
            let sa_val: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert!(
                sa_val.get("automountServiceAccountToken").is_none(),
                "controller-created default SA must omit automountServiceAccountToken: {body}"
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "audit-a2/default SA never appeared"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // --- K1 (a): scheduled Pod + projected SA token + kubelet status write over loopback ---
    // Wait for RootCaPublisher to populate kube-root-ca.crt in audit-a2 so the fake kubelet
    // can materialize the projected volume and run the pod to Running.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (st, _) = raw_https_get(
            addr,
            "/api/v1/namespaces/audit-a2/configmaps/kube-root-ca.crt",
            &ca_pem,
            auth,
        )
        .await;
        if st == 200 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "kube-root-ca.crt never published"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let (st, pod_body) = raw_https_http1_write(
        addr,
        "POST",
        "/api/v1/namespaces/audit-a2/pods",
        "application/json",
        &ca_pem,
        auth,
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"k1-a2-pod"},"spec":{"containers":[{"name":"c","image":"busybox:1.36"}]}}"#,
    )
    .await;
    assert_eq!(st, 201, "create scheduled pod over HTTP/1.1: {pod_body}");
    let pod_json: serde_json::Value = serde_json::from_str(&pod_body).unwrap();
    assert!(
        pod_json["spec"]["volumes"]
            .as_array()
            .is_some_and(|vs| vs.iter().any(|v| v["name"]
                .as_str()
                .is_some_and(|n| n.starts_with("kube-api-access-")))),
        "default pod must have kube-api-access-* projected volume: {pod_body}"
    );
    assert!(
        pod_json["spec"]["containers"][0]["volumeMounts"]
            .as_array()
            .is_some_and(|ms| ms.iter().any(|m| {
                m["mountPath"] == "/var/run/secrets/kubernetes.io/serviceaccount"
                    && m["readOnly"] == true
            })),
        "default pod must mount projected SA token read-only: {pod_body}"
    );

    // Wait for scheduler binding + kubelet status write (would stack-overflow at 512 KiB in debug).
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        assert!(
            guard.child.try_wait().unwrap().is_none(),
            "rustkube-server-single aborted during pod scheduling / kubelet status write\n--- stderr ---\n{}",
            stderr_buf.lock().unwrap()
        );
        let (st, body) = raw_https_get(
            addr,
            "/api/v1/namespaces/audit-a2/pods/k1-a2-pod",
            &ca_pem,
            auth,
        )
        .await;
        if st == 200 {
            let cur: serde_json::Value = serde_json::from_str(&body).unwrap();
            if cur["status"]["phase"] == "Running" {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "scheduled pod never reached Running"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // --- K1 (b): HTTP/1.1 workload writes (Deployment POST + PATCH, ConfigMap POST + PUT) ---
    let (st, dep_body) = raw_https_http1_write(
        addr,
        "POST",
        "/apis/apps/v1/namespaces/default/deployments",
        "application/json",
        &ca_pem,
        auth,
        r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"k1-dep"},"spec":{"selector":{"matchLabels":{"a":"b"}},"template":{"metadata":{"labels":{"a":"b"}},"spec":{"schedulerName":"no-such-scheduler","containers":[{"name":"c","image":"busybox"}]}}}}"#,
    )
    .await;
    assert_eq!(st, 201, "HTTP/1.1 Deployment POST: {dep_body}");

    let (st, patch_body) = raw_https_http1_write(
        addr,
        "PATCH",
        "/apis/apps/v1/namespaces/default/deployments/k1-dep",
        "application/merge-patch+json",
        &ca_pem,
        auth,
        r#"{"metadata":{"labels":{"x":"y"}}}"#,
    )
    .await;
    assert_eq!(st, 200, "HTTP/1.1 Deployment PATCH: {patch_body}");

    let (st, cm_body) = raw_https_http1_write(
        addr,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        "application/json",
        &ca_pem,
        auth,
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"k1-cm"},"data":{"a":"1"}}"#,
    )
    .await;
    assert_eq!(st, 201, "HTTP/1.1 ConfigMap POST: {cm_body}");

    let (st, put_body) = raw_https_http1_write(
        addr,
        "PUT",
        "/api/v1/namespaces/default/configmaps/k1-cm",
        "application/json",
        &ca_pem,
        auth,
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"k1-cm"},"data":{"a":"2"}}"#,
    )
    .await;
    assert_eq!(st, 200, "HTTP/1.1 ConfigMap PUT: {put_body}");

    // Server is still alive and ready after all debug workload writes.
    assert!(
        guard.child.try_wait().unwrap().is_none(),
        "rustkube-server-single exited unexpectedly after HTTP/1.1 workload writes\n--- stderr ---\n{}",
        stderr_buf.lock().unwrap()
    );
    let (st, ready_body) = raw_https_get(addr, "/readyz", &ca_pem, auth).await;
    assert_eq!(st, 200, "/readyz after K1 smoke: {ready_body}");
    let _ = guard.terminate_and_wait();
    let _ignored = stdout_drain.join();
    let _ignored = stderr_drain.join();
}

/// Upgrade / idempotent restart safety for A2, A6, A7:
/// an existing durable store whose `default/default` ServiceAccount was
/// explicitly configured with `automountServiceAccountToken: false` retains
/// that value across restarts, while missing system PriorityClasses and
/// `default/kubernetes` Endpoints/EndpointSlice remain present.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_batch1_upgrade_preserves_existing_sa_and_reconciles_bootstrap_objects() {
    let dir = TempDir::new().unwrap();

    // First boot: opt-out default SA policy (simulates pre-A2 store or admin opt-out).
    let mut cfg1 = durable_cfg(dir.path(), "upgrade-node");
    cfg1.automount_default_sa_token = false;
    let h1 = SingleNodeServer::start(cfg1).await.unwrap();
    let remote1 = RemoteClient::from_kubeconfig_file(h1.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let sa1 = remote1
        .get_typed::<SaObj>(
            &ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "default",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(sa1.0.automount_service_account_token, Some(false));
    h1.shutdown().await.unwrap();

    // Second boot: default upstream automount policy (`true`); existing SA must not be clobbered,
    // and system PriorityClasses + default/kubernetes Endpoints/EndpointSlice are present.
    let cfg2 = durable_cfg(dir.path(), "upgrade-node");
    assert!(cfg2.automount_default_sa_token);
    let h2 = SingleNodeServer::start(cfg2).await.unwrap();
    let remote2 = RemoteClient::from_kubeconfig_file(h2.kubeconfig_path()).unwrap();
    let sa2 = remote2
        .get_typed::<SaObj>(
            &ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "default",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        sa2.0.automount_service_account_token,
        Some(false),
        "idempotent restart must preserve existing ServiceAccount automount setting"
    );
    let ca_pem = std::fs::read_to_string(dir.path().join("pki/ca.crt")).unwrap();
    let admin_cert = std::fs::read_to_string(dir.path().join("pki/admin.crt")).unwrap();
    let admin_key = std::fs::read_to_string(dir.path().join("pki/admin.key")).unwrap();
    let auth = Some((admin_cert.as_str(), admin_key.as_str()));
    for path in [
        "/api/v1/namespaces/default/endpoints/kubernetes",
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes",
        "/apis/scheduling.k8s.io/v1/priorityclasses/system-cluster-critical",
        "/apis/scheduling.k8s.io/v1/priorityclasses/system-node-critical",
    ] {
        let (st, body) = raw_https_get(h2.local_addr(), path, &ca_pem, auth).await;
        assert_eq!(st, 200, "GET {path} after upgrade restart: {body}");
    }
    h2.shutdown().await.unwrap();
}

/// Helper: GET over HTTPS validating the server certificate against the target IP SAN directly.
async fn raw_https_get_to_ip(
    addr: SocketAddr,
    path: &str,
    ca_pem: &str,
    client_cert_pem: Option<(&str, &str)>,
) -> Result<(u16, String), String> {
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
    let server_name = ServerName::IpAddress(addr.ip().into());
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
    let req = Request::builder()
        .method("GET")
        .uri(path)
        .header("host", addr.to_string())
        .body(Empty::<Bytes>::new())
        .map_err(|e| e.to_string())?;
    let resp = sender.send_request(req).await.map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| e.to_string())?
        .to_bytes();
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

/// P1-1 (A7): Wildcard `0.0.0.0:0` bind publishes a reachable non-loopback IPv4
/// endpoint whose `https://<published-ip>:<published-port>/readyz` serves HTTP 200
/// with valid IP SAN TLS when the host has a non-loopback IPv4 interface (or stays
/// empty in a loopback-only network namespace); loopback `127.0.0.1:0` bind on the
/// very same host MUST NOT publish any unreachable host IPv4.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_batch1_a7_loopback_vs_wildcard_endpoint_reachability() {
    // 1. Wildcard 0.0.0.0:0 bind (default loopback node_ip, no advertise_host):
    //    discovers host non-loopback IPv4 when present and serves /readyz on it;
    //    in a loopback-only network namespace, both Endpoints and EndpointSlice stay empty.
    let dir_wc = TempDir::new().unwrap();
    let mut wc_cfg = ServerConfig::for_tests(dir_wc.path());
    wc_cfg.bind_addr = "0.0.0.0:0".parse().unwrap();
    wc_cfg.advertise_host = None;
    let expected_wc_ip = wc_cfg.kubernetes_endpoint_ip();
    let wc = SingleNodeServer::start(wc_cfg).await.unwrap();
    let wc_ca = std::fs::read_to_string(dir_wc.path().join("pki/ca.crt")).unwrap();
    let wc_cert = std::fs::read_to_string(dir_wc.path().join("pki/admin.crt")).unwrap();
    let wc_key = std::fs::read_to_string(dir_wc.path().join("pki/admin.key")).unwrap();
    let wc_auth = Some((wc_cert.as_str(), wc_key.as_str()));
    let wc_local = SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        wc.local_addr().port(),
    );

    let (st, ep_body) = raw_https_get(
        wc_local,
        "/api/v1/namespaces/default/endpoints/kubernetes",
        &wc_ca,
        wc_auth,
    )
    .await;
    assert_eq!(st, 200, "wildcard Endpoints: {ep_body}");
    let ep_json: serde_json::Value = serde_json::from_str(&ep_body).unwrap();

    let (st, es_body) = raw_https_get(
        wc_local,
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes",
        &wc_ca,
        wc_auth,
    )
    .await;
    assert_eq!(st, 200, "wildcard EndpointSlice: {es_body}");
    let es_json: serde_json::Value = serde_json::from_str(&es_body).unwrap();

    if let Some(expected_ip) = expected_wc_ip {
        let expected_ip_str = expected_ip.to_string();
        let published_ip_str = ep_json["subsets"][0]["addresses"][0]["ip"]
            .as_str()
            .unwrap_or_else(|| {
                panic!(
                    "wildcard 0.0.0.0 bind on host with non-loopback NIC ({expected_ip}) must publish IP: {ep_body}"
                )
            });
        assert_eq!(published_ip_str, expected_ip_str);
        let published_port =
            u16::try_from(ep_json["subsets"][0]["ports"][0]["port"].as_u64().unwrap()).unwrap();
        assert_eq!(published_port, wc.local_addr().port());
        assert_eq!(
            es_json["endpoints"][0]["addresses"][0].as_str(),
            Some(published_ip_str)
        );
        assert_eq!(es_json["endpoints"][0]["conditions"]["ready"], true);
        assert_eq!(
            es_json["ports"][0]["port"].as_u64(),
            Some(u64::from(published_port))
        );

        // Actually connect to https://<published-ip>:<published-port>/readyz with IP SAN validation.
        let published_addr = SocketAddr::new(std::net::IpAddr::V4(expected_ip), published_port);
        let (ready_st, ready_body) = raw_https_get_to_ip(
            published_addr,
            "/readyz",
            &wc_ca,
            wc_auth,
        )
        .await
        .unwrap_or_else(|e| {
            panic!(
                "failed to reach published wildcard endpoint https://{published_addr}/readyz: {e}"
            )
        });
        assert_eq!(
            ready_st, 200,
            "published wildcard endpoint /readyz failed: {ready_body}"
        );
    } else {
        assert!(
            ep_json["subsets"].as_array().is_none_or(Vec::is_empty),
            "wildcard 0.0.0.0 bind in loopback-only netns must keep Endpoints empty: {ep_body}"
        );
        assert!(
            es_json["endpoints"].as_array().is_none_or(Vec::is_empty),
            "wildcard 0.0.0.0 bind in loopback-only netns must keep EndpointSlice empty: {es_body}"
        );
    }
    wc.shutdown().await.unwrap();

    // 2. Loopback 127.0.0.1:0 bind on the SAME host:
    //    MUST NOT publish any unreachable host IPv4; subsets and endpoints stay empty.
    let dir_lo = TempDir::new().unwrap();
    let mut lo_cfg = ServerConfig::for_tests(dir_lo.path());
    lo_cfg.bind_addr = "127.0.0.1:0".parse().unwrap();
    lo_cfg.advertise_host = None;
    let lo = SingleNodeServer::start(lo_cfg).await.unwrap();
    let lo_ca = std::fs::read_to_string(dir_lo.path().join("pki/ca.crt")).unwrap();
    let lo_cert = std::fs::read_to_string(dir_lo.path().join("pki/admin.crt")).unwrap();
    let lo_key = std::fs::read_to_string(dir_lo.path().join("pki/admin.key")).unwrap();
    let lo_auth = Some((lo_cert.as_str(), lo_key.as_str()));

    let (st, ep_body) = raw_https_get(
        lo.local_addr(),
        "/api/v1/namespaces/default/endpoints/kubernetes",
        &lo_ca,
        lo_auth,
    )
    .await;
    assert_eq!(st, 200, "loopback Endpoints: {ep_body}");
    let ep_json: serde_json::Value = serde_json::from_str(&ep_body).unwrap();
    assert!(
        ep_json["subsets"].as_array().is_none_or(Vec::is_empty),
        "loopback 127.0.0.1 bind must NOT publish unreachable host IP in Endpoints: {ep_body}"
    );
    if let Some(expected_ip) = expected_wc_ip {
        let expected_ip_str = expected_ip.to_string();
        assert!(
            !ep_body.contains(&expected_ip_str),
            "unreachable host IP {expected_ip_str} leaked into Endpoints: {ep_body}"
        );
    }

    let (st, es_body) = raw_https_get(
        lo.local_addr(),
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes",
        &lo_ca,
        lo_auth,
    )
    .await;
    assert_eq!(st, 200, "loopback EndpointSlice: {es_body}");
    let es_json: serde_json::Value = serde_json::from_str(&es_body).unwrap();
    assert!(
        es_json["endpoints"].as_array().is_none_or(Vec::is_empty),
        "loopback 127.0.0.1 bind must NOT publish unreachable host IP in EndpointSlice: {es_body}"
    );
    if let Some(expected_ip) = expected_wc_ip {
        let expected_ip_str = expected_ip.to_string();
        assert!(
            !es_body.contains(&expected_ip_str),
            "unreachable host IP {expected_ip_str} leaked into EndpointSlice: {es_body}"
        );
    }
    lo.shutdown().await.unwrap();
}

/// P1-2 (A7/A6): After startup, `system:rk-bootstrap` (both direct client-cert and
/// HTTPS impersonation) is DENIED (`403`) on creating/updating unrelated `Endpoints`
/// (`default/other`, `kube-public/kubernetes`) and creating/getting `PriorityClass`
/// objects, because those grants live ONLY in the startup-only `BootstrapPhaseAuthorizer`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_batch1_bootstrap_identity_denied_endpoints_and_priorityclasses_after_startup() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(ServerConfig::for_tests(dir.path()))
        .await
        .unwrap();
    let ca_pem = std::fs::read_to_string(dir.path().join("pki/ca.crt")).unwrap();
    let admin = RequestContext::new(Identity::default());
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();

    // Seed an existing `default/other` Endpoints as admin so PUT tests update authz cleanly.
    let admin_cert = std::fs::read_to_string(dir.path().join("pki/admin.crt")).unwrap();
    let admin_key = std::fs::read_to_string(dir.path().join("pki/admin.key")).unwrap();
    let (st, seed_body) = raw_https_post_json(
        handle.local_addr(),
        "/api/v1/namespaces/default/endpoints",
        &ca_pem,
        Some((&admin_cert, &admin_key)),
        r#"{"apiVersion":"v1","kind":"Endpoints","metadata":{"name":"other","namespace":"default"}}"#,
    )
    .await;
    assert_eq!(st, 201, "seed default/other Endpoints: {seed_body}");

    // Grant `mallory` permission to impersonate `system:rk-bootstrap`.
    remote
        .create_typed(
            &admin,
            &CrObj(ClusterRole {
                type_meta: ClusterRole::type_meta(),
                metadata: ObjectMeta {
                    name: "p1-2-impersonate-bootstrap".to_owned(),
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
                "p1-2-impersonate-bootstrap",
                "mallory-p1-2",
                "p1-2-impersonate-bootstrap",
            ),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let mallory_cert = handle
        .pki()
        .issue_client_cert("mallory-p1-2", vec!["system:authenticated".to_owned()])
        .unwrap();
    let mallory = remote_for_cert(&handle, &mallory_cert);
    let as_bootstrap =
        RequestContext::new(Identity::default()).with_impersonate(bootstrap_identity());
    wait_until("mallory impersonate rk-bootstrap active", || async {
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

    let bootstrap_cert = handle
        .pki()
        .issue_client_cert(
            "system:rk-bootstrap",
            vec!["system:authenticated".to_owned()],
        )
        .unwrap();
    let boot_auth = Some((
        bootstrap_cert.cert_pem.as_str(),
        bootstrap_cert.key_pem.as_str(),
    ));

    // Direct `system:rk-bootstrap` client-cert checks over HTTPS:
    let (st, body) = raw_https_http1_write(
        handle.local_addr(),
        "POST",
        "/api/v1/namespaces/default/endpoints",
        "application/json",
        &ca_pem,
        boot_auth,
        r#"{"apiVersion":"v1","kind":"Endpoints","metadata":{"name":"unauthorized-ep","namespace":"default"}}"#,
    )
    .await;
    assert_eq!(
        st, 403,
        "create default/unauthorized-ep must be 403: {body}"
    );

    let (st, body) = raw_https_http1_write(
        handle.local_addr(),
        "PUT",
        "/api/v1/namespaces/default/endpoints/other",
        "application/json",
        &ca_pem,
        boot_auth,
        r#"{"apiVersion":"v1","kind":"Endpoints","metadata":{"name":"other","namespace":"default"}}"#,
    )
    .await;
    assert_eq!(
        st, 403,
        "update default/other Endpoints must be 403: {body}"
    );

    let (st, body) = raw_https_http1_write(
        handle.local_addr(),
        "POST",
        "/api/v1/namespaces/kube-public/endpoints",
        "application/json",
        &ca_pem,
        boot_auth,
        r#"{"apiVersion":"v1","kind":"Endpoints","metadata":{"name":"kubernetes","namespace":"kube-public"}}"#,
    )
    .await;
    assert_eq!(
        st, 403,
        "create kube-public/kubernetes Endpoints must be 403: {body}"
    );

    let (st, body) = raw_https_http1_write(
        handle.local_addr(),
        "POST",
        "/apis/scheduling.k8s.io/v1/priorityclasses",
        "application/json",
        &ca_pem,
        boot_auth,
        r#"{"apiVersion":"scheduling.k8s.io/v1","kind":"PriorityClass","metadata":{"name":"unauthorized-pc"},"value":100}"#,
    )
    .await;
    assert_eq!(
        st, 403,
        "create unrelated PriorityClass must be 403: {body}"
    );

    let (st, body) = raw_https_get(
        handle.local_addr(),
        "/apis/scheduling.k8s.io/v1/priorityclasses/system-cluster-critical",
        &ca_pem,
        boot_auth,
    )
    .await;
    assert_eq!(
        st, 403,
        "get system-cluster-critical PriorityClass via persisted bootstrap role must be 403: {body}"
    );

    // Impersonated HTTPS caller (`mallory` impersonating `system:rk-bootstrap`) is also denied:
    let mallory_auth = Some((
        mallory_cert.cert_pem.as_str(),
        mallory_cert.key_pem.as_str(),
    ));
    let imp_headers = [
        ("Impersonate-User", "system:rk-bootstrap"),
        ("Impersonate-Group", "system:authenticated"),
    ];
    for path in [
        "/api/v1/namespaces/default/endpoints/other",
        "/apis/scheduling.k8s.io/v1/priorityclasses/system-cluster-critical",
    ] {
        let (st, body) = raw_https_request(
            handle.local_addr(),
            "GET",
            path,
            &ca_pem,
            mallory_auth,
            &imp_headers,
        )
        .await
        .unwrap();
        assert_eq!(
            st, 403,
            "impersonated system:rk-bootstrap GET {path} must be 403: {body}"
        );
    }

    handle.shutdown().await.unwrap();
}

/// P1-3 (A7): On restart/upgrade, bootstrap:
/// 1. Preserves a foreign/administrator-managed `default/kubernetes` EndpointSlice
///    (including an `IPv6` slice!) without overwriting its endpoints or ownership label;
/// 2. Replaces a RustKube-owned `default/kubernetes` EndpointSlice whose `addressType`
///    differs (`IPv6` -> `IPv4`) by deleting it with UID + resourceVersion preconditions
///    and recreating it cleanly instead of failing with immutable-field `422`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_batch1_a7_preserves_foreign_endpointslice_and_replaces_owned_ipv6_slice() {
    let dir = TempDir::new().unwrap();

    // Boot 1: initialize durable store, then replace default/kubernetes EndpointSlice
    // with a foreign/admin-managed IPv6 slice.
    let h1 = SingleNodeServer::start(durable_cfg(dir.path(), "es-upgrade-node"))
        .await
        .unwrap();
    let ca_pem = std::fs::read_to_string(dir.path().join("pki/ca.crt")).unwrap();
    let admin_cert = std::fs::read_to_string(dir.path().join("pki/admin.crt")).unwrap();
    let admin_key = std::fs::read_to_string(dir.path().join("pki/admin.key")).unwrap();
    let auth = Some((admin_cert.as_str(), admin_key.as_str()));

    let (st, body) = raw_https_request(
        h1.local_addr(),
        "DELETE",
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes",
        &ca_pem,
        auth,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(st, 200, "delete initial slice: {body}");

    let foreign_payload = r#"{
        "apiVersion": "discovery.k8s.io/v1",
        "kind": "EndpointSlice",
        "metadata": {
            "name": "kubernetes",
            "namespace": "default",
            "labels": {
                "kubernetes.io/service-name": "kubernetes",
                "endpointslice.kubernetes.io/managed-by": "admin-controller",
                "custom": "keep"
            }
        },
        "addressType": "IPv6",
        "endpoints": [{"addresses": ["2001:db8::1"], "conditions": {"ready": true}}],
        "ports": [{"name": "https", "protocol": "TCP", "port": 8443}]
    }"#;
    let (st, created_foreign) = raw_https_post_json(
        h1.local_addr(),
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices",
        &ca_pem,
        auth,
        foreign_payload,
    )
    .await;
    assert_eq!(st, 201, "create foreign IPv6 slice: {created_foreign}");
    let foreign_uid =
        serde_json::from_str::<serde_json::Value>(&created_foreign).unwrap()["metadata"]["uid"]
            .as_str()
            .unwrap()
            .to_owned();
    h1.shutdown().await.unwrap();

    // Boot 2 (loopback restart): foreign IPv6 slice must NOT block startup and must remain untouched.
    let h2 = SingleNodeServer::start(durable_cfg(dir.path(), "es-upgrade-node"))
        .await
        .expect("restart with foreign IPv6 EndpointSlice must succeed");
    let (st, after_foreign) = raw_https_get(
        h2.local_addr(),
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes",
        &ca_pem,
        auth,
    )
    .await;
    assert_eq!(st, 200, "GET foreign slice after restart: {after_foreign}");
    let fj: serde_json::Value = serde_json::from_str(&after_foreign).unwrap();
    assert_eq!(fj["metadata"]["uid"], foreign_uid);
    assert_eq!(fj["addressType"], "IPv6");
    assert_eq!(
        fj["metadata"]["labels"]["endpointslice.kubernetes.io/managed-by"],
        "admin-controller"
    );
    assert_eq!(fj["metadata"]["labels"]["custom"], "keep");
    assert_eq!(fj["endpoints"][0]["addresses"][0], "2001:db8::1");
    assert_eq!(fj["ports"][0]["port"], 8443);

    // Now replace with a RustKube-owned IPv6 slice to test owned IPv6 -> IPv4 upgrade.
    let (st, body) = raw_https_request(
        h2.local_addr(),
        "DELETE",
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes",
        &ca_pem,
        auth,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(st, 200, "delete foreign slice: {body}");

    let owned_v6_payload = r#"{
        "apiVersion": "discovery.k8s.io/v1",
        "kind": "EndpointSlice",
        "metadata": {
            "name": "kubernetes",
            "namespace": "default",
            "labels": {
                "kubernetes.io/service-name": "kubernetes",
                "endpointslice.kubernetes.io/managed-by": "rustkube-apiserver"
            }
        },
        "addressType": "IPv6",
        "endpoints": [{"addresses": ["2001:db8::2"], "conditions": {"ready": true}}],
        "ports": [{"name": "https", "protocol": "TCP", "port": 6443}]
    }"#;
    let (st, created_owned_v6) = raw_https_post_json(
        h2.local_addr(),
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices",
        &ca_pem,
        auth,
        owned_v6_payload,
    )
    .await;
    assert_eq!(st, 201, "create owned IPv6 slice: {created_owned_v6}");
    let owned_v6_uid =
        serde_json::from_str::<serde_json::Value>(&created_owned_v6).unwrap()["metadata"]["uid"]
            .as_str()
            .unwrap()
            .to_owned();
    h2.shutdown().await.unwrap();

    // Boot 3 (wildcard with node_ip 192.0.2.10): owned IPv6 slice is deleted with
    // UID + RV preconditions and recreated as IPv4 with 192.0.2.10.
    let mut cfg3 = durable_cfg(dir.path(), "es-upgrade-node");
    cfg3.bind_addr = "0.0.0.0:0".parse().unwrap();
    cfg3.node_ip = "192.0.2.10".parse().unwrap();
    let h3 = SingleNodeServer::start(cfg3)
        .await
        .expect("restart replacing owned IPv6 EndpointSlice with IPv4 must succeed");
    let h3_local = SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        h3.local_addr().port(),
    );
    let (st, after_owned) = raw_https_get(
        h3_local,
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes",
        &ca_pem,
        auth,
    )
    .await;
    assert_eq!(st, 200, "GET recreated IPv4 slice: {after_owned}");
    let oj: serde_json::Value = serde_json::from_str(&after_owned).unwrap();
    assert_ne!(
        oj["metadata"]["uid"].as_str(),
        Some(owned_v6_uid.as_str()),
        "owned IPv6 -> IPv4 upgrade must delete and recreate the slice (new UID)"
    );
    assert_eq!(oj["addressType"], "IPv4");
    assert_eq!(
        oj["metadata"]["labels"]["endpointslice.kubernetes.io/managed-by"],
        "rustkube-apiserver"
    );
    assert_eq!(oj["endpoints"][0]["addresses"][0], "192.0.2.10");
    assert_eq!(oj["ports"][0]["port"], i64::from(h3.local_addr().port()));
    h3.shutdown().await.unwrap();
}

/// R2 P1-1: Durable upgrade from an R1 (`711527bc`) store whose `v3-complete`
/// marker is already set strips ONLY the R1-era `endpoints` resource and
/// `scheduling.k8s.io/priorityclasses` rule from `ClusterRole/system:rk-bootstrap`
/// while preserving any unrelated administrator-added custom rules (and never
/// recreating the role if an administrator deletes it).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_batch1_r2_p1_1_durable_upgrade_strips_r1_bootstrap_grants_and_preserves_custom_rules()
 {
    use rk_api_rbac::PolicyRule;
    use rustkube_server_single::authz::{
        KEY_BOOTSTRAP_RBAC_MIGRATION_MARKER, MIGRATION_V1_BOOTSTRAP_ROLE_NARROW, ROLE_BOOTSTRAP,
    };

    let dir = TempDir::new().unwrap();
    let admin = RequestContext::new(Identity::default());

    // Boot 1: initialize durable store (`v3-complete`), then rewind
    // `ClusterRole/system:rk-bootstrap` to simulate an R1 (`711527bc`) store
    // that ALSO has an unrelated administrator-added custom rule (`get configmaps`),
    // and clear any one-shot bootstrap-RBAC upgrade marker.
    let h1 = SingleNodeServer::start(durable_cfg(dir.path(), "r1-boot-upgrade"))
        .await
        .unwrap();
    assert_eq!(
        stored_value(h1.store(), KEY_BOOTSTRAP_MARKER).await,
        Some(MARKER_V3_COMPLETE.to_vec())
    );
    let remote1 = RemoteClient::from_kubeconfig_file(h1.kubeconfig_path()).unwrap();
    let ca_pem = std::fs::read_to_string(dir.path().join("pki/ca.crt")).unwrap();
    let admin_cert = std::fs::read_to_string(dir.path().join("pki/admin.crt")).unwrap();
    let admin_key = std::fs::read_to_string(dir.path().join("pki/admin.key")).unwrap();
    let admin_auth = Some((admin_cert.as_str(), admin_key.as_str()));

    // Seed an Endpoints object, a Service, and a ConfigMap so HTTPS authz checks exercise real objects.
    let (st, ep_seed) = raw_https_post_json(
        h1.local_addr(),
        "/api/v1/namespaces/default/endpoints",
        &ca_pem,
        admin_auth,
        r#"{"apiVersion":"v1","kind":"Endpoints","metadata":{"name":"other","namespace":"default"}}"#,
    )
    .await;
    assert_eq!(st, 201, "seed default/other Endpoints: {ep_seed}");
    let (st, svc_seed) = raw_https_post_json(
        h1.local_addr(),
        "/api/v1/namespaces/default/services",
        &ca_pem,
        admin_auth,
        r#"{"apiVersion":"v1","kind":"Service","metadata":{"name":"other-svc","namespace":"default"},"spec":{"ports":[{"port":80,"targetPort":80}]}}"#,
    )
    .await;
    assert_eq!(st, 201, "seed default/other-svc Service: {svc_seed}");
    let (st, cm_seed) = raw_https_post_json(
        h1.local_addr(),
        "/api/v1/namespaces/default/configmaps",
        &ca_pem,
        admin_auth,
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"admin-custom-cm","namespace":"default"},"data":{"k":"v"}}"#,
    )
    .await;
    assert_eq!(st, 201, "seed default/admin-custom-cm ConfigMap: {cm_seed}");

    let mut cr = remote1
        .get_typed::<CrObj>(
            &admin,
            NamespaceScope::Cluster,
            ROLE_BOOTSTRAP,
            &GetOptions::default(),
        )
        .await
        .unwrap();
    let custom_cm_rule = PolicyRule {
        verbs: Some(vec!["get".to_owned()]),
        api_groups: vec![String::new()],
        resources: vec!["configmaps".to_owned()],
        resource_names: Vec::new(),
        non_resource_urls: Vec::new(),
    };
    cr.0.rules = Some(vec![
        PolicyRule {
            verbs: Some(vec!["create".to_owned(), "get".to_owned()]),
            api_groups: vec![String::new()],
            resources: vec!["namespaces".to_owned(), "serviceaccounts".to_owned()],
            resource_names: Vec::new(),
            non_resource_urls: Vec::new(),
        },
        PolicyRule {
            verbs: Some(vec![
                "create".to_owned(),
                "get".to_owned(),
                "update".to_owned(),
                "list".to_owned(),
            ]),
            api_groups: vec![String::new()],
            resources: vec!["endpoints".to_owned(), "services".to_owned()],
            resource_names: Vec::new(),
            non_resource_urls: Vec::new(),
        },
        PolicyRule {
            verbs: Some(vec![
                "create".to_owned(),
                "get".to_owned(),
                "update".to_owned(),
            ]),
            api_groups: vec!["discovery.k8s.io".to_owned()],
            resources: vec!["endpointslices".to_owned()],
            resource_names: Vec::new(),
            non_resource_urls: Vec::new(),
        },
        PolicyRule {
            verbs: Some(vec![
                "create".to_owned(),
                "get".to_owned(),
                "update".to_owned(),
                "list".to_owned(),
            ]),
            api_groups: vec!["scheduling.k8s.io".to_owned()],
            resources: vec!["priorityclasses".to_owned()],
            resource_names: Vec::new(),
            non_resource_urls: Vec::new(),
        },
        custom_cm_rule.clone(),
    ]);
    remote1
        .update_typed(&admin, &cr, &UpdateOptions::default())
        .await
        .unwrap();
    h1.store()
        .txn(TxnRequest::delete(
            KEY_BOOTSTRAP_RBAC_MIGRATION_MARKER,
            None,
        ))
        .await
        .unwrap();
    h1.shutdown().await.unwrap();

    // Boot 2 (durable upgrade restart with `v3-complete` already set):
    // (a) `system:rk-bootstrap` must get 403 over HTTPS for `endpoints` and `priorityclasses`;
    // (b) unrelated admin-added `configmaps` custom rule must be preserved intact.
    for restart in 1..=2 {
        let h = SingleNodeServer::start(durable_cfg(dir.path(), "r1-boot-upgrade"))
            .await
            .unwrap();
        let boot_cert = h
            .pki()
            .issue_client_cert(
                "system:rk-bootstrap",
                vec!["system:authenticated".to_owned()],
            )
            .unwrap();
        let boot_auth = Some((boot_cert.cert_pem.as_str(), boot_cert.key_pem.as_str()));

        let (st, body) = raw_https_get(
            h.local_addr(),
            "/api/v1/namespaces/default/endpoints/other",
            &ca_pem,
            boot_auth,
        )
        .await;
        assert_eq!(
            st, 403,
            "restart {restart}: system:rk-bootstrap GET endpoints must be 403: {body}"
        );

        let (st, body) = raw_https_http1_write(
            h.local_addr(),
            "POST",
            "/api/v1/namespaces/default/endpoints",
            "application/json",
            &ca_pem,
            boot_auth,
            r#"{"apiVersion":"v1","kind":"Endpoints","metadata":{"name":"unauth-ep","namespace":"default"}}"#,
        )
        .await;
        assert_eq!(
            st, 403,
            "restart {restart}: system:rk-bootstrap POST endpoints must be 403: {body}"
        );

        let (st, body) = raw_https_http1_write(
            h.local_addr(),
            "PUT",
            "/api/v1/namespaces/default/endpoints/other",
            "application/json",
            &ca_pem,
            boot_auth,
            r#"{"apiVersion":"v1","kind":"Endpoints","metadata":{"name":"other","namespace":"default"}}"#,
        )
        .await;
        assert_eq!(
            st, 403,
            "restart {restart}: system:rk-bootstrap PUT endpoints must be 403: {body}"
        );

        let (st, body) = raw_https_get(
            h.local_addr(),
            "/api/v1/namespaces/default/endpoints",
            &ca_pem,
            boot_auth,
        )
        .await;
        assert_eq!(
            st, 200,
            "restart {restart}: admin-added LIST endpoints verb must stay 200: {body}"
        );

        let (st, body) = raw_https_get(
            h.local_addr(),
            "/apis/scheduling.k8s.io/v1/priorityclasses/system-cluster-critical",
            &ca_pem,
            boot_auth,
        )
        .await;
        assert_eq!(
            st, 403,
            "restart {restart}: system:rk-bootstrap GET priorityclasses must be 403: {body}"
        );

        let (st, body) = raw_https_http1_write(
            h.local_addr(),
            "POST",
            "/apis/scheduling.k8s.io/v1/priorityclasses",
            "application/json",
            &ca_pem,
            boot_auth,
            r#"{"apiVersion":"scheduling.k8s.io/v1","kind":"PriorityClass","metadata":{"name":"unauth-pc"},"value":100}"#,
        )
        .await;
        assert_eq!(
            st, 403,
            "restart {restart}: system:rk-bootstrap POST priorityclasses must be 403: {body}"
        );

        let (st, body) = raw_https_http1_write(
            h.local_addr(),
            "PUT",
            "/apis/scheduling.k8s.io/v1/priorityclasses/system-cluster-critical",
            "application/json",
            &ca_pem,
            boot_auth,
            r#"{"apiVersion":"scheduling.k8s.io/v1","kind":"PriorityClass","metadata":{"name":"system-cluster-critical"},"value":2000000000}"#,
        )
        .await;
        assert_eq!(
            st, 403,
            "restart {restart}: system:rk-bootstrap PUT priorityclasses must be 403: {body}"
        );

        let (st, body) = raw_https_get(
            h.local_addr(),
            "/apis/scheduling.k8s.io/v1/priorityclasses",
            &ca_pem,
            boot_auth,
        )
        .await;
        assert_eq!(
            st, 200,
            "restart {restart}: admin-added LIST priorityclasses verb must stay 200: {body}"
        );

        let (st, svc_body) = raw_https_get(
            h.local_addr(),
            "/api/v1/namespaces/default/services/other-svc",
            &ca_pem,
            boot_auth,
        )
        .await;
        assert_eq!(
            st, 200,
            "restart {restart}: system:rk-bootstrap GET services must stay 200: {svc_body}"
        );
        let (st, svc_put_body) = raw_https_http1_write(
            h.local_addr(),
            "PUT",
            "/api/v1/namespaces/default/services/other-svc",
            "application/json",
            &ca_pem,
            boot_auth,
            &svc_body,
        )
        .await;
        assert_eq!(
            st, 200,
            "restart {restart}: system:rk-bootstrap PUT services must stay 200: {svc_put_body}"
        );

        let (st, body) = raw_https_get(
            h.local_addr(),
            "/api/v1/namespaces/default/configmaps/admin-custom-cm",
            &ca_pem,
            boot_auth,
        )
        .await;
        assert_eq!(
            st, 200,
            "restart {restart}: unrelated admin custom configmaps rule must stay 200: {body}"
        );

        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        let persisted = remote
            .get_typed::<CrObj>(
                &admin,
                NamespaceScope::Cluster,
                ROLE_BOOTSTRAP,
                &GetOptions::default(),
            )
            .await
            .unwrap();
        let rules = persisted.0.rules.as_deref().unwrap_or(&[]);
        assert!(
            rules.contains(&custom_cm_rule),
            "restart {restart}: admin custom rule missing from ClusterRole/system:rk-bootstrap: {rules:?}"
        );
        assert!(
            !rules.iter().any(|r| {
                r.resources
                    .iter()
                    .any(|res| res == "endpoints" || res == "priorityclasses")
                    && r.verbs
                        .iter()
                        .flatten()
                        .any(|v| matches!(v.as_str(), "create" | "get" | "update"))
            }),
            "restart {restart}: R1 create/get/update on endpoints/priorityclasses still present: {rules:?}"
        );
        assert_eq!(
            stored_value(h.store(), KEY_BOOTSTRAP_RBAC_MIGRATION_MARKER).await,
            Some(MIGRATION_V1_BOOTSTRAP_ROLE_NARROW.to_vec()),
            "restart {restart}: one-shot bootstrap RBAC migration marker must be persisted"
        );

        h.shutdown().await.unwrap();
    }

    // Boot 4: verify admin deletion of `ClusterRole/system:rk-bootstrap` is respected
    // even if the one-shot migration has never run (e.g. deleted before upgrade).
    let h_del = SingleNodeServer::start(durable_cfg(dir.path(), "r1-boot-upgrade"))
        .await
        .unwrap();
    let remote_del = RemoteClient::from_kubeconfig_file(h_del.kubeconfig_path()).unwrap();
    remote_del
        .delete_typed::<CrObj>(
            &admin,
            NamespaceScope::Cluster,
            ROLE_BOOTSTRAP,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    h_del
        .store()
        .txn(TxnRequest::delete(
            KEY_BOOTSTRAP_RBAC_MIGRATION_MARKER,
            None,
        ))
        .await
        .unwrap();
    h_del.shutdown().await.unwrap();

    let h_after_del = SingleNodeServer::start(durable_cfg(dir.path(), "r1-boot-upgrade"))
        .await
        .unwrap();
    let remote_after = RemoteClient::from_kubeconfig_file(h_after_del.kubeconfig_path()).unwrap();
    let get_res = remote_after
        .get_typed::<CrObj>(
            &admin,
            NamespaceScope::Cluster,
            ROLE_BOOTSTRAP,
            &GetOptions::default(),
        )
        .await;
    assert!(
        get_res.as_ref().is_err_and(ClientError::is_not_found),
        "admin-deleted ClusterRole/system:rk-bootstrap must stay absent on upgrade: {get_res:?}"
    );
    h_after_del.shutdown().await.unwrap();
}

/// R2 P1-2: A custom finalizer on an owned `IPv6` `default/kubernetes` EndpointSlice
/// MUST NOT prevent API server startup (which would deadlock any controller trying to
/// remove the finalizer over HTTPS). Instead, startup proceeds normally while deletion
/// is pending (`deletionTimestamp` set), cancels cleanly if shut down while pending,
/// and automatically recreates the owned `IPv4` `default/kubernetes` EndpointSlice as
/// soon as the finalizer is removed over HTTPS.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_batch1_r2_p1_2_finalizer_on_owned_ipv6_endpointslice_does_not_block_startup() {
    let dir = TempDir::new().unwrap();

    // Boot 1: initialize durable store, then seed a RustKube-owned IPv6
    // `default/kubernetes` EndpointSlice guarded by a custom finalizer.
    let h1 = SingleNodeServer::start(durable_cfg(dir.path(), "es-finalizer-node"))
        .await
        .unwrap();
    let ca_pem = std::fs::read_to_string(dir.path().join("pki/ca.crt")).unwrap();
    let admin_cert = std::fs::read_to_string(dir.path().join("pki/admin.crt")).unwrap();
    let admin_key = std::fs::read_to_string(dir.path().join("pki/admin.key")).unwrap();
    let auth = Some((admin_cert.as_str(), admin_key.as_str()));

    let (st, body) = raw_https_request(
        h1.local_addr(),
        "DELETE",
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes",
        &ca_pem,
        auth,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(st, 200, "delete initial slice: {body}");

    let owned_v6_with_finalizer = r#"{
        "apiVersion": "discovery.k8s.io/v1",
        "kind": "EndpointSlice",
        "metadata": {
            "name": "kubernetes",
            "namespace": "default",
            "finalizers": ["example.com/hold-ipv6-slice"],
            "labels": {
                "kubernetes.io/service-name": "kubernetes",
                "endpointslice.kubernetes.io/managed-by": "rustkube-apiserver"
            }
        },
        "addressType": "IPv6",
        "endpoints": [{"addresses": ["2001:db8::9"], "conditions": {"ready": true}}],
        "ports": [{"name": "https", "protocol": "TCP", "port": 6443}]
    }"#;
    let (st, created_body) = raw_https_post_json(
        h1.local_addr(),
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices",
        &ca_pem,
        auth,
        owned_v6_with_finalizer,
    )
    .await;
    assert_eq!(
        st, 201,
        "create owned IPv6 slice with finalizer: {created_body}"
    );
    let owned_v6_uid =
        serde_json::from_str::<serde_json::Value>(&created_body).unwrap()["metadata"]["uid"]
            .as_str()
            .unwrap()
            .to_owned();
    h1.shutdown().await.unwrap();

    // Boot 2: startup MUST succeed even though DELETE leaves the slice terminating.
    let mut cfg2 = durable_cfg(dir.path(), "es-finalizer-node");
    cfg2.bind_addr = "0.0.0.0:0".parse().unwrap();
    cfg2.node_ip = "192.0.2.10".parse().unwrap();
    let h2 = SingleNodeServer::start(cfg2)
        .await
        .expect("startup with finalizer on owned IPv6 EndpointSlice must not fail");
    let h2_local = SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        h2.local_addr().port(),
    );
    let (st, ready_body) = raw_https_get(h2_local, "/readyz", &ca_pem, auth).await;
    assert_eq!(
        st, 200,
        "HTTPS /readyz while finalizer pending: {ready_body}"
    );

    let (st, pending_body) = raw_https_get(
        h2_local,
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes",
        &ca_pem,
        auth,
    )
    .await;
    assert_eq!(st, 200, "GET terminating owned IPv6 slice: {pending_body}");
    let pj: serde_json::Value = serde_json::from_str(&pending_body).unwrap();
    assert_eq!(pj["metadata"]["uid"], owned_v6_uid);
    assert_eq!(pj["addressType"], "IPv6");
    assert!(
        pj["metadata"]["deletionTimestamp"]
            .as_str()
            .is_some_and(|ts| !ts.is_empty()),
        "bootstrap must have initiated deletion (deletionTimestamp set): {pending_body}"
    );
    // Shut down while still terminating to confirm the background reconciler cancels cleanly.
    h2.shutdown().await.unwrap();

    // Boot 3: restart with the slice ALREADY terminating (`deletionTimestamp` already set),
    // verify HTTPS still starts cleanly, then remove the finalizer over HTTPS and confirm
    // the owned IPv4 `default/kubernetes` EndpointSlice is automatically recreated.
    let mut cfg3 = durable_cfg(dir.path(), "es-finalizer-node");
    cfg3.bind_addr = "0.0.0.0:0".parse().unwrap();
    cfg3.node_ip = "192.0.2.10".parse().unwrap();
    let h3 = SingleNodeServer::start(cfg3)
        .await
        .expect("restart with already-terminating owned IPv6 EndpointSlice must succeed");
    let h3_local = SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        h3.local_addr().port(),
    );
    let (st, mut_body) = raw_https_get(
        h3_local,
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes",
        &ca_pem,
        auth,
    )
    .await;
    assert_eq!(
        st, 200,
        "GET already-terminating slice on boot 3: {mut_body}"
    );
    let mut obj: serde_json::Value = serde_json::from_str(&mut_body).unwrap();
    assert_eq!(obj["metadata"]["uid"], owned_v6_uid);
    assert!(
        obj["metadata"]["deletionTimestamp"]
            .as_str()
            .is_some_and(|ts| !ts.is_empty()),
        "slice must still be terminating before finalizer removal: {mut_body}"
    );

    // Delete both `ClusterRole/system:rk-bootstrap` and its binding BEFORE finalizer
    // removal to confirm the internal reconciler does not depend on persisted RBAC
    // (and never recreates the deleted role or binding).
    let (st, del_cr_body) = raw_https_request(
        h3_local,
        "DELETE",
        "/apis/rbac.authorization.k8s.io/v1/clusterroles/system:rk-bootstrap",
        &ca_pem,
        auth,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(
        st, 200,
        "delete ClusterRole/system:rk-bootstrap: {del_cr_body}"
    );
    let (st, del_crb_body) = raw_https_request(
        h3_local,
        "DELETE",
        "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/system:rk-bootstrap",
        &ca_pem,
        auth,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(
        st, 200,
        "delete ClusterRoleBinding/system:rk-bootstrap: {del_crb_body}"
    );
    let boot_cert = h3
        .pki()
        .issue_client_cert(
            "system:rk-bootstrap",
            vec!["system:authenticated".to_owned()],
        )
        .unwrap();
    let boot_auth = Some((boot_cert.cert_pem.as_str(), boot_cert.key_pem.as_str()));
    wait_until(
        "external RBAC snapshot revokes system:rk-bootstrap EndpointSlice access",
        || async {
            let (st, _) = raw_https_get(
                h3_local,
                "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes",
                &ca_pem,
                boot_auth,
            )
            .await;
            st == 403
        },
    )
    .await;

    // Clear the finalizer over HTTPS via PUT.
    obj["metadata"]["finalizers"] = serde_json::json!([]);
    let put_payload = serde_json::to_string(&obj).unwrap();
    let (st, put_body) = raw_https_http1_write(
        h3_local,
        "PUT",
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes",
        "application/json",
        &ca_pem,
        auth,
        &put_payload,
    )
    .await;
    assert_eq!(st, 200, "remove finalizer via PUT: {put_body}");

    // Background reconciler must watch the deletion complete and recreate the IPv4 slice.
    let expected_port = i64::from(h3.local_addr().port());
    wait_until(
        "owned IPv4 kubernetes EndpointSlice recreated after finalizer removal",
        || async {
            let (st, body) = raw_https_get(
                h3_local,
                "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes",
                &ca_pem,
                auth,
            )
            .await;
            if st != 200 {
                return false;
            }
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) else {
                return false;
            };
            v["addressType"] == "IPv4"
                && v["metadata"]["uid"].as_str() != Some(owned_v6_uid.as_str())
        },
    )
    .await;

    let (st, recreated_body) = raw_https_get(
        h3_local,
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes",
        &ca_pem,
        auth,
    )
    .await;
    assert_eq!(st, 200, "GET recreated IPv4 slice: {recreated_body}");
    let oj: serde_json::Value = serde_json::from_str(&recreated_body).unwrap();
    assert_ne!(oj["metadata"]["uid"].as_str(), Some(owned_v6_uid.as_str()));
    assert_eq!(oj["addressType"], "IPv4");
    assert!(
        oj["metadata"]["deletionTimestamp"].is_null(),
        "recreated IPv4 slice must not be terminating: {oj}"
    );
    assert_eq!(
        oj["metadata"]["labels"]["endpointslice.kubernetes.io/managed-by"],
        "rustkube-apiserver"
    );
    assert_eq!(oj["endpoints"][0]["addresses"][0], "192.0.2.10");
    assert_eq!(oj["ports"][0]["port"], expected_port);

    // Deleted ClusterRole/ClusterRoleBinding for `system:rk-bootstrap` must remain absent (404).
    let (st, cr_body) = raw_https_get(
        h3_local,
        "/apis/rbac.authorization.k8s.io/v1/clusterroles/system:rk-bootstrap",
        &ca_pem,
        auth,
    )
    .await;
    assert_eq!(
        st, 404,
        "deleted ClusterRole/system:rk-bootstrap must stay 404: {cr_body}"
    );
    let (st, crb_body) = raw_https_get(
        h3_local,
        "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/system:rk-bootstrap",
        &ca_pem,
        auth,
    )
    .await;
    assert_eq!(
        st, 404,
        "deleted ClusterRoleBinding/system:rk-bootstrap must stay 404: {crb_body}"
    );
    h3.shutdown().await.unwrap();
}

/// Upstream Audit Batch 4 shipped-server binary proof for S2, S3, and W3:
/// spawns the actual `rustkube-server-single` binary and exercises over HTTPS:
/// - S2: `metadata.resourceVersion: "0"` create (201), PUT (200), PATCH (200),
///   while non-zero RV on create returns 500 and stale non-zero RV on PUT/PATCH returns 409.
/// - S3: `sendInitialEvents=true` without `allowWatchBookmarks=true` returns 200 + initial
///   `ADDED` events (and no `BOOKMARK`); with `allowWatchBookmarks=true` includes the
///   `k8s.io/initial-events-end` bookmark.
/// - W3: future-RV watch returns 200 (not 504), holds open until `timeoutSeconds` or until
///   writes advance the store past the requested RV.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shipped_server_watch_and_rv_semantics_s2_s3_w3() {
    use std::io::{BufRead as _, BufReader};
    use std::process::{Child, Command, Stdio};

    struct KillOnDrop(Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            self.0.kill().ok();
            self.0.wait().ok();
        }
    }

    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().join("data");
    let mut child = Command::new(env!("CARGO_BIN_EXE_rustkube-server-single"))
        .args([
            "server",
            "--single-node",
            "--ephemeral",
            "--fake-runtime",
            "--no-metrics",
            "--bind-addr=127.0.0.1:0",
        ])
        .arg(format!("--data-dir={}", data_dir.display()))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stdout = child.stdout.take().unwrap();
    let _guard = KillOnDrop(child);

    let ready_line = tokio::task::spawn_blocking(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).unwrap();
            assert!(n > 0, "rustkube-server-single exited before becoming ready");
            if line.contains("ready in") {
                return line;
            }
        }
    })
    .await
    .unwrap();

    let api_url = ready_line
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("api="))
        .unwrap_or_else(|| panic!("missing api= in ready line: {ready_line:?}"));
    let addr: SocketAddr = api_url
        .strip_prefix("https://")
        .unwrap_or(api_url)
        .parse()
        .unwrap_or_else(|e| panic!("bad api addr {api_url:?}: {e}"));

    let ca_pem = std::fs::read_to_string(data_dir.join("pki/ca.crt")).unwrap();
    let cert_pem = std::fs::read_to_string(data_dir.join("pki/admin.crt")).unwrap();
    let key_pem = std::fs::read_to_string(data_dir.join("pki/admin.key")).unwrap();
    let tls_connector = {
        let ca_ders = rk_authn::decode_pem_all(&ca_pem, "CERTIFICATE").unwrap();
        let mut roots = rustls::RootCertStore::empty();
        for der in ca_ders {
            roots.add(CertificateDer::from(der)).unwrap();
        }
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let certs: Vec<CertificateDer<'static>> =
            rk_authn::decode_pem_all(&cert_pem, "CERTIFICATE")
                .unwrap()
                .into_iter()
                .map(CertificateDer::from)
                .collect();
        let key = rk_authn::decode_pem_single_secret(&key_pem, "PRIVATE KEY").unwrap();
        let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(
                certs,
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
            )
            .unwrap();
        tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        tokio_rustls::TlsConnector::from(Arc::new(tls_cfg))
    };

    let send_req =
        |method: &'static str, path: String, content_type: Option<&'static str>, body: String| {
            let connector = tls_connector.clone();
            async move {
                let tcp = TcpStream::connect(addr).await.unwrap();
                let server_name = ServerName::try_from("localhost").unwrap();
                let tls = connector.connect(server_name, tcp).await.unwrap();
                let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
                    .await
                    .unwrap();
                tokio::spawn(async move {
                    let _ignored = conn.await;
                });
                let mut req_b = Request::builder()
                    .method(method)
                    .uri(&path)
                    .header("host", format!("127.0.0.1:{}", addr.port()))
                    .header("accept", "application/json");
                if let Some(ct) = content_type {
                    req_b = req_b.header("content-type", ct);
                }
                let req = req_b
                    .body(http_body_util::Full::new(Bytes::from(body)))
                    .unwrap();
                let resp = sender.send_request(req).await.unwrap();
                let status = resp.status().as_u16();
                let bytes = resp.into_body().collect().await.unwrap().to_bytes();
                (status, String::from_utf8_lossy(&bytes).into_owned())
            }
        };

    let cms = "/api/v1/namespaces/default/configmaps";

    // --- S2: resourceVersion: "0" ---
    let (code, body) = send_req(
        "POST",
        cms.to_owned(),
        Some("application/json"),
        serde_json::json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "s2-cm", "resourceVersion": "0"},
            "data": {"k": "v1"}
        })
        .to_string(),
    )
    .await;
    assert_eq!(code, 201, "S2 create with RV=0 failed: {body}");
    let created: serde_json::Value = serde_json::from_str(&body).unwrap();
    let rv1 = created["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(rv1, "0");

    // Non-zero RV on create still returns 500.
    let (code, body) = send_req(
        "POST",
        cms.to_owned(),
        Some("application/json"),
        serde_json::json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "s2-cm-bad", "resourceVersion": "99"}
        })
        .to_string(),
    )
    .await;
    assert_eq!(code, 500, "create with non-zero RV must fail 500: {body}");

    // PUT with resourceVersion: "0" succeeds (200).
    let (code, body) = send_req(
        "PUT",
        format!("{cms}/s2-cm"),
        Some("application/json"),
        serde_json::json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "s2-cm", "resourceVersion": "0"},
            "data": {"k": "v2"}
        })
        .to_string(),
    )
    .await;
    assert_eq!(code, 200, "S2 PUT with RV=0 failed: {body}");

    // PATCH with resourceVersion: "0" succeeds (200).
    let (code, body) = send_req(
        "PATCH",
        format!("{cms}/s2-cm"),
        Some("application/merge-patch+json"),
        serde_json::json!({
            "metadata": {"resourceVersion": "0"},
            "data": {"k": "v3"}
        })
        .to_string(),
    )
    .await;
    assert_eq!(code, 200, "S2 PATCH with RV=0 failed: {body}");
    let patched: serde_json::Value = serde_json::from_str(&body).unwrap();
    let cur_rv: u64 = patched["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    // PUT with stale non-zero RV still returns 409.
    let (code, body) = send_req(
        "PUT",
        format!("{cms}/s2-cm"),
        Some("application/json"),
        serde_json::json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "s2-cm", "resourceVersion": rv1},
            "data": {"k": "stale"}
        })
        .to_string(),
    )
    .await;
    assert_eq!(code, 409, "stale non-zero RV PUT must fail 409: {body}");

    // --- S3: WatchList sendInitialEvents=true without allowWatchBookmarks=true ---
    let (code, body) = send_req(
        "GET",
        format!(
            "{cms}?watch=true&sendInitialEvents=true&resourceVersionMatch=NotOlderThan&resourceVersion=0&timeoutSeconds=1"
        ),
        None,
        String::new(),
    )
    .await;
    assert_eq!(code, 200, "S3 WatchList without bookmarks failed: {body}");
    let events: Vec<serde_json::Value> = body
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(
        events
            .iter()
            .any(|e| e["type"] == "ADDED" && e["object"]["metadata"]["name"] == "s2-cm"),
        "expected initial ADDED for s2-cm: {events:?}"
    );
    assert!(
        events.iter().all(|e| e["type"] != "BOOKMARK"),
        "must not emit BOOKMARK when allowWatchBookmarks=false: {events:?}"
    );

    // With allowWatchBookmarks=true, synthetic initial-events-end bookmark is emitted.
    let (code, body) = send_req(
        "GET",
        format!(
            "{cms}?watch=true&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan&resourceVersion=0&timeoutSeconds=1"
        ),
        None,
        String::new(),
    )
    .await;
    assert_eq!(code, 200, "S3 WatchList with bookmarks failed: {body}");
    let events: Vec<serde_json::Value> = body
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(
        events.iter().any(|e| {
            e["type"] == "BOOKMARK"
                && e["object"]["metadata"]["annotations"]["k8s.io/initial-events-end"] == "true"
        }),
        "expected initial-events-end BOOKMARK: {events:?}"
    );

    // --- W3: Future-RV watch ---
    let started = Instant::now();
    let (code, body) = send_req(
        "GET",
        format!("{cms}?watch=true&resourceVersion=999999999999999999&timeoutSeconds=1"),
        None,
        String::new(),
    )
    .await;
    assert_eq!(code, 200, "W3 future-RV watch must return 200: {body}");
    assert!(body.trim().is_empty(), "expected empty body: {body:?}");
    assert!(
        started.elapsed() >= Duration::from_millis(800),
        "W3 watch returned too quickly ({:?})",
        started.elapsed()
    );

    // Near-future RV watch wakes and delivers once writes advance past target RV.
    let target = cur_rv + 2;
    let watch_fut = send_req(
        "GET",
        format!("{cms}?watch=true&resourceVersion={target}&timeoutSeconds=2"),
        None,
        String::new(),
    );
    let writer_fut = async {
        tokio::time::sleep(Duration::from_millis(150)).await;
        for name in ["w3-skip-1", "w3-skip-2", "w3-hit-3"] {
            let (c, b) = send_req(
                "POST",
                cms.to_owned(),
                Some("application/json"),
                serde_json::json!({
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": {"name": name}
                })
                .to_string(),
            )
            .await;
            assert_eq!(c, 201, "create {name} failed: {b}");
        }
    };
    let ((code, body), ()) = tokio::join!(watch_fut, writer_fut);
    assert_eq!(code, 200, "W3 near-future watch failed: {body}");
    let events: Vec<serde_json::Value> = body
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(
        events
            .iter()
            .any(|e| e["type"] == "ADDED" && e["object"]["metadata"]["name"] == "w3-hit-3"),
        "expected w3-hit-3 after store passed RV {target}: {events:?}"
    );

    // P1-7 (https.rs pump): WatchList with unreachable future RV and short
    // timeoutSeconds=1 must deliver its 504 ResourceVersionTooLarge ERROR frame
    // rather than closing empty at 1s.
    let wl_started = Instant::now();
    let (code, body) = send_req(
        "GET",
        format!(
            "{cms}?watch=true&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan&resourceVersion=999999999999999999&timeoutSeconds=1"
        ),
        None,
        String::new(),
    )
    .await;
    assert_eq!(code, 200, "W3 WatchList future-RV must return 200: {body}");
    assert!(
        wl_started.elapsed() >= Duration::from_secs(2),
        "W3 WatchList closed before WaitFresh elapsed ({:?})",
        wl_started.elapsed()
    );
    let wl_events: Vec<serde_json::Value> = body
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        wl_events.len(),
        1,
        "expected 504 ERROR frame on short timeoutSeconds=1 WatchList, got {body:?}"
    );
    assert_eq!(wl_events[0]["type"], "ERROR", "{wl_events:?}");
    assert_eq!(wl_events[0]["object"]["code"], 504, "{wl_events:?}");
    assert_eq!(
        wl_events[0]["object"]["details"]["causes"][0]["reason"], "ResourceVersionTooLarge",
        "{wl_events:?}"
    );

    // R3 P1-1 (https.rs pump): future-RV WatchList with timeoutSeconds=i64::MAX
    // must never panic/abort when rearming after WaitFresh resolves (both on
    // reachable catch-up and unreachable 504).
    let (code, body) = send_req(
        "POST",
        cms.to_owned(),
        Some("application/json"),
        serde_json::json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "w3-max-seed"}
        })
        .to_string(),
    )
    .await;
    assert_eq!(code, 201, "create w3-max-seed failed: {body}");
    let seed_json: serde_json::Value = serde_json::from_str(&body).unwrap();
    let max_target: u64 = seed_json["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .parse::<u64>()
        .unwrap()
        + 1;
    let max_positive_secs: i64 = i64::MAX / 1_000_000_000;
    let reachable_watch = {
        let connector = tls_connector.clone();
        let uri = format!(
            "{cms}?watch=true&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan&resourceVersion={max_target}&timeoutSeconds={max_positive_secs}"
        );
        async move {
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
                .uri(&uri)
                .header("host", format!("127.0.0.1:{}", addr.port()))
                .header("accept", "application/json")
                .body(http_body_util::Full::new(Bytes::new()))
                .unwrap();
            let resp = sender.send_request(req).await.unwrap();
            assert_eq!(resp.status().as_u16(), 200);
            let mut body_stream = resp.into_body();
            let mut acc = String::new();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while tokio::time::Instant::now() < deadline {
                if let Ok(Some(Ok(frame))) = tokio::time::timeout(
                    Duration::from_secs(2),
                    http_body_util::BodyExt::frame(&mut body_stream),
                )
                .await
                {
                    if let Ok(data) = frame.into_data() {
                        acc.push_str(&String::from_utf8_lossy(&data));
                        if acc.contains("k8s.io/initial-events-end") {
                            return acc;
                        }
                    }
                }
            }
            acc
        }
    };
    let bump_writer = async {
        tokio::time::sleep(Duration::from_millis(120)).await;
        let (c, b) = send_req(
            "POST",
            cms.to_owned(),
            Some("application/json"),
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "w3-max-bump"}
            })
            .to_string(),
        )
        .await;
        assert_eq!(c, 201, "create w3-max-bump failed: {b}");
    };
    let (reachable_body, ()) = tokio::join!(reachable_watch, bump_writer);
    assert!(
        reachable_body.contains("k8s.io/initial-events-end"),
        "expected initial-events-end bookmark on HTTPS timeoutSeconds=i64::MAX catch-up, got {reachable_body:?}"
    );

    let (code, body) = send_req(
        "GET",
        format!(
            "{cms}?watch=true&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan&resourceVersion=999999999999999999&timeoutSeconds={}",
            i64::MAX
        ),
        None,
        String::new(),
    )
    .await;
    assert_eq!(
        code, 200,
        "W3 WatchList timeoutSeconds=i64::MAX must return 200: {body}"
    );
    let max_events: Vec<serde_json::Value> = body
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        max_events.len(),
        1,
        "expected 504 ERROR frame on HTTPS timeoutSeconds=i64::MAX WatchList, got {body:?}"
    );
    assert_eq!(max_events[0]["type"], "ERROR", "{max_events:?}");
    assert_eq!(max_events[0]["object"]["code"], 504, "{max_events:?}");
    assert_eq!(
        max_events[0]["object"]["details"]["causes"][0]["reason"], "ResourceVersionTooLarge",
        "{max_events:?}"
    );
}

// ---------------------------------------------------------------------------
// test-kubectl-krew-plugins R6: `pods/log` in the shipped server, and the log
// follower over files written by the runtime's real rotation code.
// ---------------------------------------------------------------------------

/// One CRI record per `text`, appended through `rustkube-rt`'s real log writer
/// (which rotates by size, naming and pruning generations itself).
fn write_cri_lines(
    log: &mut rustkube_rt::crilog::CriLog,
    now: std::time::SystemTime,
    texts: &[String],
) {
    use rustkube_rt::crilog::{StreamKind, push_cri_line};
    for text in texts {
        let mut record = Vec::new();
        push_cri_line(&mut record, now, StreamKind::Stdout, true, text.as_bytes());
        log.append(&record, now).unwrap();
    }
}

fn numbered(tag: &str, range: core::ops::Range<usize>) -> Vec<String> {
    range.map(|i| format!("{tag}-{i:05}")).collect()
}

fn joined(lines: &[String]) -> String {
    let mut out = String::new();
    for l in lines {
        out.push_str(l);
        out.push('\n');
    }
    out
}

/// Polls `follower` until it reports "caught up" twice in a row (the poll that
/// moves to a new generation does not read it yet), collecting its output.
fn drain_follower(follower: &mut rk_kubelet_streaming::logs::LogFollower) -> String {
    let mut out = Vec::new();
    let mut idle = 0;
    for _ in 0..10_000 {
        let batch = follower.poll_batch().unwrap();
        assert!(!batch.done, "a running attempt's follow must not finish");
        idle = if batch.wait_for_more && batch.chunks.is_empty() {
            idle + 1
        } else {
            0
        };
        out.extend(batch.chunks.concat());
        if idle == 2 {
            return String::from_utf8(out).unwrap();
        }
    }
    panic!("follower never caught up");
}

/// [R6 finding 1] The follower walks the generations `rustkube-rt` itself leaves
/// on disk. The writer below is the runtime's real rotation code (`CriLog`),
/// not hand-written file names: while the follower is caught up on generation
/// `A`, the writer rotates several times (`A -> B -> C -> …`), so retained
/// generations lie between the follower's file and the live `0.log`. Every
/// line must arrive exactly once, in the order written, whether the wall clock
/// behaves, stands still (rotations within one tick) or steps back.
#[test]
fn krew_r6_follower_walks_generations_written_by_the_real_rotation_code() {
    use rk_kubelet_streaming::backend::ConfinedLogTarget;
    use rk_kubelet_streaming::logs::{LogFollower, LogOptions, Timestamp};
    use rustkube_rt::crilog::{CriLog, RotationPolicy, rotated_files};
    use std::time::{Duration, UNIX_EPOCH};

    let base = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    // Wall-clock second of each burst of lines (a burst spans several rotations).
    let clocks: [(&str, [u64; 4]); 3] = [
        ("advancing", [10, 20, 30, 40]),
        ("standing still", [10, 10, 10, 10]),
        ("stepping back", [50, 20, 20, 5]),
    ];
    for (what, seconds) in clocks {
        let dir = TempDir::new().unwrap();
        let root = dir.path().join("logs");
        let live = root.join("default_web_0a1b2c3d").join("app").join("0.log");
        let policy = RotationPolicy {
            max_size: 400,
            max_files: 64,
        };
        let mut log = CriLog::open(&root, &live, policy).unwrap();
        let mut expected = Vec::new();
        let mut received = String::new();

        let first = numbered("warmup", 0..3);
        write_cri_lines(&mut log, base, &first);
        expected.extend(first);
        let target = ConfinedLogTarget::cri(
            root.clone(),
            "default_web_0a1b2c3d".to_owned(),
            "app".to_owned(),
            "0.log".to_owned(),
        )
        .unwrap();
        let opts = LogOptions {
            follow: true,
            ..LogOptions::default()
        };
        let (mut follower, initial) =
            LogFollower::open_confined(target, opts, Timestamp::now()).unwrap();
        received.push_str(core::str::from_utf8(&initial.concat()).unwrap());
        received.push_str(&drain_follower(&mut follower));

        for (burst, secs) in seconds.into_iter().enumerate() {
            let before = log.rotations;
            let lines = numbered(&format!("burst{burst}"), 0..40);
            write_cri_lines(&mut log, base + Duration::from_secs(secs), &lines);
            assert!(
                log.rotations >= before + 3,
                "{what}: a burst must leave generations between the follower and 0.log"
            );
            expected.extend(lines);
            received.push_str(&drain_follower(&mut follower));
        }
        assert_eq!(log.prune_errors, 0, "{what}");
        assert!(rotated_files(&live).unwrap().len() >= 12, "{what}");
        assert_eq!(received, joined(&expected), "clock {what}");
    }
}

/// An HTTP/1.1 connection to one of the server's TLS listeners (verified as
/// `server_name`) as `client`.
async fn open_tls_connection(
    addr: SocketAddr,
    server_name: &'static str,
    ca_pem: &str,
    client: (&str, &str),
) -> hyper::client::conn::http1::SendRequest<Empty<Bytes>> {
    let mut roots = rustls::RootCertStore::empty();
    for der in rk_authn::decode_pem_all(ca_pem, "CERTIFICATE").unwrap() {
        roots.add(CertificateDer::from(der)).unwrap();
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let certs: Vec<CertificateDer<'static>> = rk_authn::decode_pem_all(client.0, "CERTIFICATE")
        .unwrap()
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    let key = rk_authn::decode_pem_single_secret(client.1, "PRIVATE KEY").unwrap();
    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(
            certs,
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
        )
        .unwrap();
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg))
        .connect(ServerName::try_from(server_name).unwrap(), tcp)
        .await
        .unwrap();
    let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ignored = conn.await;
    });
    sender
}

/// A streamed `GET` (`kubectl logs -f`): the status and the still-open body.
async fn open_log_stream(
    addr: SocketAddr,
    server_name: &'static str,
    path: &str,
    ca_pem: &str,
    client: (&str, &str),
) -> (u16, hyper::body::Incoming) {
    let mut sender = open_tls_connection(addr, server_name, ca_pem, client).await;
    let req = Request::builder()
        .method("GET")
        .uri(path)
        .header("host", format!("127.0.0.1:{}", addr.port()))
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    (resp.status().as_u16(), resp.into_body())
}

/// Reads `body` until `buf` holds `lines` complete lines (10 s without a frame fails).
async fn read_stream_lines(body: &mut hyper::body::Incoming, buf: &mut Vec<u8>, lines: usize) {
    while buf.iter().filter(|b| **b == b'\n').count() < lines {
        let frame = tokio::time::timeout(Duration::from_secs(10), body.frame())
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "log stream stalled after {} of {lines} lines",
                    buf.iter().filter(|b| **b == b'\n').count()
                )
            })
            .expect("log stream ended early")
            .unwrap();
        if let Some(data) = frame.data_ref() {
            buf.extend_from_slice(data);
        }
    }
}

/// Reads `body` to its end (the server closes a follow when the attempt ended).
async fn read_stream_to_end(body: &mut hyper::body::Incoming, buf: &mut Vec<u8>) {
    while let Some(frame) = tokio::time::timeout(Duration::from_secs(15), body.frame())
        .await
        .expect("log stream did not end")
    {
        if let Some(data) = frame.unwrap().data_ref() {
            buf.extend_from_slice(data);
        }
    }
}

/// The fake runtime's newest attempt of `default/<pod uid>`'s `app` container
/// that is running, with the log path the kubelet gave the runtime for it.
async fn running_app_attempt(
    handle: &ServerHandle,
    pod_uid: &str,
    attempt: u32,
) -> (String, PathBuf) {
    let fake = handle.fake_kubelet().expect("fake kubelet handles");
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let found = fake.runtime.containers().into_iter().find(|c| {
            c.pod_uid == pod_uid && c.name == "app" && c.attempt == attempt && c.is_running()
        });
        if let Some(c) = found {
            let cfg = fake.runtime.container_config(&c.id).unwrap();
            return (c.id, PathBuf::from(cfg.log_path));
        }
        assert!(
            Instant::now() < deadline,
            "attempt {attempt} of the app container never ran"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// [R6 finding 5] `kubectl logs` / `kubectl logs -f` against the shipped server:
/// `pods/log` is in discovery (and no connect subresource the server does not
/// serve), the request is authorized as `get pods/log`, relayed by the API
/// server to the node's kubelet endpoint (the port the Node publishes) and
/// answered by the log follower from the files under the kubelet's log root.
///
/// The log files are written by `rustkube-rt`'s real writer at the path the
/// kubelet handed the (fake) runtime, so rotation is the runtime's own. One
/// follow stays open across several rotations and ends, complete, when the
/// container is restarted; a request that arrives while the new attempt has no
/// log file yet waits for it instead of serving the previous attempt's log
/// ([R6 finding 6]).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn krew_r6_pods_log_is_served_by_the_shipped_server_through_the_kubelet_endpoint() {
    use rustkube_rt::crilog::{CriLog, RotationPolicy};
    use std::time::SystemTime;

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = "log-node".to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let ca = handle.pki().ca_cert_pem().to_owned();
    let kc = handle.pki().admin_kubeconfig(handle.server_url());
    let admin = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());

    // Discovery lists `pods/log` alongside the other connect subresources served
    // by `rk-apiserver-node-proxy`.
    let (code, body) = raw_https_get(addr, "/api/v1", &ca, Some(admin)).await;
    assert_eq!(code, 200, "{body}");
    let v1: serde_json::Value = serde_json::from_str(&body).unwrap();
    let resources: Vec<&serde_json::Value> = v1["resources"].as_array().unwrap().iter().collect();
    let log = resources
        .iter()
        .find(|r| r["name"] == "pods/log")
        .expect("pods/log must be in /api/v1 discovery");
    assert_eq!(log["kind"], "Pod");
    assert_eq!(log["namespaced"], true);
    assert_eq!(log["verbs"], serde_json::json!(["get"]));
    for served in [
        "pods/exec",
        "pods/attach",
        "pods/portforward",
        "pods/proxy",
        "services/proxy",
        "nodes/proxy",
    ] {
        assert!(
            resources.iter().any(|r| r["name"] == served),
            "{served} is served by rk-apiserver-node-proxy and must be in discovery"
        );
    }

    // The Node publishes the port the kubelet endpoint really listens on.
    let kubelet_addr = handle.kubelet_addr().expect("kubelet endpoint");
    let node = remote
        .get_typed::<NodeObj>(
            &ctx,
            NamespaceScope::Cluster,
            "log-node",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        node.0.status.daemon_endpoints.kubelet_endpoint.port,
        i32::from(kubelet_addr.port())
    );

    remote
        .create_typed(
            &ctx,
            &sample_pod("default", "logs"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let pod = wait_for_pod_running(&remote, &ctx, "default", "logs", Duration::from_secs(10)).await;
    let uid = pod.metadata.uid.clone();
    let (id0, path0) = running_app_attempt(&handle, &uid, 0).await;
    let log_root = dir.path().join("logs");
    assert_eq!(
        path0,
        log_root
            .join(format!("default_logs_{uid}"))
            .join("app")
            .join("0.log")
    );
    let policy = RotationPolicy {
        max_size: 2048,
        max_files: 64,
    };
    let mut log0 = CriLog::open(&log_root, &path0, policy).unwrap();
    let mut attempt0 = numbered("attempt0", 0..5);
    write_cri_lines(&mut log0, SystemTime::now(), &attempt0);

    let base = "/api/v1/namespaces/default/pods/logs/log";
    let (code, body) = raw_https_get(addr, base, &ca, Some(admin)).await;
    assert_eq!((code, body.as_str()), (200, joined(&attempt0).as_str()));
    let (code, body) = raw_https_get(addr, &format!("{base}?tailLines=2"), &ca, Some(admin)).await;
    assert_eq!(
        (code, body.as_str()),
        (200, joined(&attempt0[3..]).as_str())
    );
    let (code, body) =
        raw_https_get(addr, &format!("{base}?container=nosuch"), &ca, Some(admin)).await;
    assert_eq!(code, 400, "{body}");

    // `kubectl logs -f`, held open across rotations made by the real writer.
    let (code, mut stream) = open_log_stream(
        addr,
        "localhost",
        &format!("{base}?follow=true"),
        &ca,
        admin,
    )
    .await;
    assert_eq!(code, 200);
    let mut followed = Vec::new();
    read_stream_lines(&mut stream, &mut followed, attempt0.len()).await;
    for burst in 0..6 {
        let lines = numbered(&format!("attempt0-burst{burst}"), 0..40);
        write_cri_lines(&mut log0, SystemTime::now(), &lines);
        attempt0.extend(lines);
        // Mostly let the follower fall generations behind; sometimes let it catch up.
        if burst % 3 == 2 {
            read_stream_lines(&mut stream, &mut followed, attempt0.len()).await;
        }
    }
    assert!(log0.rotations >= 4, "rotations: {}", log0.rotations);
    read_stream_lines(&mut stream, &mut followed, attempt0.len()).await;
    assert_eq!(
        String::from_utf8(followed.clone()).unwrap(),
        joined(&attempt0)
    );

    // Container restart during the follow: the last lines of the attempt are
    // delivered, then the stream ends (as upstream: a follow is of one attempt).
    let last = numbered("attempt0-last", 0..3);
    write_cri_lines(&mut log0, SystemTime::now(), &last);
    attempt0.extend(last);
    drop(log0);
    handle.fake_kubelet().unwrap().runtime.crash(&id0, 1);
    read_stream_to_end(&mut stream, &mut followed).await;
    assert_eq!(
        String::from_utf8(followed).unwrap(),
        joined(&attempt0),
        "the follow must deliver every line of the attempt once, in order"
    );

    // The restarted attempt logs to `1.log`, which does not exist yet: a request
    // now waits for it. The newest file on disk is attempt 0's and is not served.
    let (_id1, path1) = running_app_attempt(&handle, &uid, 1).await;
    assert_eq!(path1.file_name().unwrap(), "1.log");
    assert!(!path1.exists());
    let pending = {
        let (ca, cert, key) = (
            ca.clone(),
            kc.client_cert_pem.clone(),
            kc.client_key_pem.clone(),
        );
        tokio::spawn(async move { raw_https_get(addr, base, &ca, Some((&cert, &key))).await })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !pending.is_finished(),
        "a request must wait for the attempt's log file"
    );
    let attempt1 = numbered("attempt1", 0..4);
    let mut log1 = CriLog::open(&log_root, &path1, policy).unwrap();
    write_cri_lines(&mut log1, SystemTime::now(), &attempt1);
    let (code, body) = pending.await.unwrap();
    assert_eq!((code, body.as_str()), (200, joined(&attempt1).as_str()));

    // `--previous` is the attempt before the runtime's current one.
    let (code, body) =
        raw_https_get(addr, &format!("{base}?previous=true"), &ca, Some(admin)).await;
    assert_eq!(code, 200, "{body}");
    assert!(
        body.ends_with(&joined(&attempt0[attempt0.len() - 3..])),
        "{body}"
    );
    assert!(!body.contains("attempt1"), "{body}");

    // Authorized like upstream: `get pods/log` in the namespace, nothing less.
    let alice = handle
        .pki()
        .issue_client_cert("alice", vec!["system:authenticated".to_owned()])
        .unwrap();
    let alice_pem = (alice.cert_pem.as_str(), alice.key_pem.as_str());
    let (code, body) = raw_https_get(addr, base, &ca, Some(alice_pem)).await;
    assert_eq!(code, 403, "{body}");
    assert!(
        body.contains("pods/log") || body.contains("\"log\""),
        "{body}"
    );
    remote
        .create_typed(
            &ctx,
            &CrObj(ClusterRole {
                type_meta: ClusterRole::type_meta(),
                metadata: ObjectMeta {
                    name: "pod-log-reader".to_owned(),
                    ..ObjectMeta::default()
                },
                rules: Some(vec![rule(&["get"], "", &["pods/log"], &[])]),
                aggregation_rule: None,
            }),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    remote
        .create_typed(
            &ctx,
            &user_binding("alice-pod-log-reader", "alice", "pod-log-reader"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    wait_until("alice may read pod logs", || async {
        raw_https_get(addr, base, &ca, Some(alice_pem)).await.0 == 200
    })
    .await;
    // ... which does not open the node's kubelet endpoint to her.
    // (Its certificate is the node's: the node name and IP, not `localhost`.)
    let kubelet_path = "/containerLogs/default/logs/app";
    for (who, client, want) in [("alice", alice_pem, 403), ("admin", admin, 200)] {
        let (code, mut body) =
            open_log_stream(kubelet_addr, "log-node", kubelet_path, &ca, client).await;
        let mut text = Vec::new();
        read_stream_to_end(&mut body, &mut text).await;
        let text = String::from_utf8(text).unwrap();
        assert_eq!(code, want, "{who} at the kubelet endpoint: {text}");
        if want == 200 {
            assert_eq!(text, joined(&attempt1));
        }
    }

    // An unknown pod subresource is still 404.
    let (code, body) = raw_https_get(
        addr,
        "/api/v1/namespaces/default/pods/logs/nosuch",
        &ca,
        Some(admin),
    )
    .await;
    assert_eq!(code, 404, "{body}");

    // A pod that is not there.
    let (code, body) = raw_https_get(
        addr,
        "/api/v1/namespaces/default/pods/absent/log",
        &ca,
        Some(admin),
    )
    .await;
    assert_eq!(code, 404, "{body}");

    // The request is audited as what it is.
    let audited = handle.audit().any(|r| {
        r.username == "alice"
            && r.resource == "pods"
            && r.subresource == "log"
            && r.status_code == 200
    });
    assert!(audited, "the relayed pods/log request must be audited");

    handle.shutdown().await.unwrap();
}

/// [R7 finding 5 (P1)] A recreated Pod must NEVER receive its predecessor's logs
/// while the predecessor's sandbox still exists and the new Pod's sandbox does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn krew_r7_f5_recreated_pod_never_serves_predecessor_logs() {
    use rustkube_rt::crilog::{CriLog, RotationPolicy};
    use std::time::SystemTime;

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = "recreate-node".to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let ca = handle.pki().ca_cert_pem().to_owned();
    let kc = handle.pki().admin_kubeconfig(handle.server_url());
    let admin = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());

    remote
        .create_typed(
            &ctx,
            &sample_pod("default", "recreated"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let old_pod = wait_for_pod_running(
        &remote,
        &ctx,
        "default",
        "recreated",
        Duration::from_secs(10),
    )
    .await;
    let old_uid = old_pod.metadata.uid.clone();
    let (_old_cid, old_path) = running_app_attempt(&handle, &old_uid, 0).await;
    let log_root = dir.path().join("logs");
    let mut old_log = CriLog::open(
        &log_root,
        &old_path,
        RotationPolicy {
            max_size: 4096,
            max_files: 8,
        },
    )
    .unwrap();
    write_cri_lines(
        &mut old_log,
        SystemTime::now(),
        &["old-pod-secret-log".to_owned()],
    );
    drop(old_log);

    // Confirm old pod's logs are readable first.
    let base = "/api/v1/namespaces/default/pods/recreated/log";
    let (code, body) = raw_https_get(addr, base, &ca, Some(admin)).await;
    assert_eq!((code, body.as_str()), (200, "old-pod-secret-log\n"));

    // Hold the kubelet informer's Pod lookup frozen at `old_uid` (deliberately one revision
    // behind!) AND hold the old sandbox in the runtime so cached UID, PodStatus, and retained
    // sandbox ALL agree on the predecessor across delete + recreate!
    let fake = handle.fake_kubelet().unwrap();
    assert!(
        fake.pods.freeze_pod("default", "recreated"),
        "expected kubelet informer to have cached old pod before recreate"
    );
    fake.runtime.fail_sandbox_removals(100);
    remote
        .delete_typed::<PodObj>(
            &ctx,
            NamespaceScope::namespaced("default"),
            "recreated",
            &DeleteOptions {
                grace_period_seconds: Some(0),
                ..DeleteOptions::default()
            },
        )
        .await
        .unwrap();
    // Wait until the API object is gone, then recreate with the same name.
    wait_until("old pod deleted from API", || async {
        remote
            .get_typed::<PodObj>(
                &ctx,
                NamespaceScope::namespaced("default"),
                "recreated",
                &GetOptions::default(),
            )
            .await
            .is_err()
    })
    .await;
    remote
        .create_typed(
            &ctx,
            &sample_pod("default", "recreated"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    wait_until("new pod scheduled", || async {
        remote
            .get_typed::<PodObj>(
                &ctx,
                NamespaceScope::namespaced("default"),
                "recreated",
                &GetOptions::default(),
            )
            .await
            .ok()
            .is_some_and(|p| !p.0.spec.node_name.is_empty() && p.0.metadata.uid != old_uid)
    })
    .await;
    let new_pod = remote
        .get_typed::<PodObj>(
            &ctx,
            NamespaceScope::namespaced("default"),
            "recreated",
            &GetOptions::default(),
        )
        .await
        .unwrap()
        .0;
    let new_uid = new_pod.metadata.uid.clone();
    assert_ne!(new_uid, old_uid);
    // No convergence sleep: verify the kubelet informer is STILL pinned to `old_uid` AND
    // the old sandbox is still alive while the API server has `new_uid`!
    let (cached_pod, _) = fake
        .pods
        .pod_and_status("default", "recreated")
        .expect("frozen kubelet pod lookup must still see predecessor");
    assert_eq!(
        cached_pod.metadata.uid, old_uid,
        "kubelet informer must deliberately lag one revision behind at old_uid"
    );
    assert!(
        fake.runtime.sandbox_uids().contains(&old_uid),
        "old sandbox should still be present"
    );
    assert!(
        !fake.runtime.sandbox_uids().contains(&new_uid),
        "new sandbox should not exist yet"
    );

    // Requesting logs for the recreated Pod MUST NOT return the predecessor's logs:
    // API server forwards `X-RustKube-Pod-UID: <new_uid>` and kubelet rejects the mismatch!
    let (code, body) = raw_https_get(addr, base, &ca, Some(admin)).await;
    assert!(
        code != 200 && !body.contains("old-pod-secret-log"),
        "recreated pod received predecessor's logs! status={code} body={body:?}"
    );

    // Clear frozen view & injected failure so shutdown cleans up cleanly.
    fake.pods.clear_frozen();
    fake.runtime.fail_sandbox_removals(0);
    handle.shutdown().await.unwrap();
}

/// [R7 finding 6 (P1)] `kubectl logs --previous` during `CrashLoopBackOff` must
/// select `lastState.terminated.containerID` (the just-exited crash), NOT the
/// second-highest runtime attempt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn krew_r7_f6_previous_logs_during_crashloopbackoff_selects_last_terminated_attempt() {
    use rustkube_rt::crilog::{CriLog, RotationPolicy};
    use std::time::SystemTime;

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = "crashloop-node".to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let ca = handle.pki().ca_cert_pem().to_owned();
    let kc = handle.pki().admin_kubeconfig(handle.server_url());
    let admin = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());

    remote
        .create_typed(
            &ctx,
            &sample_pod("default", "crashloop"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let pod = wait_for_pod_running(
        &remote,
        &ctx,
        "default",
        "crashloop",
        Duration::from_secs(10),
    )
    .await;
    let uid = pod.metadata.uid.clone();
    let log_root = dir.path().join("logs");
    let policy = RotationPolicy {
        max_size: 4096,
        max_files: 8,
    };

    // Attempt 0 runs, writes attempt-0 logs, then crashes (exit 1).
    let (id0, path0) = running_app_attempt(&handle, &uid, 0).await;
    let mut log0 = CriLog::open(&log_root, &path0, policy).unwrap();
    write_cri_lines(
        &mut log0,
        SystemTime::now(),
        &["crash-attempt-0".to_owned()],
    );
    drop(log0);
    handle.fake_kubelet().unwrap().runtime.crash(&id0, 1);

    // Attempt 1 restarts immediately (first restart has 0 backoff), writes attempt-1 logs,
    // then crashes (exit 1) -> enters CrashLoopBackOff (10s backoff, so attempt 2 is pending).
    let (id1, path1) = running_app_attempt(&handle, &uid, 1).await;
    let mut log1 = CriLog::open(&log_root, &path1, policy).unwrap();
    write_cri_lines(
        &mut log1,
        SystemTime::now(),
        &["crash-attempt-1".to_owned()],
    );
    drop(log1);
    handle.fake_kubelet().unwrap().runtime.crash(&id1, 1);

    // Wait for CrashLoopBackOff with lastState.terminated = attempt 1.
    wait_until(
        "pod enters CrashLoopBackOff with attempt 1 in lastState",
        || async {
            let Ok(p) = remote
                .get_typed::<PodObj>(
                    &ctx,
                    NamespaceScope::namespaced("default"),
                    "crashloop",
                    &GetOptions::default(),
                )
                .await
            else {
                return false;
            };
            p.0.status.container_statuses.iter().any(|cs| {
                cs.name == "app"
                    && cs
                        .state
                        .waiting
                        .as_ref()
                        .is_some_and(|w| w.reason == "CrashLoopBackOff")
                    && cs
                        .last_state
                        .terminated
                        .as_ref()
                        .is_some_and(|t| t.container_id.ends_with(&id1))
            })
        },
    )
    .await;

    // During CrashLoopBackOff, `--previous` MUST return attempt 1's logs (`lastState.terminated`),
    // NOT attempt 0's logs!
    let base = "/api/v1/namespaces/default/pods/crashloop/log";
    let (code, body) =
        raw_https_get(addr, &format!("{base}?previous=true"), &ca, Some(admin)).await;
    assert_eq!(
        (code, body.as_str()),
        (200, "crash-attempt-1\n"),
        "--previous during CrashLoopBackOff must serve lastState.terminated (attempt 1), got: {body:?}"
    );

    handle.shutdown().await.unwrap();
}

/// [R7 finding 7 (P1)] The API server's kubelet client certificate MUST NOT carry
/// `O=system:masters`; deleting its RBAC binding MUST deny a fresh `pods/log` request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn krew_r7_f7_revoking_kubelet_client_rbac_denies_fresh_log_request() {
    use rustkube_rt::crilog::{CriLog, RotationPolicy};
    use std::time::SystemTime;

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = "rbac-kubelet-node".to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let ca = handle.pki().ca_cert_pem().to_owned();
    let kc = handle.pki().admin_kubeconfig(handle.server_url());
    let admin = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());

    remote
        .create_typed(
            &ctx,
            &sample_pod("default", "rbaclog"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let pod =
        wait_for_pod_running(&remote, &ctx, "default", "rbaclog", Duration::from_secs(10)).await;
    let uid = pod.metadata.uid.clone();
    let (_id0, path0) = running_app_attempt(&handle, &uid, 0).await;
    let log_root = dir.path().join("logs");
    let mut log0 = CriLog::open(
        &log_root,
        &path0,
        RotationPolicy {
            max_size: 4096,
            max_files: 8,
        },
    )
    .unwrap();
    write_cri_lines(&mut log0, SystemTime::now(), &["before-revoke".to_owned()]);
    drop(log0);

    let base = "/api/v1/namespaces/default/pods/rbaclog/log";
    let (code, body) = raw_https_get(addr, base, &ca, Some(admin)).await;
    assert_eq!((code, body.as_str()), (200, "before-revoke\n"));

    // The kubelet client's ClusterRoleBinding must exist and deleting it must revoke access.
    remote
        .delete_typed::<CrbObj>(
            &ctx,
            NamespaceScope::Cluster,
            "kubeadm:apiserver-kubelet-client",
            &DeleteOptions::default(),
        )
        .await
        .expect("ClusterRoleBinding/kubeadm:apiserver-kubelet-client must exist");

    wait_until(
        "revoked kubelet client RBAC denies fresh pods/log",
        || async {
            let (code, body) = raw_https_get(addr, base, &ca, Some(admin)).await;
            code != 200 && !body.contains("before-revoke")
        },
    )
    .await;

    // [R7 P2-1] Direct kubelet endpoint also authenticates valid ServiceAccount
    // bearer tokens (no client cert), enforcing `get nodes/proxy` via live RBAC.
    let kubelet_addr = handle.kubelet_addr().expect("kubelet endpoint");
    let tr_body = r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":600}}"#;
    let (tr_code, tr_resp) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/default/serviceaccounts/default/token",
        &ca,
        Some(admin),
        tr_body,
    )
    .await;
    assert_eq!(tr_code, 201, "mint default SA token: {tr_resp}");
    let sa_token = serde_json::from_str::<serde_json::Value>(&tr_resp).unwrap()["status"]["token"]
        .as_str()
        .unwrap()
        .to_owned();

    let kubelet_bearer_get = |token: &str| {
        let ca = ca.clone();
        let token = token.to_owned();
        async move {
            let mut roots = rustls::RootCertStore::empty();
            for der in rk_authn::decode_pem_all(&ca, "CERTIFICATE").unwrap() {
                roots.add(CertificateDer::from(der)).unwrap();
            }
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            let tcp = TcpStream::connect(kubelet_addr).await.unwrap();
            let tls = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg))
                .connect(ServerName::try_from("rbac-kubelet-node").unwrap(), tcp)
                .await
                .unwrap();
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
                .await
                .unwrap();
            tokio::spawn(async move {
                let _ignored = conn.await;
            });
            let req = Request::builder()
                .method("GET")
                .uri("/containerLogs/default/rbaclog/app")
                .header("host", format!("127.0.0.1:{}", kubelet_addr.port()))
                .header("authorization", format!("Bearer {token}"))
                .body(Empty::<Bytes>::new())
                .unwrap();
            let resp = sender.send_request(req).await.unwrap();
            let status = resp.status().as_u16();
            let mut body_bytes = Vec::new();
            let mut incoming = resp.into_body();
            read_stream_to_end(&mut incoming, &mut body_bytes).await;
            (status, String::from_utf8(body_bytes).unwrap())
        }
    };

    // Bogus token -> 401; valid SA token without nodes/proxy RBAC -> 403.
    let (code, _) = kubelet_bearer_get("not-a-valid-jwt").await;
    assert_eq!(code, 401);
    let (code, body) = kubelet_bearer_get(&sa_token).await;
    assert_eq!(code, 403, "SA token without RBAC must be 403: {body}");

    // Grant `system:kubelet-api-admin` to `system:serviceaccount:default:default` -> 200!
    remote
        .create_typed(
            &ctx,
            &user_binding(
                "default-sa-kubelet-api",
                "system:serviceaccount:default:default",
                "system:kubelet-api-admin",
            ),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    wait_until(
        "SA bearer token authorized on direct kubelet endpoint",
        || async {
            let (code, body) = kubelet_bearer_get(&sa_token).await;
            code == 200 && body == "before-revoke\n"
        },
    )
    .await;

    handle.shutdown().await.unwrap();
}

/// [R7 finding 9 (P1)] WebSocket `pods/log` (`Upgrade: websocket`,
/// `Sec-WebSocket-Protocol: binary.k8s.io`) must complete the 101 upgrade AND
/// deliver actual log frames through the shipped HTTPS listener.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn krew_r7_f9_websocket_pods_log_delivers_frames_through_shipped_https_listener() {
    use rustkube_rt::crilog::{CriLog, RotationPolicy};
    use std::time::SystemTime;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = "ws-log-node".to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let ca = handle.pki().ca_cert_pem().to_owned();
    let kc = handle.pki().admin_kubeconfig(handle.server_url());

    remote
        .create_typed(
            &ctx,
            &sample_pod("default", "wslog"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let pod =
        wait_for_pod_running(&remote, &ctx, "default", "wslog", Duration::from_secs(10)).await;
    let uid = pod.metadata.uid.clone();
    let (_id0, path0) = running_app_attempt(&handle, &uid, 0).await;
    let log_root = dir.path().join("logs");
    let mut log0 = CriLog::open(
        &log_root,
        &path0,
        RotationPolicy {
            max_size: 4096,
            max_files: 8,
        },
    )
    .unwrap();
    write_cri_lines(&mut log0, SystemTime::now(), &["ws-frame-hello".to_owned()]);
    drop(log0);

    // Open raw TLS HTTP/1.1 connection and request WebSocket upgrade on pods/log.
    let mut roots = rustls::RootCertStore::empty();
    for der in rk_authn::decode_pem_all(&ca, "CERTIFICATE").unwrap() {
        roots.add(CertificateDer::from(der)).unwrap();
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let certs: Vec<CertificateDer<'static>> =
        rk_authn::decode_pem_all(&kc.client_cert_pem, "CERTIFICATE")
            .unwrap()
            .into_iter()
            .map(CertificateDer::from)
            .collect();
    let key = rk_authn::decode_pem_single_secret(&kc.client_key_pem, "PRIVATE KEY").unwrap();
    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(
            certs,
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
        )
        .unwrap();
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
    let req = format!(
        "GET /api/v1/namespaces/default/pods/wslog/log HTTP/1.1\r\n\
         Host: 127.0.0.1:{}\r\n\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: {ws_key}\r\n\
         Sec-WebSocket-Protocol: binary.k8s.io\r\n\r\n",
        addr.port()
    );
    tls.write_all(req.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();

    // Read HTTP response headers + WebSocket frames until we get payload bytes or timeout.
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let n = tls.read(&mut buf).await.unwrap();
            assert!(n > 0, "TLS stream closed before 101 headers");
            raw.extend_from_slice(&buf[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                return pos + 4;
            }
        }
    })
    .await
    .expect("timed out waiting for 101 response");
    let head = String::from_utf8_lossy(&raw[..header_end]);
    assert!(
        head.starts_with("HTTP/1.1 101 "),
        "expected 101 Switching Protocols, got: {head:?}"
    );
    // Compute RFC 6455 Sec-WebSocket-Accept = Base64(SHA-1(key || GUID)).
    let digest = ring::digest::digest(
        &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
        format!("{ws_key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes(),
    );
    let expected_accept = {
        const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let bytes = digest.as_ref();
        let mut out = String::with_capacity(28);
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0];
            let b1 = *chunk.get(1).unwrap_or(&0);
            let b2 = *chunk.get(2).unwrap_or(&0);
            out.push(TBL[(b0 >> 2) as usize] as char);
            out.push(TBL[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            out.push(if chunk.len() > 1 {
                TBL[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TBL[(b2 & 0x3f) as usize] as char
            } else {
                '='
            });
        }
        out
    };
    assert_eq!(expected_accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    let mut got_proto = None;
    let mut got_accept = None;
    for line in head.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "sec-websocket-protocol" => got_proto = Some(v.trim().to_owned()),
                "sec-websocket-accept" => got_accept = Some(v.trim().to_owned()),
                _ => {}
            }
        }
    }
    assert_eq!(
        got_proto.as_deref(),
        Some("binary.k8s.io"),
        "missing/wrong binary.k8s.io protocol header: {head:?}"
    );
    assert_eq!(
        got_accept.as_deref(),
        Some(expected_accept.as_str()),
        "Sec-WebSocket-Accept mismatch: {head:?}"
    );

    let mut ws_bytes = raw[header_end..].to_vec();
    let payload = tokio::time::timeout(Duration::from_secs(5), async {
        let mut collected = Vec::new();
        let mut in_binary = false;
        loop {
            // Parse strict unmasked server->client RFC 6455 binary frames (`binary.k8s.io`).
            while ws_bytes.len() >= 2 {
                let fin = (ws_bytes[0] & 0x80) != 0;
                let rsv = ws_bytes[0] & 0x70;
                let opcode = ws_bytes[0] & 0x0f;
                let masked = (ws_bytes[1] & 0x80) != 0;
                assert_eq!(rsv, 0, "unexpected non-zero RSV bits in WebSocket frame");
                assert!(!masked, "server->client WebSocket frame must not be masked");
                let len_byte = ws_bytes[1] & 0x7f;
                let (hdr_len, pay_len) = if len_byte < 126 {
                    (2usize, usize::from(len_byte))
                } else if len_byte == 126 {
                    if ws_bytes.len() < 4 {
                        break;
                    }
                    (
                        4,
                        usize::from(u16::from_be_bytes([ws_bytes[2], ws_bytes[3]])),
                    )
                } else {
                    if ws_bytes.len() < 10 {
                        break;
                    }
                    let n = u64::from_be_bytes([
                        ws_bytes[2],
                        ws_bytes[3],
                        ws_bytes[4],
                        ws_bytes[5],
                        ws_bytes[6],
                        ws_bytes[7],
                        ws_bytes[8],
                        ws_bytes[9],
                    ]);
                    (10, usize::try_from(n).unwrap())
                };
                if ws_bytes.len() < hdr_len + pay_len {
                    break;
                }
                let frame_payload = ws_bytes[hdr_len..hdr_len + pay_len].to_vec();
                ws_bytes.drain(..hdr_len + pay_len);
                match opcode {
                    0x2 => {
                        assert!(
                            !in_binary,
                            "unexpected new binary frame while fragmented binary message is active"
                        );
                        collected.extend_from_slice(&frame_payload);
                        in_binary = !fin;
                    }
                    0x0 => {
                        assert!(
                            in_binary,
                            "unexpected WebSocket continuation frame outside an active binary message"
                        );
                        collected.extend_from_slice(&frame_payload);
                        in_binary = !fin;
                    }
                    0x1 => {
                        panic!("binary.k8s.io WebSocket stream sent forbidden text frame (opcode 0x1)");
                    }
                    0x8 => {
                        assert!(fin && !in_binary, "invalid close frame state");
                        return collected;
                    }
                    0x9 | 0xa => {
                        assert!(fin, "control frame must not be fragmented");
                    }
                    other => panic!("unexpected WebSocket opcode 0x{other:x}"),
                }
            }
            if !in_binary
                && collected
                    .windows(b"ws-frame-hello\n".len())
                    .any(|w| w == b"ws-frame-hello\n")
            {
                return collected;
            }
            let n = tls.read(&mut buf).await.unwrap();
            if n == 0 {
                return collected;
            }
            ws_bytes.extend_from_slice(&buf[..n]);
        }
    })
    .await
    .expect("timed out waiting for WebSocket pods/log frames (listener lacks upgrade support!)");
    let text = String::from_utf8(payload).unwrap();
    assert_eq!(text, "ws-frame-hello\n");

    handle.shutdown().await.unwrap();
}

/// Verifies the interaction between `N1` anonymous authentication / pre-body
/// authorization and `pods/log` node-proxy routing:
/// 1. With `--anonymous-auth=true` (default), unauthenticated `GET`/`POST` to
///    `pods/log` (including unsent `Content-Length` bodies and percent-encoded
///    `/%6cog` paths) fail closed immediately with `403 Forbidden`, never leak
///    pod logs, never buffer request bodies, and record `pods/log` audit
///    denials, while authorized `GET pods/log` returns `200 OK` and audits
///    `Allow`.
/// 2. With `--anonymous-auth=false`, unauthenticated `pods/log` (plain and
///    percent-encoded) fail closed with `401 Unauthorized` while authorized
///    `GET pods/log` still succeeds with `200 OK`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn krew_n1_pods_log_anonymous_auth_403_401_pre_body_and_authorized() {
    use rustkube_rt::crilog::{CriLog, RotationPolicy};
    use std::time::SystemTime;

    // --- Part 1: --anonymous-auth=true (default) ---
    {
        let dir = TempDir::new().unwrap();
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Ephemeral;
        cfg.node_name = "anon-log-node".to_owned();
        assert!(cfg.anonymous_auth);
        let handle = SingleNodeServer::start(cfg).await.unwrap();
        let addr = handle.local_addr();
        let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
        let ctx = RequestContext::new(Identity::default());
        let ca = handle.pki().ca_cert_pem().to_owned();
        let kc = handle.pki().admin_kubeconfig(handle.server_url());
        let admin = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());

        remote
            .create_typed(
                &ctx,
                &sample_pod("default", "anon-log-pod"),
                &CreateOptions::default(),
            )
            .await
            .unwrap();
        let pod = wait_for_pod_running(
            &remote,
            &ctx,
            "default",
            "anon-log-pod",
            Duration::from_secs(10),
        )
        .await;
        let (_cid, path0) = running_app_attempt(&handle, &pod.metadata.uid, 0).await;
        let log_root = dir.path().join("logs");
        let policy = RotationPolicy {
            max_size: 4096,
            max_files: 4,
        };
        let mut log0 = CriLog::open(&log_root, &path0, policy).unwrap();
        write_cri_lines(
            &mut log0,
            SystemTime::now(),
            &["secret-pod-log-line".to_owned()],
        );
        drop(log0);

        let log_path = "/api/v1/namespaces/default/pods/anon-log-pod/log";
        let encoded_log_path = "/api/v1/namespaces/default/pods/anon-log-pod/%6cog";

        // Anonymous GET pods/log -> 403 Forbidden, no log leak, audited.
        let (code, body) = raw_https_get(addr, log_path, &ca, None).await;
        assert_eq!(code, 403, "anonymous GET pods/log must return 403: {body}");
        assert!(
            !body.contains("secret-pod-log-line"),
            "anonymous 403 must never leak pod logs: {body}"
        );

        // Anonymous GET/POST pods/log and percent-encoded /%6cog with unsent
        // Content-Length body must immediately return 403 without buffering.
        for req_bytes in [
            format!(
                "GET {log_path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1048576\r\n\r\n"
            ),
            format!(
                "POST {log_path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1048576\r\n\r\n"
            ),
            format!(
                "GET {encoded_log_path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1048576\r\n\r\n"
            ),
        ] {
            let (pre_code, pre_resp) = raw_tls_exchange_bytes(
                addr,
                &ca,
                None,
                req_bytes.as_bytes(),
                Duration::from_secs(3),
                false,
            )
            .await
            .unwrap_or_else(|e| panic!("anonymous pods/log with unsent body must not hang: {e}"));
            assert_eq!(
                pre_code, 403,
                "anonymous pods/log with unsent body must return 403 immediately: {pre_resp}"
            );
            assert!(
                !pre_resp.contains("secret-pod-log-line"),
                "anonymous response must never leak pod logs: {pre_resp}"
            );
        }

        // Authorized admin GET pods/log -> 200 OK with expected log output.
        let (ok_code, ok_body) = raw_https_get(addr, log_path, &ca, Some(admin)).await;
        assert_eq!(
            ok_code, 200,
            "authorized GET pods/log must return 200: {ok_body}"
        );
        assert_eq!(ok_body, "secret-pod-log-line\n");

        // Verify audit trail captured both the anonymous Deny (403) and admin Allow (200).
        let records = handle.audit().snapshot();
        assert!(
            records.iter().any(|r| {
                r.username == "system:anonymous"
                    && r.resource_request
                    && r.resource == "pods"
                    && r.subresource == "log"
                    && r.verb == "get"
                    && r.decision == AuditDecision::Deny
                    && r.status_code == 403
            }),
            "audit trail must record anonymous 403 Deny on pods/log"
        );
        assert!(
            records.iter().any(|r| {
                r.resource_request
                    && r.resource == "pods"
                    && r.subresource == "log"
                    && r.verb == "get"
                    && r.decision == AuditDecision::Allow
                    && r.status_code == 200
            }),
            "audit trail must record authorized 200 Allow on pods/log"
        );

        handle.shutdown().await.unwrap();
    }

    // --- Part 2: --anonymous-auth=false ---
    {
        let dir = TempDir::new().unwrap();
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Ephemeral;
        cfg.node_name = "noanon-log-node".to_owned();
        cfg.anonymous_auth = false;
        let handle = SingleNodeServer::start(cfg).await.unwrap();
        let addr = handle.local_addr();
        let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
        let ctx = RequestContext::new(Identity::default());
        let ca = handle.pki().ca_cert_pem().to_owned();
        let kc = handle.pki().admin_kubeconfig(handle.server_url());
        let admin = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());

        remote
            .create_typed(
                &ctx,
                &sample_pod("default", "noanon-log-pod"),
                &CreateOptions::default(),
            )
            .await
            .unwrap();
        let pod = wait_for_pod_running(
            &remote,
            &ctx,
            "default",
            "noanon-log-pod",
            Duration::from_secs(10),
        )
        .await;
        let (_cid, path0) = running_app_attempt(&handle, &pod.metadata.uid, 0).await;
        let log_root = dir.path().join("logs");
        let policy = RotationPolicy {
            max_size: 4096,
            max_files: 4,
        };
        let mut log0 = CriLog::open(&log_root, &path0, policy).unwrap();
        write_cri_lines(
            &mut log0,
            SystemTime::now(),
            &["private-pod-log-line".to_owned()],
        );
        drop(log0);

        let log_path = "/api/v1/namespaces/default/pods/noanon-log-pod/log";
        let encoded_log_path = "/api/v1/namespaces/default/pods/noanon-log-pod/%6cog";

        for path in [log_path, encoded_log_path] {
            let (code, body) = raw_https_get(addr, path, &ca, None).await;
            assert_eq!(
                code, 401,
                "unauthenticated GET {path} with --anonymous-auth=false must return 401: {body}"
            );
            assert!(
                !body.contains("private-pod-log-line"),
                "401 response must never leak pod logs: {body}"
            );
        }

        let (ok_code, ok_body) = raw_https_get(addr, log_path, &ca, Some(admin)).await;
        assert_eq!(
            ok_code, 200,
            "authorized GET pods/log with --anonymous-auth=false must return 200: {ok_body}"
        );
        assert_eq!(ok_body, "private-pod-log-line\n");

        handle.shutdown().await.unwrap();
    }
}

async fn raw_https_method_body(
    addr: SocketAddr,
    method: &str,
    path: &str,
    ca_pem: &str,
    client_cert_pem: Option<(&str, &str)>,
    content_type: &str,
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
        .method(method)
        .uri(path)
        .header("host", format!("127.0.0.1:{}", addr.port()))
        .header("accept", "application/json")
        .header("content-type", content_type)
        .body(http_body_util::Full::new(Bytes::from(body.to_owned())))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

async fn verify_p1_json_patch_root(addr: SocketAddr, ca_pem: &str, auth: Option<(&str, &str)>) {
    let (status, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/default/configmaps",
        ca_pem,
        auth,
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"jp-root"},"data":{"a":"1"}}"#,
    )
    .await;
    assert_eq!(status, 201, "{body}");
    let created: serde_json::Value = serde_json::from_str(&body).unwrap();
    let orig_uid = created["metadata"]["uid"].as_str().unwrap().to_owned();
    assert!(!orig_uid.is_empty(), "{body}");

    let (status, body) = raw_https_method_body(
        addr,
        "PATCH",
        "/api/v1/namespaces/default/configmaps/jp-root",
        ca_pem,
        auth,
        "application/json-patch+json",
        r#"[{"op":"add","path":"","value":{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"jp-root"},"data":{"b":"9"}}}]"#,
    )
    .await;
    assert_eq!(status, 422, "P1 expected 422, got {status}: {body}");
    let patch_err: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(patch_err["reason"], "Invalid", "{body}");

    // Root replace with invalid kind -> 422 Invalid; stored ConfigMap untouched.
    let (status, body) = raw_https_method_body(
        addr,
        "PATCH",
        "/api/v1/namespaces/default/configmaps/jp-root",
        ca_pem,
        auth,
        "application/json-patch+json",
        r#"[{"op":"replace","path":"","value":{"apiVersion":"v1","kind":"NoSuchKind","metadata":{"name":"jp-root"}}}]"#,
    )
    .await;
    assert_eq!(
        status, 422,
        "P1 bad kind expected 422, got {status}: {body}"
    );
    let patch_err: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(patch_err["reason"], "Invalid", "{body}");

    // Root replace with JSON array `[]` -> 422 Invalid; stored ConfigMap untouched.
    let (status, body) = raw_https_method_body(
        addr,
        "PATCH",
        "/api/v1/namespaces/default/configmaps/jp-root",
        ca_pem,
        auth,
        "application/json-patch+json",
        r#"[{"op":"replace","path":"","value":[]}]"#,
    )
    .await;
    assert_eq!(
        status, 422,
        "P1 array replace expected 422, got {status}: {body}"
    );
    let patch_err: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(patch_err["reason"], "Invalid", "{body}");

    verify_p1_json_patch_followups(addr, ca_pem, auth, &orig_uid).await;
}

async fn verify_p1_json_patch_followups(
    addr: SocketAddr,
    ca_pem: &str,
    auth: Option<(&str, &str)>,
    orig_uid: &str,
) {
    // Root replace missing apiVersion -> 400 BadRequest; stored ConfigMap untouched.
    let (status, body) = raw_https_method_body(
        addr,
        "PATCH",
        "/api/v1/namespaces/default/configmaps/jp-root",
        ca_pem,
        auth,
        "application/json-patch+json",
        r#"[{"op":"replace","path":"","value":{"kind":"ConfigMap","metadata":{"name":"jp-root"},"data":{"b":"9"}}}]"#,
    )
    .await;
    assert_eq!(
        status, 400,
        "P1 missing apiVersion expected 400, got {status}: {body}"
    );
    let patch_err: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(patch_err["reason"], "BadRequest", "{body}");

    // Strategic-merge decode error on metadata must not disclose unrelated stored data.
    let (status, body) = raw_https_method_body(
        addr,
        "PATCH",
        "/api/v1/namespaces/default/configmaps/jp-root",
        ca_pem,
        auth,
        "application/strategic-merge-patch+json",
        r#"{"metadata":{"labels":123}}"#,
    )
    .await;
    assert_eq!(
        status, 422,
        "P1 SMP bad metadata expected 422, got {status}: {body}"
    );
    assert!(
        !body.contains(r#""a":"1""#) && !body.contains(r#"\"a\":\"1\""#),
        "P1 SMP decode error must not disclose stored data: {body}"
    );

    let (status, body) = raw_https_get(
        addr,
        "/api/v1/namespaces/default/configmaps/jp-root",
        ca_pem,
        auth,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let cm: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(cm["data"]["a"], "1", "P1 object must remain intact: {body}");
    assert!(cm["data"].get("b").is_none(), "{body}");

    // Strategic-merge with mismatched kind/apiVersion -> 200 OK returning canonical ConfigMap.
    let (status, body) = raw_https_method_body(
        addr,
        "PATCH",
        "/api/v1/namespaces/default/configmaps/jp-root",
        ca_pem,
        auth,
        "application/strategic-merge-patch+json",
        r#"{"apiVersion":"apps/v1","kind":"Deployment","data":{"smp":"ok"}}"#,
    )
    .await;
    assert_eq!(
        status, 200,
        "P1 SMP mismatched TypeMeta expected 200, got {status}: {body}"
    );
    let smp_out: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(smp_out["apiVersion"], "v1", "{body}");
    assert_eq!(smp_out["kind"], "ConfigMap", "{body}");
    assert_eq!(smp_out["data"]["smp"], "ok", "{body}");

    // Valid root replace with matching GVK -> 200 OK retaining original metadata.uid.
    let (status, body) = raw_https_method_body(
        addr,
        "PATCH",
        "/api/v1/namespaces/default/configmaps/jp-root",
        ca_pem,
        auth,
        "application/json-patch+json",
        r#"[{"op":"replace","path":"","value":{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"jp-root"},"data":{"k":"v2"}}}]"#,
    )
    .await;
    assert_eq!(
        status, 200,
        "P1 valid root replace expected 200, got {status}: {body}"
    );
    let replaced: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(replaced["data"]["k"], "v2", "{body}");
    assert!(replaced["data"].get("a").is_none(), "{body}");
    assert_eq!(replaced["metadata"]["uid"], orig_uid, "{body}");
}

async fn verify_a4_limitrange_defaults(addr: SocketAddr, ca_pem: &str, auth: Option<(&str, &str)>) {
    let (status, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces",
        ca_pem,
        auth,
        r#"{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"audit-lr"}}"#,
    )
    .await;
    assert_eq!(status, 201, "{body}");
    let (status, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/audit-lr/serviceaccounts",
        ca_pem,
        auth,
        r#"{"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"default"}}"#,
    )
    .await;
    assert!(
        status == 201 || status == 409,
        "expected 201 or 409 for default SA, got {status}: {body}"
    );
    let (status, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/audit-lr/limitranges",
        ca_pem,
        auth,
        r#"{"apiVersion":"v1","kind":"LimitRange","metadata":{"name":"lim"},"spec":{"limits":[{"type":"Container","max":{"cpu":"500m","memory":"256Mi"}}]}}"#,
    )
    .await;
    assert_eq!(status, 201, "{body}");
    let lr: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(lr["spec"]["limits"][0]["default"]["cpu"], "500m", "{body}");
    assert_eq!(
        lr["spec"]["limits"][0]["default"]["memory"], "256Mi",
        "{body}"
    );
    assert_eq!(
        lr["spec"]["limits"][0]["defaultRequest"]["cpu"], "500m",
        "{body}"
    );
    assert_eq!(
        lr["spec"]["limits"][0]["defaultRequest"]["memory"], "256Mi",
        "{body}"
    );

    let (status, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/audit-lr/pods?dryRun=All",
        ca_pem,
        auth,
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{"schedulerName":"no-such-scheduler","containers":[{"name":"c","image":"busybox"}]}}"#,
    )
    .await;
    assert_eq!(status, 201, "A4 expected 201, got {status}: {body}");
    let pod: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        pod["spec"]["containers"][0]["resources"]["limits"]["cpu"], "500m",
        "{body}"
    );
    assert_eq!(
        pod["spec"]["containers"][0]["resources"]["limits"]["memory"], "256Mi",
        "{body}"
    );
    assert_eq!(
        pod["spec"]["containers"][0]["resources"]["requests"]["cpu"], "500m",
        "{body}"
    );
    assert_eq!(
        pod["spec"]["containers"][0]["resources"]["requests"]["memory"], "256Mi",
        "{body}"
    );
    assert!(
        pod["metadata"]["annotations"]["kubernetes.io/limit-ranger"]
            .as_str()
            .is_some_and(|s| s.starts_with("LimitRanger plugin set:")),
        "{body}"
    );
}

async fn verify_w11_limitrange_validation(
    addr: SocketAddr,
    ca_pem: &str,
    auth: Option<(&str, &str)>,
) {
    let (status, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/default/limitranges",
        ca_pem,
        auth,
        r#"{"apiVersion":"v1","kind":"LimitRange","metadata":{"name":"badlr"},"spec":{"limits":[{"type":"Container","min":{"cpu":"1"},"max":{"cpu":"500m"}}]}}"#,
    )
    .await;
    assert_eq!(status, 422, "W11 expected 422, got {status}: {body}");
    let lr_err: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(lr_err["reason"], "Invalid", "{body}");
    assert!(
        lr_err["message"]
            .as_str()
            .is_some_and(|m| m.contains("min value 1 is greater than max value 500m")),
        "{body}"
    );

    let (status, body) = raw_https_method_body(
        addr,
        "PUT",
        "/api/v1/namespaces/audit-lr/limitranges/lim",
        ca_pem,
        auth,
        "application/json",
        r#"{"apiVersion":"v1","kind":"LimitRange","metadata":{"name":"lim","namespace":"audit-lr"},"spec":{"limits":[{"type":"Container","min":{"cpu":"2"},"max":{"cpu":"500m"}}]}}"#,
    )
    .await;
    assert_eq!(status, 422, "W11 update expected 422, got {status}: {body}");
}

/// Upstream audit batch 3 (P1, A4, W11) through the real shipped HTTPS server.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_batch3_json_patch_root_and_limitrange_defaults_validation() {
    let dir = TempDir::new().unwrap();
    let cfg = ServerConfig::for_tests(dir.path());
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let auth = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    Box::pin(verify_p1_json_patch_root(addr, &kc.ca_cert_pem, auth)).await;
    verify_a4_limitrange_defaults(addr, &kc.ca_cert_pem, auth).await;
    verify_w11_limitrange_validation(addr, &kc.ca_cert_pem, auth).await;

    handle.shutdown().await.unwrap();
}

async fn audit2_https_send(
    addr: SocketAddr,
    kc: &rk_authn::AdminKubeconfig,
    method: &str,
    path: &str,
    content_type: Option<&str>,
    user_agent: Option<&str>,
    body: &str,
) -> (u16, serde_json::Value) {
    let ca_ders = rk_authn::decode_pem_all(&kc.ca_cert_pem, "CERTIFICATE").unwrap();
    let mut roots = rustls::RootCertStore::empty();
    for der in ca_ders {
        roots.add(CertificateDer::from(der)).unwrap();
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let certs: Vec<CertificateDer<'static>> =
        rk_authn::decode_pem_all(&kc.client_cert_pem, "CERTIFICATE")
            .unwrap()
            .into_iter()
            .map(CertificateDer::from)
            .collect();
    let key = rk_authn::decode_pem_single_secret(&kc.client_key_pem, "PRIVATE KEY").unwrap();
    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(
            certs,
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
        )
        .unwrap();
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ignored = conn.await;
    });
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("host", format!("127.0.0.1:{}", addr.port()))
        .header("accept", "application/json");
    if let Some(ct) = content_type {
        req = req.header("content-type", ct);
    }
    if let Some(ua) = user_agent {
        req = req.header("user-agent", ua);
    }
    let req = req
        .body(http_body_util::Full::new(Bytes::from(body.to_owned())))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, val)
}

fn audit2_managed_entries(obj: &serde_json::Value) -> Vec<(String, String, String, bool)> {
    obj["metadata"]["managedFields"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|m| {
            (
                m["manager"].as_str().unwrap_or("").to_owned(),
                m["operation"].as_str().unwrap_or("").to_owned(),
                m["subresource"].as_str().unwrap_or("").to_owned(),
                m["time"].as_str().is_some_and(|t| !t.is_empty()),
            )
        })
        .collect()
}

/// Regression test for audit2 batch A2-B2 / X1 (PA-1, WV7, DL5, DL13, EK4, CD5)
/// through the shipped `SingleNodeServer` over real mTLS HTTPS:
/// * Discovery (`/apis/apps/v1`) advertises `deployments` and `deployments/status`.
/// * A fresh Deployment settles at `generation = 1`, `observedGeneration = 1`,
///   `revision = "1"`, with `kube-controller-manager` owning only `subresource: "status"`.
/// * A template update advances generation `1 -> 2` (not `2 -> 4`).
/// * All in-process controllers (Deployment, ReplicaSet, kubelet, bootstrap,
///   node) stamp upstream manager names (`kube-controller-manager`, `kubelet`,
///   `kube-apiserver`) and non-empty timestamps — never `""`.
/// * SSA conflicts name `"kube-controller-manager"` with subresource `"status"`.
/// * UA-less requests record manager `"unknown"` and SSA conflicts name `"unknown"`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit2_x1_deployment_generation_and_controller_field_managers() {
    let https_send = audit2_https_send;
    let managed_entries = audit2_managed_entries;

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let kc_yaml = std::fs::read_to_string(h.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let addr = h.local_addr();

    // 1. Discovery check through shipped HTTPS listener.
    let (code, disc) = https_send(
        addr,
        &kc,
        "GET",
        "/apis/apps/v1",
        None,
        Some("kubectl/v1.37.3"),
        "",
    )
    .await;
    assert_eq!(code, 200, "{disc}");
    let resources = disc["resources"].as_array().unwrap();
    assert!(resources.iter().any(|r| r["name"] == "deployments"));
    assert!(resources.iter().any(|r| r["name"] == "deployments/status"));

    // 2. Bootstrap & Node/Lease managers match upstream (`kube-apiserver`, `kubelet`, `kube-controller-manager`).
    let (code, ns_default) = https_send(
        addr,
        &kc,
        "GET",
        "/api/v1/namespaces/default",
        None,
        Some("kubectl/v1.37.3"),
        "",
    )
    .await;
    assert_eq!(code, 200);
    let ns_mf = managed_entries(&ns_default);
    assert!(
        ns_mf
            .iter()
            .any(|(m, op, _, has_t)| m == "kube-apiserver" && op == "Update" && *has_t),
        "default namespace must be managed by kube-apiserver with timestamp: {ns_mf:?}"
    );
    assert!(ns_mf.iter().all(|(m, ..)| !m.is_empty()), "{ns_mf:?}");

    let (code, svc_k8s) = https_send(
        addr,
        &kc,
        "GET",
        "/api/v1/namespaces/default/services/kubernetes",
        None,
        Some("kubectl/v1.37.3"),
        "",
    )
    .await;
    assert_eq!(code, 200);
    let svc_mf = managed_entries(&svc_k8s);
    assert!(
        svc_mf
            .iter()
            .any(|(m, op, _, has_t)| m == "kube-apiserver" && op == "Update" && *has_t),
        "kubernetes service must be managed by kube-apiserver with timestamp: {svc_mf:?}"
    );

    let (code, node) = https_send(
        addr,
        &kc,
        "GET",
        &format!("/api/v1/nodes/{}", h.node_name()),
        None,
        Some("kubectl/v1.37.3"),
        "",
    )
    .await;
    assert_eq!(code, 200);
    let node_mf = managed_entries(&node);
    assert!(
        node_mf
            .iter()
            .any(|(m, _, _, has_t)| m == "kubelet" && *has_t),
        "node must be managed by kubelet with timestamp: {node_mf:?}"
    );
    assert!(node_mf.iter().all(|(m, ..)| !m.is_empty()), "{node_mf:?}");

    // 3. Create Deployment over HTTPS and wait for controller sync.
    let dep_body = serde_json::json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": { "name": "web", "namespace": "default" },
        "spec": {
            "replicas": 1,
            "selector": { "matchLabels": { "app": "web" } },
            "template": {
                "metadata": { "labels": { "app": "web" } },
                "spec": { "containers": [{ "name": "c", "image": "busybox:v1" }] }
            }
        }
    })
    .to_string();
    let (code, created) = https_send(
        addr,
        &kc,
        "POST",
        "/apis/apps/v1/namespaces/default/deployments?fieldManager=kubectl-create",
        Some("application/json"),
        Some("kubectl/v1.37.3"),
        &dep_body,
    )
    .await;
    assert_eq!(code, 201, "{created}");
    assert_eq!(created["metadata"]["generation"], 1);

    let deadline = Instant::now() + Duration::from_secs(10);
    let settled = loop {
        let (c, d) = https_send(
            addr,
            &kc,
            "GET",
            "/apis/apps/v1/namespaces/default/deployments/web",
            None,
            Some("kubectl/v1.37.3"),
            "",
        )
        .await;
        assert_eq!(c, 200);
        if d["metadata"]["annotations"]["deployment.kubernetes.io/revision"] == "1"
            && d["status"]["observedGeneration"] == 1
        {
            break d;
        }
        assert!(Instant::now() < deadline, "deployment did not settle: {d}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(settled["metadata"]["generation"], 1);
    assert_eq!(settled["status"]["observedGeneration"], 1);
    let dep_mf = managed_entries(&settled);
    assert!(
        dep_mf
            .iter()
            .any(|(m, op, sub, has_t)| m == "kube-controller-manager"
                && op == "Update"
                && sub == "status"
                && *has_t),
        "deployment must have kube-controller-manager Update status with timestamp: {dep_mf:?}"
    );
    assert!(
        dep_mf
            .iter()
            .all(|(m, _, sub, _)| m != "kube-controller-manager" || sub == "status"),
        "deployment controller must not own main-resource fields: {dep_mf:?}"
    );
    assert!(dep_mf.iter().all(|(m, ..)| !m.is_empty()), "{dep_mf:?}");

    // ReplicaSet owned by kube-controller-manager with timestamp.
    let (code, rs_list) = https_send(
        addr,
        &kc,
        "GET",
        "/apis/apps/v1/namespaces/default/replicasets?labelSelector=app%3Dweb",
        None,
        Some("kubectl/v1.37.3"),
        "",
    )
    .await;
    assert_eq!(code, 200);
    let rss = rs_list["items"].as_array().unwrap();
    assert_eq!(rss.len(), 1, "{rs_list}");
    let rs_mf = managed_entries(&rss[0]);
    assert!(
        rs_mf
            .iter()
            .any(|(m, op, _, has_t)| m == "kube-controller-manager" && op == "Update" && *has_t),
        "replicaset must be managed by kube-controller-manager: {rs_mf:?}"
    );
    assert!(rs_mf.iter().all(|(m, ..)| !m.is_empty()), "{rs_mf:?}");

    // 4. SSA conflict against controller-owned revision annotation names the manager and subresource.
    let ssa_body = r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web","namespace":"default","annotations":{"deployment.kubernetes.io/revision":"7"}}}"#;
    let (code, ssa_resp) = https_send(
        addr,
        &kc,
        "PATCH",
        "/apis/apps/v1/namespaces/default/deployments/web?fieldManager=me",
        Some("application/apply-patch+yaml"),
        Some("kubectl/v1.37.3"),
        ssa_body,
    )
    .await;
    assert_eq!(code, 409, "{ssa_resp}");
    let msg = ssa_resp["message"].as_str().unwrap_or("");
    assert!(
        msg.contains(
            r#"conflict with "kube-controller-manager" with subresource "status" using apps/v1: .metadata.annotations.deployment.kubernetes.io/revision"#
        ),
        "unexpected SSA conflict message: {msg}"
    );

    // 5. Template change bumps generation 1 -> 2 (not 4), observedGeneration -> 2.
    // Re-read and retry PUT on 409 Conflict because Pod readiness updates can
    // legitimately advance `resourceVersion` after `observedGeneration == 1`.
    let deadline = Instant::now() + Duration::from_secs(10);
    let put_resp = loop {
        let (c, mut current) = https_send(
            addr,
            &kc,
            "GET",
            "/apis/apps/v1/namespaces/default/deployments/web",
            None,
            Some("kubectl/v1.37.3"),
            "",
        )
        .await;
        assert_eq!(c, 200, "{current}");
        current["spec"]["template"]["spec"]["containers"][0]["image"] =
            serde_json::json!("busybox:v2");
        let (code, resp) = https_send(
            addr,
            &kc,
            "PUT",
            "/apis/apps/v1/namespaces/default/deployments/web?fieldManager=kubectl-edit",
            Some("application/json"),
            Some("kubectl/v1.37.3"),
            &current.to_string(),
        )
        .await;
        if code == 200 {
            break resp;
        }
        assert!(
            code == 409 && Instant::now() < deadline,
            "unexpected PUT response ({code}): {resp}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert_eq!(put_resp["metadata"]["generation"], 2);

    let deadline = Instant::now() + Duration::from_secs(10);
    let settled2 = loop {
        let (c, d) = https_send(
            addr,
            &kc,
            "GET",
            "/apis/apps/v1/namespaces/default/deployments/web",
            None,
            Some("kubectl/v1.37.3"),
            "",
        )
        .await;
        assert_eq!(c, 200);
        if d["metadata"]["annotations"]["deployment.kubernetes.io/revision"] == "2"
            && d["status"]["observedGeneration"] == 2
        {
            break d;
        }
        assert!(
            Instant::now() < deadline,
            "deployment v2 did not settle: {d}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(settled2["metadata"]["generation"], 2);
    assert_eq!(settled2["status"]["observedGeneration"], 2);

    // 6. UA-less ConfigMap POST -> manager `"unknown"`, SSA conflict names `"unknown"`.
    let cm_body =
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"noua"},"data":{"a":"1"}}"#;
    let (code, cm_resp) = https_send(
        addr,
        &kc,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        Some("application/json"),
        None,
        cm_body,
    )
    .await;
    assert_eq!(code, 201, "{cm_resp}");
    let cm_mf = managed_entries(&cm_resp);
    assert_eq!(cm_mf.len(), 1, "{cm_mf:?}");
    assert_eq!(cm_mf[0].0, "unknown");
    assert_eq!(cm_mf[0].1, "Update");
    assert!(cm_mf[0].3, "timestamp must be populated: {cm_mf:?}");

    let cm_ssa =
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"noua"},"data":{"a":"2"}}"#;
    let (code, cm_conflict) = https_send(
        addr,
        &kc,
        "PATCH",
        "/api/v1/namespaces/default/configmaps/noua?fieldManager=other",
        Some("application/apply-patch+yaml"),
        Some("kubectl/v1.37.3"),
        cm_ssa,
    )
    .await;
    assert_eq!(code, 409, "{cm_conflict}");
    let cm_msg = cm_conflict["message"].as_str().unwrap_or("");
    assert!(
        cm_msg.contains(r#"conflict with "unknown" using v1: .data.a"#),
        "unexpected UA-less SSA conflict message: {cm_msg}"
    );

    h.shutdown().await.unwrap();
}

/// Regression test for audit2 X1 R2 P1: `default` ServiceAccounts match
/// upstream Kubernetes v1.37.3 (`pkg/controller/serviceaccount/serviceaccounts_controller.go:223`)
/// in both fields set and `managedFields`, on first boot AND after deletion and
/// controller recreation:
/// * Default policy (`automount_default_sa_token = true`): omits
///   `automountServiceAccountToken` and has no `managedFields` on first boot
///   and after recreation; dry-run SSA setting `automountServiceAccountToken: true`
///   returns `200 OK` (never `409 Conflict`).
/// * Explicit opt-out (`automount_default_sa_token = false`): sets
///   `automountServiceAccountToken: false` and attributes it to
///   `kube-controller-manager` (never `kube-apiserver`) on both first boot and
///   after recreation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit2_x1_default_serviceaccount_parity_first_boot_and_recreation() {
    fn normalize_sa(mut sa: serde_json::Value) -> serde_json::Value {
        if let Some(meta) = sa
            .get_mut("metadata")
            .and_then(serde_json::Value::as_object_mut)
        {
            meta.remove("uid");
            meta.remove("resourceVersion");
            meta.remove("creationTimestamp");
            if let Some(mfs) = meta
                .get_mut("managedFields")
                .and_then(serde_json::Value::as_array_mut)
            {
                for mf in mfs {
                    if let Some(obj) = mf.as_object_mut() {
                        assert!(
                            obj.get("time")
                                .and_then(serde_json::Value::as_str)
                                .is_some_and(|t| !t.is_empty()),
                            "managedFields entry must carry a timestamp: {obj:?}"
                        );
                        obj.remove("time");
                    }
                }
            }
        }
        sa
    }

    async fn wait_recreated_sa(
        addr: SocketAddr,
        kc: &rk_authn::AdminKubeconfig,
        old_uid: &str,
    ) -> serde_json::Value {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let (code, sa) = audit2_https_send(
                addr,
                kc,
                "GET",
                "/api/v1/namespaces/default/serviceaccounts/default",
                None,
                Some("kubectl/v1.37.3"),
                "",
            )
            .await;
            if code == 200
                && sa["metadata"]["uid"]
                    .as_str()
                    .is_some_and(|u| !u.is_empty() && u != old_uid)
            {
                return sa;
            }
            assert!(
                Instant::now() < deadline,
                "default/default ServiceAccount was not recreated (last status={code}, body={sa})"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    let ssa_body = serde_json::json!({
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": { "name": "default", "namespace": "default" },
        "automountServiceAccountToken": true
    })
    .to_string();

    // --- Part A: default shipped policy (upstream parity) ---
    {
        let dir = TempDir::new().unwrap();
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.enable_controllers = true;
        assert!(cfg.automount_default_sa_token);
        let h = SingleNodeServer::start(cfg).await.unwrap();
        let kc = rk_authn::AdminKubeconfig::parse_yaml(
            &std::fs::read_to_string(h.kubeconfig_path()).unwrap(),
        )
        .unwrap();
        let addr = h.local_addr();

        let (code, first_sa) = audit2_https_send(
            addr,
            &kc,
            "GET",
            "/api/v1/namespaces/default/serviceaccounts/default",
            None,
            Some("kubectl/v1.37.3"),
            "",
        )
        .await;
        assert_eq!(code, 200, "{first_sa}");
        assert!(
            first_sa.get("automountServiceAccountToken").is_none(),
            "first-boot default SA must omit automountServiceAccountToken: {first_sa}"
        );
        assert!(
            audit2_managed_entries(&first_sa).is_empty(),
            "first-boot default SA must have no managedFields: {first_sa}"
        );

        let (ssa_code, ssa_resp) = audit2_https_send(
            addr,
            &kc,
            "PATCH",
            "/api/v1/namespaces/default/serviceaccounts/default?fieldManager=sa-ssa-check&dryRun=All",
            Some("application/apply-patch+yaml"),
            Some("kubectl/v1.37.3"),
            &ssa_body,
        )
        .await;
        assert_eq!(
            ssa_code, 200,
            "dry-run SSA setting automountServiceAccountToken=true on first boot must return 200: {ssa_resp}"
        );
        assert_eq!(ssa_resp["automountServiceAccountToken"], true);

        let first_uid = first_sa["metadata"]["uid"].as_str().unwrap().to_owned();
        let (del_code, del_resp) = audit2_https_send(
            addr,
            &kc,
            "DELETE",
            "/api/v1/namespaces/default/serviceaccounts/default",
            None,
            Some("kubectl/v1.37.3"),
            "",
        )
        .await;
        assert_eq!(del_code, 200, "{del_resp}");

        let recreated_sa = wait_recreated_sa(addr, &kc, &first_uid).await;
        assert_eq!(
            normalize_sa(first_sa),
            normalize_sa(recreated_sa),
            "first-boot and controller-recreated default SA must be identical"
        );

        let (ssa_code2, ssa_resp2) = audit2_https_send(
            addr,
            &kc,
            "PATCH",
            "/api/v1/namespaces/default/serviceaccounts/default?fieldManager=sa-ssa-check&dryRun=All",
            Some("application/apply-patch+yaml"),
            Some("kubectl/v1.37.3"),
            &ssa_body,
        )
        .await;
        assert_eq!(
            ssa_code2, 200,
            "dry-run SSA setting automountServiceAccountToken=true after recreation must return 200: {ssa_resp2}"
        );

        h.shutdown().await.unwrap();
    }

    // --- Part B: explicit opt-out policy (`automount_default_sa_token = false`) ---
    {
        let dir = TempDir::new().unwrap();
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.enable_controllers = true;
        cfg.automount_default_sa_token = false;
        let h = SingleNodeServer::start(cfg).await.unwrap();
        let kc = rk_authn::AdminKubeconfig::parse_yaml(
            &std::fs::read_to_string(h.kubeconfig_path()).unwrap(),
        )
        .unwrap();
        let addr = h.local_addr();

        let (code, first_sa) = audit2_https_send(
            addr,
            &kc,
            "GET",
            "/api/v1/namespaces/default/serviceaccounts/default",
            None,
            Some("kubectl/v1.37.3"),
            "",
        )
        .await;
        assert_eq!(code, 200, "{first_sa}");
        assert_eq!(first_sa["automountServiceAccountToken"], false);
        let first_mf = audit2_managed_entries(&first_sa);
        assert_eq!(
            first_mf,
            vec![(
                "kube-controller-manager".to_owned(),
                "Update".to_owned(),
                String::new(),
                true
            )],
            "first-boot opt-out default SA must attribute automountServiceAccountToken to kube-controller-manager (not kube-apiserver): {first_sa}"
        );

        let first_uid = first_sa["metadata"]["uid"].as_str().unwrap().to_owned();
        let (del_code, del_resp) = audit2_https_send(
            addr,
            &kc,
            "DELETE",
            "/api/v1/namespaces/default/serviceaccounts/default",
            None,
            Some("kubectl/v1.37.3"),
            "",
        )
        .await;
        assert_eq!(del_code, 200, "{del_resp}");

        let recreated_sa = wait_recreated_sa(addr, &kc, &first_uid).await;
        assert_eq!(
            normalize_sa(first_sa),
            normalize_sa(recreated_sa),
            "opt-out first-boot and controller-recreated default SA must be identical"
        );

        h.shutdown().await.unwrap();
    }
}

/// Audit2 Watch R2 P1-1 + P2-b on the shipped `rustkube-server-single` HTTPS
/// pump (`https.rs`):
/// 1. A watch with `timeoutSeconds=10` and churn in another namespace emits
///    a pre-deadline `BOOKMARK` (~2 s before deadline) carrying the head RV
///    (`cache_watcher.go:261`, `reflector.go:588,1058`).
/// 2. A future-RV WatchList keeps its original `timeoutSeconds` budget
///    instead of re-arming a full timeout after freshness resolves
///    (`get.go:281`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_r2_https_pre_deadline_bookmark_and_watchlist_budget() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "watch-r2-node".to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let ca = handle.pki().ca_cert_pem().to_owned();
    let kc = handle.pki().admin_kubeconfig(handle.server_url());
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());

    let quiet_ns = "watch-r2-quiet";
    let busy_ns = "watch-r2-busy";
    for ns in [quiet_ns, busy_ns] {
        let mut n = Namespace::default();
        n.metadata.name = ns.to_owned();
        remote
            .create_typed(&ctx, &NsObj(n), &CreateOptions::default())
            .await
            .unwrap();
    }
    let mk_cm = |ns: &str, name: &str| {
        let mut c = ConfigMap::default();
        c.metadata.namespace = ns.to_owned();
        c.metadata.name = name.to_owned();
        CmObj(c)
    };
    let seed = remote
        .create_typed(&ctx, &mk_cm(quiet_ns, "seed"), &CreateOptions::default())
        .await
        .unwrap();
    let rv0 = seed.0.metadata.resource_version.clone();

    // Churn in busy_ns so the store head advances past rv0.
    let mut head = rv0.clone();
    for i in 0..5 {
        let created = remote
            .create_typed(
                &ctx,
                &mk_cm(busy_ns, &format!("b{i}")),
                &CreateOptions::default(),
            )
            .await
            .unwrap();
        head = created.0.metadata.resource_version;
    }
    assert_ne!(head, rv0);

    // 1. P1-1: pre-deadline bookmark on timeoutSeconds=10 over real HTTPS.
    let started = Instant::now();
    let path = format!(
        "/api/v1/namespaces/{quiet_ns}/configmaps?watch=true&allowWatchBookmarks=true&resourceVersion={rv0}&timeoutSeconds=10"
    );
    let (code, body) = raw_https_get(
        addr,
        &path,
        &ca,
        Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str())),
    )
    .await;
    let elapsed = started.elapsed();
    assert_eq!(code, 200, "{body}");
    let evs: Vec<serde_json::Value> = body
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let bm = evs
        .iter()
        .find(|e| e["type"] == "BOOKMARK")
        .unwrap_or_else(|| panic!("P1-1: expected pre-deadline BOOKMARK in {evs:?}"));
    let bm_rv: u64 = bm["object"]["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let head_u64: u64 = head.parse().unwrap();
    assert!(
        bm_rv >= head_u64,
        "pre-deadline bookmark RV {bm_rv} < head {head_u64}"
    );
    assert!(
        elapsed >= Duration::from_millis(9500) && elapsed < Duration::from_secs(14),
        "expected ~10s watch lifetime, got {elapsed:?}"
    );

    // 2. P2-b: future-RV WatchList keeps original 3s budget after 1.5s wait.
    let cur_cm = remote
        .create_typed(&ctx, &mk_cm(busy_ns, "wl-seed"), &CreateOptions::default())
        .await
        .unwrap();
    let cur_rv: u64 = cur_cm.0.metadata.resource_version.parse().unwrap();
    let target = cur_rv + 1;

    let remote_w = remote.clone();
    let ctx_w = ctx.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let _ignored = remote_w
            .create_typed(
                &ctx_w,
                &mk_cm(busy_ns, "wl-bump"),
                &CreateOptions::default(),
            )
            .await;
    });

    let wl_started = Instant::now();
    let wl_path = format!(
        "/api/v1/namespaces/{busy_ns}/configmaps?watch=true&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan&resourceVersion={target}&timeoutSeconds=3"
    );
    let (wl_code, wl_body) = raw_https_get(
        addr,
        &wl_path,
        &ca,
        Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str())),
    )
    .await;
    let wl_elapsed = wl_started.elapsed();
    assert_eq!(wl_code, 200, "{wl_body}");
    assert!(
        wl_body.contains("k8s.io/initial-events-end"),
        "WatchList should emit initial-events-end: {wl_body}"
    );
    assert!(
        wl_elapsed >= Duration::from_millis(2700) && wl_elapsed < Duration::from_millis(3900),
        "P2-b: HTTPS WatchList re-armed timeout instead of keeping 3s budget ({wl_elapsed:?})"
    );

    handle.shutdown().await.unwrap();
}

/// Audit2 Watch R2 P1-2: an idle namespace-scoped `rk-informer` running over
/// the shipped `SingleNodeServer`'s in-process `Loopback` transport receives
/// progress bookmarks while other namespaces churn and reconnects cleanly
/// without relisting.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_r2_loopback_informer_advances_rv_via_periodic_bookmarks() {
    use rk_informer::{InformerConfig, SharedIndexInformer, ShutdownController};

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "watch-r2-lb-node".to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let client = handle.loopback();
    let ctx = RequestContext::new(Identity::apiserver());

    for ns in ["lb-quiet", "lb-busy"] {
        let mut n = Namespace::default();
        n.metadata.name = ns.to_owned();
        client
            .create_typed(&ctx, &NsObj(n), &CreateOptions::default())
            .await
            .unwrap();
    }
    let mk_cm = |ns: &str, name: &str| {
        let mut c = ConfigMap::default();
        c.metadata.namespace = ns.to_owned();
        c.metadata.name = name.to_owned();
        CmObj(c)
    };
    client
        .create_typed(&ctx, &mk_cm("lb-quiet", "seed"), &CreateOptions::default())
        .await
        .unwrap();

    let inf_cfg = InformerConfig::new()
        .with_scope(NamespaceScope::Namespaced("lb-quiet".to_owned()))
        .with_watch_timeout_seconds(5)
        .with_request_context(ctx.clone());
    let informer = SharedIndexInformer::<CmObj>::new(inf_cfg).unwrap();
    let stop = ShutdownController::new();
    let inf_task = {
        let informer = informer.clone();
        let client = client.clone();
        let signal = stop.signal();
        tokio::spawn(async move { Box::pin(informer.run(&client, signal)).await })
    };

    let sync_deadline = Instant::now() + Duration::from_secs(5);
    while !informer.has_synced() && Instant::now() < sync_deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(informer.has_synced(), "informer failed to sync");

    // Churn in lb-busy so the store head advances well past the informer's
    // initial list RV while lb-quiet stays completely idle.
    for i in 0..10 {
        client
            .create_typed(
                &ctx,
                &mk_cm("lb-busy", &format!("b{i}")),
                &CreateOptions::default(),
            )
            .await
            .unwrap();
    }

    // Wait for the loopback watch bookmark (~3s pre-deadline on 5s timeout)
    // and clean watch reconnect (~5s) with zero relists.
    let bm_deadline = Instant::now() + Duration::from_secs(8);
    while informer.stats().bookmarks_received == 0 && Instant::now() < bm_deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        informer.stats().bookmarks_received >= 1,
        "P1-2: idle loopback informer received no bookmarks: {:?}",
        informer.stats()
    );
    let reconn_deadline = Instant::now() + Duration::from_secs(6);
    while informer.stats().watches < 2 && Instant::now() < reconn_deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let st = informer.stats();
    assert!(st.watches >= 2, "expected watch reconnect: {st:?}");
    assert_eq!(st.relists, 0, "expected zero relists: {st:?}");

    client
        .create_typed(&ctx, &mk_cm("lb-quiet", "after"), &CreateOptions::default())
        .await
        .unwrap();
    let lister = informer.lister();
    let live_deadline = Instant::now() + Duration::from_secs(5);
    while lister.get("lb-quiet", "after").is_none() && Instant::now() < live_deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(lister.get("lb-quiet", "after").is_some());

    stop.shutdown();
    let _ignored = inf_task.await;
    handle.shutdown().await.unwrap();
}

/// Build-graph node `rk-apiserver-node-proxy` through the shipped server.
mod node_proxy;

/// A TLS connection (ALPN `http/1.1`) to the server at `addr`, verified
/// against `ca_pem` as `localhost`, optionally with a client certificate.
async fn tls_connect_h1(
    addr: SocketAddr,
    ca_pem: &str,
    client_cert_pem: Option<(&str, &str)>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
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
    connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Built-in metrics.k8s.io/v1beta1 (`node_metrics`, build-graph `rk-metrics-api`)
// ---------------------------------------------------------------------------

/// The shipped server serves `metrics.k8s.io/v1beta1` end to end over HTTPS:
/// discovery, live `NodeMetrics` of the local node (host cgroup v2 root),
/// exact `--fake-runtime` `PodMetrics` (requests as usage), RBAC `403` for a
/// user without metrics access, and `--no-metrics-api` removes the group.
/// The built-in group is opt-in (`--enable-metrics-api`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metrics_api_serves_node_and_pod_metrics_over_https() {
    const GV: &str = "/apis/metrics.k8s.io/v1beta1";
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "metrics-node".to_owned();
    cfg.enable_metrics_api = true;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let admin = handle
        .pki()
        .issue_client_cert("metrics-admin", vec!["system:masters".to_owned()])
        .unwrap();
    let admin = (admin.cert_pem.clone(), admin.key_pem.to_string());
    let admin = Some((admin.0.as_str(), admin.1.as_str()));
    let get_json = |path: String| {
        let ca_pem = ca_pem.clone();
        async move {
            let (code, body) = raw_https_get(addr, &path, &ca_pem, admin).await;
            (
                code,
                serde_json::from_str::<serde_json::Value>(&body).unwrap_or_default(),
            )
        }
    };

    let (code, apis) = get_json("/apis".to_owned()).await;
    assert_eq!(code, 200);
    assert!(
        apis["groups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["name"] == "metrics.k8s.io"
                && g["preferredVersion"]["version"] == "v1beta1"),
        "metrics.k8s.io missing from /apis: {apis}"
    );
    let (code, rl) = get_json(GV.to_owned()).await;
    assert_eq!(code, 200, "{rl}");
    let names: Vec<_> = rl["resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(names, ["nodes", "pods"]);

    // A pod with requests: the fake runtime reports them as its usage.
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let mut pod = sample_pod("default", "metered");
    let mut requests = BTreeMap::new();
    requests.insert("cpu".to_owned(), Quantity::parse("300m").unwrap());
    requests.insert("memory".to_owned(), Quantity::parse("48Mi").unwrap());
    if let Some(c) = pod.0.spec.containers.as_mut().and_then(|c| c.first_mut()) {
        c.resources.requests = Some(requests);
    }
    remote
        .create_typed(&ctx, &pod, &CreateOptions::default())
        .await
        .unwrap();
    wait_for_pod_running(&remote, &ctx, "default", "metered", Duration::from_secs(20)).await;

    let deadline = Instant::now() + Duration::from_secs(30);
    let pm = loop {
        let (code, pm) = get_json(format!("{GV}/namespaces/default/pods/metered")).await;
        if code == 200 {
            break pm;
        }
        assert!(Instant::now() < deadline, "no PodMetrics: {code} {pm}");
        tokio::time::sleep(Duration::from_millis(250)).await;
    };
    assert_eq!(pm["kind"], "PodMetrics");
    let usage = &pm["containers"][0]["usage"];
    assert_eq!(pm["containers"][0]["name"], "app");
    let q = |v: &serde_json::Value| Quantity::parse(v.as_str().unwrap()).unwrap();
    assert_eq!(q(&usage["cpu"]).as_milli_i64(), Some(300), "{pm}");
    assert_eq!(q(&usage["memory"]).as_bytes_i64(), Some(48 << 20), "{pm}");

    let (code, nm) = get_json(format!("{GV}/nodes/metrics-node")).await;
    assert_eq!(code, 200, "{nm}");
    assert_eq!(nm["kind"], "NodeMetrics");
    assert!(
        q(&nm["usage"]["memory"]).as_bytes_i64().unwrap() > 0,
        "{nm}"
    );
    let (code, list) = get_json(format!("{GV}/pods?labelSelector=absent%3Dx")).await;
    assert_eq!(
        (code, list["items"].as_array().map(Vec::len)),
        (200, Some(0))
    );

    // No metrics RBAC: 403 Forbidden.
    let bob = handle
        .pki()
        .issue_client_cert("metrics-bob", vec!["system:authenticated".to_owned()])
        .unwrap();
    let bob_key = bob.key_pem.to_string();
    for path in [
        format!("{GV}/nodes"),
        format!("{GV}/namespaces/default/pods"),
    ] {
        let (code, body) =
            raw_https_get(addr, &path, &ca_pem, Some((&bob.cert_pem, &bob_key))).await;
        assert_eq!(code, 403, "{path}: {body}");
        assert!(body.contains("metrics.k8s.io"), "{body}");
    }
    handle.shutdown().await.unwrap();

    // `--no-metrics-api`: the group is not served.
    let dir2 = TempDir::new().unwrap();
    let mut cfg2 = ServerConfig::for_tests(dir2.path());
    cfg2.storage = StorageMode::Ephemeral;
    cfg2.enable_metrics_api = false;
    let h2 = SingleNodeServer::start(cfg2).await.unwrap();
    let ca2 = h2.pki().ca_cert_pem().to_owned();
    let a2 = h2
        .pki()
        .issue_client_cert("metrics-admin", vec!["system:masters".to_owned()])
        .unwrap();
    let a2_key = a2.key_pem.to_string();
    let (code, body) = raw_https_get(
        h2.local_addr(),
        "/apis",
        &ca2,
        Some((&a2.cert_pem, &a2_key)),
    )
    .await;
    assert_eq!(code, 200);
    assert!(!body.contains("metrics.k8s.io"), "{body}");
    let (code, _) = raw_https_get(h2.local_addr(), GV, &ca2, Some((&a2.cert_pem, &a2_key))).await;
    assert_eq!(code, 404);
    h2.shutdown().await.unwrap();
}

// ---------------------------------------------------------------------------
// metrics.k8s.io R2 (Astra R1 P1 #1 / #3): yielding to a user APIService,
// native sidecars / init / ephemeral containers in PodMetrics
// ---------------------------------------------------------------------------

/// Standard base64 (RFC 4648, padded) for an `APIService` `caBundle`.
fn base64_std(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                out.push(char::from(A[((n >> shift) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[test]
fn base64_std_matches_rfc4648_vectors() {
    for (raw, enc) in [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ] {
        assert_eq!(base64_std(raw.as_bytes()), enc);
    }
}

/// A metrics-server stand-in: HTTPS with a certificate for
/// `metrics-server.kube-system.svc` from its own CA, serving the
/// group-version document, a `NodeMetricsList` of `remote-node` and OpenAPI;
/// it records every proxied `X-Remote-User` with the path.
struct MockMetricsServer {
    addr: SocketAddr,
    ca_pem: String,
    seen: Arc<std::sync::Mutex<Vec<(String, String)>>>,
    task: tokio::task::JoinHandle<()>,
}

const MOCK_GV: &str = "/apis/metrics.k8s.io/v1beta1";

fn mock_metrics_reply(path: &str) -> (u16, serde_json::Value) {
    let res = |name: &str, kind: &str, namespaced: bool| {
        serde_json::json!({"name": name, "singularName": "", "namespaced": namespaced,
            "kind": kind, "verbs": ["get", "list"], "categories": ["remote"]})
    };
    match path {
        MOCK_GV => (
            200,
            serde_json::json!({"kind": "APIResourceList", "apiVersion": "v1",
                "groupVersion": "metrics.k8s.io/v1beta1",
                "resources": [res("nodes", "NodeMetrics", false), res("pods", "PodMetrics", true)]}),
        ),
        "/apis/metrics.k8s.io/v1beta1/nodes" => (
            200,
            serde_json::json!({"kind": "NodeMetricsList", "apiVersion": "metrics.k8s.io/v1beta1",
                "metadata": {},
                "items": [{"metadata": {"name": "remote-node",
                                        "creationTimestamp": "2026-12-06T00:00:00Z"},
                           "timestamp": "2026-12-06T00:00:00Z", "window": "20s",
                           "usage": {"cpu": "7m", "memory": "7Mi"}}]}),
        ),
        "/openapi/v2" => (
            200,
            serde_json::json!({"swagger": "2.0",
                "info": {"title": "metrics-server", "version": "v0.7"},
                "paths": {}, "definitions": {}}),
        ),
        "/openapi/v3" => (200, serde_json::json!({"paths": {}})),
        _ => (
            404,
            serde_json::json!({"kind": "Status", "apiVersion": "v1", "status": "Failure",
                "reason": "NotFound", "code": 404}),
        ),
    }
}

/// The mock's `virtctl console`-like subresource: a `websocket` upgrade
/// is answered `101` and the upgraded stream greets the client, then
/// echoes every chunk back upper-cased (both directions observable).
const MOCK_CONSOLE: &str = "/apis/metrics.k8s.io/v1beta1/namespaces/default/pods/vm/console";
const MOCK_CONSOLE_GREETING: &[u8] = b"console-ready\n";

fn mock_upgrade_echo(
    mut req: Request<hyper::body::Incoming>,
) -> Option<hyper::Response<http_body_util::Full<Bytes>>> {
    let websocket = req
        .headers()
        .get(http::header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    if !websocket || req.uri().path() != MOCK_CONSOLE {
        return None;
    }
    let on = hyper::upgrade::on(&mut req);
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let Ok(up) = on.await else {
            return;
        };
        let mut io = TokioIo::new(up);
        if io.write_all(MOCK_CONSOLE_GREETING).await.is_err() {
            return;
        }
        let mut buf = [0u8; 1024];
        loop {
            let n = match io.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            let Some(chunk) = buf.get(..n) else {
                return;
            };
            if io.write_all(&chunk.to_ascii_uppercase()).await.is_err() {
                return;
            }
        }
    });
    Some(
        hyper::Response::builder()
            .status(101)
            .header(http::header::CONNECTION, "Upgrade")
            .header(http::header::UPGRADE, "websocket")
            .body(http_body_util::Full::new(Bytes::new()))
            .unwrap(),
    )
}

impl MockMetricsServer {
    async fn start() -> Self {
        let ca = rk_authn::ClusterCa::generate(
            &rk_authn::CaBootstrapConfig {
                common_name: "mock-metrics-server-ca".to_owned(),
                organization: None,
                ..rk_authn::CaBootstrapConfig::default()
            },
            &rk_authn::SystemClock,
        )
        .unwrap();
        let leaf = ca
            .sign_leaf(
                &rk_authn::LeafCertSpec::server(
                    "metrics-server",
                    vec!["metrics-server.kube-system.svc".to_owned()],
                    Vec::new(),
                ),
                &rk_authn::SystemClock,
            )
            .unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(leaf.cert_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.key_pkcs8_der.to_vec())),
            )
            .unwrap();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let log = Arc::clone(&log);
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let svc =
                        hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                            let log = Arc::clone(&log);
                            async move {
                                let user = req
                                    .headers()
                                    .get("x-remote-user")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or_default()
                                    .to_owned();
                                let path = req.uri().path().to_owned();
                                log.lock().unwrap().push((user, path.clone()));
                                if let Some(resp) = mock_upgrade_echo(req) {
                                    return Ok(resp);
                                }
                                let (code, body) = mock_metrics_reply(&path);
                                Ok::<_, std::convert::Infallible>(
                                    hyper::Response::builder()
                                        .status(code)
                                        .header("content-type", "application/json")
                                        .body(http_body_util::Full::new(Bytes::from(
                                            body.to_string(),
                                        )))
                                        .unwrap(),
                                )
                            }
                        });
                    let _served = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), svc)
                        .with_upgrades()
                        .await;
                });
            }
        });
        Self {
            addr,
            ca_pem: ca.cert_pem().to_owned(),
            seen,
            task,
        }
    }

    fn saw(&self, user: &str, path: &str) -> bool {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .any(|(u, p)| u == user && p == path)
    }
}

impl Drop for MockMetricsServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The names of a `*List` document's items.
fn item_names(v: &serde_json::Value) -> Vec<String> {
    v["items"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|i| i["metadata"]["name"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// Astra R1 P1 #1: the SHIPPED server's aggregation layer lets a user
/// `v1beta1.metrics.k8s.io` APIService (metrics-server) take the built-in
/// metrics API over through the real HTTPS listener — requests proxied with
/// the caller's identity, discovery from the extension — and deleting the
/// APIService restores built-in serving. `--no-aggregation` removes
/// `apiregistration.k8s.io`. Both servers opt in to the built-in
/// (`--enable-metrics-api`; default off).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metrics_apiservice_takes_over_and_restores_builtin_over_https() {
    const APISERVICE: &str = "/apis/apiregistration.k8s.io/v1/apiservices/v1beta1.metrics.k8s.io";
    const NODES: &str = "/apis/metrics.k8s.io/v1beta1/nodes";
    let ext = MockMetricsServer::start().await;
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "agg-node".to_owned();
    cfg.enable_metrics_api = true;
    // Upstream endpoint resolution never dials loopback; the mock listens
    // there, so the Service resolves statically (the Service must exist).
    cfg.aggregation_resolver = Some(Arc::new(rk_apiserver::StaticResolver::new().with(
        "kube-system",
        "metrics-server",
        rk_apiserver::Target {
            host: "127.0.0.1".to_owned(),
            port: ext.addr.port(),
        },
    )));
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let admin = handle
        .pki()
        .issue_client_cert("metrics-admin", vec!["system:masters".to_owned()])
        .unwrap();
    let admin_key = admin.key_pem.to_string();
    let admin = Some((admin.cert_pem.as_str(), admin_key.as_str()));
    let get = |path: &'static str| {
        let ca_pem = ca_pem.clone();
        async move {
            let (code, body) = raw_https_get(addr, path, &ca_pem, admin).await;
            (
                code,
                serde_json::from_str::<serde_json::Value>(&body).unwrap_or_default(),
            )
        }
    };
    let wait = |what: &'static str, path: &'static str, want: &'static str| {
        let get = &get;
        async move {
            let deadline = Instant::now() + Duration::from_secs(45);
            loop {
                let (code, v) = get(path).await;
                if code == 200 && item_names(&v) == [want] {
                    return v;
                }
                assert!(
                    Instant::now() < deadline,
                    "{what}: GET {path} never listed {want}: {code} {v}"
                );
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
    };

    // The aggregation layer is served, and the built-in metrics API is its
    // local, automanaged `onstart` APIService.
    let (code, apis) = get("/apis").await;
    assert_eq!(code, 200);
    assert!(
        apis["groups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["name"] == "apiregistration.k8s.io"),
        "{apis}"
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    let local = loop {
        let (code, a) = get(APISERVICE).await;
        let available = a["status"]["conditions"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|c| c["type"] == "Available" && c["status"] == "True" && c["reason"] == "Local");
        if code == 200 && available {
            break a;
        }
        assert!(Instant::now() < deadline, "no local APIService: {code} {a}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    assert_eq!(
        local["metadata"]["labels"]["kube-aggregator.kubernetes.io/automanaged"],
        "onstart"
    );
    assert!(
        local["spec"]
            .get("service")
            .is_none_or(serde_json::Value::is_null)
    );
    wait("built-in", NODES, "agg-node").await;

    // metrics-server's Service + APIService take the group-version over.
    let svc = serde_json::json!({"apiVersion": "v1", "kind": "Service",
        "metadata": {"name": "metrics-server", "namespace": "kube-system"},
        "spec": {"ports": [{"name": "https", "port": 443, "targetPort": 4443}]}});
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/kube-system/services",
        &ca_pem,
        admin,
        &svc.to_string(),
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let mut a = local.clone();
    a["metadata"]["labels"]["k8s-app"] = serde_json::json!("metrics-server");
    a["spec"]["service"] =
        serde_json::json!({"namespace": "kube-system", "name": "metrics-server", "port": 443});
    a["spec"]["caBundle"] = serde_json::json!(base64_std(ext.ca_pem.as_bytes()));
    let (code, body) = raw_https_http1_write(
        addr,
        "PUT",
        APISERVICE,
        "application/json",
        &ca_pem,
        admin,
        &a.to_string(),
    )
    .await;
    assert_eq!(code, 200, "{body}");
    wait("takeover", NODES, "remote-node").await;
    assert!(
        ext.saw("metrics-admin", NODES),
        "proxied as the caller: {:?}",
        ext.seen.lock().unwrap()
    );
    let (code, rl) = get(MOCK_GV).await;
    assert_eq!(code, 200, "{rl}");
    assert_eq!(
        rl["resources"][0]["categories"],
        serde_json::json!(["remote"])
    );
    // The availability controller marks it `Passed` (asynchronously: the
    // route switches as soon as the spec names the Service).
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let (code, a) = get(APISERVICE).await;
        let passed = a["status"]["conditions"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|c| c["type"] == "Available" && c["status"] == "True" && c["reason"] == "Passed");
        if code == 200 && passed {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "never Available/Passed: {code} {a}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    // Deleting the APIService hands the group-version back to the built-in.
    let (code, body) = raw_https_request(addr, "DELETE", APISERVICE, &ca_pem, admin, &[])
        .await
        .unwrap();
    assert_eq!(code, 200, "{body}");
    wait("restored", NODES, "agg-node").await;
    let (code, rl) = get(MOCK_GV).await;
    assert_eq!(code, 200, "{rl}");
    assert!(
        rl["resources"].as_array().unwrap().iter().all(|r| r
            .get("categories")
            .is_none_or(|c| c != &serde_json::json!(["remote"]))),
        "{rl}"
    );
    handle.shutdown().await.unwrap();

    // `--no-aggregation`: no apiregistration.k8s.io, metrics still built in.
    let dir2 = TempDir::new().unwrap();
    let mut cfg2 = ServerConfig::for_tests(dir2.path());
    cfg2.storage = StorageMode::Ephemeral;
    cfg2.enable_aggregation = false;
    cfg2.enable_metrics_api = true;
    let h2 = SingleNodeServer::start(cfg2).await.unwrap();
    let ca2 = h2.pki().ca_cert_pem().to_owned();
    let a2 = h2
        .pki()
        .issue_client_cert("metrics-admin", vec!["system:masters".to_owned()])
        .unwrap();
    let a2_key = a2.key_pem.to_string();
    let (code, body) = raw_https_get(
        h2.local_addr(),
        "/apis",
        &ca2,
        Some((&a2.cert_pem, &a2_key)),
    )
    .await;
    assert_eq!(code, 200);
    assert!(!body.contains("apiregistration.k8s.io"), "{body}");
    assert!(body.contains("metrics.k8s.io"), "{body}");
    h2.shutdown().await.unwrap();
}

/// Astra R2 P1 #3: an aggregated APIService answering `101 Switching
/// Protocols` (a `virtctl console`-like WebSocket subresource) gets a
/// working bidirectional stream through the SHIPPED HTTPS listener — Hyper
/// serves the client connection with upgrades, so the proxy can splice it
/// to the extension's upgraded connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aggregated_apiservice_websocket_upgrade_is_spliced_over_https() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    const APISERVICE: &str = "/apis/apiregistration.k8s.io/v1/apiservices/v1beta1.metrics.k8s.io";
    const NODES: &str = "/apis/metrics.k8s.io/v1beta1/nodes";
    let ext = MockMetricsServer::start().await;
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "upgrade-node".to_owned();
    // Takes over the built-in's local `onstart` APIService (opt-in).
    cfg.enable_metrics_api = true;
    cfg.aggregation_resolver = Some(Arc::new(rk_apiserver::StaticResolver::new().with(
        "kube-system",
        "metrics-server",
        rk_apiserver::Target {
            host: "127.0.0.1".to_owned(),
            port: ext.addr.port(),
        },
    )));
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let admin = handle
        .pki()
        .issue_client_cert("console-admin", vec!["system:masters".to_owned()])
        .unwrap();
    let admin_key = admin.key_pem.to_string();
    let admin = Some((admin.cert_pem.as_str(), admin_key.as_str()));

    // Hand `v1beta1.metrics.k8s.io` to the mock extension.
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut local = loop {
        let (code, body) = raw_https_get(addr, APISERVICE, &ca_pem, admin).await;
        if code == 200 {
            break serde_json::from_str::<serde_json::Value>(&body).unwrap();
        }
        assert!(
            Instant::now() < deadline,
            "no local APIService: {code} {body}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let svc = serde_json::json!({"apiVersion": "v1", "kind": "Service",
        "metadata": {"name": "metrics-server", "namespace": "kube-system"},
        "spec": {"ports": [{"name": "https", "port": 443, "targetPort": 4443}]}});
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/kube-system/services",
        &ca_pem,
        admin,
        &svc.to_string(),
    )
    .await;
    assert_eq!(code, 201, "{body}");
    local["spec"]["service"] =
        serde_json::json!({"namespace": "kube-system", "name": "metrics-server", "port": 443});
    local["spec"]["caBundle"] = serde_json::json!(base64_std(ext.ca_pem.as_bytes()));
    let (code, body) = raw_https_http1_write(
        addr,
        "PUT",
        APISERVICE,
        "application/json",
        &ca_pem,
        admin,
        &local.to_string(),
    )
    .await;
    assert_eq!(code, 200, "{body}");
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        let (code, body) = raw_https_get(addr, NODES, &ca_pem, admin).await;
        let v = serde_json::from_str::<serde_json::Value>(&body).unwrap_or_default();
        if code == 200 && item_names(&v) == ["remote-node"] {
            break;
        }
        assert!(Instant::now() < deadline, "never proxied: {code} {body}");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    // The WebSocket handshake through the shipped HTTPS listener.
    let tls = tls_connect_h1(addr, &ca_pem, admin).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ignored = conn.with_upgrades().await;
    });
    let req = Request::builder()
        .method("GET")
        .uri(MOCK_CONSOLE)
        .header("host", format!("127.0.0.1:{}", addr.port()))
        .header(http::header::CONNECTION, "Upgrade")
        .header(http::header::UPGRADE, "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = tokio::time::timeout(Duration::from_secs(15), sender.send_request(req))
        .await
        .expect("101 in time")
        .unwrap();
    assert_eq!(resp.status().as_u16(), 101, "{:?}", resp.headers());
    assert_eq!(
        resp.headers()
            .get(http::header::UPGRADE)
            .and_then(|v| v.to_str().ok()),
        Some("websocket")
    );
    let upgraded = tokio::time::timeout(Duration::from_secs(15), hyper::upgrade::on(resp))
        .await
        .expect("upgrade in time")
        .expect("client connection upgraded");
    let mut io = TokioIo::new(upgraded);
    let io_deadline = Duration::from_secs(15);

    // Backend → client first (unprompted), then client → backend → client,
    // twice: the splice carries both directions for the stream's lifetime.
    let mut greeting = vec![0u8; MOCK_CONSOLE_GREETING.len()];
    tokio::time::timeout(io_deadline, io.read_exact(&mut greeting))
        .await
        .expect("greeting in time")
        .unwrap();
    assert_eq!(greeting, MOCK_CONSOLE_GREETING);
    for msg in [&b"ping-1"[..], &b"console input 2"[..]] {
        io.write_all(msg).await.unwrap();
        io.flush().await.unwrap();
        let mut echo = vec![0u8; msg.len()];
        tokio::time::timeout(io_deadline, io.read_exact(&mut echo))
            .await
            .expect("echo in time")
            .unwrap();
        assert_eq!(echo, msg.to_ascii_uppercase());
    }
    assert!(
        ext.saw("console-admin", MOCK_CONSOLE),
        "upgrade proxied as the caller: {:?}",
        ext.seen.lock().unwrap()
    );
    drop(io);
    handle.shutdown().await.unwrap();
}

/// B1 regression: the built-in `metrics.k8s.io/v1beta1` is OFF by default.
/// The default `ServerConfig` keeps `metrics.k8s.io` out of `/apis`,
/// OpenAPI v2 / v3 and the APIService list (no local `onstart`
/// `v1beta1.metrics.k8s.io`), so an external metrics-server `APIService`
/// is created (not taken over) and served purely through the aggregation
/// layer — `Available=True/Passed`, never `MissingEndpoints` — and deleting
/// it removes the group again. Opting in (`enable_metrics_api = true`,
/// `--enable-metrics-api`) serves the built-in group.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metrics_api_is_off_by_default_and_external_apiservice_owns_the_group() {
    const APISERVICES: &str = "/apis/apiregistration.k8s.io/v1/apiservices";
    const APISERVICE: &str = "/apis/apiregistration.k8s.io/v1/apiservices/v1beta1.metrics.k8s.io";
    const NODES: &str = "/apis/metrics.k8s.io/v1beta1/nodes";
    let has_metrics_group = |apis: &serde_json::Value| {
        apis["groups"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|g| g["name"] == "metrics.k8s.io")
    };
    let ext = MockMetricsServer::start().await;
    let dir = TempDir::new().unwrap();
    assert!(!ServerConfig::new(dir.path()).enable_metrics_api);
    let mut cfg = ServerConfig::for_tests(dir.path());
    assert!(!cfg.enable_metrics_api, "built-in metrics.k8s.io is opt-in");
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "default-node".to_owned();
    cfg.aggregation_resolver = Some(Arc::new(rk_apiserver::StaticResolver::new().with(
        "kube-system",
        "metrics-server",
        rk_apiserver::Target {
            host: "127.0.0.1".to_owned(),
            port: ext.addr.port(),
        },
    )));
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let admin = handle
        .pki()
        .issue_client_cert("metrics-admin", vec!["system:masters".to_owned()])
        .unwrap();
    let admin_key = admin.key_pem.to_string();
    let admin = Some((admin.cert_pem.as_str(), admin_key.as_str()));
    let get = |path: &'static str| {
        let ca_pem = ca_pem.clone();
        async move {
            let (code, body) = raw_https_get(addr, path, &ca_pem, admin).await;
            (
                code,
                serde_json::from_str::<serde_json::Value>(&body).unwrap_or_default(),
            )
        }
    };

    // Autoregistration has run (`v1.apps` is local), yet there is no local
    // `v1beta1.metrics.k8s.io` and the group is in no discovery document.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let (code, _) = get("/apis/apiregistration.k8s.io/v1/apiservices/v1.apps").await;
        if code == 200 {
            break;
        }
        assert!(Instant::now() < deadline, "no local v1.apps: {code}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let (code, list) = get(APISERVICES).await;
    assert_eq!(code, 200, "{list}");
    assert!(
        !item_names(&list)
            .iter()
            .any(|n| n == "v1beta1.metrics.k8s.io"),
        "{list}"
    );
    let (code, a) = get(APISERVICE).await;
    assert_eq!(code, 404, "{a}");
    let (code, apis) = get("/apis").await;
    assert_eq!(code, 200);
    assert!(!has_metrics_group(&apis), "{apis}");
    let (code, rl) = get(MOCK_GV).await;
    assert_eq!(code, 404, "{rl}");
    let (code, v2) = get("/openapi/v2").await;
    assert_eq!(code, 200);
    let v2_paths = v2["paths"].as_object().unwrap();
    assert!(
        !v2_paths
            .keys()
            .any(|k| k.starts_with("/apis/metrics.k8s.io/")),
        "metrics.k8s.io in /openapi/v2"
    );
    let (code, v3) = get("/openapi/v3").await;
    assert_eq!(code, 200);
    assert!(
        v3["paths"].get("apis/metrics.k8s.io/v1beta1").is_none(),
        "{v3}"
    );

    // metrics-server's Service + APIService: created fresh, no collision.
    let svc = serde_json::json!({"apiVersion": "v1", "kind": "Service",
        "metadata": {"name": "metrics-server", "namespace": "kube-system"},
        "spec": {"ports": [{"name": "https", "port": 443, "targetPort": 4443}]}});
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/kube-system/services",
        &ca_pem,
        admin,
        &svc.to_string(),
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let apiservice = serde_json::json!({"apiVersion": "apiregistration.k8s.io/v1",
        "kind": "APIService",
        "metadata": {"name": "v1beta1.metrics.k8s.io", "labels": {"k8s-app": "metrics-server"}},
        "spec": {"group": "metrics.k8s.io", "version": "v1beta1",
            "groupPriorityMinimum": 100, "versionPriority": 100,
            "service": {"namespace": "kube-system", "name": "metrics-server", "port": 443},
            "caBundle": base64_std(ext.ca_pem.as_bytes())}});
    let (code, body) =
        raw_https_post_json(addr, APISERVICES, &ca_pem, admin, &apiservice.to_string()).await;
    assert_eq!(code, 201, "{body}");
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        let (code, v) = get(NODES).await;
        if code == 200 && item_names(&v) == ["remote-node"] {
            break;
        }
        assert!(Instant::now() < deadline, "never proxied: {code} {v}");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(
        ext.saw("metrics-admin", NODES),
        "proxied as the caller: {:?}",
        ext.seen.lock().unwrap()
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    let a = loop {
        let (code, a) = get(APISERVICE).await;
        let passed = a["status"]["conditions"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|c| c["type"] == "Available" && c["status"] == "True" && c["reason"] == "Passed");
        if code == 200 && passed {
            break a;
        }
        assert!(
            Instant::now() < deadline,
            "never Available/Passed: {code} {a}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    assert!(!a.to_string().contains("MissingEndpoints"), "{a}");
    assert!(
        a["metadata"]["labels"]
            .get("kube-aggregator.kubernetes.io/automanaged")
            .is_none(),
        "{a}"
    );
    let (code, apis) = get("/apis").await;
    assert_eq!(code, 200);
    assert!(
        has_metrics_group(&apis),
        "aggregated group discoverable: {apis}"
    );
    let (code, rl) = get(MOCK_GV).await;
    assert_eq!(code, 200, "{rl}");
    assert_eq!(
        rl["resources"][0]["categories"],
        serde_json::json!(["remote"])
    );

    // Deleting it removes the group: there is no built-in to fall back to.
    let (code, body) = raw_https_request(addr, "DELETE", APISERVICE, &ca_pem, admin, &[])
        .await
        .unwrap();
    assert_eq!(code, 200, "{body}");
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let (code, v) = get(NODES).await;
        if code == 404 {
            break;
        }
        assert!(Instant::now() < deadline, "group still served: {code} {v}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    handle.shutdown().await.unwrap();

    // Opt in: the built-in group is discoverable and served.
    let dir2 = TempDir::new().unwrap();
    let mut cfg2 = ServerConfig::for_tests(dir2.path());
    cfg2.storage = StorageMode::Ephemeral;
    cfg2.enable_metrics_api = true;
    let h2 = SingleNodeServer::start(cfg2).await.unwrap();
    let ca2 = h2.pki().ca_cert_pem().to_owned();
    let a2 = h2
        .pki()
        .issue_client_cert("metrics-admin", vec!["system:masters".to_owned()])
        .unwrap();
    let a2_key = a2.key_pem.to_string();
    let a2 = Some((a2.cert_pem.as_str(), a2_key.as_str()));
    let (code, body) = raw_https_get(h2.local_addr(), "/apis", &ca2, a2).await;
    assert_eq!(code, 200);
    let apis: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(has_metrics_group(&apis), "{apis}");
    let (code, body) = raw_https_get(h2.local_addr(), MOCK_GV, &ca2, a2).await;
    assert_eq!(code, 200, "{body}");
    let rl: serde_json::Value = serde_json::from_str(&body).unwrap();
    let names: Vec<_> = rl["resources"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["name"].as_str())
        .collect();
    assert_eq!(names, ["nodes", "pods"]);
    h2.shutdown().await.unwrap();
}

/// Astra R1 P1 #3: `PodMetrics` (through the local node source and the
/// metrics engine) list native sidecars, a pod running only its init
/// container and ephemeral containers, and the pod totals include them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pod_metrics_include_native_sidecars_and_running_init_containers() {
    use rk_api_core::{ContainerState, ContainerStateRunning, ContainerStatus};
    use rustkube_server_single::node_metrics::{LocalNodeSource, PodLister, UsageMode};

    fn ctr(name: &str, cpu: &str, mem: &str, sidecar: bool) -> Container {
        let mut req = BTreeMap::new();
        req.insert("cpu".to_owned(), Quantity::parse(cpu).unwrap());
        req.insert("memory".to_owned(), Quantity::parse(mem).unwrap());
        let mut c = Container {
            name: name.to_owned(),
            ..Container::default()
        };
        c.resources.requests = Some(req);
        if sidecar {
            c.restart_policy = Some("Always".to_owned());
        }
        c
    }
    fn running(name: &str, id: &str) -> ContainerStatus {
        ContainerStatus {
            name: name.to_owned(),
            container_id: format!("rustkube://{id}"),
            state: ContainerState {
                running: Some(Box::new(ContainerStateRunning {
                    started_at: rk_api_meta::Time::from_unix_seconds(1_000),
                })),
                ..ContainerState::default()
            },
            ..ContainerStatus::default()
        }
    }
    let mut web = Pod::default();
    web.metadata.namespace = "ns".to_owned();
    web.metadata.name = "web".to_owned();
    web.metadata.uid = "uid-web".to_owned();
    web.spec.node_name = "n1".to_owned();
    web.status.phase = "Running".to_owned();
    web.spec.containers = Some(vec![ctr("app", "200m", "64Mi", false)]);
    web.spec.init_containers = vec![ctr("log-shipper", "30m", "16Mi", true)];
    web.status.container_statuses = vec![running("app", "k1-0")];
    web.status.init_container_statuses = vec![running("log-shipper", "k2-0")];
    web.status.ephemeral_container_statuses = vec![running("debugger", "k3-0")];
    let mut seed = Pod::default();
    seed.metadata.namespace = "ns".to_owned();
    seed.metadata.name = "seed".to_owned();
    seed.metadata.uid = "uid-seed".to_owned();
    seed.spec.node_name = "n1".to_owned();
    seed.status.phase = "Pending".to_owned();
    seed.spec.containers = Some(vec![ctr("app", "500m", "256Mi", false)]);
    seed.spec.init_containers = vec![ctr("wait", "40m", "8Mi", false)];
    seed.status.init_container_statuses = vec![running("wait", "k4-0")];
    let pods = vec![web, seed];
    let lister: PodLister = Arc::new(
        move || -> rk_metrics_api::BoxFuture<'static, Option<Vec<Pod>>> {
            let pods = pods.clone();
            Box::pin(async move { Some(pods) })
        },
    );
    // A cgroup v2 root fixture for the node series.
    let root = TempDir::new().unwrap();
    std::fs::write(root.path().join("cpu.stat"), "usage_usec 1000000\n").unwrap();
    std::fs::write(root.path().join("memory.current"), "1073741824\n").unwrap();
    std::fs::write(
        root.path().join("memory.stat"),
        "anon 1\nfile 0\ninactive_file 0\n",
    )
    .unwrap();
    let source = LocalNodeSource::new("n1", root.path().to_path_buf(), UsageMode::Fake, lister);
    let api = rk_metrics_api::MetricsApi::new(rk_metrics_api::MetricsConfig::default())
        .with_source(Arc::new(source));
    api.scrape_now().await;
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    api.scrape_now().await;

    let web = api.pod("ns", "web").expect("web has PodMetrics");
    let names: Vec<_> = web.containers.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["app", "debugger", "log-shipper"]);
    let mem = |p: &rk_metrics_api::PodUsage, n: &str| {
        p.containers
            .iter()
            .find(|c| c.name == n)
            .map(|c| c.usage.memory_bytes)
    };
    assert_eq!(mem(&web, "log-shipper"), Some(16 << 20));
    // Ephemeral containers have no requests: the fake runtime's default.
    assert_eq!(
        mem(&web, "debugger"),
        Some(rustkube_server_single::node_metrics::FAKE_DEFAULT_MEMORY_BYTES)
    );
    let (cpu, total_mem) = web.totals();
    assert_eq!(
        total_mem,
        (64 << 20) + (16 << 20) + rustkube_server_single::node_metrics::FAKE_DEFAULT_MEMORY_BYTES
    );
    let want_m = 200 + 30 + rustkube_server_single::node_metrics::FAKE_DEFAULT_CPU_MILLI;
    assert!(
        cpu.abs_diff(want_m * 1_000_000) <= 1_000_000,
        "pod CPU {cpu}n vs {want_m}m"
    );

    let seed = api
        .pod("ns", "seed")
        .expect("an init-only pod has PodMetrics");
    let names: Vec<_> = seed.containers.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["wait"]);
    assert_eq!(seed.totals().1, 8 << 20);
}

/// PodSecurity admission audit annotations (`enforce-policy` and
/// `audit-violations`) reach the shipped `AuditRecord` and JSON-lines audit
/// log file for BOTH allowed and denied Pod requests.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn psa_audit_annotations_reach_shipped_audit_log_for_allowed_and_denied_requests() {
    let dir = TempDir::new().unwrap();
    let audit_path = dir.path().join("psa-audit.jsonl");
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.audit_log_path = Some(audit_path.clone());

    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    let ns_body = serde_json::json!({
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {
            "name": "psa-audit-e2e",
            "labels": {
                "pod-security.kubernetes.io/enforce": "baseline",
                "pod-security.kubernetes.io/audit": "restricted",
                "pod-security.kubernetes.io/warn": "restricted"
            }
        }
    })
    .to_string();
    let (st, body) = raw_https_post_json(
        handle.local_addr(),
        "/api/v1/namespaces",
        &ca_pem,
        admin,
        &ns_body,
    )
    .await;
    assert_eq!(st, 201, "create namespace: {body}");

    // Ensure `default` ServiceAccount exists before Pod creation.
    let sa_body = serde_json::json!({
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": {"name": "default", "namespace": "psa-audit-e2e"}
    })
    .to_string();
    let (st, _) = raw_https_post_json(
        handle.local_addr(),
        "/api/v1/namespaces/psa-audit-e2e/serviceaccounts",
        &ca_pem,
        admin,
        &sa_body,
    )
    .await;
    assert!(st == 201 || st == 409, "ensure default SA: {st}");

    // 1. Allowed Pod (passes baseline, violates restricted audit).
    let allowed_pod = serde_json::json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "allowed-pod"},
        "spec": {
            "automountServiceAccountToken": false,
            "containers": [{"name": "c", "image": "busybox"}]
        }
    })
    .to_string();
    let (st, body) = raw_https_post_json(
        handle.local_addr(),
        "/api/v1/namespaces/psa-audit-e2e/pods",
        &ca_pem,
        admin,
        &allowed_pod,
    )
    .await;
    assert_eq!(st, 201, "allowed pod: {body}");

    // 2. Denied Pod (violates baseline enforce AND restricted audit).
    let denied_pod = serde_json::json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "denied-pod"},
        "spec": {
            "hostNetwork": true,
            "automountServiceAccountToken": false,
            "containers": [{"name": "c", "image": "busybox"}]
        }
    })
    .to_string();
    let (st, body) = raw_https_post_json(
        handle.local_addr(),
        "/api/v1/namespaces/psa-audit-e2e/pods",
        &ca_pem,
        admin,
        &denied_pod,
    )
    .await;
    assert_eq!(st, 403, "denied pod: {body}");

    // Verify both records in the shipped JSON-lines audit log file.
    let raw_log = std::fs::read_to_string(&audit_path).unwrap();
    let events: Vec<serde_json::Value> = raw_log
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    for expected_code in [201u64, 403u64] {
        let matched = events.iter().find(|e| {
            e["namespace"] == "psa-audit-e2e"
                && e["resource"] == "pods"
                && e["verb"] == "create"
                && e["statusCode"] == expected_code
        });
        let ev = matched.unwrap_or_else(|| {
            panic!("missing audit event for statusCode={expected_code} in {events:?}")
        });
        assert_eq!(
            ev["annotations"]["pod-security.kubernetes.io/enforce-policy"], "baseline:latest",
            "statusCode={expected_code}: {ev}"
        );
        let viol = ev["annotations"]["pod-security.kubernetes.io/audit-violations"]
            .as_str()
            .unwrap_or_default();
        assert!(
            viol.contains("would violate PodSecurity \"restricted:latest\""),
            "statusCode={expected_code}: {ev}"
        );
    }

    handle.shutdown().await.unwrap();
}

/// C.1 end-to-end through the real shipped HTTPS server: completed (`Succeeded`
/// and `Failed`) pods retain exited container records & logs so `pods/log`
/// returns `200 OK` (both via retained records and via confined disk fallback
/// after runtime eviction), and deleting the pod cleans up both runtime records
/// and `<data>/logs/<ns>_<pod>_<uid>` on disk (returning `404` thereafter).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn conformance_c1_completed_pods_log_retention_fallback_and_delete_cleanup() {
    use rustkube_rt::crilog::{CriLog, RotationPolicy};
    use std::time::SystemTime;

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = "log-retain-node".to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let ca = handle.pki().ca_cert_pem().to_owned();
    let kc = handle.pki().admin_kubeconfig(handle.server_url());
    let admin = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());
    let log_root = dir.path().join("logs");
    let policy = RotationPolicy {
        max_size: 4096,
        max_files: 4,
    };

    for (pod_name, exit_code, expected_phase, expected_line) in [
        ("done-ok", 0, "Succeeded", "completed-ok-output"),
        ("done-fail", 1, "Failed", "completed-fail-output"),
    ] {
        let mut p = sample_pod("default", pod_name);
        p.0.spec.restart_policy = "Never".to_owned();
        remote
            .create_typed(&ctx, &p, &CreateOptions::default())
            .await
            .unwrap();
        let running =
            wait_for_pod_running(&remote, &ctx, "default", pod_name, Duration::from_secs(10)).await;
        let uid = running.metadata.uid.clone();
        let (cid, log_path) = running_app_attempt(&handle, &uid, 0).await;
        let mut log0 = CriLog::open(&log_root, &log_path, policy).unwrap();
        write_cri_lines(&mut log0, SystemTime::now(), &[expected_line.to_owned()]);
        drop(log0);

        // Terminate the container and wait for the pod to reach Succeeded / Failed.
        handle
            .fake_kubelet()
            .unwrap()
            .runtime
            .crash(&cid, exit_code);
        wait_until(
            &format!("pod {pod_name} reaches {expected_phase}"),
            || async {
                remote
                    .get_typed::<PodObj>(
                        &ctx,
                        NamespaceScope::namespaced("default"),
                        pod_name,
                        &GetOptions::default(),
                    )
                    .await
                    .ok()
                    .is_some_and(|p| p.0.status.phase == expected_phase)
            },
        )
        .await;

        let url = format!("/api/v1/namespaces/default/pods/{pod_name}/log");

        // 1. Served from retained exited container record while pod exists.
        let (code, body) = raw_https_get(addr, &url, &ca, Some(admin)).await;
        assert_eq!(
            code, 200,
            "{pod_name} ({expected_phase}) log via retained record failed: {code} {body:?}"
        );
        assert_eq!(body, format!("{expected_line}\n"));

        // 2. Evict runtime sandbox/container record: confined disk fallback STILL serves 200.
        rk_kubelet::runtime::PodRuntime::remove_sandbox(
            handle.fake_kubelet().unwrap().runtime.as_ref(),
            &uid,
        )
        .await
        .unwrap();
        let (code2, body2) = raw_https_get(addr, &url, &ca, Some(admin)).await;
        assert_eq!(
            code2, 200,
            "{pod_name} ({expected_phase}) log via disk fallback failed: {code2} {body2:?}"
        );
        assert_eq!(body2, format!("{expected_line}\n"));

        // 3. Delete pod -> API gone, disk log directory cleaned up, `pods/log` returns 404.
        remote
            .delete_typed::<PodObj>(
                &ctx,
                NamespaceScope::namespaced("default"),
                pod_name,
                &DeleteOptions::default(),
            )
            .await
            .unwrap();
        wait_until(&format!("pod {pod_name} deleted"), || async {
            remote
                .get_typed::<PodObj>(
                    &ctx,
                    NamespaceScope::namespaced("default"),
                    pod_name,
                    &GetOptions::default(),
                )
                .await
                .is_err()
        })
        .await;
        let pod_log_dir = log_root.join(format!("default_{pod_name}_{uid}"));
        wait_until(&format!("{pod_name} log dir cleaned"), || async {
            !pod_log_dir.exists()
        })
        .await;
        let (code3, _) = raw_https_get(addr, &url, &ca, Some(admin)).await;
        assert_eq!(code3, 404, "deleted pod {pod_name} must return 404");
    }

    handle.shutdown().await.unwrap();
}

/// Astra R2 P1-2: `--psa-exempt-namespaces` (here set via
/// `ServerConfig::psa_exemptions`) reaches the shipped HTTPS admission chain:
/// a privileged Pod is admitted in an exempt `enforce=restricted` namespace and
/// denied (403) in an identical non-exempt namespace.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn psa_namespace_exemption_applies_through_shipped_https_entry_point() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.psa_exemptions
        .namespaces
        .insert("psa-exempt-e2e".to_owned());

    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    let privileged_pod = serde_json::json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "privileged"},
        "spec": {
            "hostNetwork": true,
            "automountServiceAccountToken": false,
            "containers": [{
                "name": "c",
                "image": "busybox",
                "securityContext": {"privileged": true}
            }]
        }
    })
    .to_string();

    for (ns, want) in [("psa-exempt-e2e", 201_u16), ("psa-enforced-e2e", 403)] {
        let ns_body = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": ns,
                "labels": {"pod-security.kubernetes.io/enforce": "restricted"}
            }
        })
        .to_string();
        let (st, body) = raw_https_post_json(
            handle.local_addr(),
            "/api/v1/namespaces",
            &ca_pem,
            admin,
            &ns_body,
        )
        .await;
        assert_eq!(st, 201, "create namespace {ns}: {body}");
        let sa_body = serde_json::json!({
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {"name": "default", "namespace": ns}
        })
        .to_string();
        let (st, _) = raw_https_post_json(
            handle.local_addr(),
            &format!("/api/v1/namespaces/{ns}/serviceaccounts"),
            &ca_pem,
            admin,
            &sa_body,
        )
        .await;
        assert!(st == 201 || st == 409, "ensure default SA in {ns}: {st}");

        let (st, body) = raw_https_post_json(
            handle.local_addr(),
            &format!("/api/v1/namespaces/{ns}/pods"),
            &ca_pem,
            admin,
            &privileged_pod,
        )
        .await;
        assert_eq!(st, want, "privileged pod in {ns}: {body}");
        if want == 403 {
            assert!(
                body.contains("violates PodSecurity") && body.contains("restricted:latest"),
                "non-exempt denial must come from PodSecurity: {body}"
            );
        }
    }
    handle.shutdown().await.unwrap();
}

/// Fake `rustkube-anchor` (respawns rt) / `rustkube-rt` (binds
/// `<run-dir>/rt.sock`, ignores `SIGTERM`) / empty `rustkube-launch` as
/// Python scripts; `None` when no `python3` is installed.
#[cfg(target_os = "linux")]
fn r3_fake_runtime_bins(dir: &std::path::Path) -> Option<PathBuf> {
    let py = ["/usr/bin/python3", "/usr/local/bin/python3", "/bin/python3"]
        .into_iter()
        .map(std::path::Path::new)
        .find(|p| p.is_file())?;
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let anchor = format!(
        "#!{}\nimport subprocess, sys, time\n\
         argv = sys.argv[sys.argv.index('--') + 1:]\n\
         while True:\n    subprocess.Popen(argv).wait()\n    time.sleep(0.05)\n",
        py.display()
    );
    let rt = format!(
        "#!{}\nimport os, signal, socket, sys\n\
         signal.signal(signal.SIGTERM, signal.SIG_IGN)\n\
         run = sys.argv[sys.argv.index('--run-dir') + 1]\n\
         path = os.path.join(run, 'rt.sock')\n\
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

/// `st_ino` of a directory fd (`dup` + `fstat`, never a path lookup) — the
/// cgroup id the socket-LB loader names its `cg-<id>` pin directory after.
#[cfg(target_os = "linux")]
fn r3_fd_ino(fd: std::os::fd::BorrowedFd<'_>) -> u64 {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::File::from(fd.try_clone_to_owned().unwrap())
        .metadata()
        .unwrap()
        .ino()
}

/// Exactly what the server binary does once `--spawn-runtime` is ready:
/// hand the owned subtree (path + PINNED fd) to the add-ons, then build the
/// `rk-proxy` configuration the server runs with.
#[cfg(target_os = "linux")]
fn r3_server_proxy_config(
    cfg: &mut ServerConfig,
    rt: &rustkube_server_single::managed_rt::ManagedRuntime,
) -> rk_proxy::ProxyControllerConfig {
    cfg.rt_pod_cgroup_parent = Some(rt.owned_cgroup().to_path_buf());
    cfg.rt_pod_cgroup_root = Some(rustkube_kubelet_rt::PinnedDir::new(
        rt.owned_cgroup_fd().unwrap(),
    ));
    rustkube_server_single::proxy_controller_config(cfg)
}

/// Lays out the socket-LB pins the loader creates for cgroup `id`.
#[cfg(target_os = "linux")]
fn r3_pin(pin_dir: &std::path::Path, id: u64) -> PathBuf {
    let d = rk_proxy::rk_proxy_ebpf::cgroup_pin_dir(pin_dir, id);
    std::fs::create_dir_all(&d).unwrap();
    for name in rk_proxy::rk_proxy_ebpf::PINNED_OBJECTS {
        std::fs::write(d.join(name), b"pinned").unwrap();
    }
    d
}

#[cfg(target_os = "linux")]
fn r3_fully_pinned(d: &std::path::Path) -> bool {
    rk_proxy::rk_proxy_ebpf::PINNED_OBJECTS
        .iter()
        .all(|n| d.join(n).is_file())
}

/// R3 P1-4 / P1-2: the shipped server's `hybrid` socket-LB wiring. The
/// configuration `rustkube-server-single` builds from a ready managed
/// runtime must hand the loader the verified owned-subtree fd, `PodNetns`
/// scoping, and a REQUIRED `pin_dir` under the configured bpffs pin root
/// whose node component is bpffs-safe (`worker.example.org` has a `.`,
/// which bpffs refuses). Fails if the server stops supplying `pin_dir`.
#[cfg(target_os = "linux")]
#[test]
fn r3_p1_4_hybrid_server_supplies_verified_cgroup_fd_and_encoded_pin_dir() {
    use std::os::unix::fs::MetadataExt as _;

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::new(dir.path().join("data"));
    assert_eq!(
        cfg.proxy_bpf_pin_root,
        PathBuf::from("/sys/fs/bpf/rustkube-proxy"),
        "default bpffs pin root"
    );
    cfg.proxy_mode = rk_proxy::ProxyMode::Hybrid;
    cfg.node_name = "worker.example.org".to_owned();
    let pin_root = dir.path().join("bpffs");
    cfg.proxy_bpf_pin_root = pin_root.clone();

    // No owned subtree yet: hybrid degrades to nftables-only.
    let pc = rustkube_server_single::proxy_controller_config(&cfg);
    assert_eq!(pc.mode, rk_proxy::ProxyMode::Hybrid);
    assert!(pc.ebpf.cgroup_path.is_none() && pc.ebpf.cgroup_fd.is_none());

    let owned = dir.path().join("cg").join("rk-managed-1-00");
    std::fs::create_dir_all(&owned).unwrap();
    let owned_ino = std::fs::metadata(&owned).unwrap().ino();
    cfg.rt_pod_cgroup_parent = Some(owned.clone());
    cfg.rt_pod_cgroup_root = Some(rustkube_kubelet_rt::PinnedDir::new(
        std::os::fd::OwnedFd::from(std::fs::File::open(&owned).unwrap()),
    ));
    let pc = rustkube_server_single::proxy_controller_config(&cfg);
    assert_eq!(pc.ebpf.cgroup_path.as_deref(), Some(owned.as_path()));
    let fd = pc.ebpf.cgroup_fd.as_ref().expect("verified cgroup fd");
    assert_eq!(
        r3_fd_ino(fd.fd()),
        owned_ino,
        "attach target = owned subtree"
    );
    assert!(matches!(
        pc.ebpf.netns_scope,
        rk_proxy::rk_proxy_ebpf::NetnsScope::PodNetns { .. }
    ));
    let pin_dir = pc.ebpf.pin_dir.clone().expect("server must supply pin_dir");
    assert_eq!(pin_dir, pin_root.join("worker_dexample_dorg"));
    assert_eq!(Some(pin_dir.clone()), cfg.socket_lb_pin_dir());
    let id_dir = rk_proxy::rk_proxy_ebpf::cgroup_pin_dir(&pin_dir, owned_ino);
    for c in id_dir.strip_prefix(&pin_root).unwrap().components() {
        let c = c.as_os_str().to_str().unwrap();
        assert!(!c.contains('.') && !c.contains('/'), "bpffs-safe: {c:?}");
    }
    let mut other = ServerConfig::new(dir.path().join("data2"));
    other.node_name = "worker-example-org".to_owned();
    other.proxy_bpf_pin_root = pin_root.clone();
    assert_ne!(
        other.socket_lb_pin_dir(),
        Some(pin_dir),
        "distinct node names never share a pin directory"
    );

    // A node name without a bpffs encoding: no pins, so no forward rewrites.
    cfg.node_name = ["a"; 127].join(".");
    let pc = rustkube_server_single::proxy_controller_config(&cfg);
    assert!(pc.ebpf.pin_dir.is_none() && pc.ebpf.cgroup_path.is_none());
}

/// R3 P1-4 / P1-3: the managed-runtime lifecycle of the shipped server's
/// socket-LB pins across a clean restart AND a crash. Each run gets a fresh
/// owned subtree (a new `cg-<id>` pin directory under the server's
/// configured pin root); a clean shutdown releases the retired subtree's
/// pins, and the next start's crash recovery releases a crashed run's
/// pins, while unrelated (live) cgroups' pins are never touched.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r3_p1_4_managed_runtime_releases_retired_socket_lb_pins_across_restart_and_crash() {
    use rustkube_server_single::managed_rt::{
        ManagedRuntime as ManagedRt, OWNED_CGROUP_STATE_FILE,
    };

    let dir = TempDir::new().unwrap();
    let Some(bin) = r3_fake_runtime_bins(dir.path()) else {
        return;
    };
    let run = dir.path().join("run");
    let mut cfg = ServerConfig::new(dir.path().join("data"));
    cfg.runtime = RuntimeMode::Rt {
        socket: run.join("rt.sock"),
    };
    cfg.proxy_mode = rk_proxy::ProxyMode::Hybrid;
    cfg.node_name = "worker.example.org".to_owned();
    cfg.proxy_bpf_pin_root = dir.path().join("bpffs");
    let parent = dir.path().join("cg");
    let managed = rustkube_server_single::ManagedRuntime {
        bin_dir: Some(bin),
        cgroup_parent: parent.clone(),
    };
    let foreign_cg = parent.join("pod-foreign");
    std::fs::create_dir_all(&foreign_cg).unwrap();
    let foreign_ino = {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::metadata(&foreign_cg).unwrap().ino()
    };

    // Run 1: clean start + shutdown.
    let mut rt1 = ManagedRt::spawn(&cfg, &managed).unwrap();
    rt1.wait_ready(Duration::from_secs(10)).await.unwrap();
    let pc1 = r3_server_proxy_config(&mut cfg, &rt1);
    let pin_dir = pc1.ebpf.pin_dir.clone().expect("server supplies pin_dir");
    let foreign_pins = r3_pin(&pin_dir, foreign_ino);
    let id1 = r3_fd_ino(pc1.ebpf.cgroup_fd.as_ref().unwrap().fd());
    let pins1 = r3_pin(&pin_dir, id1);
    drop(pc1);
    let cg1 = rt1.owned_cgroup().to_path_buf();
    rt1.shutdown_with_grace(Duration::from_millis(300))
        .await
        .unwrap();
    assert!(!cg1.exists(), "run 1 subtree retired");
    assert!(!pins1.exists(), "run 1 pins released on clean shutdown");
    assert!(r3_fully_pinned(&foreign_pins), "unrelated cgroup pins kept");

    // Run 2: a fresh subtree (new pin directory), then a crash.
    let mut rt2 = ManagedRt::spawn(&cfg, &managed).unwrap();
    rt2.wait_ready(Duration::from_secs(10)).await.unwrap();
    let pc2 = r3_server_proxy_config(&mut cfg, &rt2);
    assert_eq!(
        pc2.ebpf.pin_dir.as_ref(),
        Some(&pin_dir),
        "same node pin dir"
    );
    let id2 = r3_fd_ino(pc2.ebpf.cgroup_fd.as_ref().unwrap().fd());
    assert_ne!(id2, id1, "every run attaches to a fresh cgroup");
    let pins2 = r3_pin(&pin_dir, id2);
    drop(pc2);
    let cg2 = rt2.owned_cgroup().to_path_buf();
    let pgid = i32::try_from(rt2.anchor_pid()).unwrap();
    let rt_pid = rt2.rt_pid().unwrap();
    rustix::process::kill_process_group(
        rustix::process::Pid::from_raw(pgid).unwrap(),
        rustix::process::Signal::KILL,
    )
    .unwrap();
    drop(rt2); // crash: no shutdown, the recovery record stays
    let deadline = Instant::now() + Duration::from_secs(10);
    while std::fs::read_to_string(format!("/proc/{rt_pid}/stat")).is_ok_and(|s| {
        s.rfind(')')
            .and_then(|i| s.get(i + 2..i + 3))
            .is_some_and(|st| st != "Z" && st != "X")
    }) {
        assert!(Instant::now() < deadline, "crashed rt never exited");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(cg2.is_dir() && run.join(OWNED_CGROUP_STATE_FILE).exists());
    assert!(r3_fully_pinned(&pins2), "pins outlive the crashed process");

    // Run 3: crash recovery retires run 2's subtree AND releases its pins.
    let mut rt3 = ManagedRt::spawn(&cfg, &managed).unwrap();
    assert!(!cg2.exists(), "crashed subtree reaped");
    assert!(!pins2.exists(), "crashed run's pins released by recovery");
    assert!(r3_fully_pinned(&foreign_pins));
    rt3.wait_ready(Duration::from_secs(10)).await.unwrap();
    let pc3 = r3_server_proxy_config(&mut cfg, &rt3);
    let id3 = r3_fd_ino(pc3.ebpf.cgroup_fd.as_ref().unwrap().fd());
    let pins3 = r3_pin(&pin_dir, id3);
    drop(pc3);
    rt3.shutdown_with_grace(Duration::from_millis(300))
        .await
        .unwrap();
    assert!(!pins3.exists());
    assert!(r3_fully_pinned(&foreign_pins), "never touched");
    let left: Vec<_> = std::fs::read_dir(&pin_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(
        left,
        [foreign_pins.file_name().unwrap().to_owned()],
        "no retired cgroup's pins accumulate across restarts"
    );
}

/// R4 P1-2: one live `rustkube-server-single --spawn-runtime --proxy-mode
/// hybrid` process (the REAL binary) whose stdout lines are streamed
/// through a reader thread while the test polls the filesystem.
#[cfg(target_os = "linux")]
struct R4Server {
    child: std::process::Child,
    lines: std::sync::mpsc::Receiver<String>,
    stdout: Vec<String>,
    stderr: Option<std::thread::JoinHandle<String>>,
}

/// The paths a hybrid lifecycle scenario runs with.
#[cfg(target_os = "linux")]
struct R4Paths {
    base: PathBuf,
    bin: PathBuf,
    cg_parent: PathBuf,
    pin_root: PathBuf,
}

#[cfg(target_os = "linux")]
impl R4Server {
    fn start(p: &R4Paths, node: &str) -> Self {
        use std::io::{BufRead as _, BufReader, Read as _};
        use std::process::{Command, Stdio};

        let mut child = Command::new(env!("CARGO_BIN_EXE_rustkube-server-single"))
            .args([
                "server",
                "--single-node",
                "--spawn-runtime",
                "--ephemeral",
                "--no-metrics",
                "--proxy-mode",
                "hybrid",
                "--node-name",
                node,
            ])
            .arg("--bind-addr=127.0.0.1:0")
            .arg(format!("--proxy-bpf-pin-root={}", p.pin_root.display()))
            .arg(format!("--data-dir={}", p.base.join("data").display()))
            .arg(format!(
                "--runtime-socket={}",
                p.base.join("run/rt.sock").display()
            ))
            .arg(format!("--runtime-bin-dir={}", p.bin.display()))
            .arg(format!("--rt-cgroup-parent={}", p.cg_parent.display()))
            .arg(format!("--cni-conf-dir={}", p.base.join("cni").display()))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let out = child.stdout.take().unwrap();
        let mut err = child.stderr.take().unwrap();
        let (tx, lines) = std::sync::mpsc::sync_channel(256);
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines() {
                let Ok(line) = line else { break };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let stderr = std::thread::spawn(move || {
            let mut s = String::new();
            let _ignored = err.read_to_string(&mut s);
            s
        });
        Self {
            child,
            lines,
            stdout: Vec::new(),
            stderr: Some(stderr),
        }
    }

    /// The next stdout line containing `pat` (`None` once the process
    /// closed its stdout without printing one).
    fn line(&mut self, pat: &str) -> Option<String> {
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(
                !left.is_zero(),
                "no {pat:?} line within 120s: {:?}",
                self.stdout
            );
            match self.lines.recv_timeout(left) {
                Ok(l) => {
                    self.stdout.push(l.clone());
                    if l.contains(pat) {
                        return Some(l);
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return None,
            }
        }
    }

    fn expect_line(&mut self, pat: &str) -> String {
        match self.line(pat) {
            Some(l) => l,
            None => {
                let (status, out, err) = self.finish(None);
                panic!("server exited ({status:?}) without a {pat:?} line\n{out:#?}\n{err}");
            }
        }
    }

    fn exited(&mut self) -> bool {
        self.child.try_wait().unwrap().is_some()
    }

    /// Non-blocking: drains every stdout line printed so far and reports
    /// whether any line of the run contains `pat`.
    fn saw(&mut self, pat: &str) -> bool {
        while let Ok(l) = self.lines.try_recv() {
            self.stdout.push(l);
        }
        self.stdout.iter().any(|l| l.contains(pat))
    }

    /// Optionally signals the server, then waits for its exit and returns
    /// its status, every stdout line and its stderr.
    fn finish(
        &mut self,
        sig: Option<rustix::process::Signal>,
    ) -> (std::process::ExitStatus, Vec<String>, String) {
        if let Some(sig) = sig {
            let pid = i32::try_from(self.child.id()).unwrap();
            let _gone =
                rustix::process::kill_process(rustix::process::Pid::from_raw(pid).unwrap(), sig);
        }
        let deadline = Instant::now() + Duration::from_secs(120);
        let status = loop {
            if let Some(s) = self.child.try_wait().unwrap() {
                break s;
            }
            assert!(Instant::now() < deadline, "server did not exit");
            std::thread::sleep(Duration::from_millis(20));
        };
        while let Ok(l) = self.lines.recv_timeout(Duration::from_secs(10)) {
            self.stdout.push(l);
        }
        let err = self
            .stderr
            .take()
            .map_or_else(String::new, |h| h.join().unwrap());
        (status, self.stdout.clone(), err)
    }
}

/// A failed assertion never leaves the server running.
#[cfg(target_os = "linux")]
impl Drop for R4Server {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _killed = self.child.kill();
            let _reaped = self.child.wait();
        }
    }
}

/// [`fake_runtime_bin_dir`] whose fake anchor forwards `SIGTERM` to its rt
/// (like the real anchor), so every orderly stop is quick instead of
/// waiting out `STOP_GRACE`. `None` without `python3`.
#[cfg(target_os = "linux")]
fn r4_fake_runtime_bins(dir: &std::path::Path) -> Option<PathBuf> {
    let bin = fake_runtime_bin_dir(dir)?;
    let py = ["/usr/bin/python3", "/usr/local/bin/python3", "/bin/python3"]
        .into_iter()
        .map(std::path::Path::new)
        .find(|p| p.is_file())?;
    let anchor = format!(
        "#!{}\nimport signal, subprocess, sys, time\n\
         rt = subprocess.Popen(sys.argv[sys.argv.index('--') + 1:])\n\
         def term(*_):\n    rt.terminate()\n    rt.wait()\n    sys.exit(0)\n\
         signal.signal(signal.SIGTERM, term)\n\
         while True:\n    time.sleep(3600)\n",
        py.display()
    );
    std::fs::write(bin.join("rustkube-anchor"), anchor).unwrap();
    Some(bin)
}

/// `true` while `pid` is a live (non-zombie) process.
#[cfg(target_os = "linux")]
fn r4_alive(pid: i32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| {
        s.rfind(')')
            .and_then(|i| s.get(i + 2..i + 3))
            .is_some_and(|st| st != "Z" && st != "X")
    })
}

/// `key=value` field of a whitespace-separated stdout line.
#[cfg(target_os = "linux")]
fn r4_field(line: &str, key: &str) -> String {
    line.split_whitespace()
        .find_map(|w| w.strip_prefix(key))
        .unwrap_or_else(|| panic!("{key} missing in {line:?}"))
        .to_owned()
}

/// What one hybrid server run left behind.
#[cfg(target_os = "linux")]
struct R4Run {
    /// Every stdout line of the run.
    stdout: Vec<String>,
    /// The run's owned pod cgroup subtree.
    owned: PathBuf,
    /// The run's `<pin-dir>/cg-<id>` socket-LB pin directory.
    pins: PathBuf,
}

/// The socket-LB objects the loader pins on a privileged bpffs host.
#[cfg(target_os = "linux")]
const R4_REAL_PINS: [&str; 2] = ["rk_sk_revnat", "rk_peername4"];

/// One attempt of a hybrid server run under `node`: the REAL binary must
/// report the managed runtime's owned subtree as its socket-LB attach
/// cgroup (by path AND the verified fd's id) with the bpffs-encoded node
/// pin directory; the live process must then create `<pin-dir>/cg-<id>`
/// (unprivileged: the loader's pin directory, made before any BPF syscall;
/// `real_pins`: the pinned kernel objects themselves).
///
/// `crash = false` — the run ends through exactly one of two explicit
/// shutdown paths, each verified (exit status, report, retired pins,
/// subtree and record), never one mistaken for the other:
///
/// * clean stop: the server prints its `rustkube-server-single ready`
///   line, the live `cg-<id>` pins are observed, then `SIGTERM` — exit
///   status 0, `rustkube-server-single stopped`, pins released. R5 P1:
///   this is the ONLY path accepted when `real_pins` (privileged): a run
///   that never reaches readiness fails the test (except a lost
///   `rk-proxy` table-ownership race, which is retried);
/// * unprivileged failed startup (`real_pins = false` only): without
///   `CAP_NET_ADMIN` the nftables dataplane cannot start, so the server
///   exits by itself BEFORE readiness — non-zero exit status, the
///   documented `error: start server:` cause, and the managed
///   runtime's shutdown still reports and removes the pins it created.
///   Any other early exit (panic, managed-runtime death, a zero status
///   without readiness) fails the test.
///
/// `crash = true`: SIGKILL of the server and its runtime's process group
/// once the pins exist — they and the recovery record must survive.
/// `None`: the attempt must be retried (the process exited before the
/// crash could be observed, or lost the netns-wide `rk-proxy` table
/// ownership to a concurrent test). The attempt's stdout is returned in
/// every case.
#[cfg(target_os = "linux")]
fn r4_attempt(
    p: &R4Paths,
    node: &str,
    real_pins: bool,
    crash: bool,
) -> (Vec<String>, Option<R4Run>) {
    use std::os::unix::fs::MetadataExt as _;

    let record = p
        .base
        .join("run")
        .join(rustkube_server_single::managed_rt::OWNED_CGROUP_STATE_FILE);
    let mut s = R4Server::start(p, node);
    let ready = s.expect_line("runtime ready");
    let anchor: i32 = r4_field(&ready, "pid=").parse().unwrap();
    let rt_pid: i32 = ready
        .split("rustkube-rt pid=")
        .nth(1)
        .and_then(|r| r.split_whitespace().next())
        .unwrap()
        .parse()
        .unwrap();
    let owned = PathBuf::from(r4_field(&ready, "cgroup="));
    assert_eq!(owned.parent(), Some(p.cg_parent.as_path()));
    let owned_ino = std::fs::metadata(&owned).unwrap().ino();

    // The binary's own report of the proxy wiring it starts with.
    let wiring = s.expect_line("rustkube-server-single proxy:");
    assert!(
        wiring.contains("proxy-mode=hybrid socket-lb=on"),
        "the shipped binary must hand the managed cgroup to hybrid socket LB: {wiring}"
    );
    assert_eq!(PathBuf::from(r4_field(&wiring, "cgroup=")), owned);
    let id: u64 = r4_field(&wiring, "cgroup-id=").parse().unwrap();
    assert_eq!(id, owned_ino, "attach fd = the owned subtree");
    let pin_dir = rk_proxy::rk_proxy_ebpf::node_pin_dir_in(&p.pin_root, node).unwrap();
    assert_eq!(PathBuf::from(r4_field(&wiring, "pin-dir=")), pin_dir);
    let pins = rk_proxy::rk_proxy_ebpf::cgroup_pin_dir(&pin_dir, id);
    let released = format!("socket-LB pins {} released", pins.display());

    // The live process creates the pins of ITS cgroup.
    let created = |d: &std::path::Path| {
        d.is_dir() && (!real_pins || R4_REAL_PINS.iter().all(|n| d.join(n).exists()))
    };
    let ready_pat = "rustkube-server-single ready in";
    // Every exit path must have retired the run's state the same way.
    let assert_retired = |status: std::process::ExitStatus, stdout: &[String], stderr: &str| {
        assert!(
            stdout.iter().any(|l| l.contains(&released)),
            "shutdown must release {released} ({status:?})\n{stdout:#?}\n{stderr}"
        );
        assert!(!pins.exists(), "pins retired on shutdown");
        assert!(!owned.exists(), "owned subtree retired");
        assert!(!record.exists(), "recovery record deleted");
    };
    let deadline = Instant::now() + Duration::from_secs(120);
    let (observed, ready) = loop {
        let ready = s.saw(ready_pat);
        let observed = created(&pins);
        // A crash is injected as soon as the pins exist; a clean stop
        // additionally waits for readiness.
        if observed && (crash || ready) {
            break (true, ready);
        }
        if s.exited() {
            break (observed, ready);
        }
        assert!(
            Instant::now() < deadline,
            "no pins at {} (ready={ready})",
            pins.display()
        );
        std::thread::sleep(Duration::from_millis(2));
    };

    if crash && observed {
        let (_, stdout, _) = s.finish(Some(rustix::process::Signal::KILL));
        // The crash takes the runtime's process group down with it.
        let _gone = rustix::process::kill_process_group(
            rustix::process::Pid::from_raw(anchor).unwrap(),
            rustix::process::Signal::KILL,
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        while r4_alive(rt_pid) || r4_alive(anchor) {
            assert!(Instant::now() < deadline, "crashed runtime never exited");
            std::thread::sleep(Duration::from_millis(20));
        }
        if created(&pins) && record.exists() && owned.is_dir() {
            let run = R4Run {
                stdout: stdout.clone(),
                owned,
                pins,
            };
            return (stdout, Some(run));
        }
        // The server had already begun its own (failed-startup) shutdown.
        return (stdout, None);
    }

    if observed && ready {
        // Clean stop: ready, live pins observed, then SIGTERM.
        let (status, stdout, stderr) = s.finish(Some(rustix::process::Signal::TERM));
        assert!(
            status.success(),
            "SIGTERM after readiness must exit 0 ({status:?})\n{stdout:#?}\n{stderr}"
        );
        assert!(
            stdout.iter().any(|l| l == "rustkube-server-single stopped"),
            "no clean-stop report ({status:?})\n{stdout:#?}\n{stderr}"
        );
        assert_retired(status, &stdout, &stderr);
        // (`crash` runs never get here: they are killed once pinned.)
        let run = R4Run {
            stdout: stdout.clone(),
            owned,
            pins,
        };
        return (stdout, Some(run));
    }

    // The server exited by itself before a clean stop could be requested.
    let (status, stdout, stderr) = s.finish(None);
    let reported = stdout.iter().any(|l| l.contains(&released));
    if !observed && !reported {
        // Table ownership is acquired before the loader runs: losing the
        // netns-wide table to a concurrent test pins nothing. Retried.
        assert!(
            stderr.contains("table ownership"),
            "the server never created {} ({status:?})\n{stdout:#?}\n{stderr}",
            pins.display()
        );
        return (stdout, None);
    }
    assert!(
        !real_pins,
        "privileged run must reach readiness and stop cleanly on SIGTERM, never via a \
         failed startup (ready={ready}, {status:?})\n{stdout:#?}\n{stderr}"
    );
    // Unprivileged failed startup — the only other accepted path.
    assert!(
        !ready && !status.success(),
        "only a non-zero exit BEFORE readiness is a failed startup (ready={ready}, \
         {status:?})\n{stdout:#?}\n{stderr}"
    );
    assert!(
        stderr.contains("error: start server:")
            && !stderr.contains("managed runtime died")
            && !stderr.contains("panicked"),
        "unexpected early exit ({status:?})\n{stdout:#?}\n{stderr}"
    );
    assert_retired(status, &stdout, &stderr);
    if crash {
        // Exited before the crash could be injected: try again.
        return (stdout, None);
    }
    let run = R4Run {
        stdout: stdout.clone(),
        owned,
        pins,
    };
    (stdout, Some(run))
}

/// [`r4_attempt`] retried while it reports `None`.
#[cfg(target_os = "linux")]
fn r4_run(p: &R4Paths, node: &str, real_pins: bool, crash: bool) -> (R4Run, Vec<String>) {
    // The first attempt's stdout (crash recovery runs only there).
    let mut first: Option<Vec<String>> = None;
    for _ in 0..6 {
        let (stdout, attempt) = r4_attempt(p, node, real_pins, crash);
        let first = first.get_or_insert(stdout);
        if let Some(run) = attempt {
            return (run, first.clone());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    panic!("hybrid server run under {node:?} (crash={crash}) never completed");
}

/// R4 P1-2 scenario on the REAL `rustkube-server-single` binary:
///
/// 1. `--spawn-runtime --proxy-mode hybrid` wires its owned subtree into
///    socket LB; the live process creates `cg-<id>` under the encoded node
///    pin dir; a clean shutdown releases them (and reports it);
/// 2. a second run is SIGKILLed (with its runtime) while its pins exist:
///    they and the recovery record survive the crash;
/// 3. a third run, restarted under ANOTHER `--node-name` (R4 P1-1), reaps
///    the crashed subtree and releases the crashed run's pins from the OLD
///    node's pin dir before it is ready, then pins under the new node's
///    dir and releases them on shutdown.
#[cfg(target_os = "linux")]
fn r4_hybrid_lifecycle(p: &R4Paths, real_pins: bool) {
    let old_node = "worker.example.org";
    let (run1, _) = r4_run(p, old_node, real_pins, false);
    assert!(
        !run1.stdout.iter().any(|l| l.contains("runtime recovery:")),
        "nothing to recover on a first start: {:?}",
        run1.stdout
    );

    let (crashed, _) = r4_run(p, old_node, real_pins, true);
    assert_ne!(
        crashed.owned, run1.owned,
        "every run attaches a fresh cgroup"
    );
    assert!(crashed.pins.is_dir() && crashed.owned.is_dir());

    let (run3, first_stdout) = r4_run(p, "worker-2", real_pins, false);
    let recovery = first_stdout
        .iter()
        .find(|l| l.contains("runtime recovery:"))
        .unwrap_or_else(|| panic!("no crash recovery reported: {first_stdout:#?}"));
    assert!(
        recovery.contains(&format!(
            "reaped crashed instance's cgroup {}",
            crashed.owned.display()
        )) && recovery.contains(&format!(
            "released socket-LB pins {}",
            crashed.pins.display()
        )),
        "{recovery}"
    );
    assert!(!crashed.pins.exists(), "crashed run's pins released");
    assert!(!crashed.owned.exists(), "crashed subtree reaped");
    assert_eq!(
        run3.pins.parent(),
        rk_proxy::rk_proxy_ebpf::node_pin_dir_in(&p.pin_root, "worker-2").as_deref(),
        "the new node name pins under its own encoded dir"
    );
    for node in [old_node, "worker-2"] {
        let dir = rk_proxy::rk_proxy_ebpf::node_pin_dir_in(&p.pin_root, node).unwrap();
        let left: Vec<_> = std::fs::read_dir(&dir)
            .map(|rd| rd.map(|e| e.unwrap().file_name()).collect())
            .unwrap_or_default();
        assert!(
            left.is_empty(),
            "no pins accumulate in {}: {left:?}",
            dir.display()
        );
    }
}

/// R4 P1-2 (runs everywhere, unprivileged included): the shipped binary
/// parses `--proxy-mode hybrid --proxy-bpf-pin-root`, hands the managed
/// runtime's owned cgroup (verified fd) and the encoded node pin dir to
/// `rk-proxy`, whose loader creates the run's `cg-<id>` pin directory in
/// the live process before any BPF syscall; those pins are retired by a
/// clean shutdown and by crash recovery after a SIGKILL (also across a
/// `--node-name` change). Without the `main.rs` cgroup handoff, the
/// binary reports `socket-lb=off` and creates no pins: this test fails.
#[cfg(target_os = "linux")]
#[test]
fn r4_p1_2_shipped_binary_hybrid_lifecycle_retires_pins_across_shutdown_and_crash() {
    let dir = TempDir::new().unwrap();
    let Some(bin) = r4_fake_runtime_bins(dir.path()) else {
        return;
    };
    let p = R4Paths {
        base: dir.path().to_path_buf(),
        bin,
        cg_parent: dir.path().join("cg"),
        pin_root: dir.path().join("bpffs"),
    };
    std::fs::create_dir_all(&p.cg_parent).unwrap();
    r4_hybrid_lifecycle(&p, false);
}

/// R4 P1-2 privileged variant (root + cgroup v2 + bpffs + nftables,
/// `RK_REQUIRE_BPF_ATTACH=1`, like the other privileged socket-LB tests):
/// the same lifecycle with the managed subtree under `/sys/fs/cgroup` and
/// the pin root on `/sys/fs/bpf`, observing the REAL pinned kernel objects
/// (`rk_sk_revnat`, `rk_peername4`) created by the live server process,
/// their survival across a SIGKILL, and their release by clean shutdown
/// and by the next start's crash recovery.
#[cfg(target_os = "linux")]
#[test]
fn privileged_shipped_binary_hybrid_lifecycle_pins_real_bpffs_objects() {
    if std::env::var_os("RK_REQUIRE_BPF_ATTACH").is_none() {
        return;
    }
    let dir = TempDir::new().unwrap();
    let bin = r4_fake_runtime_bins(dir.path()).expect("python3 for the fake runtime");
    let pid = std::process::id();
    let p = R4Paths {
        base: dir.path().to_path_buf(),
        bin,
        cg_parent: PathBuf::from(format!("/sys/fs/cgroup/rk-srv-hybrid-{pid}")),
        pin_root: PathBuf::from(format!("/sys/fs/bpf/rk-srv-hybrid-{pid}")),
    };
    std::fs::create_dir(&p.cg_parent).unwrap();
    let result = std::panic::catch_unwind(|| r4_hybrid_lifecycle(&p, true));
    for node in ["worker.example.org", "worker-2"] {
        if let Some(d) = rk_proxy::rk_proxy_ebpf::node_pin_dir_in(&p.pin_root, node) {
            let _absent = std::fs::remove_dir(d);
        }
    }
    let _absent = std::fs::remove_dir(&p.pin_root);
    let _absent = std::fs::remove_dir(&p.cg_parent);
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}

/// E2 smoke test: `SingleNodeServer` emits concise structured startup,
/// shutdown, and controller failure log entries (without flooding stdout/stderr).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn conformance_e2_controller_startup_shutdown_and_failure_logs() {
    use rustkube_server_single::log::{self, LogLevel};

    let mark = log::cursor();
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = "log-smoke-node".to_owned();
    cfg.enable_controllers = true;
    let handle = SingleNodeServer::start(cfg).await.unwrap();

    let startup_entries = log::entries_since(mark);
    for component in [
        "apiserver",
        "rbac-syncer",
        "node-controller",
        "default-sa-controller",
        "scheduler",
        "controller-manager",
        "kubelet",
    ] {
        assert!(
            startup_entries.iter().any(|e| {
                e.level == LogLevel::Info && e.component == component && e.event == "started"
            }),
            "expected started log for {component}, got: {startup_entries:?}"
        );
    }
    assert!(
        startup_entries.iter().any(|e| {
            e.component == "controller-manager"
                && e.event == "started"
                && e.detail.contains("deployment-controller")
        }),
        "controller-manager start log should list enabled controllers: {startup_entries:?}"
    );
    assert!(
        startup_entries
            .iter()
            .any(|e| e.component == "kubelet" && e.event == "ready"),
        "expected kubelet ready log: {startup_entries:?}"
    );

    let stop_mark = log::cursor();
    handle.shutdown().await.unwrap();
    let stop_entries = log::entries_since(stop_mark);
    for component in ["kubelet", "controller-manager", "scheduler", "rbac-syncer"] {
        assert!(
            stop_entries.iter().any(|e| {
                e.level == LogLevel::Info && e.component == component && e.event == "stopped"
            }),
            "expected stopped log for {component}, got: {stop_entries:?}"
        );
    }

    // Failure log check: an RBAC syncer initial load error emits a WARN `init_failed` log.
    struct FailOnceRbacSource {
        store: rk_raft_store::RaftStore,
        failed: std::sync::atomic::AtomicBool,
    }
    impl rustkube_server_single::controllers::RbacSnapshotSource for FailOnceRbacSource {
        async fn load_snapshot(
            &self,
        ) -> Result<
            (rk_authz::RbacObjectCache, rk_store_api::Revision),
            rustkube_server_single::ServerError,
        > {
            if !self.failed.swap(true, std::sync::atomic::Ordering::SeqCst) {
                return Err(rustkube_server_single::ServerError::new(
                    rustkube_server_single::ErrorKind::Storage,
                    "injected transient rbac load error",
                ));
            }
            rustkube_server_single::authz::load_rbac_snapshot_from_store(&self.store).await
        }
    }

    let fail_mark = log::cursor();
    let dir2 = TempDir::new().unwrap();
    let mut cfg2 = ServerConfig::for_tests(dir2.path());
    cfg2.node_name = "log-fail-node".to_owned();
    let ctl = rk_informer::ShutdownController::new();
    let handle2 =
        SingleNodeServer::start_with_rbac_source(cfg2, ctl.signal(), |store| FailOnceRbacSource {
            store: store.clone(),
            failed: std::sync::atomic::AtomicBool::new(false),
        })
        .await
        .unwrap();
    let fail_entries = log::entries_since(fail_mark);
    assert!(
        fail_entries.iter().any(|e| {
            e.level == LogLevel::Warn
                && e.component == "rbac-syncer"
                && e.event == "init_failed"
                && e.detail.contains("injected transient rbac load error")
        }),
        "expected rbac-syncer init_failed warn log, got: {fail_entries:?}"
    );
    handle2.shutdown().await.unwrap();
}

// ---------------------------------------------------------------------------
// rk-scheduler-preemption-dra R5-1: the shipped server serves
// `resource.k8s.io/v1` and runs the scheduler's DynamicResources and
// DefaultPreemption plugins.
// ---------------------------------------------------------------------------

/// [R5 P1-1] Through the real server entry point
/// ([`SingleNodeServer::start`], the embedded scheduler running as
/// `system:kube-scheduler` under the bootstrap RBAC):
///
/// * discovery lists `resource.k8s.io/v1` with its five resources and
///   the `resourceclaims/status` and `devicetaintrules/status` subresources;
/// * a pod using a standalone `ResourceClaim` is bound, and the claim's
///   allocation and reservation are persisted;
/// * a pod of a higher priority that does not fit preempts: the one victim
///   that makes room is deleted and the preemptor is bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_p1_1_entry_point_serves_dra_and_runs_dra_and_preemption_plugins() {
    const NODE: &str = "r5-dra-node";
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = NODE.to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let addr = handle.local_addr();
    let get = |path: String| {
        let ca = kc.ca_cert_pem.clone();
        async move {
            let (code, body) = raw_https_get(addr, &path, &ca, creds).await;
            let json = serde_json::from_str::<serde_json::Value>(&body).unwrap_or_default();
            (code, json)
        }
    };
    let post = |path: &'static str, body: serde_json::Value| {
        let ca = kc.ca_cert_pem.clone();
        async move {
            let (code, text) = raw_https_post_json(addr, path, &ca, creds, &body.to_string()).await;
            assert_eq!(code, 201, "POST {path} {body}: {text}");
            serde_json::from_str::<serde_json::Value>(&text).unwrap()
        }
    };

    // --- discovery -------------------------------------------------------
    let (code, groups) = get("/apis".to_owned()).await;
    assert_eq!(code, 200, "{groups}");
    let group = groups["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["name"] == "resource.k8s.io")
        .unwrap_or_else(|| panic!("resource.k8s.io is not a served group: {groups}"));
    assert_eq!(
        group["preferredVersion"]["groupVersion"],
        "resource.k8s.io/v1"
    );
    let (code, resources) = get("/apis/resource.k8s.io/v1".to_owned()).await;
    assert_eq!(code, 200, "{resources}");
    let mut names: Vec<(&str, bool)> = resources["resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["name"].as_str().unwrap(),
                r["namespaced"].as_bool().unwrap(),
            )
        })
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            ("deviceclasses", false),
            ("devicetaintrules", false),
            ("devicetaintrules/status", false),
            ("resourceclaims", true),
            ("resourceclaims/status", true),
            ("resourceclaimtemplates", true),
            ("resourceslices", false),
        ]
    );

    // --- a claim-backed bind ---------------------------------------------
    wait_until("the node to register", || async {
        get(format!("/api/v1/nodes/{NODE}")).await.0 == 200
    })
    .await;
    post(
        "/apis/resource.k8s.io/v1/deviceclasses",
        serde_json::json!({
            "apiVersion": "resource.k8s.io/v1", "kind": "DeviceClass",
            "metadata": {"name": "r5-gpu"},
            "spec": {"selectors": [{"cel": {
                "expression": "device.driver == \"gpu.example.com\" && device.attributes[\"gpu.example.com\"].model == \"a100\""
            }}]}
        }),
    )
    .await;
    post(
        "/apis/resource.k8s.io/v1/resourceslices",
        serde_json::json!({
            "apiVersion": "resource.k8s.io/v1", "kind": "ResourceSlice",
            "metadata": {"name": "r5-dra-node-gpu"},
            "spec": {
                "driver": "gpu.example.com",
                "pool": {"name": NODE, "generation": 1, "resourceSliceCount": 1},
                "nodeName": NODE,
                "devices": [{"name": "gpu-0", "attributes": {"model": {"string": "a100"}}}]
            }
        }),
    )
    .await;
    let claim = post(
        "/apis/resource.k8s.io/v1/namespaces/default/resourceclaims",
        serde_json::json!({
            "apiVersion": "resource.k8s.io/v1", "kind": "ResourceClaim",
            "metadata": {"name": "r5-claim"},
            "spec": {"devices": {"requests": [
                {"name": "gpu", "exactly": {"deviceClassName": "r5-gpu"}}
            ]}}
        }),
    )
    .await;
    // The v1 defaults are applied by the served API.
    assert_eq!(
        claim["spec"]["devices"]["requests"][0]["exactly"],
        serde_json::json!({"deviceClassName": "r5-gpu", "allocationMode": "ExactCount", "count": 1})
    );
    let pod = |name: &str, extra: serde_json::Value| {
        let mut spec = serde_json::json!({
            "terminationGracePeriodSeconds": 1,
            "containers": [{"name": "app", "image": "busybox:1.36"}]
        });
        for (k, v) in extra.as_object().unwrap() {
            if k == "resources" {
                spec["containers"][0]["resources"] = v.clone();
            } else {
                spec[k.as_str()] = v.clone();
            }
        }
        serde_json::json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": name},
            "spec": spec
        })
    };
    let pod_path = |name: &str| format!("/api/v1/namespaces/default/pods/{name}");
    let dra_pod = post(
        "/api/v1/namespaces/default/pods",
        pod(
            "r5-dra-pod",
            serde_json::json!({
                "resourceClaims": [{"name": "gpu", "resourceClaimName": "r5-claim"}],
                "resources": {"claims": [{"name": "gpu"}]}
            }),
        ),
    )
    .await;
    wait_until("the claim-backed pod to be bound", || async {
        get(pod_path("r5-dra-pod")).await.1["spec"]["nodeName"] == NODE
    })
    .await;
    let (code, claim) =
        get("/apis/resource.k8s.io/v1/namespaces/default/resourceclaims/r5-claim".to_owned()).await;
    assert_eq!(code, 200, "{claim}");
    assert_eq!(
        claim["status"]["allocation"]["devices"]["results"],
        serde_json::json!([{
            "request": "gpu", "driver": "gpu.example.com", "pool": NODE, "device": "gpu-0"
        }]),
        "{claim}"
    );
    assert_eq!(
        claim["status"]["allocation"]["nodeSelector"],
        serde_json::json!({"nodeSelectorTerms": [{"matchFields": [
            {"key": "metadata.name", "operator": "In", "values": [NODE]}
        ]}]}),
        "{claim}"
    );
    assert_eq!(
        claim["status"]["reservedFor"],
        serde_json::json!([{
            "resource": "pods", "name": "r5-dra-pod", "uid": dra_pod["metadata"]["uid"]
        }]),
        "{claim}"
    );

    // --- preemption ------------------------------------------------------
    let (_, node) = get(format!("/api/v1/nodes/{NODE}")).await;
    let cpu = node["status"]["allocatable"]["cpu"]
        .as_str()
        .unwrap_or_else(|| panic!("the node reports no allocatable cpu: {node}"))
        .to_owned();
    post(
        "/apis/scheduling.k8s.io/v1/priorityclasses",
        serde_json::json!({
            "apiVersion": "scheduling.k8s.io/v1", "kind": "PriorityClass",
            "metadata": {"name": "r5-high"}, "value": 1000
        }),
    )
    .await;
    // The victim takes all of the node's cpu.
    let whole_node = serde_json::json!({"requests": {"cpu": cpu}});
    let victim = post(
        "/api/v1/namespaces/default/pods",
        pod("r5-victim", serde_json::json!({"resources": whole_node})),
    )
    .await;
    assert_eq!(victim["spec"]["priority"], 0, "{victim}");
    wait_until("the victim to be bound", || async {
        get(pod_path("r5-victim")).await.1["spec"]["nodeName"] == NODE
    })
    .await;
    let preemptor = post(
        "/api/v1/namespaces/default/pods",
        pod(
            "r5-preemptor",
            serde_json::json!({"priorityClassName": "r5-high", "resources": whole_node}),
        ),
    )
    .await;
    assert_eq!(preemptor["spec"]["priority"], 1000, "{preemptor}");
    assert_eq!(
        preemptor["spec"]["preemptionPolicy"],
        "PreemptLowerPriority"
    );
    wait_until("the victim to be deleted by preemption", || async {
        let (code, victim) = get(pod_path("r5-victim")).await;
        code == 404 || victim["metadata"]["deletionTimestamp"].is_string()
    })
    .await;
    wait_until("the preemptor to be bound", || async {
        get(pod_path("r5-preemptor")).await.1["spec"]["nodeName"] == NODE
    })
    .await;
    // Only the pod whose removal makes room is a victim: the claim-backed
    // pod of the same (lower) priority requests no cpu and stays, with its
    // claim.
    let (code, survivor) = get(pod_path("r5-dra-pod")).await;
    assert_eq!(code, 200, "{survivor}");
    assert!(
        survivor["metadata"]["deletionTimestamp"].is_null(),
        "{survivor}"
    );
    assert_eq!(survivor["metadata"]["uid"], dra_pod["metadata"]["uid"]);
    let (_, claim) =
        get("/apis/resource.k8s.io/v1/namespaces/default/resourceclaims/r5-claim".to_owned()).await;
    assert_eq!(
        claim["status"]["reservedFor"][0]["name"], "r5-dra-pod",
        "{claim}"
    );

    handle.shutdown().await.unwrap();
}

// ---------------------------------------------------------------------------
// rk-scheduler-preemption-dra R6-6 & R6-7: ResourceClaim lifecycle controller
// and Disruption (PDB) controller wired in `SingleNodeServer`.
// ---------------------------------------------------------------------------

/// Parses a Kubernetes CPU quantity string (`"4"`, `"4000m"`, etc.) into millicores.
fn parse_cpu_millis(raw: &str) -> u64 {
    if let Some(m) = raw.strip_suffix('m') {
        m.parse::<u64>()
            .unwrap_or_else(|e| panic!("invalid milli-CPU quantity {raw:?}: {e}"))
    } else {
        raw.parse::<u64>()
            .unwrap_or_else(|e| panic!("invalid whole-CPU quantity {raw:?}: {e}"))
            * 1000
    }
}

/// [R6 P1-6] Through the shipped `SingleNodeServer` entry point:
/// (a) A template-backed Pod gets its generated `ResourceClaim` created with
///     Pod controller `ownerReference` and `resource.kubernetes.io/pod-claim-name`
///     annotation, `pod.status.resourceClaimStatuses` populated, allocated,
///     reserved, and bound; deleting it frees the device for a second template Pod.
/// (b) After deleting a direct-claim Pod, the `ResourceClaim` controller removes
///     the dead consumer from `status.reservedFor`, clears `status.allocation`,
///     and releases `resource.kubernetes.io/delete-protection`, allowing a second
///     Pod with a new claim to reuse the freed device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r6_p1_6_entry_point_template_claim_lifecycle_and_device_reuse() {
    const NODE: &str = "r6-dra-node";
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = NODE.to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let addr = handle.local_addr();
    let get = |path: String| {
        let ca = kc.ca_cert_pem.clone();
        async move {
            let (code, body) = raw_https_get(addr, &path, &ca, creds).await;
            let json = serde_json::from_str::<serde_json::Value>(&body).unwrap_or_default();
            (code, json)
        }
    };
    let post = |path: &'static str, body: serde_json::Value| {
        let ca = kc.ca_cert_pem.clone();
        async move {
            let (code, text) = raw_https_post_json(addr, path, &ca, creds, &body.to_string()).await;
            assert_eq!(code, 201, "POST {path} {body}: {text}");
            serde_json::from_str::<serde_json::Value>(&text).unwrap()
        }
    };
    let del = |path: String| {
        let ca = kc.ca_cert_pem.clone();
        async move {
            let (code, text) = raw_https_request(addr, "DELETE", &path, &ca, creds, &[])
                .await
                .unwrap();
            assert!(
                code == 200 || code == 202,
                "DELETE {path} failed ({code}): {text}"
            );
        }
    };

    wait_until("node to register", || async {
        get(format!("/api/v1/nodes/{NODE}")).await.0 == 200
    })
    .await;

    post(
        "/apis/resource.k8s.io/v1/deviceclasses",
        serde_json::json!({
            "apiVersion": "resource.k8s.io/v1", "kind": "DeviceClass",
            "metadata": {"name": "r6-gpu"},
            "spec": {"selectors": [{"cel": {
                "expression": "device.driver == \"gpu.example.com\" && device.attributes[\"gpu.example.com\"].model == \"h100\""
            }}]}
        }),
    )
    .await;
    post(
        "/apis/resource.k8s.io/v1/resourceslices",
        serde_json::json!({
            "apiVersion": "resource.k8s.io/v1", "kind": "ResourceSlice",
            "metadata": {"name": "r6-dra-node-gpu"},
            "spec": {
                "driver": "gpu.example.com",
                "pool": {"name": NODE, "generation": 1, "resourceSliceCount": 1},
                "nodeName": NODE,
                "devices": [{"name": "gpu-0", "attributes": {"model": {"string": "h100"}}}]
            }
        }),
    )
    .await;
    post(
        "/apis/resource.k8s.io/v1/namespaces/default/resourceclaimtemplates",
        serde_json::json!({
            "apiVersion": "resource.k8s.io/v1", "kind": "ResourceClaimTemplate",
            "metadata": {"name": "r6-gpu-tpl"},
            "spec": {
                "metadata": {"labels": {"from-template": "yes"}},
                "spec": {"devices": {"requests": [
                    {"name": "gpu", "exactly": {"deviceClassName": "r6-gpu"}}
                ]}}
            }
        }),
    )
    .await;

    let pod_path = |name: &str| format!("/api/v1/namespaces/default/pods/{name}");
    let claim_path =
        |name: &str| format!("/apis/resource.k8s.io/v1/namespaces/default/resourceclaims/{name}");

    // --- (a) Template-backed Pod creation, status mapping, allocation, bind & reuse ---
    let tpl_pod_1 = post(
        "/api/v1/namespaces/default/pods",
        serde_json::json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "r6-tpl-pod-1"},
            "spec": {
                "terminationGracePeriodSeconds": 0,
                "resourceClaims": [{"name": "gpu", "resourceClaimTemplateName": "r6-gpu-tpl"}],
                "containers": [{
                    "name": "app", "image": "busybox:1.36",
                    "resources": {"claims": [{"name": "gpu"}]}
                }]
            }
        }),
    )
    .await;
    let tpl_pod_1_uid = tpl_pod_1["metadata"]["uid"].as_str().unwrap().to_owned();

    wait_until("template-backed pod 1 to be bound", || async {
        let (_, p) = get(pod_path("r6-tpl-pod-1")).await;
        p["spec"]["nodeName"] == NODE
            && p["status"]["resourceClaimStatuses"]
                .as_array()
                .is_some_and(|a| !a.is_empty())
    })
    .await;

    let (_, pod1_now) = get(pod_path("r6-tpl-pod-1")).await;
    let gen_claim_1 = pod1_now["status"]["resourceClaimStatuses"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "gpu")
        .and_then(|s| s["resourceClaimName"].as_str())
        .expect("pod.status.resourceClaimStatuses must publish generated claim name")
        .to_owned();
    assert!(
        gen_claim_1.starts_with("r6-tpl-pod-1-gpu-"),
        "generated claim name should use <pod>-<claim>- prefix, got {gen_claim_1:?}"
    );
    let (code, c1) = get(claim_path(&gen_claim_1)).await;
    assert_eq!(code, 200, "{c1}");
    assert_eq!(
        c1["metadata"]["annotations"]["resource.kubernetes.io/pod-claim-name"], "gpu",
        "{c1}"
    );
    assert_eq!(c1["metadata"]["labels"]["from-template"], "yes", "{c1}");
    assert!(
        c1["metadata"]["ownerReferences"]
            .as_array()
            .is_some_and(|owners| owners.iter().any(|o| {
                o["apiVersion"] == "v1"
                    && o["kind"] == "Pod"
                    && o["name"] == "r6-tpl-pod-1"
                    && o["uid"] == tpl_pod_1_uid
                    && o["controller"] == true
            })),
        "generated claim must have controller ownerReference to pod: {c1}"
    );
    assert_eq!(
        c1["status"]["allocation"]["devices"]["results"][0]["device"], "gpu-0",
        "{c1}"
    );
    assert_eq!(c1["status"]["reservedFor"][0]["uid"], tpl_pod_1_uid, "{c1}");
    assert!(
        c1["metadata"]["finalizers"].as_array().is_some_and(|f| f
            .iter()
            .any(|x| x == "resource.kubernetes.io/delete-protection")),
        "allocated claim must carry delete-protection finalizer: {c1}"
    );

    // Delete template-backed pod 1 -> controller cleans reservation/allocation/finalizer -> pod 2 reuses gpu-0.
    del(format!("{}?gracePeriodSeconds=0", pod_path("r6-tpl-pod-1"))).await;
    wait_until("template-backed pod 1 to disappear", || async {
        get(pod_path("r6-tpl-pod-1")).await.0 == 404
    })
    .await;

    post(
        "/api/v1/namespaces/default/pods",
        serde_json::json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "r6-tpl-pod-2"},
            "spec": {
                "terminationGracePeriodSeconds": 0,
                "resourceClaims": [{"name": "gpu", "resourceClaimTemplateName": "r6-gpu-tpl"}],
                "containers": [{
                    "name": "app", "image": "busybox:1.36",
                    "resources": {"claims": [{"name": "gpu"}]}
                }]
            }
        }),
    )
    .await;
    wait_until("template-backed pod 2 to reuse freed gpu-0", || async {
        get(pod_path("r6-tpl-pod-2")).await.1["spec"]["nodeName"] == NODE
    })
    .await;
    del(format!("{}?gracePeriodSeconds=0", pod_path("r6-tpl-pod-2"))).await;
    wait_until("template-backed pod 2 to disappear", || async {
        get(pod_path("r6-tpl-pod-2")).await.0 == 404
    })
    .await;

    // --- (b) Direct-claim pod deletion -> deallocation + finalizer release -> second pod reuses device ---
    post(
        "/apis/resource.k8s.io/v1/namespaces/default/resourceclaims",
        serde_json::json!({
            "apiVersion": "resource.k8s.io/v1", "kind": "ResourceClaim",
            "metadata": {"name": "r6-direct-claim-1"},
            "spec": {"devices": {"requests": [
                {"name": "gpu", "exactly": {"deviceClassName": "r6-gpu"}}
            ]}}
        }),
    )
    .await;
    let direct_pod_1 = post(
        "/api/v1/namespaces/default/pods",
        serde_json::json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "r6-direct-pod-1"},
            "spec": {
                "terminationGracePeriodSeconds": 0,
                "resourceClaims": [{"name": "gpu", "resourceClaimName": "r6-direct-claim-1"}],
                "containers": [{
                    "name": "app", "image": "busybox:1.36",
                    "resources": {"claims": [{"name": "gpu"}]}
                }]
            }
        }),
    )
    .await;
    wait_until("direct-claim pod 1 to be bound", || async {
        get(pod_path("r6-direct-pod-1")).await.1["spec"]["nodeName"] == NODE
    })
    .await;
    let (_, dc1) = get(claim_path("r6-direct-claim-1")).await;
    assert_eq!(
        dc1["status"]["reservedFor"][0]["uid"], direct_pod_1["metadata"]["uid"],
        "{dc1}"
    );
    assert!(dc1["status"]["allocation"].is_object(), "{dc1}");
    assert!(
        dc1["metadata"]["finalizers"].as_array().is_some_and(|f| f
            .iter()
            .any(|x| x == "resource.kubernetes.io/delete-protection")),
        "{dc1}"
    );

    del(format!(
        "{}?gracePeriodSeconds=0",
        pod_path("r6-direct-pod-1")
    ))
    .await;
    wait_until(
        "direct claim 1 to remove dead consumer, deallocate, and release delete-protection finalizer",
        || async {
            let (code, c) = get(claim_path("r6-direct-claim-1")).await;
            code == 200
                && c["status"]["reservedFor"]
                    .as_array()
                    .is_none_or(Vec::is_empty)
                && c["status"]["allocation"].is_null()
                && !c["metadata"]["finalizers"]
                    .as_array()
                    .is_some_and(|f| f.iter().any(|x| x == "resource.kubernetes.io/delete-protection"))
        },
    )
    .await;

    // A second direct claim & pod must now allocate and reuse the freed gpu-0.
    post(
        "/apis/resource.k8s.io/v1/namespaces/default/resourceclaims",
        serde_json::json!({
            "apiVersion": "resource.k8s.io/v1", "kind": "ResourceClaim",
            "metadata": {"name": "r6-direct-claim-2"},
            "spec": {"devices": {"requests": [
                {"name": "gpu", "exactly": {"deviceClassName": "r6-gpu"}}
            ]}}
        }),
    )
    .await;
    let direct_pod_2 = post(
        "/api/v1/namespaces/default/pods",
        serde_json::json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "r6-direct-pod-2"},
            "spec": {
                "terminationGracePeriodSeconds": 0,
                "resourceClaims": [{"name": "gpu", "resourceClaimName": "r6-direct-claim-2"}],
                "containers": [{
                    "name": "app", "image": "busybox:1.36",
                    "resources": {"claims": [{"name": "gpu"}]}
                }]
            }
        }),
    )
    .await;
    wait_until("direct-claim pod 2 to reuse freed gpu-0", || async {
        get(pod_path("r6-direct-pod-2")).await.1["spec"]["nodeName"] == NODE
    })
    .await;
    let (_, dc2) = get(claim_path("r6-direct-claim-2")).await;
    assert_eq!(
        dc2["status"]["allocation"]["devices"]["results"][0]["device"], "gpu-0",
        "{dc2}"
    );
    assert_eq!(
        dc2["status"]["reservedFor"][0]["uid"], direct_pod_2["metadata"]["uid"],
        "{dc2}"
    );

    handle.shutdown().await.unwrap();
}

/// [R6 P1-7] Through the shipped `SingleNodeServer` entry point:
/// An API-created PDB with `minAvailable: 0` matching a healthy low-priority
/// Pod has its status reconciled by the embedded Disruption controller
/// (`disruptionsAllowed: 0 -> 1`, `currentHealthy == 1`), so DefaultPreemption
/// evicts that low-priority Pod instead of a higher-priority alternative.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r6_p1_7_entry_point_pdb_disruptions_allowed_and_preemption_victim_selection() {
    const NODE: &str = "r6-pdb-node";
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = NODE.to_owned();
    cfg.enable_controllers = true;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let addr = handle.local_addr();
    let get = |path: String| {
        let ca = kc.ca_cert_pem.clone();
        async move {
            let (code, body) = raw_https_get(addr, &path, &ca, creds).await;
            let json = serde_json::from_str::<serde_json::Value>(&body).unwrap_or_default();
            (code, json)
        }
    };
    let post = |path: &'static str, body: serde_json::Value| {
        let ca = kc.ca_cert_pem.clone();
        async move {
            let (code, text) = raw_https_post_json(addr, path, &ca, creds, &body.to_string()).await;
            assert_eq!(code, 201, "POST {path} {body}: {text}");
            serde_json::from_str::<serde_json::Value>(&text).unwrap()
        }
    };

    wait_until("node to register", || async {
        get(format!("/api/v1/nodes/{NODE}")).await.0 == 200
    })
    .await;
    let (_, node) = get(format!("/api/v1/nodes/{NODE}")).await;
    let total_cpu_millis = parse_cpu_millis(
        node["status"]["allocatable"]["cpu"]
            .as_str()
            .expect("node allocatable cpu"),
    );
    let half_cpu = format!("{}m", total_cpu_millis / 2);

    post(
        "/apis/scheduling.k8s.io/v1/priorityclasses",
        serde_json::json!({
            "apiVersion": "scheduling.k8s.io/v1", "kind": "PriorityClass",
            "metadata": {"name": "r6-mid"}, "value": 100
        }),
    )
    .await;
    post(
        "/apis/scheduling.k8s.io/v1/priorityclasses",
        serde_json::json!({
            "apiVersion": "scheduling.k8s.io/v1", "kind": "PriorityClass",
            "metadata": {"name": "r6-high"}, "value": 1000
        }),
    )
    .await;

    let pod_path = |name: &str| format!("/api/v1/namespaces/default/pods/{name}");
    let is_ready = |p: &serde_json::Value| {
        p["status"]["conditions"].as_array().is_some_and(|cs| {
            cs.iter()
                .any(|c| c["type"] == "Ready" && c["status"] == "True")
        })
    };

    // Low-priority pod (priority 0) taking half the node's CPU, matched by PDB minAvailable=0.
    post(
        "/api/v1/namespaces/default/pods",
        serde_json::json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "r6-low-pod", "labels": {"app": "low-pdb"}},
            "spec": {
                "terminationGracePeriodSeconds": 1,
                "containers": [{
                    "name": "app", "image": "busybox:1.36",
                    "resources": {"requests": {"cpu": half_cpu}}
                }]
            }
        }),
    )
    .await;
    // Higher-priority pod (priority 100) taking the other half of the node's CPU, no PDB.
    let mid_pod = post(
        "/api/v1/namespaces/default/pods",
        serde_json::json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "r6-mid-pod", "labels": {"app": "mid-nopdb"}},
            "spec": {
                "terminationGracePeriodSeconds": 1,
                "priorityClassName": "r6-mid",
                "containers": [{
                    "name": "app", "image": "busybox:1.36",
                    "resources": {"requests": {"cpu": half_cpu}}
                }]
            }
        }),
    )
    .await;

    wait_until(
        "both low and mid pods to be bound and Ready=True",
        || async {
            let (_, low) = get(pod_path("r6-low-pod")).await;
            let (_, mid) = get(pod_path("r6-mid-pod")).await;
            low["spec"]["nodeName"] == NODE
                && is_ready(&low)
                && mid["spec"]["nodeName"] == NODE
                && is_ready(&mid)
        },
    )
    .await;

    let pdb = post(
        "/apis/policy/v1/namespaces/default/poddisruptionbudgets",
        serde_json::json!({
            "apiVersion": "policy/v1", "kind": "PodDisruptionBudget",
            "metadata": {"name": "r6-low-pdb"},
            "spec": {
                "minAvailable": 0,
                "selector": {"matchLabels": {"app": "low-pdb"}}
            }
        }),
    )
    .await;
    assert_eq!(
        pdb["status"]["disruptionsAllowed"].as_i64().unwrap_or(0),
        0,
        "newly created PDB starts with disruptionsAllowed == 0: {pdb}"
    );

    let pdb_path = "/apis/policy/v1/namespaces/default/poddisruptionbudgets/r6-low-pdb".to_owned();
    wait_until(
        "disruption controller to compute disruptionsAllowed == 1 and currentHealthy == 1",
        || async {
            let (code, p) = get(pdb_path.clone()).await;
            code == 200
                && p["status"]["disruptionsAllowed"] == 1
                && p["status"]["currentHealthy"] == 1
                && p["status"]["expectedPods"] == 1
        },
    )
    .await;

    // Preemptor (priority 1000) needs half the node's CPU: removing ONE pod suffices.
    // Because the PDB allows 1 disruption, DefaultPreemption must evict r6-low-pod
    // (priority 0) and spare r6-mid-pod (priority 100).
    post(
        "/api/v1/namespaces/default/pods",
        serde_json::json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "r6-high-pod"},
            "spec": {
                "terminationGracePeriodSeconds": 1,
                "priorityClassName": "r6-high",
                "containers": [{
                    "name": "app", "image": "busybox:1.36",
                    "resources": {"requests": {"cpu": half_cpu}}
                }]
            }
        }),
    )
    .await;

    wait_until(
        "r6-high-pod to be bound after preempting r6-low-pod",
        || async { get(pod_path("r6-high-pod")).await.1["spec"]["nodeName"] == NODE },
    )
    .await;

    let (low_code, low_after) = get(pod_path("r6-low-pod")).await;
    assert!(
        low_code == 404 || low_after["metadata"]["deletionTimestamp"].is_string(),
        "low-priority pod allowed by PDB must be evicted: code={low_code} {low_after}"
    );
    let (mid_code, mid_after) = get(pod_path("r6-mid-pod")).await;
    assert_eq!(
        mid_code, 200,
        "higher-priority pod must survive: {mid_after}"
    );
    assert!(
        mid_after["metadata"]["deletionTimestamp"].is_null(),
        "higher-priority pod must not be evicted: {mid_after}"
    );
    assert_eq!(mid_after["metadata"]["uid"], mid_pod["metadata"]["uid"]);

    handle.shutdown().await.unwrap();
}

/// [R6 P1-6 & P1-7] Upgrade & least-privilege RBAC for the DRA ResourceClaim
/// and Disruption controllers:
/// * Upgrading a pre-R6 `v2-complete` store (missing the two new controller
///   roles/bindings and without `KEY_DRA_PDB_RBAC_MIGRATED`) creates ONLY those
///   role/binding once without resurrecting admin-deleted RBAC.
/// * Deleting that role AFTER migration and restarting does NOT resurrect it.
/// * `system:controller:resource-claim-controller` cannot read `secrets` (`403`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r6_dra_pdb_controllers_upgrade_migration_and_least_privilege_rbac() {
    use rustkube_server_single::authz::{
        KEY_DRA_PDB_RBAC_MIGRATED, ROLE_RESOURCE_CLAIM_CONTROLLER,
        resourceclaim_controller_identity,
    };

    let dir = TempDir::new().unwrap();
    let handle1 = SingleNodeServer::start(durable_cfg(dir.path(), "r6-upgrade-node"))
        .await
        .unwrap();
    let remote1 = RemoteClient::from_kubeconfig_file(handle1.kubeconfig_path()).unwrap();
    let admin_ctx = RequestContext::new(Identity::default());

    // Least-privilege check: ResourceClaim controller cannot read Secrets -> 403.
    let id = resourceclaim_controller_identity();
    let ctrl_ctx = RequestContext::new(id.clone());
    let err = handle1
        .loopback()
        .list_typed::<SecretObj>(
            &ctrl_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            &ListOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        err.status_code(),
        Some(403),
        "{} must be denied listing Secrets: {err}",
        id.username
    );

    // Simulate a pre-R6 store: delete the migration marker, the R6
    // ResourceClaim controller role/binding, AND an admin-deleted binding
    // (`system:kube-controller-manager`).
    remote1
        .delete_typed::<CrObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            ROLE_RESOURCE_CLAIM_CONTROLLER,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    remote1
        .delete_typed::<CrbObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            ROLE_RESOURCE_CLAIM_CONTROLLER,
            &DeleteOptions::default(),
        )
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
    handle1
        .store()
        .txn(TxnRequest::delete(KEY_DRA_PDB_RBAC_MIGRATED, None))
        .await
        .unwrap();
    handle1.shutdown().await.unwrap();

    // Restart #2: one-shot migration installs ONLY the R6 ResourceClaim
    // controller role/binding and NEVER resurrects `system:kube-controller-manager`.
    let handle2 = SingleNodeServer::start(durable_cfg(dir.path(), "r6-upgrade-node"))
        .await
        .unwrap();
    let remote2 = RemoteClient::from_kubeconfig_file(handle2.kubeconfig_path()).unwrap();
    remote2
        .get_typed::<CrObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            ROLE_RESOURCE_CLAIM_CONTROLLER,
            &GetOptions::default(),
        )
        .await
        .unwrap_or_else(|e| {
            panic!("upgrade must install ClusterRole/{ROLE_RESOURCE_CLAIM_CONTROLLER}: {e}")
        });
    remote2
        .get_typed::<CrbObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            ROLE_RESOURCE_CLAIM_CONTROLLER,
            &GetOptions::default(),
        )
        .await
        .unwrap_or_else(|e| {
            panic!("upgrade must install ClusterRoleBinding/{ROLE_RESOURCE_CLAIM_CONTROLLER}: {e}")
        });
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
        "upgrade migration must NEVER resurrect admin-deleted system:kube-controller-manager"
    );

    // Delete `ROLE_RESOURCE_CLAIM_CONTROLLER` AFTER migration and restart -> must NOT resurrect.
    remote2
        .delete_typed::<CrObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            ROLE_RESOURCE_CLAIM_CONTROLLER,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    handle2.shutdown().await.unwrap();

    let handle3 = SingleNodeServer::start(durable_cfg(dir.path(), "r6-upgrade-node"))
        .await
        .unwrap();
    let remote3 = RemoteClient::from_kubeconfig_file(handle3.kubeconfig_path()).unwrap();
    let rc_err = remote3
        .get_typed::<CrObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            ROLE_RESOURCE_CLAIM_CONTROLLER,
            &GetOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        rc_err.status_code(),
        Some(404),
        "post-migration admin deletion of ClusterRole/{ROLE_RESOURCE_CLAIM_CONTROLLER} must never be resurrected"
    );

    handle3.shutdown().await.unwrap();
}

/// [Astra R6 P1-12] Shipped `DisruptionController` dynamically discovers custom
/// `/scale` CRD owners so a percentage PDB (`minAvailable: 50%`) targeting Pods
/// owned by a scalable CR computes `expectedPods: 2, currentHealthy: 2,
/// desiredHealthy: 1, disruptionsAllowed: 1`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_p1_12_disruption_controller_discovers_custom_scale_crd_owner() {
    const NODE: &str = "r7-crd-scale-node";
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = NODE.to_owned();
    cfg.enable_controllers = true;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let addr = handle.local_addr();
    let get = |path: String| {
        let ca = kc.ca_cert_pem.clone();
        async move {
            let (code, body) = raw_https_get(addr, &path, &ca, creds).await;
            let json = serde_json::from_str::<serde_json::Value>(&body).unwrap_or_default();
            (code, json)
        }
    };
    let post = |path: &'static str, body: serde_json::Value| {
        let ca = kc.ca_cert_pem.clone();
        async move {
            let (code, text) = raw_https_post_json(addr, path, &ca, creds, &body.to_string()).await;
            assert_eq!(code, 201, "POST {path} {body}: {text}");
            serde_json::from_str::<serde_json::Value>(&text).unwrap()
        }
    };

    wait_until("node to register", || async {
        get(format!("/api/v1/nodes/{NODE}")).await.0 == 200
    })
    .await;

    // 1. Install a scalable CRD (`example.com/v1` `ScaleApp`) AFTER server start.
    post(
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
        serde_json::json!({
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": { "name": "scaleapps.example.com" },
            "spec": {
                "group": "example.com",
                "scope": "Namespaced",
                "names": {
                    "plural": "scaleapps",
                    "singular": "scaleapp",
                    "kind": "ScaleApp",
                    "listKind": "ScaleAppList"
                },
                "versions": [{
                    "name": "v1",
                    "served": true,
                    "storage": true,
                    "subresources": {
                        "scale": {
                            "specReplicasPath": ".spec.replicas",
                            "statusReplicasPath": ".status.replicas"
                        }
                    },
                    "schema": {
                        "openAPIV3Schema": {
                            "type": "object",
                            "properties": {
                                "spec": {
                                    "type": "object",
                                    "properties": {
                                        "replicas": { "type": "integer" }
                                    }
                                },
                                "status": {
                                    "type": "object",
                                    "properties": {
                                        "replicas": { "type": "integer" }
                                    }
                                }
                            }
                        }
                    }
                }]
            }
        }),
    )
    .await;

    // 2. Create a `ScaleApp` CR instance with `spec.replicas = 2`.
    let cr = post(
        "/apis/example.com/v1/namespaces/default/scaleapps",
        serde_json::json!({
            "apiVersion": "example.com/v1",
            "kind": "ScaleApp",
            "metadata": { "name": "my-scaleapp" },
            "spec": { "replicas": 2 }
        }),
    )
    .await;
    let cr_uid = cr["metadata"]["uid"]
        .as_str()
        .expect("ScaleApp metadata.uid")
        .to_owned();

    // 3. Create 2 Pods owned by `ScaleApp/my-scaleapp` and wait until Ready=True.
    let pod_path = |name: &str| format!("/api/v1/namespaces/default/pods/{name}");
    let is_ready = |p: &serde_json::Value| {
        p["status"]["conditions"].as_array().is_some_and(|cs| {
            cs.iter()
                .any(|c| c["type"] == "Ready" && c["status"] == "True")
        })
    };
    for name in ["r7-scaleapp-pod-0", "r7-scaleapp-pod-1"] {
        post(
            "/api/v1/namespaces/default/pods",
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": name,
                    "labels": { "app": "r7-scaleapp" },
                    "ownerReferences": [{
                        "apiVersion": "example.com/v1",
                        "kind": "ScaleApp",
                        "name": "my-scaleapp",
                        "uid": cr_uid,
                        "controller": true
                    }]
                },
                "spec": {
                    "terminationGracePeriodSeconds": 1,
                    "containers": [{
                        "name": "app",
                        "image": "busybox:1.36"
                    }]
                }
            }),
        )
        .await;
    }

    wait_until("both ScaleApp-owned pods to be Ready=True", || async {
        let (_, p0) = get(pod_path("r7-scaleapp-pod-0")).await;
        let (_, p1) = get(pod_path("r7-scaleapp-pod-1")).await;
        p0["spec"]["nodeName"] == NODE
            && is_ready(&p0)
            && p1["spec"]["nodeName"] == NODE
            && is_ready(&p1)
    })
    .await;

    // 4. Create percentage PDB (`minAvailable: "50%"`) targeting the custom-owned Pods.
    post(
        "/apis/policy/v1/namespaces/default/poddisruptionbudgets",
        serde_json::json!({
            "apiVersion": "policy/v1",
            "kind": "PodDisruptionBudget",
            "metadata": { "name": "r7-scaleapp-pdb" },
            "spec": {
                "minAvailable": "50%",
                "selector": { "matchLabels": { "app": "r7-scaleapp" } }
            }
        }),
    )
    .await;

    let pdb_path =
        "/apis/policy/v1/namespaces/default/poddisruptionbudgets/r7-scaleapp-pdb".to_owned();
    wait_until(
        "DisruptionController to resolve custom /scale owner and compute PDB status",
        || async {
            let (code, p) = get(pdb_path.clone()).await;
            code == 200
                && p["status"]["expectedPods"] == 2
                && p["status"]["currentHealthy"] == 2
                && p["status"]["desiredHealthy"] == 1
                && p["status"]["disruptionsAllowed"] == 1
        },
    )
    .await;

    let (_, final_pdb) = get(pdb_path).await;
    assert_eq!(final_pdb["status"]["expectedPods"], 2);
    assert_eq!(final_pdb["status"]["currentHealthy"], 2);
    assert_eq!(final_pdb["status"]["desiredHealthy"], 1);
    assert_eq!(final_pdb["status"]["disruptionsAllowed"], 1);
    assert!(
        final_pdb["status"]["conditions"]
            .as_array()
            .is_some_and(|cs| cs.iter().any(|c| {
                c["type"] == "DisruptionAllowed"
                    && c["status"] == "True"
                    && c["reason"] == "SufficientPods"
            })),
        "expected DisruptionAllowed=True (SufficientPods), got: {final_pdb}"
    );

    handle.shutdown().await.unwrap();
}

/// P1-6 integration regression: a corrupt stored admissionregistration object
/// at startup keeps `SingleNodeServer` unready (`/readyz` 503) without
/// publishing a partial snapshot until the corrupt entry is removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupt_admission_config_keeps_server_unready_until_repaired() {
    use rk_apiserver::kind::ApiKind as _;
    use rk_apiserver::registry::{VALIDATINGADMISSIONPOLICIES, VALIDATINGADMISSIONPOLICYBINDINGS};
    use rk_store_api::{BatchOp, BatchTxnRequest, KvStore as _};

    let dir = tempfile::tempdir().unwrap();
    let cfg = ServerConfig::for_tests(dir.path());

    // 1. Clean first boot: store 1 valid VAP + binding plus 1 corrupt VAP.
    let handle = SingleNodeServer::start(cfg.clone()).await.unwrap();
    assert!(handle.is_ready());
    let mut pol = rk_api_admissionregistration::ValidatingAdmissionPolicy::default();
    pol.metadata.name = "good-pol".to_owned();
    pol.spec.failure_policy = Some("Fail".to_owned());
    pol.spec
        .validations
        .push(rk_api_admissionregistration::Validation {
            expression: "true".to_owned(),
            ..Default::default()
        });
    let mut bind = rk_api_admissionregistration::ValidatingAdmissionPolicyBinding::default();
    bind.metadata.name = "good-bind".to_owned();
    bind.spec.policy_name = "good-pol".to_owned();
    bind.spec.validation_actions = vec!["Deny".to_owned()];
    let mut pol_raw = Vec::new();
    let mut bind_raw = Vec::new();
    pol.stamp_type_meta();
    pol.encode_for_storage(&mut pol_raw).unwrap();
    bind.stamp_type_meta();
    bind.encode_for_storage(&mut bind_raw).unwrap();
    let corrupt_key = VALIDATINGADMISSIONPOLICIES.key("", "corrupt-pol");
    handle
        .store()
        .batch_txn(BatchTxnRequest::new(vec![
            BatchOp::put(VALIDATINGADMISSIONPOLICIES.key("", "good-pol"), pol_raw),
            BatchOp::put(
                VALIDATINGADMISSIONPOLICYBINDINGS.key("", "good-bind"),
                bind_raw,
            ),
            BatchOp::put(corrupt_key.clone(), b"\xff\xff not protobuf".to_vec()),
        ]))
        .await
        .unwrap();
    handle.shutdown().await.unwrap();

    // 2. Restart with corrupt admission entry: server MUST boot unready with
    //    no partial admission snapshot installed.
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    assert!(
        !handle.is_ready(),
        "corrupt admission config at startup must keep server unready"
    );
    assert!(!handle.admission_syncer_healthy().load(Ordering::Acquire));
    assert!(
        !handle.pipeline().admission_hooks().active(),
        "corrupt startup must not install a partial admission snapshot"
    );
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin_creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let (code, body) = raw_https_get(handle.local_addr(), "/readyz", &ca_pem, admin_creds).await;
    assert_eq!(code, 503, "expected /readyz 503 while corrupt: {body}");

    // 3. Delete the corrupt entry: syncer decodes the complete clean snapshot,
    //    installs the valid policy, and bringup flips `/readyz` to 200.
    handle
        .store()
        .batch_txn(BatchTxnRequest::new(vec![BatchOp::delete(corrupt_key)]))
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !handle.is_ready() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "server never became ready after corrupt admission entry was deleted"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(handle.admission_syncer_healthy().load(Ordering::Acquire));
    assert!(handle.pipeline().admission_hooks().active());
    let (code, body) = raw_https_get(handle.local_addr(), "/readyz", &ca_pem, admin_creds).await;
    assert_eq!(code, 200, "expected /readyz 200 after repair: {body}");
    handle.shutdown().await.unwrap();
}

/// D-1: Shipped-server proof that a Windows-OS Pod admitted by PSA in a
/// `restricted` namespace is scheduled to the Linux node and rejected by the
/// in-process kubelet with `phase=Failed`, `reason=PodOSNotSupported`, exact
/// upstream message, Warning event, and zero sandboxes/containers created
/// (upstream `pkg/kubelet/lifecycle/predicate.go:140-146,299-305`,
/// `pkg/kubelet/kubelet.go:2640-2648,2919-2931`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pod_os_windows_rejected_by_in_process_kubelet_through_shipped_https() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;

    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    // Discovery check through the shipped HTTPS server.
    let (st, disc) = raw_https_get(handle.local_addr(), "/api/v1", &ca_pem, admin).await;
    assert_eq!(st, 200, "discovery /api/v1: {disc}");
    assert!(
        disc.contains("\"name\":\"pods\""),
        "discovery must list pods: {disc}"
    );

    let ns = "pod-os-restricted-e2e";
    let ns_body = serde_json::json!({
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {
            "name": ns,
            "labels": {"pod-security.kubernetes.io/enforce": "restricted"}
        }
    })
    .to_string();
    let (st, body) = raw_https_post_json(
        handle.local_addr(),
        "/api/v1/namespaces",
        &ca_pem,
        admin,
        &ns_body,
    )
    .await;
    assert_eq!(st, 201, "create restricted namespace: {body}");

    let sa_body = serde_json::json!({
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": {"name": "default", "namespace": ns}
    })
    .to_string();
    let (st, _) = raw_https_post_json(
        handle.local_addr(),
        &format!("/api/v1/namespaces/{ns}/serviceaccounts"),
        &ca_pem,
        admin,
        &sa_body,
    )
    .await;
    assert!(st == 201 || st == 409, "ensure default SA: {st}");

    // Windows-OS Pod skips Linux-only restricted PSA checks (matching upstream)
    // and is admitted by the API server, then rejected by the Linux kubelet.
    let win_pod = serde_json::json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "win-pod"},
        "spec": {
            "os": {"name": "windows"},
            "automountServiceAccountToken": false,
            "securityContext": {"runAsNonRoot": true},
            "containers": [{"name": "c", "image": "busybox"}]
        }
    })
    .to_string();
    let (st, body) = raw_https_post_json(
        handle.local_addr(),
        &format!("/api/v1/namespaces/{ns}/pods"),
        &ca_pem,
        admin,
        &win_pod,
    )
    .await;
    assert_eq!(st, 201, "windows pod admitted by PSA: {body}");
    let created: serde_json::Value = serde_json::from_str(&body).unwrap();
    let pod_uid = created["metadata"]["uid"].as_str().unwrap().to_owned();

    // Wait for the scheduler + in-process Linux kubelet to reject the pod.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let pod_json = loop {
        let (st, body) = raw_https_get(
            handle.local_addr(),
            &format!("/api/v1/namespaces/{ns}/pods/win-pod"),
            &ca_pem,
            admin,
        )
        .await;
        assert_eq!(st, 200, "get win-pod: {body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        if v["status"]["phase"] == "Failed" {
            break v;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for kubelet PodOSNotSupported rejection; last pod: {v}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    assert!(
        !pod_json["spec"]["nodeName"]
            .as_str()
            .unwrap_or_default()
            .is_empty(),
        "pod must have been scheduled to the node: {pod_json}"
    );
    assert_eq!(pod_json["status"]["phase"], "Failed");
    assert_eq!(pod_json["status"]["reason"], "PodOSNotSupported");
    assert_eq!(
        pod_json["status"]["message"],
        "Pod was rejected: Failed to admit pod as the OS field doesn't match node OS"
    );
    assert!(
        pod_json["status"]["containerStatuses"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "rejected pod must have no containerStatuses: {pod_json}"
    );

    // Confirm the runtime never created a sandbox or container for the rejected pod.
    let fake = handle.fake_kubelet().expect("fake kubelet handles");
    let ops = fake.runtime.ops();
    assert!(
        ops.iter().all(|o| !o.op.contains(&pod_uid)),
        "rejected pod must never reach runtime: {ops:?}"
    );
    assert!(
        fake.runtime
            .containers()
            .iter()
            .all(|c| c.pod_uid != pod_uid),
        "rejected pod must create zero containers"
    );

    // Confirm Warning Event with reason PodOSNotSupported was emitted.
    let (st, ev_body) = raw_https_get(
        handle.local_addr(),
        &format!("/api/v1/namespaces/{ns}/events"),
        &ca_pem,
        admin,
    )
    .await;
    assert_eq!(st, 200, "list events: {ev_body}");
    let ev_list: serde_json::Value = serde_json::from_str(&ev_body).unwrap();
    let items = ev_list["items"].as_array().unwrap();
    assert!(
        items.iter().any(|e| {
            e["involvedObject"]["uid"] == pod_uid
                && e["type"] == "Warning"
                && e["reason"] == "PodOSNotSupported"
                && e["message"] == "Failed to admit pod as the OS field doesn't match node OS"
        }),
        "expected Warning PodOSNotSupported event, got: {items:?}"
    );

    handle.shutdown().await.unwrap();
}

// ---------------------------------------------------------------------------
// Production storage commit histogram (`etcd_request_duration_seconds`): the
// shadow-soak control-plane gate (`tools/shadow-soak/shadow_soak.py`
// `commit_histogram`) reads the write operations of this histogram from the
// shipped server's `/metrics`.
// ---------------------------------------------------------------------------

/// The write `operation` labels the soak harness folds into commit latency.
const COMMIT_OPERATIONS: [&str; 4] = ["create", "update", "delete", "txn"];

/// One `name{k="v",...} value` exposition line (label values without `,`/`"`).
fn prom_line(line: &str) -> Option<(&str, BTreeMap<&str, &str>, &str)> {
    if line.starts_with('#') {
        return None;
    }
    let (series, value) = line.rsplit_once(' ')?;
    let (name, labels) = match series.split_once('{') {
        Some((n, rest)) => (n, rest.strip_suffix('}')?),
        None => (series, ""),
    };
    let mut map = BTreeMap::new();
    for kv in labels.split(',').filter(|s| !s.is_empty()) {
        let (k, v) = kv.split_once('=')?;
        map.insert(k, v.strip_prefix('"')?.strip_suffix('"')?);
    }
    Some((name, map, value))
}

/// Committed-write histogram of `resource` in group `""`, summed over
/// [`COMMIT_OPERATIONS`] exactly as the soak harness sums it: `(count,
/// cumulative buckets by bound with "+Inf" last, sum)`. Asserts every
/// per-series invariant the harness relies on (cumulative buckets, `+Inf`
/// bucket == `_count`, finite non-negative `_sum`).
fn commit_hist(body: &str, resource: &str) -> (u64, Vec<(String, u64)>, f64) {
    let base = "etcd_request_duration_seconds";
    let mut count = 0u64;
    let mut sum = 0f64;
    let mut buckets: BTreeMap<String, u64> = BTreeMap::new();
    type SeriesHistogram = (Vec<(f64, u64)>, Option<u64>);
    let mut per_series: BTreeMap<String, SeriesHistogram> = BTreeMap::new();
    for (name, labels, value) in body.lines().filter_map(prom_line) {
        let Some(suffix) = name.strip_prefix(base) else {
            continue;
        };
        let op = labels.get("operation").copied().unwrap_or("");
        if labels.get("group").copied() != Some("")
            || labels.get("resource").copied() != Some(resource)
            || !COMMIT_OPERATIONS.contains(&op)
        {
            continue;
        }
        match suffix {
            "_bucket" => {
                let le = labels.get("le").copied().expect("bucket without le");
                let v: u64 = value.parse().expect("integer bucket count");
                let bound = if le == "+Inf" {
                    f64::INFINITY
                } else {
                    le.parse::<f64>().expect("numeric le")
                };
                per_series
                    .entry(op.to_owned())
                    .or_default()
                    .0
                    .push((bound, v));
                *buckets.entry(le.to_owned()).or_default() += v;
            }
            "_count" => {
                let v: u64 = value.parse().expect("integer _count");
                per_series.entry(op.to_owned()).or_default().1 = Some(v);
                count += v;
            }
            "_sum" => {
                let v: f64 = value.parse().expect("numeric _sum");
                assert!(
                    v.is_finite() && v >= 0.0,
                    "{op} _sum {v} must be finite >= 0"
                );
                sum += v;
            }
            _ => {}
        }
    }
    for (op, (mut rows, series_count)) in per_series {
        rows.sort_by(|a, b| a.0.total_cmp(&b.0));
        assert!(
            rows.last().is_some_and(|r| r.0.is_infinite()),
            "{op}: no +Inf bucket"
        );
        assert!(
            rows.windows(2).all(|w| w[0].1 <= w[1].1),
            "{op}: buckets must be cumulative: {rows:?}"
        );
        let inf = rows.last().map(|r| r.1);
        assert_eq!(inf, series_count, "{op}: +Inf bucket must equal _count");
    }
    let mut ordered: Vec<(String, u64)> = buckets.into_iter().collect();
    ordered.sort_by(|a, b| {
        let key = |s: &str| {
            if s == "+Inf" {
                f64::INFINITY
            } else {
                s.parse::<f64>().unwrap_or(f64::NAN)
            }
        };
        key(&a.0).total_cmp(&key(&b.0))
    });
    (count, ordered, sum)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn storage_commit_histogram_is_served_on_metrics_for_real_writes() {
    let dir = TempDir::new().unwrap();
    let cfg = ServerConfig::for_tests(dir.path());
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let addr = handle.local_addr();

    let (code, before) = raw_https_get(addr, "/metrics", &kc.ca_cert_pem, creds).await;
    assert_eq!(code, 200, "/metrics: {before}");
    let (count_before, _, _) = commit_hist(&before, "configmaps");

    // Real committed writes over HTTPS: create, update (PUT), delete.
    let path = "/api/v1/namespaces/default/configmaps";
    let (code, body) = raw_https_post_json(
        addr,
        path,
        &kc.ca_cert_pem,
        creds,
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"commit-hist-probe"},"data":{"k":"v1"}}"#,
    )
    .await;
    assert_eq!(code, 201, "ConfigMap create must commit: {body}");
    let created: serde_json::Value = serde_json::from_str(&body).unwrap();
    let rv = created["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    let update = format!(
        r#"{{"apiVersion":"v1","kind":"ConfigMap","metadata":{{"name":"commit-hist-probe","resourceVersion":"{rv}"}},"data":{{"k":"v2"}}}}"#
    );
    let (code, body) = raw_https_http1_write(
        addr,
        "PUT",
        &format!("{path}/commit-hist-probe"),
        "application/json",
        &kc.ca_cert_pem,
        creds,
        &update,
    )
    .await;
    assert_eq!(code, 200, "ConfigMap update must commit: {body}");
    let (code, body) = raw_https_request(
        addr,
        "DELETE",
        &format!("{path}/commit-hist-probe"),
        &kc.ca_cert_pem,
        creds,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "ConfigMap delete must commit: {body}");

    let (code, after) = raw_https_get(addr, "/metrics", &kc.ca_cert_pem, creds).await;
    assert_eq!(code, 200, "/metrics: {after}");
    assert!(
        after.contains("# TYPE etcd_request_duration_seconds histogram"),
        "etcd_request_duration_seconds must be exported as a histogram"
    );
    // (A delete may commit as a single-key `delete` or as a multi-key `txn`
    // with its companion keys; both are commit operations the gate counts.)
    for op in ["create", "update"] {
        let series = format!(
            "etcd_request_duration_seconds_count{{operation=\"{op}\",group=\"\",resource=\"configmaps\"}}"
        );
        assert!(
            after.lines().any(|l| l.starts_with(&series)),
            "committed {op} must be recorded as {series}"
        );
    }
    let (count_after, buckets, sum) = commit_hist(&after, "configmaps");
    assert!(
        count_after >= count_before + 3,
        "3 committed writes must advance the commit count ({count_before} -> {count_after})"
    );
    assert!(sum > 0.0, "_sum must carry the measured commit latency");
    assert!(buckets.len() > 1, "finite buckets and +Inf: {buckets:?}");
    assert!(
        buckets.iter().any(|b| b.0 == "0.25"),
        "the shipped commit histogram must carry the exact le=\"0.25\" SLO bucket: {buckets:?}"
    );
    assert_eq!(buckets.last().map(|b| b.0.as_str()), Some("+Inf"));
    assert_eq!(buckets.last().map(|b| b.1), Some(count_after));
    assert!(
        buckets.windows(2).all(|w| w[0].1 <= w[1].1),
        "summed buckets must stay cumulative: {buckets:?}"
    );
    handle.shutdown().await.unwrap();
}

/// D-2: Shipped-server proof that `procMount: Unmasked` with `hostUsers: false`
/// is denied (403) under `restricted` PSA while allowed (201) under `baseline`
/// (upstream `k8s.io/pod-security-admission@v0.37.3/policy/check_procMount_restricted.go:40-56`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn psa_proc_mount_unmasked_with_host_users_false_through_shipped_https() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;

    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    let (st, disc) = raw_https_get(handle.local_addr(), "/api/v1", &ca_pem, admin).await;
    assert_eq!(st, 200, "discovery /api/v1: {disc}");
    assert!(disc.contains("\"name\":\"pods\""));

    let pod_body = serde_json::json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "userns-unmasked"},
        "spec": {
            "hostUsers": false,
            "automountServiceAccountToken": false,
            "securityContext": {
                "runAsNonRoot": true,
                "seccompProfile": {"type": "RuntimeDefault"}
            },
            "containers": [{
                "name": "c",
                "image": "busybox",
                "securityContext": {
                    "allowPrivilegeEscalation": false,
                    "capabilities": {"drop": ["ALL"]},
                    "procMount": "Unmasked"
                }
            }]
        }
    })
    .to_string();

    for (ns, level, want) in [
        ("psa-procmount-restricted", "restricted", 403_u16),
        ("psa-procmount-baseline", "baseline", 201_u16),
    ] {
        let ns_body = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": ns,
                "labels": {"pod-security.kubernetes.io/enforce": level}
            }
        })
        .to_string();
        let (st, body) = raw_https_post_json(
            handle.local_addr(),
            "/api/v1/namespaces",
            &ca_pem,
            admin,
            &ns_body,
        )
        .await;
        assert_eq!(st, 201, "create namespace {ns}: {body}");

        let sa_body = serde_json::json!({
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {"name": "default", "namespace": ns}
        })
        .to_string();
        let (st, _) = raw_https_post_json(
            handle.local_addr(),
            &format!("/api/v1/namespaces/{ns}/serviceaccounts"),
            &ca_pem,
            admin,
            &sa_body,
        )
        .await;
        assert!(st == 201 || st == 409, "ensure default SA in {ns}: {st}");

        let (st, body) = raw_https_post_json(
            handle.local_addr(),
            &format!("/api/v1/namespaces/{ns}/pods"),
            &ca_pem,
            admin,
            &pod_body,
        )
        .await;
        assert_eq!(st, want, "userns procMount=Unmasked in {ns}: {body}");
        if want == 403 {
            let err_json: serde_json::Value = serde_json::from_str(&body).unwrap();
            let msg = err_json["message"].as_str().unwrap_or_default();
            let expected = "procMount (container \"c\" must not set securityContext.procMount to \"Unmasked\")";
            assert!(
                msg.contains("violates PodSecurity \"restricted:latest\"")
                    && msg.contains(expected),
                "unexpected 403 body: {body}"
            );
        }
    }

    handle.shutdown().await.unwrap();
}

/// Astra R1 P1-3: startup MUST fail before opening HTTPS if the initial
/// persisted APF policy load fails (e.g. a corrupt persisted `FlowSchema`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn apf_startup_fails_when_initial_persisted_policy_load_fails() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Durable;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let corrupt_key = b"/registry/flowschemas/corrupt-apf-entry";
    handle
        .store()
        .txn(TxnRequest::put(
            corrupt_key.as_slice(),
            b"\xff\xff\xff\xff\x00corrupt-protobuf".as_slice(),
        ))
        .await
        .unwrap();
    handle.shutdown().await.unwrap();

    let mut restart_cfg = ServerConfig::for_tests(dir.path());
    restart_cfg.storage = StorageMode::Durable;
    let err = SingleNodeServer::start(restart_cfg)
        .await
        .expect_err("startup must fail when initial persisted APF policy load fails");
    assert_eq!(err.kind(), ErrorKind::Server);
    assert!(
        err.message().contains("initial APF policy load"),
        "unexpected startup error: {err}"
    );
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
/// bootstrap, granted exactly once (`v11-controllers-rest`) to a store that
/// recorded the previous (`v10-device-taint-eviction`) migration, never rewrite
/// the main role, and
/// are never recreated after an administrator deletes them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rest_v11_migration_grants_the_additive_role_exactly_once() {
    use rustkube_server_single::authz::{
        KEY_RBAC_MIGRATION_MARKER, MIGRATION_V10_DEVICE_TAINT_EVICTION, ROLE_CONTROLLER_MANAGER,
        controller_manager_cluster_role, controller_manager_rest_cluster_role,
    };
    use rustkube_server_single::rbac_migration::latest_marker;
    let dir = TempDir::new().unwrap();
    let durable = || {
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Durable;
        cfg
    };
    let ctx = RequestContext::new(Identity::apiserver());

    // 1. Fresh boot: both objects, the exact compiled rules, latest marker.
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
        Some(latest_marker().to_vec())
    );

    // 2. Rewind to a store of the previous release: no additive objects,
    //    marker v10, and a main role an administrator narrowed.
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
            MIGRATION_V10_DEVICE_TAINT_EVICTION.to_vec(),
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
        Some(latest_marker().to_vec())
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

/// R2 P1-4: the v11 migration must verify existing role rules and binding
/// roleRef/subjects before creating any missing counterpart; a broader
/// admin-edited role must NOT be bound, both objects stay untouched, and
/// the conflict is reported before recording v11.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p1_4_v11_migration_refuses_conflicting_existing_role_without_binding() {
    use rk_api_rbac::PolicyRule;
    use rustkube_server_single::authz::{
        KEY_RBAC_MIGRATION_MARKER, MIGRATION_V10_DEVICE_TAINT_EVICTION,
        ROLE_CONTROLLER_MANAGER_REST,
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
    // rewind the migration marker to v10.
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
            MIGRATION_V10_DEVICE_TAINT_EVICTION.to_vec(),
        ))
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    // Upgrade boot MUST fail reporting the conflict instead of binding the broader role.
    let err = SingleNodeServer::start(durable())
        .await
        .expect_err("v11 migration must refuse to bind a conflicting admin-edited role");
    let msg = err.to_string();
    assert!(
        msg.contains(ROLE_CONTROLLER_MANAGER_REST) || msg.contains("conflict"),
        "error should explain the v11 conflict: {msg}"
    );

    // Inspect durable store directly: the v10 marker must stay and the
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
    assert_eq!(
        stored_value(&store, KEY_RBAC_MIGRATION_MARKER).await,
        Some(MIGRATION_V10_DEVICE_TAINT_EVICTION.to_vec()),
        "v11 marker must not be recorded on conflict"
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

/// R2 P1-10: a fresh shipped server started with `--enable-metrics-api` serves
/// the built-in `metrics.k8s.io/v1beta1` provider (`rk-metrics-api`) without
/// installing any external APIService override.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p1_10_shipped_server_serves_builtin_metrics_api_without_override() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    cfg.enable_metrics_api = true;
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

/// R3a P1-1(c): On a `v11` store where an administrator narrowed/customized OR
/// deleted `system:rk-controller-manager:controllers-rest`, the later (`v12`)
/// upgrade strictly preserves those admin revocations/customizations without
/// overwriting or recreating them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3a_p1_1_v11_admin_revocations_and_customizations_preserved() {
    use rustkube_server_single::authz::{
        KEY_RBAC_MIGRATION_MARKER, MIGRATION_V11_CONTROLLERS_REST, ROLE_CONTROLLER_MANAGER_REST,
        controller_manager_rest_cluster_role,
    };
    use rustkube_server_single::rbac_migration::latest_marker;

    // Case 1: Admin narrowed the rest role (removed its first rule) on a v11 store.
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
        let mut narrowed = controller_manager_rest_cluster_role().rules.unwrap();
        narrowed.remove(0); // admin revoked the first grant
        role.0.rules = Some(narrowed.clone());
        remote
            .update_typed(&ctx, &role, &UpdateOptions::default())
            .await
            .unwrap();
        h.store()
            .txn(TxnRequest::put(
                KEY_RBAC_MIGRATION_MARKER,
                MIGRATION_V11_CONTROLLERS_REST.to_vec(),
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
            "admin-narrowed rest role must be preserved untouched across the v12 upgrade"
        );
        assert_eq!(
            stored_value(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
            Some(latest_marker().to_vec())
        );
        h.shutdown().await.unwrap();
    }

    // Case 2: Admin deleted the rest role and binding on a v11 store.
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
                MIGRATION_V11_CONTROLLERS_REST.to_vec(),
            ))
            .await
            .unwrap();
        h.shutdown().await.unwrap();

        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        assert_eq!(
            rest_rbac_exists(&remote).await,
            (false, false),
            "admin-deleted rest role/binding on a v11 store must NOT be recreated"
        );
        assert_eq!(
            stored_value(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
            Some(latest_marker().to_vec())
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
        KEY_RBAC_MIGRATION_MARKER, MIGRATION_V11_CONTROLLERS_REST,
    };
    use rustkube_server_single::rbac_migration::latest_marker;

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

        // Simulate a durably pre-v12 (`v11`) store with widened/aggregated
        // target roles so v12 genuinely attempts CSR binding installation.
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
                MIGRATION_V11_CONTROLLERS_REST.to_vec(),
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
            Some(latest_marker().to_vec())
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

        // Simulate a durably pre-v12 (`v11`) store with widened/aggregated
        // target roles so v12 genuinely attempts CSR binding installation.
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
                MIGRATION_V11_CONTROLLERS_REST.to_vec(),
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

/// Audit batch A2-B1 (DL2, DL1, DL10, PA-5 = EK9) end-to-end over the shipped
/// `SingleNodeServer` HTTPS path: unselected `DELETE /api/v1/namespaces` must
/// return 405 and leave every namespace untouched, discovery must omit
/// `deletecollection` on namespaces, query preconditions must be enforced,
/// DELETE body must override query params, and collection PATCH must return 405.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a2_b1_delete_patch_verb_safety_over_https() {
    async fn https_send(
        addr: SocketAddr,
        method: &str,
        path: &str,
        ca_pem: &str,
        client_cert: (&str, &str),
        content_type: Option<&str>,
        body: Option<&str>,
    ) -> (u16, serde_json::Value) {
        let ca_ders = rk_authn::decode_pem_all(ca_pem, "CERTIFICATE").unwrap();
        let mut roots = rustls::RootCertStore::empty();
        for der in ca_ders {
            roots.add(CertificateDer::from(der)).unwrap();
        }
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let certs: Vec<CertificateDer<'static>> =
            rk_authn::decode_pem_all(client_cert.0, "CERTIFICATE")
                .unwrap()
                .into_iter()
                .map(CertificateDer::from)
                .collect();
        let key = rk_authn::decode_pem_single_secret(client_cert.1, "PRIVATE KEY").unwrap();
        let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(
                certs,
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
            )
            .unwrap();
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
        let mut req_b = Request::builder()
            .method(method)
            .uri(path)
            .header("host", format!("127.0.0.1:{}", addr.port()));
        if let Some(ct) = content_type {
            req_b = req_b.header("content-type", ct);
        }
        let req = req_b
            .body(http_body_util::Full::new(Bytes::from(
                body.unwrap_or("").as_bytes().to_vec(),
            )))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        let status = resp.status().as_u16();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let val = serde_json::from_slice(&bytes).unwrap_or_else(|e| {
            panic!(
                "non-JSON {status} for {method} {path}: {e}: {}",
                String::from_utf8_lossy(&bytes)
            )
        });
        (status, val)
    }

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = false;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let cert = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());

    // 1. Discovery omits deletecollection on namespaces (legacy + aggregated).
    let (st, disc) = https_send(addr, "GET", "/api/v1", &ca_pem, cert, None, None).await;
    assert_eq!(st, 200);
    let ns_verbs = disc["resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "namespaces")
        .unwrap()["verbs"]
        .as_array()
        .unwrap();
    assert!(!ns_verbs.iter().any(|v| v == "deletecollection"));

    let (st, agg_txt) = raw_https_request(
        addr,
        "GET",
        "/api",
        &ca_pem,
        Some(cert),
        &[(
            "accept",
            "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList",
        )],
    )
    .await
    .unwrap();
    assert_eq!(st, 200);
    let agg: serde_json::Value = serde_json::from_str(&agg_txt).unwrap();
    let agg_ns_verbs = agg["items"][0]["versions"][0]["resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["resource"] == "namespaces")
        .unwrap()["verbs"]
        .as_array()
        .unwrap();
    assert!(!agg_ns_verbs.iter().any(|v| v == "deletecollection"));

    // 2. DL2 data-loss case: unselected DELETE /api/v1/namespaces must return 405
    // and must NOT terminate aaa-dl2-victim or zzz-dl2-survivor.
    for name in ["aaa-dl2-victim", "zzz-dl2-survivor"] {
        let body =
            format!(r#"{{"apiVersion":"v1","kind":"Namespace","metadata":{{"name":"{name}"}}}}"#);
        let (st, o) = https_send(
            addr,
            "POST",
            "/api/v1/namespaces",
            &ca_pem,
            cert,
            Some("application/json"),
            Some(&body),
        )
        .await;
        assert_eq!(st, 201, "{name}: {o}");
    }
    let (st, o) = https_send(
        addr,
        "DELETE",
        "/api/v1/namespaces",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 405, "{o}");
    assert_eq!(o["reason"], "MethodNotAllowed");
    assert_eq!(
        o["message"],
        "the server does not allow this method on the requested resource"
    );
    assert_eq!(o["details"], serde_json::json!({}));
    for name in ["aaa-dl2-victim", "default", "zzz-dl2-survivor"] {
        let (st, ns) = https_send(
            addr,
            "GET",
            &format!("/api/v1/namespaces/{name}"),
            &ca_pem,
            cert,
            None,
            None,
        )
        .await;
        assert_eq!(st, 200, "{name}: {ns}");
        assert_eq!(ns["status"]["phase"], "Active", "{name}: {ns}");
        assert!(
            ns["metadata"].get("deletionTimestamp").is_none(),
            "{name}: {ns}"
        );
    }

    // 3. DL1: query preconditions on single DELETE and deletecollection return 409.
    let cm_body =
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"q1","labels":{"dl1":"y"}}}"#;
    let (st, _) = https_send(
        addr,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        &ca_pem,
        cert,
        Some("application/json"),
        Some(cm_body),
    )
    .await;
    assert_eq!(st, 201);
    for path in [
        "/api/v1/namespaces/default/configmaps/q1?resourceVersion=1",
        "/api/v1/namespaces/default/configmaps/q1?uid=00000000-0000-0000-0000-000000000000",
        "/api/v1/namespaces/default/configmaps?labelSelector=dl1%3Dy&resourceVersion=0",
    ] {
        let (st, o) = https_send(addr, "DELETE", path, &ca_pem, cert, None, None).await;
        assert_eq!(st, 409, "{path}: {o}");
        assert_eq!(o["reason"], "Conflict");
    }
    let (st, _) = https_send(
        addr,
        "GET",
        "/api/v1/namespaces/default/configmaps/q1",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);

    // 3b. P0-2 (DL9): DELETE with ?dryRun=All and wrong-kind body (Pod) must
    // fail 400 and leave q1 intact (both single and non-matching collection).
    for path in [
        "/api/v1/namespaces/default/configmaps/q1?dryRun=All",
        "/api/v1/namespaces/default/configmaps?labelSelector=match%3Dnone&dryRun=All",
    ] {
        let (st, o) = https_send(
            addr,
            "DELETE",
            path,
            &ca_pem,
            cert,
            Some("application/json"),
            Some(r#"{"apiVersion":"v1","kind":"Pod"}"#),
        )
        .await;
        assert_eq!(st, 400, "{path}: {o}");
        assert_eq!(o["reason"], "BadRequest", "{path}: {o}");
        assert_eq!(
            o["message"],
            r#"no kind "Pod" is registered for version "v1" in scheme "pkg/apis/meta/internalversion/scheme/register.go:27""#,
            "{path}: {o}"
        );
    }

    // 3c. P0-3: ignoreStoreReadErrorWithClusterBreakingPotential on collection
    // DELETE must fail 422 on both body and query paths, leaving q1 intact.
    let (st, o) = https_send(
        addr,
        "DELETE",
        "/api/v1/namespaces/default/configmaps?labelSelector=dl1%3Dy",
        &ca_pem,
        cert,
        Some("application/json"),
        Some(r#"{"apiVersion":"v1","kind":"DeleteOptions","ignoreStoreReadErrorWithClusterBreakingPotential":true}"#),
    )
    .await;
    assert_eq!(st, 422, "body ignoreStoreReadError: {o}");
    let (st, o) = https_send(
        addr,
        "DELETE",
        "/api/v1/namespaces/default/configmaps?labelSelector=dl1%3Dy&ignoreStoreReadErrorWithClusterBreakingPotential=true",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 422, "query ignoreStoreReadError: {o}");

    // 3d. P2(b): authorized DELETE /api/v1/namespaces?limit=bad returns 405 (not 400).
    let (st, o) = https_send(
        addr,
        "DELETE",
        "/api/v1/namespaces?limit=bad",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 405, "{o}");
    assert_eq!(o["reason"], "MethodNotAllowed");

    // 3e. P2(e): dryRun collection DELETE with propagationPolicy=Orphan returns
    // original list snapshot (no deletionTimestamp, no simulated orphan finalizer).
    let (st, list) = https_send(
        addr,
        "DELETE",
        "/api/v1/namespaces/default/configmaps?labelSelector=dl1%3Dy&dryRun=All&propagationPolicy=Orphan",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200, "{list}");
    assert!(
        list["items"][0]["metadata"]
            .get("deletionTimestamp")
            .is_none(),
        "{list}"
    );
    assert!(
        list["items"][0]["metadata"].get("finalizers").is_none(),
        "{list}"
    );

    // 4. DL10: DELETE body ignores ?dryRun=All -> object is really deleted.
    let (st, o) = https_send(
        addr,
        "DELETE",
        "/api/v1/namespaces/default/configmaps/q1?dryRun=All",
        &ca_pem,
        cert,
        Some("application/json"),
        Some(r#"{"apiVersion":"v1","kind":"DeleteOptions"}"#),
    )
    .await;
    assert_eq!(st, 200, "{o}");
    let (st, _) = https_send(
        addr,
        "GET",
        "/api/v1/namespaces/default/configmaps/q1",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 404);

    // 5. PA-5 / EK9: PATCH on collection URL returns 405 MethodNotAllowed.
    for (ct, path, body) in [
        (
            "application/merge-patch+json",
            "/api/v1/namespaces/default/configmaps",
            r#"{"data":{"a":"1"}}"#,
        ),
        (
            "application/apply-patch+yaml",
            "/api/v1/namespaces/default/configmaps?fieldManager=m",
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: z\n",
        ),
    ] {
        let (st, o) = https_send(addr, "PATCH", path, &ca_pem, cert, Some(ct), Some(body)).await;
        assert_eq!(st, 405, "{ct}: {o}");
        assert_eq!(o["reason"], "MethodNotAllowed");
        assert_eq!(
            o["message"],
            "the server does not allow this method on the requested resource"
        );
        assert_eq!(o["details"], serde_json::json!({}));
    }

    // 6. R4 P0/P2 delete safety over shipped HTTPS server:
    let (st, _) = https_send(
        addr,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        &ca_pem,
        cert,
        Some("application/json"),
        Some(r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"r4-cm"}}"#),
    )
    .await;
    assert_eq!(st, 201);

    // Healthy object + ignoreStoreReadErrorWithClusterBreakingPotential=true -> 409.
    let (st, o) = https_send(
        addr,
        "DELETE",
        "/api/v1/namespaces/default/configmaps/r4-cm?ignoreStoreReadErrorWithClusterBreakingPotential=true",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 409, "{o}");

    // Flag + gracePeriodSeconds -> 422.
    let (st, o) = https_send(
        addr,
        "DELETE",
        "/api/v1/namespaces/default/configmaps/r4-cm",
        &ca_pem,
        cert,
        Some("application/json"),
        Some(r#"{"ignoreStoreReadErrorWithClusterBreakingPotential":true,"gracePeriodSeconds":0}"#),
    )
    .await;
    assert_eq!(st, 422, "{o}");

    // Mixed-case wrong kind in DeleteOptions body -> 400.
    let (st, o) = https_send(
        addr,
        "DELETE",
        "/api/v1/namespaces/default/configmaps/r4-cm",
        &ca_pem,
        cert,
        Some("application/json"),
        Some(r#"{"apiVersion":"v1","Kind":"Pod"}"#),
    )
    .await;
    assert_eq!(st, 400, "{o}");

    // deletecollection with sendInitialEvents=false -> 422.
    let (st, o) = https_send(
        addr,
        "DELETE",
        "/api/v1/namespaces/default/configmaps?sendInitialEvents=false&fieldSelector=metadata.name%3Dr4-cm",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 422, "{o}");

    // Explicit empty ?propagationPolicy= -> 422.
    let (st, o) = https_send(
        addr,
        "DELETE",
        "/api/v1/namespaces/default/configmaps/r4-cm?propagationPolicy=",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 422, "{o}");

    // r4-cm survived every rejected request.
    let (st, _) = https_send(
        addr,
        "GET",
        "/api/v1/namespaces/default/configmaps/r4-cm",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);

    // P2b: DELETE .../pods/x/status?gracePeriodSeconds=bad -> 405.
    let (st, o) = https_send(
        addr,
        "DELETE",
        "/api/v1/namespaces/default/pods/x/status?gracePeriodSeconds=bad",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 405, "{o}");

    // R5 P0-3: unsafe delete on Namespace and RBAC policybased kinds lacks
    // upstream's CorruptObjectDeleterProvider -> 500 InternalError before
    // storage read (`endpoints/handlers/delete.go:147`).
    let (st, o) = https_send(
        addr,
        "POST",
        "/api/v1/namespaces",
        &ca_pem,
        cert,
        Some("application/json"),
        Some(r#"{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"r5-ns"}}"#),
    )
    .await;
    assert_eq!(st, 201, "{o}");
    let (st, o) = https_send(
        addr,
        "DELETE",
        "/api/v1/namespaces/r5-ns?ignoreStoreReadErrorWithClusterBreakingPotential=true",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 500, "{o}");
    assert_eq!(o["reason"], "InternalError", "{o}");
    assert_eq!(
        o["message"],
        "Internal error occurred: no unsafe deleter provided, can not honor ignoreStoreReadErrorWithClusterBreakingPotential",
        "{o}"
    );
    let (st, o) = https_send(
        addr,
        "GET",
        "/api/v1/namespaces/r5-ns",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200, "{o}");
    assert!(
        o["metadata"]["deletionTimestamp"].is_null(),
        "namespace must survive untouched: {o}"
    );

    let (st, o) = https_send(
        addr,
        "DELETE",
        "/apis/rbac.authorization.k8s.io/v1/namespaces/default/roles/missing-role?ignoreStoreReadErrorWithClusterBreakingPotential=true",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 500, "{o}");
    assert_eq!(o["reason"], "InternalError", "{o}");
    assert_eq!(
        o["message"],
        "Internal error occurred: no unsafe deleter provided, can not honor ignoreStoreReadErrorWithClusterBreakingPotential",
        "{o}"
    );

    // PR #7 (.with_crds()) landed: prove CR DELETE + unsafe-delete on shipped server.
    let crd_body = r#"{
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": "widgets.example.com"},
        "spec": {
            "group": "example.com",
            "names": {"kind": "Widget", "listKind": "WidgetList", "plural": "widgets", "singular": "widget"},
            "scope": "Namespaced",
            "versions": [{
                "name": "v1",
                "served": true,
                "storage": true,
                "schema": {"openAPIV3Schema": {"type": "object", "properties": {"spec": {"type": "object", "x-kubernetes-preserve-unknown-fields": true}}}}
            }]
        }
    }"#;
    let (st, o) = https_send(
        addr,
        "POST",
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
        &ca_pem,
        cert,
        Some("application/json"),
        Some(crd_body),
    )
    .await;
    assert_eq!(st, 201, "create CRD: {o}");

    // Wait for discovery to advertise example.com/v1 widgets.
    let mut discovered = false;
    for _ in 0..40 {
        let (st, disc) = https_send(
            addr,
            "GET",
            "/apis/example.com/v1",
            &ca_pem,
            cert,
            None,
            None,
        )
        .await;
        if st == 200
            && disc["resources"]
                .as_array()
                .is_some_and(|rs| rs.iter().any(|r| r["name"] == "widgets"))
        {
            discovered = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        discovered,
        "example.com/v1 discovery did not publish widgets"
    );

    let (st, o) = https_send(
        addr,
        "POST",
        "/apis/example.com/v1/namespaces/default/widgets",
        &ca_pem,
        cert,
        Some("application/json"),
        Some(r#"{"apiVersion":"example.com/v1","kind":"Widget","metadata":{"name":"w-shipped"},"spec":{"size":1}}"#),
    )
    .await;
    assert_eq!(st, 201, "create CR: {o}");

    // Healthy CR unsafe-delete -> 409 Conflict (CRs provide CorruptObjectDeleterProvider).
    let (st, o) = https_send(
        addr,
        "DELETE",
        "/apis/example.com/v1/namespaces/default/widgets/w-shipped?ignoreStoreReadErrorWithClusterBreakingPotential=true",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 409, "healthy CR unsafe-delete: {o}");

    // Normal CR DELETE -> 200 and removed.
    let (st, o) = https_send(
        addr,
        "DELETE",
        "/apis/example.com/v1/namespaces/default/widgets/w-shipped",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200, "CR delete: {o}");
    let (st, _) = https_send(
        addr,
        "GET",
        "/apis/example.com/v1/namespaces/default/widgets/w-shipped",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 404, "CR must be deleted");

    handle.shutdown().await.unwrap();
}

/// [Audit round 2 DL3] Through the shipped server's HTTPS listener, a `PUT`
/// on a missing object creates it (`201`) for every kind whose upstream
/// v1.37.3 strategy sets `AllowCreateOnUpdate` (Service, LimitRange, Role,
/// RoleBinding, ClusterRole, ClusterRoleBinding), with a ClusterIP allocated
/// for the Service; a caller holding `update` but not `create` is forbidden,
/// and an escalating Role is refused by the RBAC CREATE checks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a2_dl3_put_on_missing_object_creates_over_https() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let ca = kc.ca_cert_pem.as_str();
    let admin = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    // Discovery exposes all core and RBAC resources tested below with `update`.
    let (code, core_disc) = raw_https_get(addr, "/api/v1", ca, admin).await;
    assert_eq!(code, 200, "{core_disc}");
    let core_disc: serde_json::Value = serde_json::from_str(&core_disc).unwrap();
    for res in ["services", "services/status", "limitranges", "endpoints"] {
        assert!(
            core_disc["resources"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["name"] == res
                    && r["verbs"]
                        .as_array()
                        .is_some_and(|v| v.iter().any(|x| x == "update"))),
            "discovery /api/v1 missing {res} with update verb: {core_disc}"
        );
    }
    let rbac = "/apis/rbac.authorization.k8s.io/v1";
    let (code, rbac_disc) = raw_https_get(addr, rbac, ca, admin).await;
    assert_eq!(code, 200, "{rbac_disc}");
    let rbac_disc: serde_json::Value = serde_json::from_str(&rbac_disc).unwrap();
    for res in [
        "roles",
        "rolebindings",
        "clusterroles",
        "clusterrolebindings",
    ] {
        assert!(
            rbac_disc["resources"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["name"] == res
                    && r["verbs"]
                        .as_array()
                        .is_some_and(|v| v.iter().any(|x| x == "update"))),
            "discovery {rbac} missing {res} with update verb: {rbac_disc}"
        );
    }
    let rule =
        r#"[{"apiGroups":["rbac.authorization.k8s.io"],"resources":["roles"],"verbs":["get"]}]"#;
    let kinds: [(String, String); 6] = [
        (
            "/api/v1/namespaces/default/services/dl3-svc".to_owned(),
            r#"{"apiVersion":"v1","kind":"Service","metadata":{"name":"dl3-svc"},
               "spec":{"selector":{"app":"x"},"ports":[{"port":80}]}}"#
                .to_owned(),
        ),
        (
            "/api/v1/namespaces/default/limitranges/dl3-lr".to_owned(),
            r#"{"apiVersion":"v1","kind":"LimitRange","metadata":{"name":"dl3-lr"},
               "spec":{"limits":[{"type":"Container","default":{"cpu":"100m"}}]}}"#
                .to_owned(),
        ),
        (
            format!("{rbac}/namespaces/default/roles/dl3-role"),
            format!(
                r#"{{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role",
                    "metadata":{{"name":"dl3-role"}},"rules":{rule}}}"#
            ),
        ),
        (
            format!("{rbac}/namespaces/default/rolebindings/dl3-rb"),
            r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding",
               "metadata":{"name":"dl3-rb"},
               "roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"dl3-role"},
               "subjects":[{"kind":"User","apiGroup":"rbac.authorization.k8s.io","name":"dl3-alice"}]}"#
                .to_owned(),
        ),
        (
            format!("{rbac}/clusterroles/dl3-roles-writer"),
            r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole",
               "metadata":{"name":"dl3-roles-writer"},
               "rules":[{"apiGroups":["rbac.authorization.k8s.io"],"resources":["roles"],
                         "verbs":["get","update"]}]}"#
                .to_owned(),
        ),
        (
            format!("{rbac}/clusterrolebindings/dl3-bob"),
            r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding",
               "metadata":{"name":"dl3-bob"},
               "roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"dl3-roles-writer"},
               "subjects":[{"kind":"User","apiGroup":"rbac.authorization.k8s.io","name":"dl3-bob"}]}"#
                .to_owned(),
        ),
    ];
    for (path, body) in &kinds {
        let (code, out) =
            raw_https_http1_write(addr, "PUT", path, "application/json", ca, admin, body).await;
        assert_eq!(
            code, 201,
            "PUT {path} on a missing object must create it: {out}"
        );
        let o: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert!(
            o["metadata"]["uid"].as_str().is_some_and(|u| !u.is_empty()),
            "{out}"
        );
        assert!(o["metadata"]["creationTimestamp"].is_string(), "{out}");
        if path.contains("/services/") {
            assert!(
                o["spec"]["clusterIP"]
                    .as_str()
                    .is_some_and(|ip| !ip.is_empty() && ip != "None"),
                "Service create-via-PUT must allocate a ClusterIP: {out}"
            );
        }
        if path.contains("/limitranges/") {
            assert_eq!(
                o["spec"]["limits"][0]["defaultRequest"]["cpu"], "100m",
                "LimitRange create-via-PUT must apply Container defaults: {out}"
            );
        }
        let (code, got) = raw_https_get(addr, path, ca, admin).await;
        assert_eq!(code, 200, "{got}");
        // A second unconditional PUT is a plain update.
        let (code, out) =
            raw_https_http1_write(addr, "PUT", path, "application/json", ca, admin, body).await;
        assert_eq!(code, 200, "{out}");
    }
    // Kinds upstream never creates on update stay 404.
    let (code, out) = raw_https_http1_write(
        addr,
        "PUT",
        "/api/v1/namespaces/default/configmaps/dl3-cm",
        "application/json",
        ca,
        admin,
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"dl3-cm"}}"#,
    )
    .await;
    assert_eq!(code, 404, "{out}");

    // bob holds get/update (not create) on roles through the PUT-created
    // ClusterRole + ClusterRoleBinding above.
    let bob = handle
        .pki()
        .issue_client_cert("dl3-bob", vec!["system:authenticated".to_owned()])
        .unwrap();
    let bob_creds = Some((bob.cert_pem.as_str(), bob.key_pem.as_str()));
    let role_path = format!("{rbac}/namespaces/default/roles/dl3-role");
    wait_until("RBAC syncer publishes dl3-bob's grants", || async {
        raw_https_get(addr, &role_path, ca, bob_creds).await.0 == 200
    })
    .await;
    let bob_role = format!("{rbac}/namespaces/default/roles/dl3-bob-new");
    let (code, out) = raw_https_http1_write(
        addr,
        "PUT",
        &bob_role,
        "application/json",
        ca,
        bob_creds,
        &format!(
            r#"{{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role",
                "metadata":{{"name":"dl3-bob-new"}},"rules":{rule}}}"#
        ),
    )
    .await;
    assert_eq!(code, 403, "{out}");
    assert!(
        out.contains("cannot create resource \\\"roles\\\""),
        "{out}"
    );
    assert_eq!(raw_https_get(addr, &bob_role, ca, admin).await.0, 404);

    // Once bob may also create, a Role within his authority is created, but
    // one granting Secrets he does not hold is refused by the escalation
    // check (CREATE semantics: nothing stored).
    let (code, out) = raw_https_http1_write(
        addr,
        "PUT",
        &format!("{rbac}/clusterroles/dl3-roles-writer"),
        "application/json",
        ca,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole",
           "metadata":{"name":"dl3-roles-writer"},
           "rules":[{"apiGroups":["rbac.authorization.k8s.io"],"resources":["roles"],
                     "verbs":["get","update","create"]}]}"#,
    )
    .await;
    assert_eq!(code, 200, "{out}");
    let role_body = |name: &str, rules: &str| {
        format!(
            r#"{{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role",
                "metadata":{{"name":"{name}"}},"rules":{rules}}}"#
        )
    };
    wait_until("dl3-bob creates a Role within his authority", || {
        let body = role_body("dl3-bob-new", rule);
        let bob_role = bob_role.clone();
        async move {
            raw_https_http1_write(
                addr,
                "PUT",
                &bob_role,
                "application/json",
                ca,
                bob_creds,
                &body,
            )
            .await
            .0 == 201
        }
    })
    .await;
    assert_eq!(raw_https_get(addr, &bob_role, ca, admin).await.0, 200);
    let esc = format!("{rbac}/namespaces/default/roles/dl3-bob-esc");
    let (code, out) = raw_https_http1_write(
        addr,
        "PUT",
        &esc,
        "application/json",
        ca,
        bob_creds,
        &role_body(
            "dl3-bob-esc",
            r#"[{"apiGroups":[""],"resources":["secrets"],"verbs":["get"]}]"#,
        ),
    )
    .await;
    assert_eq!(code, 403, "{out}");
    assert!(
        out.contains("attempting to grant RBAC permissions not currently held"),
        "{out}"
    );
    assert_eq!(raw_https_get(addr, &esc, ca, admin).await.0, 404);

    // R3 P0: PUT carrying a stale UID on a missing create-on-PUT object returns 409 Conflict
    // and creates nothing; mismatched UID on an existing ConfigMap also returns 409.
    let (code, out) = raw_https_http1_write(
        addr,
        "PUT",
        "/api/v1/namespaces/default/endpoints/dl3-uid-absent",
        "application/json",
        ca,
        admin,
        r#"{"apiVersion":"v1","kind":"Endpoints","metadata":{"name":"dl3-uid-absent","uid":"11111111-1111-1111-1111-111111111111","resourceVersion":"12345"}}"#,
    )
    .await;
    assert_eq!(
        code, 409,
        "stale-UID PUT on absent Endpoints must 409: {out}"
    );
    assert!(
        out.contains("Precondition failed: UID in precondition: 11111111-1111-1111-1111-111111111111, UID in object meta: "),
        "{out}"
    );
    assert_eq!(
        raw_https_get(
            addr,
            "/api/v1/namespaces/default/endpoints/dl3-uid-absent",
            ca,
            admin
        )
        .await
        .0,
        404
    );

    // R3 P2-a: PUT services/<name>/status on a missing Service creates it (201) without
    // allocating a ClusterIP and clears submitted status; GET returns 200.
    let (code, out) = raw_https_http1_write(
        addr,
        "PUT",
        "/api/v1/namespaces/default/services/dl3-svc-status/status",
        "application/json",
        ca,
        admin,
        r#"{"apiVersion":"v1","kind":"Service","metadata":{"name":"dl3-svc-status"},"spec":{"ports":[{"port":80}]},"status":{"loadBalancer":{"ingress":[{"ip":"1.2.3.4"}]}}}"#,
    )
    .await;
    assert_eq!(code, 201, "PUT missing services/x/status must 201: {out}");
    let st_svc: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert!(
        st_svc["spec"]
            .get("clusterIP")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .is_empty(),
        "Service /status create must not allocate ClusterIP: {out}"
    );
    assert_eq!(
        raw_https_get(
            addr,
            "/api/v1/namespaces/default/services/dl3-svc-status",
            ca,
            admin
        )
        .await
        .0,
        200
    );

    // R3 P2-b: Malformed RV on missing Endpoints -> 500 empty reason; missing ConfigMap -> 404.
    let (code, out) = raw_https_http1_write(
        addr,
        "PUT",
        "/api/v1/namespaces/default/endpoints/dl3-badrv",
        "application/json",
        ca,
        admin,
        r#"{"apiVersion":"v1","kind":"Endpoints","metadata":{"name":"dl3-badrv","resourceVersion":"bad"}}"#,
    )
    .await;
    assert_eq!(code, 500, "{out}");
    let badrv: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        badrv
            .get("reason")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(""),
        ""
    );

    let (code, out) = raw_https_http1_write(
        addr,
        "PUT",
        "/api/v1/namespaces/default/configmaps/dl3-missing-badrv",
        "application/json",
        ca,
        admin,
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"dl3-missing-badrv","resourceVersion":"bad"}}"#,
    )
    .await;
    assert_eq!(code, 404, "{out}");

    // R3 P2-c: Dry-run create-via-PUT echoes supplied numeric RV.
    let (code, out) = raw_https_http1_write(
        addr,
        "PUT",
        "/api/v1/namespaces/default/endpoints/dl3-dryrv?dryRun=All",
        "application/json",
        ca,
        admin,
        r#"{"apiVersion":"v1","kind":"Endpoints","metadata":{"name":"dl3-dryrv","resourceVersion":"12345"}}"#,
    )
    .await;
    assert_eq!(code, 201, "{out}");
    let dryrv: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(dryrv["metadata"]["resourceVersion"], "12345", "{out}");

    // R3 P2-d: generateName-only body returns undeterminable name error.
    let (code, out) = raw_https_http1_write(
        addr,
        "PUT",
        "/api/v1/namespaces/default/endpoints/dl3-gen",
        "application/json",
        ca,
        admin,
        r#"{"apiVersion":"v1","kind":"Endpoints","metadata":{"generateName":"dl3-"}}"#,
    )
    .await;
    assert_eq!(code, 400, "{out}");
    assert!(
        out.contains("the name of the object (dl3-gen based on URL) was undeterminable: name must be provided"),
        "{out}"
    );
    handle.shutdown().await.unwrap();
}

/// RB3 + RB4 shipped-server regression: verifies invalid `roleRef` returns 422
/// Invalid, non-admin binding a missing Role returns 404 NotFound, and KEP-5284
/// ConstrainedImpersonation (`impersonate:user-info` + `impersonate-on:user-info:list`)
/// works over real HTTPS with ServiceAccount bearer tokens and records the
/// audit `impersonationConstraint`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
async fn rb3_and_rb4_shipped_server_rbac_semantics() {
    let dir = TempDir::new().unwrap();
    let audit_log_path = dir.path().join("audit.jsonl");
    let mut cfg = durable_cfg(dir.path(), "rbac-sem-node");
    cfg.audit_log_path = Some(audit_log_path.clone());
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let addr = h.local_addr();
    let kc_yaml = std::fs::read_to_string(h.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    // Discovery check on shipped server.
    let (code, body) = raw_https_get(
        addr,
        "/apis/rbac.authorization.k8s.io/v1",
        &kc.ca_cert_pem,
        admin,
    )
    .await;
    assert_eq!(code, 200, "{body}");

    // RB3: invalid roleRef for system:masters returns 422 Invalid with causes.
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/namespaces/default/rolebindings",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"bad-kind"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Foo","name":"view"},"subjects":[{"kind":"User","apiGroup":"rbac.authorization.k8s.io","name":"u"}]}"#,
    )
    .await;
    assert_eq!(code, 422, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["reason"], "Invalid", "{v}");
    assert_eq!(v["details"]["causes"][0]["field"], "roleRef.kind", "{v}");

    // RB4: set up namespace cimp, SA proxy with constrained grants, carol with view.
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"cimp"}}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/cimp/serviceaccounts",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"proxy"}}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterroles",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"cimp-user-info"},"rules":[{"apiGroups":["authentication.k8s.io"],"resources":["users"],"verbs":["impersonate:user-info"],"resourceNames":["carol"]}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"cimp-user-info"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"cimp-user-info"},"subjects":[{"kind":"ServiceAccount","name":"proxy","namespace":"cimp"}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/namespaces/cimp/roles",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"cimp-on-list-pods"},"rules":[{"apiGroups":[""],"resources":["pods"],"verbs":["impersonate-on:user-info:list"]}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/namespaces/cimp/rolebindings",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"cimp-on-list-pods"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"cimp-on-list-pods"},"subjects":[{"kind":"ServiceAccount","name":"proxy","namespace":"cimp"}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/namespaces/cimp/rolebindings",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"carol-view"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"view"},"subjects":[{"kind":"User","apiGroup":"rbac.authorization.k8s.io","name":"carol"}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");

    // Mint a pod-bound bearer token for SA cimp/proxy (verifies P2-2 caller UID
    // and bound-object extras in HTTPS audit records).
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/cimp/pods",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"proxy-pod"},"spec":{"serviceAccountName":"proxy","containers":[{"name":"c","image":"busybox"}]}}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let bound_pod: serde_json::Value = serde_json::from_str(&body).unwrap();
    let bound_pod_uid = bound_pod["metadata"]["uid"].as_str().unwrap().to_owned();
    let (code, body) = raw_https_get(
        addr,
        "/api/v1/namespaces/cimp/serviceaccounts/proxy",
        &kc.ca_cert_pem,
        admin,
    )
    .await;
    assert_eq!(code, 200, "{body}");
    let sa_obj: serde_json::Value = serde_json::from_str(&body).unwrap();
    let sa_uid = sa_obj["metadata"]["uid"].as_str().unwrap().to_owned();

    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/cimp/serviceaccounts/proxy/token",
        &kc.ca_cert_pem,
        admin,
        &format!(
            r#"{{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{{"expirationSeconds":600,"boundObjectRef":{{"apiVersion":"v1","kind":"Pod","name":"proxy-pod","uid":"{bound_pod_uid}"}}}}}}"#
        ),
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let tr: serde_json::Value = serde_json::from_str(&body).unwrap();
    let bearer = format!("Bearer {}", tr["status"]["token"].as_str().unwrap());

    // CI1: SA proxy lists pods in cimp as carol -> 200 PodList + P2-1/P2-2 upstream
    // audit attribution (`user` = authenticated caller SA proxy WITH UID & bound
    // pod extras, `impersonatedUser` = carol, `authenticationMetadata.impersonationConstraint`).
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/api/v1/namespaces/cimp/pods",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &bearer), ("Impersonate-User", "carol")],
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "{body}");
    let snap = h.audit().snapshot();
    assert!(
        snap.iter().any(|r| {
            let line = r.to_json_line();
            let ev: serde_json::Value = serde_json::from_str(&line).unwrap();
            r.username == "system:serviceaccount:cimp:proxy"
                && r.uid == sa_uid
                && r.extra
                    .get("authentication.kubernetes.io/pod-name")
                    .map(Vec::as_slice)
                    == Some(&["proxy-pod".to_owned()][..])
                && r.extra
                    .get("authentication.kubernetes.io/pod-uid")
                    .map(Vec::as_slice)
                    == Some(&[bound_pod_uid.clone()][..])
                && r.impersonated_user.as_ref().map(|u| u.username.as_str()) == Some("carol")
                && r.verb == "list"
                && r.resource == "pods"
                && r.namespace == "cimp"
                && r.impersonation_constraint == "impersonate:user-info"
                && ev["user"]["username"] == "system:serviceaccount:cimp:proxy"
                && ev["user"]["uid"] == sa_uid
                && ev["user"]["extra"]["authentication.kubernetes.io/pod-name"]
                    == serde_json::json!(["proxy-pod"])
                && ev["user"]["extra"]["authentication.kubernetes.io/pod-uid"]
                    == serde_json::json!([bound_pod_uid])
                && ev["impersonatedUser"]["username"] == "carol"
                && ev["authenticationMetadata"]["impersonationConstraint"]
                    == "impersonate:user-info"
        }),
        "expected HTTPS audit record with caller UID, bound-object extras, impersonatedUser=carol, impersonationConstraint=impersonate:user-info"
    );

    // P2-1/P2-2 loopback audit: ordinary audited loopback read with impersonation
    // records caller UID + extras in `user`, effective identity in `impersonatedUser`,
    // and `impersonationConstraint = "impersonate:user-info"`.
    let mut lb_caller = Identity::new("system:serviceaccount:cimp:proxy")
        .with_uid(sa_uid.clone())
        .with_group("system:serviceaccounts")
        .with_group("system:serviceaccounts:cimp")
        .with_group("system:authenticated");
    lb_caller.extra.insert(
        "authentication.kubernetes.io/pod-name".to_owned(),
        vec!["proxy-pod".to_owned()],
    );
    lb_caller.extra.insert(
        "authentication.kubernetes.io/pod-uid".to_owned(),
        vec![bound_pod_uid.clone()],
    );
    let lb_ctx = RequestContext::new(lb_caller).with_impersonate(Identity::new("carol"));
    let _pods = h
        .loopback()
        .list(
            &lb_ctx,
            &rk_client_api::CollectionRef {
                gvr: rk_client_api::GroupVersionResource::new("", "v1", "pods"),
                namespace: rk_client_api::NamespaceScope::Namespaced("cimp".into()),
            },
            &rk_client_api::ListOptions::default(),
        )
        .await
        .unwrap();
    let lb_snap = h.audit().snapshot();
    let lb_last = lb_snap.last().expect("loopback audit event");
    let lb_ev: serde_json::Value = serde_json::from_str(&lb_last.to_json_line()).unwrap();
    assert_eq!(lb_last.username, "system:serviceaccount:cimp:proxy");
    assert_eq!(lb_last.uid, sa_uid);
    assert_eq!(
        lb_last
            .extra
            .get("authentication.kubernetes.io/pod-name")
            .map(Vec::as_slice),
        Some(&["proxy-pod".to_owned()][..])
    );
    assert_eq!(lb_ev["user"]["uid"], sa_uid);
    assert_eq!(
        lb_ev["user"]["extra"]["authentication.kubernetes.io/pod-name"],
        serde_json::json!(["proxy-pod"])
    );
    assert_eq!(
        lb_last
            .impersonated_user
            .as_ref()
            .map(|u| u.username.as_str()),
        Some("carol")
    );
    assert_eq!(lb_last.impersonation_constraint, "impersonate:user-info");

    // P1-4: repeated Impersonate-User headers over real HTTPS use the first value.
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/api/v1/namespaces/cimp/pods",
        &kc.ca_cert_pem,
        None,
        &[
            ("Authorization", &bearer),
            ("Impersonate-User", "carol"),
            ("Impersonate-User", "carol"),
        ],
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "repeated Impersonate-User must succeed: {body}");

    // P0-1 + P1-1: grant proxy `impersonate-on:user-info:get` on pods & namespaces
    // in `cimp` (NO `watch`!), verify named GET with `?watch=true` returns 200 Pod
    // and `GET /api/v1/namespaces/cimp` succeeds via namespace-scoped grant.
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/namespaces/cimp/roles",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"cimp-on-get"},"rules":[{"apiGroups":[""],"resources":["pods","namespaces"],"verbs":["impersonate-on:user-info:get"]},{"apiGroups":[""],"resources":["namespaces"],"verbs":["get"]}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/namespaces/cimp/rolebindings",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"cimp-on-get"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"cimp-on-get"},"subjects":[{"kind":"ServiceAccount","name":"proxy","namespace":"cimp"},{"kind":"User","apiGroup":"rbac.authorization.k8s.io","name":"carol"}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/cimp/pods",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p1"},"spec":{"containers":[{"name":"c","image":"busybox"}]}}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    // P0-1: named GET with `?watch=true` stays `get` -> 200 Pod (not 403 watch!).
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/api/v1/namespaces/cimp/pods/p1?watch=true",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &bearer), ("Impersonate-User", "carol")],
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "named GET ?watch=true must stay get: {body}");
    let pv: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(pv["kind"], "Pod", "{body}");
    // P1-1: namespace-scoped grant in `cimp` authorizes `GET /api/v1/namespaces/cimp`.
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/api/v1/namespaces/cimp",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &bearer), ("Impersonate-User", "carol")],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 200,
        "namespace-scoped grant must read Namespace: {body}"
    );
    let nv: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(nv["kind"], "Namespace", "{body}");

    // P1-5: reserved client-certificate provenance extra is rejected with 403
    // Forbidden (`userextras.authentication.k8s.io`), even for system:masters.
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/api/v1/namespaces/cimp/pods",
        &kc.ca_cert_pem,
        admin,
        &[
            ("Impersonate-User", "carol"),
            (
                "Impersonate-Extra-authentication.rustkube.io%2Fclient-cert-sha256",
                "deadbeef",
            ),
        ],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 403,
        "reserved cert-provenance extra must be 403: {body}"
    );
    assert!(
        body.contains("userextras.authentication.k8s.io"),
        "must use upstream userextras Forbidden Status shape: {body}"
    );

    // CI2: configmaps denied with impersonate-on:user-info:list.
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/api/v1/namespaces/cimp/configmaps",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &bearer), ("Impersonate-User", "carol")],
    )
    .await
    .unwrap();
    assert_eq!(code, 403, "{body}");
    assert!(
        body.contains("cannot impersonate-on:user-info:list resource \\\"configmaps\\\""),
        "{body}"
    );

    // CI3: dave denied with impersonate:user-info on authentication.k8s.io/users.
    // R6 P1 rule 3 (`audit/request.go:49`, `auth_test.go:1324`): the audit file
    // must record the REQUESTED target (`verb=list`, core `v1` `pods`,
    // `namespace=cimp`, both selectors) and place the impersonation failure in
    // `responseStatus.message` (never `verb=impersonate:user-info` / `users/dave`).
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/api/v1/namespaces/cimp/pods?labelSelector=app%3Dweb&fieldSelector=status.phase%3DRunning",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &bearer), ("Impersonate-User", "dave")],
    )
    .await
    .unwrap();
    assert_eq!(code, 403, "{body}");
    assert!(
        body.contains("users.authentication.k8s.io \\\"dave\\\" is forbidden")
            && body.contains("cannot impersonate:user-info resource \\\"users\\\""),
        "{body}"
    );
    let audit_text = std::fs::read_to_string(&audit_log_path).unwrap();
    let audit_events: Vec<serde_json::Value> = audit_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(
        audit_events.iter().any(|ev| {
            let msg = ev["responseStatus"]["message"].as_str().unwrap_or("");
            ev["user"]["username"] == "system:serviceaccount:cimp:proxy"
                && ev.get("impersonatedUser").is_none()
                && ev["verb"] == "list"
                && ev["resourceRequest"] == true
                && ev["apiGroup"] == ""
                && ev["apiVersion"] == "v1"
                && ev["resource"] == "pods"
                && ev["namespace"] == "cimp"
                && ev["name"] == ""
                && ev["labelSelector"] == "app=web"
                && ev["fieldSelector"] == "status.phase=Running"
                && ev["decision"] == "deny"
                && ev["statusCode"] == 403
                && ev["responseStatus"]["code"] == 403
                && msg.contains("users.authentication.k8s.io \"dave\" is forbidden")
                && msg.contains("cannot impersonate:user-info resource \"users\"")
        }),
        "expected denied-impersonation audit event in {} with requested list/pods/cimp/selectors and impersonation failure in responseStatus.message; events={audit_events:?}",
        audit_log_path.display()
    );
    assert!(
        !audit_events
            .iter()
            .any(|ev| ev["verb"] == "impersonate:user-info" && ev["name"] == "dave"),
        "denied-impersonation audit event must NOT record internal impersonate:user-info/users/dave check as the event target"
    );

    // R4 P0-1 over shipped HTTPS: OPTIONS /api/v1/pods uses empty resource verb
    // and PROPFIND /version uses `propfind`.
    let (code, body) = raw_https_request(
        addr,
        "OPTIONS",
        "/api/v1/pods",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &bearer), ("Impersonate-User", "carol")],
    )
    .await
    .unwrap();
    assert_eq!(code, 403, "{body}");
    assert!(
        body.contains("cannot impersonate-on:user-info: resource \\\"pods\\\""),
        "OPTIONS /api/v1/pods must report empty resource verb: {body}"
    );
    let (code, body) = raw_https_request(
        addr,
        "PROPFIND",
        "/version",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &bearer), ("Impersonate-User", "carol")],
    )
    .await
    .unwrap();
    assert_eq!(code, 403, "{body}");
    assert!(
        body.contains("cannot impersonate-on:user-info:propfind path \\\"/version\\\""),
        "PROPFIND /version must report propfind verb: {body}"
    );

    // R4 P0-2 over shipped HTTPS: grant resource-only `get` on configmaps
    // (impersonate-on:user-info:get for proxy, get for carol) and verify dot
    // name reaches 400 Name parameter invalid and dot namespace reaches 500 invalid key.
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterroles",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"r4-cm-dot"},"rules":[{"apiGroups":[""],"resources":["configmaps"],"verbs":["impersonate-on:user-info:get","get"]}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"r4-cm-dot"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"r4-cm-dot"},"subjects":[{"kind":"ServiceAccount","name":"proxy","namespace":"cimp"},{"kind":"User","apiGroup":"rbac.authorization.k8s.io","name":"carol"}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let deadline = Instant::now() + Duration::from_secs(5);
    let (code, body) = loop {
        let res = raw_https_request(
            addr,
            "GET",
            "/api/v1/namespaces/cimp/configmaps/%2e%2e",
            &kc.ca_cert_pem,
            None,
            &[("Authorization", &bearer), ("Impersonate-User", "carol")],
        )
        .await
        .unwrap();
        if res.0 != 403 || Instant::now() >= deadline {
            break res;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert_eq!(
        code, 400,
        "dot name must reach 400 Name parameter invalid: {body}"
    );
    assert!(body.contains("Name parameter invalid"), "{body}");
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/api/v1/namespaces/%2e%2e/configmaps/c",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &bearer), ("Impersonate-User", "carol")],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 500,
        "dot namespace must reach 500 invalid key: {body}"
    );
    let dot_ns_status: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(dot_ns_status["code"], 500, "{dot_ns_status}");
    assert_eq!(dot_ns_status["status"], "Failure", "{dot_ns_status}");
    assert_eq!(
        dot_ns_status["message"], "invalid key: \"/configmaps/../c\"",
        "P1 rule 5: dot namespace 500 message must match upstream without /registry prefix: {dot_ns_status}"
    );
    assert!(
        dot_ns_status.get("reason").is_none() || dot_ns_status["reason"] == "",
        "{dot_ns_status}"
    );
    assert!(dot_ns_status.get("details").is_none(), "{dot_ns_status}");

    // R4 P0-3 over shipped HTTPS: grant legacy impersonate on users/carol +
    // userextras/foo\u{FFFD}; `foo%ff` must be denied (403) while valid UTF-8
    // `foo%ef%bf%bd` succeeds (200).
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterroles",
        &kc.ca_cert_pem,
        admin,
        "{\"apiVersion\":\"rbac.authorization.k8s.io/v1\",\"kind\":\"ClusterRole\",\"metadata\":{\"name\":\"r4-imp-fffd\"},\"rules\":[{\"apiGroups\":[\"\"],\"resources\":[\"users\"],\"verbs\":[\"impersonate\"],\"resourceNames\":[\"carol\"]},{\"apiGroups\":[\"authentication.k8s.io\"],\"resources\":[\"userextras/foo\u{FFFD}\"],\"verbs\":[\"impersonate\"]},{\"nonResourceURLs\":[\"/version\"],\"verbs\":[\"get\"]}]}",
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"r4-imp-fffd"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"r4-imp-fffd"},"subjects":[{"kind":"ServiceAccount","name":"proxy","namespace":"cimp"},{"kind":"User","apiGroup":"rbac.authorization.k8s.io","name":"carol"}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let deadline = Instant::now() + Duration::from_secs(5);
    let (code, body) = loop {
        let res = raw_https_request(
            addr,
            "GET",
            "/version",
            &kc.ca_cert_pem,
            None,
            &[
                ("Authorization", &bearer),
                ("Impersonate-User", "carol"),
                ("Impersonate-Extra-foo%ef%bf%bd", "bar"),
            ],
        )
        .await
        .unwrap();
        if res.0 == 200 || Instant::now() >= deadline {
            break res;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert_eq!(
        code, 200,
        "UTF-8 U+FFFD extra key foo%ef%bf%bd must match grant: {body}"
    );
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/version",
        &kc.ca_cert_pem,
        None,
        &[
            ("Authorization", &bearer),
            ("Impersonate-User", "carol"),
            ("Impersonate-Extra-foo%ff", "bar"),
        ],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 403,
        "non-UTF-8 extra key foo%ff must not match U+FFFD grant: {body}"
    );

    // P2-MISC inherited P0 (ready + degraded startup/readyz non-resource verb):
    // `HEAD /readyz/ping` must authorize verb `head` (not `get`), both in the
    // main pipeline and in `https.rs`'s `handle_readyz_not_ready` early-return
    // path; the inverse (`get`-only grant) must deny `HEAD /readyz/ping` with
    // `cannot head path "/readyz/ping"`.
    for (sa, verb) in [("readyz-head", "head"), ("readyz-get", "get")] {
        let (code, body) = raw_https_post_json(
            addr,
            "/api/v1/namespaces/cimp/serviceaccounts",
            &kc.ca_cert_pem,
            admin,
            &format!(
                r#"{{"apiVersion":"v1","kind":"ServiceAccount","metadata":{{"name":"{sa}"}}}}"#
            ),
        )
        .await;
        assert_eq!(code, 201, "{body}");
        let (code, body) = raw_https_post_json(
            addr,
            "/apis/rbac.authorization.k8s.io/v1/clusterroles",
            &kc.ca_cert_pem,
            admin,
            &format!(
                r#"{{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{{"name":"r4-{sa}"}},"rules":[{{"nonResourceURLs":["/readyz/ping"],"verbs":["{verb}"]}}]}}"#
            ),
        )
        .await;
        assert_eq!(code, 201, "{body}");
        let (code, body) = raw_https_post_json(
            addr,
            "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
            &kc.ca_cert_pem,
            admin,
            &format!(
                r#"{{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{{"name":"r4-{sa}"}},"roleRef":{{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"r4-{sa}"}},"subjects":[{{"kind":"ServiceAccount","name":"{sa}","namespace":"cimp"}}]}}"#
            ),
        )
        .await;
        assert_eq!(code, 201, "{body}");
    }
    let mut readyz_bearers = Vec::new();
    for sa in ["readyz-head", "readyz-get"] {
        let (code, body) = raw_https_post_json(
            addr,
            &format!("/api/v1/namespaces/cimp/serviceaccounts/{sa}/token"),
            &kc.ca_cert_pem,
            admin,
            r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":3600}}"#,
        )
        .await;
        assert_eq!(code, 201, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        readyz_bearers.push(format!("Bearer {}", v["status"]["token"].as_str().unwrap()));
    }
    let head_bearer = readyz_bearers.remove(0);
    let get_bearer = readyz_bearers.remove(0);

    // Main pipeline (ready): head-only allows HEAD (200), denies GET (403);
    // get-only allows GET (200), denies HEAD (403).
    let (code, body) = raw_https_request(
        addr,
        "HEAD",
        "/readyz/ping",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &head_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "ready HEAD /readyz/ping with head grant: {body}");
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/readyz/ping",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &head_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 403,
        "ready GET /readyz/ping with head-only grant: {body}"
    );
    assert!(body.contains("cannot get path"), "{body}");
    let (code, body) = raw_https_request(
        addr,
        "HEAD",
        "/readyz/ping",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &get_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 403,
        "ready HEAD /readyz/ping with get-only grant: {body}"
    );
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/readyz/ping",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &get_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "ready GET /readyz/ping with get grant: {body}");

    // Degraded readiness (`handle_readyz_not_ready` early-return path in https.rs):
    // head-only authorizes HEAD (reaches 503 not-ready, NOT 403!) and denies GET (403);
    // get-only authorizes GET (503) and denies HEAD (403) and PROPFIND (403 propfind).
    h.rbac_syncer_healthy()
        .store(false, std::sync::atomic::Ordering::Release);
    let (code, body) = raw_https_request(
        addr,
        "HEAD",
        "/readyz/ping",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &head_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 503,
        "degraded HEAD /readyz/ping with head-only grant must pass authz (503, not 403): {body}"
    );
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/readyz/ping",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &head_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 403,
        "degraded GET /readyz/ping with head-only grant must be 403: {body}"
    );
    assert!(
        body.contains("cannot get path \\\"/readyz/ping\\\""),
        "{body}"
    );
    let (code, body) = raw_https_request(
        addr,
        "HEAD",
        "/readyz/ping",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &get_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 403,
        "degraded HEAD /readyz/ping with get-only grant must be 403: {body}"
    );
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/readyz/ping",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &get_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 503,
        "degraded GET /readyz/ping with get-only grant must pass authz (503): {body}"
    );
    let (code, body) = raw_https_request(
        addr,
        "PROPFIND",
        "/readyz/ping",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &get_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 403,
        "degraded PROPFIND /readyz/ping with get-only grant must be 403: {body}"
    );
    assert!(
        body.contains("cannot propfind path \\\"/readyz/ping\\\""),
        "{body}"
    );
    h.rbac_syncer_healthy()
        .store(true, std::sync::atomic::Ordering::Release);

    // R5 P1 rule 4 (`https.rs` `/metrics` authz-before-method, upstream
    // `filters/authorization.go:70` + `component-base/metrics/http.go:85`):
    // `PROPFIND /metrics` authorizes verb `propfind` FIRST (403 for denied
    // callers, 200 Prometheus scrape for callers granted `propfind` on `/metrics`).
    let (code, body) = raw_https_request(
        addr,
        "PROPFIND",
        "/metrics",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &head_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 403,
        "unauthorized PROPFIND /metrics must return 403 before method dispatch: {body}"
    );
    assert!(
        body.contains("cannot propfind path \\\"/metrics\\\""),
        "{body}"
    );
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/cimp/serviceaccounts",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"metrics-propfind"}}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterroles",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"r5-metrics-propfind"},"rules":[{"nonResourceURLs":["/metrics"],"verbs":["propfind"]}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"r5-metrics-propfind"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"r5-metrics-propfind"},"subjects":[{"kind":"ServiceAccount","name":"metrics-propfind","namespace":"cimp"}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/cimp/serviceaccounts/metrics-propfind/token",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":3600}}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let mp_tok: serde_json::Value = serde_json::from_str(&body).unwrap();
    let mp_bearer = format!("Bearer {}", mp_tok["status"]["token"].as_str().unwrap());
    let (code, body) = raw_https_request(
        addr,
        "PROPFIND",
        "/metrics",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &mp_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 200,
        "authorized PROPFIND /metrics must return 200 Prometheus scrape: {body}"
    );
    assert!(
        body.contains("# HELP"),
        "expected Prometheus scrape: {body}"
    );
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/metrics",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &mp_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 403,
        "GET /metrics with propfind-only grant must return 403: {body}"
    );
    assert!(body.contains("cannot get path \\\"/metrics\\\""), "{body}");

    // R6 P1 rules 2/3 (`https.rs` `DELETE /metrics`, upstream `server/config.go:1138`
    // + `component-base/metrics/http.go:79`): a principal with ONLY `delete` on
    // `/metrics` must get `200` with exact body `"metrics reset\n"` (NEVER the
    // Prometheus scrape), `GET /metrics` must be `403`, and callers without
    // `delete` must get `403` (`cannot delete path "/metrics"`).
    let (code, body) = raw_https_request(
        addr,
        "DELETE",
        "/metrics",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &mp_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 403,
        "DELETE /metrics without delete grant must return 403: {body}"
    );
    assert!(
        body.contains("cannot delete path \\\"/metrics\\\""),
        "{body}"
    );
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/cimp/serviceaccounts",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"metrics-delete"}}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterroles",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"r6-metrics-delete"},"rules":[{"nonResourceURLs":["/metrics"],"verbs":["delete"]}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"r6-metrics-delete"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"r6-metrics-delete"},"subjects":[{"kind":"ServiceAccount","name":"metrics-delete","namespace":"cimp"}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/cimp/serviceaccounts/metrics-delete/token",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":3600}}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let md_tok: serde_json::Value = serde_json::from_str(&body).unwrap();
    let md_bearer = format!("Bearer {}", md_tok["status"]["token"].as_str().unwrap());
    let (code, body) = raw_https_request(
        addr,
        "DELETE",
        "/metrics",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &md_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 200,
        "authorized DELETE /metrics must return 200: {body}"
    );
    assert_eq!(
        body, "metrics reset\n",
        "DELETE /metrics with delete-only grant must return upstream reset body without scrape samples"
    );
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/metrics",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &md_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 403,
        "GET /metrics with delete-only grant must return 403: {body}"
    );
    assert!(body.contains("cannot get path \\\"/metrics\\\""), "{body}");

    // R7 P1 rule 3 (`rk-metrics` `MetricsRegistry::reset` on `DELETE /metrics`,
    // upstream `component-base/metrics/http.go:81` + `auth_test.go:1456`):
    // GET -> DELETE -> GET must show counters actually reset to post-reset values,
    // and R7 P1 rule 2: case variants (`delete`, `Delete`) must dispatch on the
    // normalized `delete` verb and NEVER return the scrape to a `delete`-only SA.
    let counter_val = |scrape: &str, needle: &str| -> u64 {
        scrape
            .lines()
            .find(|l| l.starts_with("apiserver_request_total{") && l.contains(needle))
            .and_then(|l| l.rsplit_once(' '))
            .and_then(|(_, v)| v.trim().parse::<u64>().ok())
            .unwrap_or(0)
    };
    let cm_needle = "verb=\"GET\",dry_run=\"\",group=\"\",version=\"v1\",resource=\"configmaps\",subresource=\"\",scope=\"resource\",component=\"apiserver\",code=\"404\"";
    for _ in 0..2 {
        let (code, _) = raw_https_request(
            addr,
            "GET",
            "/api/v1/namespaces/cimp/configmaps/r7-reset-probe-missing",
            &kc.ca_cert_pem,
            admin,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(code, 404);
    }
    let (code, before_scrape) =
        raw_https_request(addr, "GET", "/metrics", &kc.ca_cert_pem, admin, &[])
            .await
            .unwrap();
    assert_eq!(code, 200);
    let before_count = counter_val(&before_scrape, cm_needle);
    assert!(
        before_count >= 2,
        "expected >= 2 configmaps 404 counts before DELETE /metrics, got {before_count}"
    );
    let (code, body) = raw_https_request(
        addr,
        "DELETE",
        "/metrics",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &md_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "{body}");
    assert_eq!(body, "metrics reset\n");
    let (code, after_scrape) =
        raw_https_request(addr, "GET", "/metrics", &kc.ca_cert_pem, admin, &[])
            .await
            .unwrap();
    assert_eq!(code, 200);
    let after_count = counter_val(&after_scrape, cm_needle);
    assert_eq!(
        after_count, 0,
        "DELETE /metrics must reset apiserver_request_total counter to 0 (was {before_count}, now {after_count})"
    );
    // One fresh request after reset increments the counter to 1 (not before_count + 1).
    let (code, _) = raw_https_request(
        addr,
        "GET",
        "/api/v1/namespaces/cimp/configmaps/r7-reset-probe-missing",
        &kc.ca_cert_pem,
        admin,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(code, 404);
    let (code, post_scrape) =
        raw_https_request(addr, "GET", "/metrics", &kc.ca_cert_pem, admin, &[])
            .await
            .unwrap();
    assert_eq!(code, 200);
    assert_eq!(
        counter_val(&post_scrape, cm_needle),
        1,
        "post-reset request must yield fresh count 1"
    );
    for method_variant in ["delete", "Delete"] {
        let (code, body) = raw_https_request(
            addr,
            method_variant,
            "/metrics",
            &kc.ca_cert_pem,
            None,
            &[("Authorization", &md_bearer)],
        )
        .await
        .unwrap();
        assert_eq!(
            code, 200,
            "{method_variant} /metrics for delete-only SA must return 200: {body}"
        );
        assert_eq!(
            body, "metrics reset\n",
            "{method_variant} /metrics must dispatch on normalized delete verb and NEVER return scrape"
        );
    }

    // R6 P1 rules 4/5 (`legacy_core.rs` named `ComponentStatus` `GET ?watch=true`,
    // upstream `requestinfo.go:222`, `componentstatus/rest.go:135`): authorizes `get`
    // once and returns `200 ComponentStatus` for both a `get`-only SA and admin,
    // while collection `?watch=true` returns `403` for `get`-only and `405` for admin.
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/cimp/serviceaccounts",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"cs-get-only"}}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterroles",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"r6-cs-get-only"},"rules":[{"apiGroups":[""],"resources":["componentstatuses"],"verbs":["get"]}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"r6-cs-get-only"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"r6-cs-get-only"},"subjects":[{"kind":"ServiceAccount","name":"cs-get-only","namespace":"cimp"}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/cimp/serviceaccounts/cs-get-only/token",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":3600}}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let cs_tok: serde_json::Value = serde_json::from_str(&body).unwrap();
    let cs_bearer = format!("Bearer {}", cs_tok["status"]["token"].as_str().unwrap());
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/api/v1/componentstatuses/etcd-0?watch=true",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &cs_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 200,
        "named ComponentStatus GET ?watch=true for get-only SA must return 200: {body}"
    );
    let cs_obj: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(cs_obj["kind"], "ComponentStatus", "{cs_obj}");
    assert_eq!(cs_obj["metadata"]["name"], "etcd-0", "{cs_obj}");
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/api/v1/componentstatuses/etcd-0?watch=true",
        &kc.ca_cert_pem,
        admin,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 200,
        "named ComponentStatus GET ?watch=true for admin must return 200 (not 405): {body}"
    );
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/api/v1/componentstatuses?watch=true",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &cs_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 403,
        "collection ComponentStatus ?watch=true for get-only SA must return 403: {body}"
    );
    assert!(
        body.contains("cannot watch resource \\\"componentstatuses\\\""),
        "{body}"
    );
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/api/v1/componentstatuses?watch=true",
        &kc.ca_cert_pem,
        admin,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 405,
        "collection ComponentStatus ?watch=true for admin must return 405: {body}"
    );

    h.shutdown().await.unwrap();
}

/// Sends a raw HTTP/1.1 request over TLS with `Connection: close` and returns
/// `(status_code, wire_body_bytes)` where `wire_body_bytes` are the exact bytes
/// transmitted on the wire after `\r\n\r\n` until EOF.
async fn raw_tls_wire_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    ca_pem: &str,
    extra_headers: &[(&str, &str)],
) -> (u16, Vec<u8>) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let ca_ders = rk_authn::decode_pem_all(ca_pem, "CERTIFICATE").unwrap();
    let mut roots = rustls::RootCertStore::empty();
    for der in ca_ders {
        roots.add(CertificateDer::from(der)).unwrap();
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let server_name = ServerName::try_from("localhost").unwrap();
    let mut tls = connector.connect(server_name, tcp).await.unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n",
        addr.port()
    );
    for (k, v) in extra_headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    tls.write_all(req.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();
    let mut raw = Vec::new();
    let _ignored = tls.read_to_end(&mut raw).await;
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP/1.1 response header terminator");
    let head_bytes = raw.get(..sep).unwrap();
    let head = std::str::from_utf8(head_bytes).unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let wire_body = raw.get(sep + 4..).unwrap_or_default().to_vec();
    (status, wire_body)
}

/// Astra R9 #3 regression: body suppression must follow the exact same method
/// classification (`rk_wire::non_resource_verb`) used for RBAC authorization.
///
/// For a `head`-only identity, every method spelling classified as `head` must
/// produce ZERO response-body bytes on the wire (across both the main API
/// listener and dedicated `--metrics-bind-addr`, plus `/metrics/slis` and
/// `/readyz/ping`), `GET` must be denied (`403`), and an authorized `GET`
/// reader must still receive real metric samples.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metrics_head_body_suppression_follows_authz_verb_classifier() {
    const ALL_HEAD_SPELLINGS: [&str; 16] = [
        "HEAD", "HEAd", "HEaD", "HEad", "HeAD", "HeAd", "HeaD", "Head", "hEAD", "hEAd", "hEaD",
        "hEad", "heAD", "heAd", "heaD", "head",
    ];
    for spelling in ALL_HEAD_SPELLINGS {
        assert_eq!(
            rk_wire::non_resource_verb(spelling),
            "head",
            "expected classifier to map {spelling:?} to verb \"head\""
        );
    }

    let dir = TempDir::new().unwrap();
    let cfg = durable_cfg(dir.path(), "metrics-head-node");
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let addr = h.local_addr();
    let metrics_addr = h
        .metrics_addr()
        .expect("dedicated metrics listener enabled");
    let kc_yaml = std::fs::read_to_string(h.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    // Shipped-server discovery + readiness probe (also seeds apiserver and SLI metrics).
    let (code, body) = raw_https_get(addr, "/api", &kc.ca_cert_pem, admin).await;
    assert_eq!(code, 200, "GET /api discovery: {body}");
    assert!(body.contains("APIVersions"), "{body}");
    let (code, body) = raw_https_get(addr, "/apis", &kc.ca_cert_pem, admin).await;
    assert_eq!(code, 200, "GET /apis discovery: {body}");
    assert!(body.contains("APIGroupList"), "{body}");
    let (code, body) = raw_https_get(addr, "/readyz", &kc.ca_cert_pem, admin).await;
    assert_eq!(code, 200, "GET /readyz: {body}");

    // Create namespace + two ServiceAccounts: one `head`-only, one `get`-only.
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"mhead"}}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");

    for (sa, verb) in [("metrics-head-only", "head"), ("metrics-get-only", "get")] {
        let (code, body) = raw_https_post_json(
            addr,
            "/api/v1/namespaces/mhead/serviceaccounts",
            &kc.ca_cert_pem,
            admin,
            &format!(
                r#"{{"apiVersion":"v1","kind":"ServiceAccount","metadata":{{"name":"{sa}"}}}}"#
            ),
        )
        .await;
        assert_eq!(code, 201, "{body}");
        let (code, body) = raw_https_post_json(
            addr,
            "/apis/rbac.authorization.k8s.io/v1/clusterroles",
            &kc.ca_cert_pem,
            admin,
            &format!(
                r#"{{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{{"name":"r10-{sa}"}},"rules":[{{"nonResourceURLs":["/metrics","/metrics/slis","/readyz/ping"],"verbs":["{verb}"]}}]}}"#
            ),
        )
        .await;
        assert_eq!(code, 201, "{body}");
        let (code, body) = raw_https_post_json(
            addr,
            "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
            &kc.ca_cert_pem,
            admin,
            &format!(
                r#"{{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{{"name":"r10-{sa}"}},"roleRef":{{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"r10-{sa}"}},"subjects":[{{"kind":"ServiceAccount","name":"{sa}","namespace":"mhead"}}]}}"#
            ),
        )
        .await;
        assert_eq!(code, 201, "{body}");
    }

    let mut bearers = Vec::new();
    for sa in ["metrics-head-only", "metrics-get-only"] {
        let (code, body) = raw_https_post_json(
            addr,
            &format!("/api/v1/namespaces/mhead/serviceaccounts/{sa}/token"),
            &kc.ca_cert_pem,
            admin,
            r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":3600}}"#,
        )
        .await;
        assert_eq!(code, 201, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        bearers.push(format!("Bearer {}", v["status"]["token"].as_str().unwrap()));
    }
    let head_bearer = bearers.remove(0);
    let get_bearer = bearers.remove(0);

    // 1. Head-only identity: every spelling mapped to `head` returns 200 with
    //    ZERO response-body bytes on the wire on BOTH API and metrics listeners.
    for listener in [addr, metrics_addr] {
        for spelling in ALL_HEAD_SPELLINGS {
            let (status, wire_body) = raw_tls_wire_request(
                listener,
                spelling,
                "/metrics",
                &kc.ca_cert_pem,
                &[("Authorization", &head_bearer)],
            )
            .await;
            assert_eq!(
                status, 200,
                "{spelling} /metrics on {listener} must succeed for head-only SA"
            );
            assert!(
                wire_body.is_empty(),
                "{spelling} /metrics on {listener} leaked {} response-body bytes to head-only SA: {:?}",
                wire_body.len(),
                String::from_utf8_lossy(
                    wire_body
                        .get(..wire_body.len().min(120))
                        .unwrap_or_default()
                )
            );
            // Also verify clean HTTP/1.1 framing through hyper client.
            let (code, _headers, body) = raw_https_exchange(
                listener,
                spelling,
                "/metrics",
                &kc.ca_cert_pem,
                None,
                &[("Authorization", &head_bearer)],
            )
            .await
            .unwrap();
            assert_eq!(code, 200, "hyper {spelling} /metrics on {listener}");
            assert!(
                body.is_empty(),
                "hyper {spelling} /metrics on {listener} leaked {} bytes",
                body.len()
            );
        }

        // GET /metrics is denied for the head-only identity.
        let (code, body) = raw_https_request(
            listener,
            "GET",
            "/metrics",
            &kc.ca_cert_pem,
            None,
            &[("Authorization", &head_bearer)],
        )
        .await
        .unwrap();
        assert_eq!(
            code, 403,
            "GET /metrics on {listener} must be denied for head-only SA: {body}"
        );
        assert!(body.contains("cannot get path \\\"/metrics\\\""), "{body}");
    }

    // Also verify other body-producing non-resource handlers (/metrics/slis,
    // /readyz/ping) suppress wire body bytes for non-canonical `head` spellings.
    for path in ["/metrics/slis", "/readyz/ping"] {
        for spelling in ["HEAD", "head", "Head", "hEaD"] {
            let (status, wire_body) = raw_tls_wire_request(
                addr,
                spelling,
                path,
                &kc.ca_cert_pem,
                &[("Authorization", &head_bearer)],
            )
            .await;
            assert_eq!(
                status, 200,
                "{spelling} {path} must succeed for head-only SA"
            );
            assert!(
                wire_body.is_empty(),
                "{spelling} {path} leaked {} bytes to head-only SA",
                wire_body.len()
            );
        }
        let (code, body) = raw_https_request(
            addr,
            "GET",
            path,
            &kc.ca_cert_pem,
            None,
            &[("Authorization", &head_bearer)],
        )
        .await
        .unwrap();
        assert_eq!(
            code, 403,
            "GET {path} must be denied for head-only SA: {body}"
        );
    }

    // 2. Authorized GET reader still receives real samples on both listeners
    //    and on /metrics/slis, while HEAD/head are denied with 0 wire bytes.
    for listener in [addr, metrics_addr] {
        let (code, body) = raw_https_request(
            listener,
            "GET",
            "/metrics",
            &kc.ca_cert_pem,
            None,
            &[("Authorization", &get_bearer)],
        )
        .await
        .unwrap();
        assert_eq!(
            code, 200,
            "GET /metrics on {listener} for get-only SA must return 200: {body}"
        );
        assert!(
            body.contains("# HELP") && body.contains("apiserver_request_total"),
            "expected Prometheus samples on {listener}, got: {body}"
        );
        for spelling in ["HEAD", "head"] {
            let (status, wire_body) = raw_tls_wire_request(
                listener,
                spelling,
                "/metrics",
                &kc.ca_cert_pem,
                &[("Authorization", &get_bearer)],
            )
            .await;
            assert_eq!(
                status, 403,
                "{spelling} /metrics on {listener} must be 403 for get-only SA"
            );
            assert!(
                wire_body.is_empty(),
                "403 to {spelling} /metrics on {listener} must still carry 0 wire body bytes"
            );
        }
    }
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/metrics/slis",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &get_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "GET /metrics/slis for get-only SA: {body}");
    assert!(
        body.contains("kubernetes_healthcheck"),
        "expected SLI samples, got: {body}"
    );

    h.shutdown().await.unwrap();
}
