//! Consolidated integration test suite for `rustkube-server-single` (1 binary).
//!
//! Covers every build-graph exit criterion:
//! 1. Boot-to-Ready + Lease in `< 2.0s` on durable `RaftStore` + HTTPS `/healthz` `/livez` `/readyz` `/metrics`.
//! 2. Bootstrap namespaces, default ServiceAccounts, `kubernetes` Service, RBAC, and `0600` `admin.kubeconfig` over real mTLS HTTPS.
//! 3. Loopback authz + admission (`NodeRestriction`, `NamespaceLifecycle`, `ServiceAccount`) + structured audit enforcement.
//! 4. End-to-end single-node Pod lifecycle over HTTPS (`admin.kubeconfig`) -> `rk-scheduler` -> `rk-kubelet` -> `Running` + `Ready=True`.
//! 5. Restart durability & idempotency on durable `RaftStore` with unchanged PKI/kubeconfig and preserved `resourceVersion`.
//! 6. `server --ha-voter`: three real voter processes form a Raft quorum ([`ha_voter`]).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::panic
)]

mod admission_n4_w5;
mod compaction;
mod conformance_controllers;
// F-320: upstream VolumeSnapshot CRD (typed x-kubernetes-int-or-string).
mod f320_int_or_string_crd;
// F-320 r7: CRD defaults follow upstream pruning and ValidateDefaults.
mod f320_r7_defaults;
mod gc_propagation_dst;
mod ha_server;
mod ha_voter;
mod large_objects;
mod regress_rest_r7;
mod regress_rest_r8;
mod restore_gate;
// F-108: no credential from argv or a private --config in diagnostics.
mod legacy_token_warning;
mod secret_redaction;
mod service_cidr_bootstrap;
mod x509_conn_cache;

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
// F-030: controller ServiceAccount identities + upstream RBAC reconcile.
mod controller_sa_reconcile;
/// `--features cri`: the shipped server's CRI staging gate (Astra R6 P1).
#[cfg(feature = "cri")]
mod cri_gate;
/// `/configz` on the kubelet endpoint (upstream node e2e `getCurrentKubeletConfig`).
mod kubelet_configz;
mod rbac_migration;
mod served_r2;
mod served_surface;
mod stats_summary;
mod workloads;

/// F-188: a loopback address for a TCP listener that a test must name before
/// the server binds it (Raft peers in `--initial-cluster`, a subprocess
/// `--bind-addr`). A listener the test can let the server bind itself uses
/// port `0` and reads the bound address back instead.
///
/// `bind 127.0.0.1:0` and drop draws from the kernel's ephemeral range, the
/// pool every outbound `connect()` takes its source port from (Raft dials,
/// HTTP clients of parallel tests), so another socket could hold the port by
/// the time the server binds it (`bind 127.0.0.1:45053: Address already in
/// use`). This draws below the ephemeral range instead, where only explicit
/// binds land, spreads parallel test processes by pid, and probes every
/// candidate with a real bind before returning it.
fn free_addr_outside_ephemeral() -> SocketAddr {
    const FLOOR: usize = 20_000;
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let ephemeral_lo = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<usize>().ok())
        .unwrap_or(32_768);
    let span = ephemeral_lo.saturating_sub(FLOOR);
    if span >= 1_000 {
        let seed = (std::process::id() as usize).wrapping_mul(7_919);
        for _ in 0..span {
            let offset = seed.wrapping_add(NEXT.fetch_add(1, Ordering::Relaxed)) % span;
            let Ok(port) = u16::try_from(FLOOR + offset) else {
                continue;
            };
            let addr = SocketAddr::from(([127, 0, 0, 1], port));
            if std::net::TcpListener::bind(addr).is_ok() {
                return addr;
            }
        }
    }
    std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .unwrap()
}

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

mod anonymous_auth;
mod astra_r1;
mod astra_r2;
mod audit_batch1;
// Uses `test_obj!` (above) and the helpers below.
mod controllers_storage;
// Uses `test_obj!` (above) and the helpers below.
mod csi_bridge;
mod csi_local;
mod csi_node_sync;
mod deferred_bootstrap;
// DeviceTaintRules (KEP-5055) over HTTPS; uses the helpers below.
mod dra_device_taints;
mod dra_pdb;
// Astra 6.3 L5: node ResourceSlice deletecollection through the real API server.
mod dra_slice_cleanup;
mod exit_criteria;
// F-333: CRD `format` validation and `unrecognized format` warnings over HTTPS.
mod f333_crd_formats;
mod f333_r2_formats;
mod f333_r3_formats;
mod f347_go_floats;
mod https_issuer_coredns;
// F-029: impersonation denials over real HTTPS (policy 21).
mod impersonation_negative;
mod json_patch_audit2;
mod metrics_api;
// F-173: metrics.k8s.io from every node's kubelet.
mod metrics_remote;
// Graceful node shutdown through the shipped path (fake runtime, channel source).
mod node_shutdown;
mod pod_logs;
mod psa_conformance;
mod rbac_semantics;
mod static_mirror_pods;
// RC16FB-01 / RC16FB-03: kube-apiserver-client signer, VAP status.
mod rc17_csr_vap;
mod rest_controllers;
mod rest_r2_r3a;
mod runtime_pins;
// StorageVersionMigrations (KEP-4192) over HTTPS; uses the helpers below.
mod storage_version_migrations;
mod store_recovery;
mod terminating_readiness;
mod verb_safety;
mod watch_semantics;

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

/// Upstream client-go `retry.RetryOnConflict(retry.DefaultRetry, ..)` (5 steps,
/// 10 ms apart): GET the object, apply `edit`, PUT it; a `409 Conflict` re-reads
/// and retries. A shipped controller writing the same object between the GET and
/// the PUT (status, finalizers, GC) is a real conflict and real clients retry it.
/// Each retry first proves the conflict was real: the re-read `resourceVersion`
/// must differ from the one the rejected PUT carried, so a spurious `409` (no
/// write in between) still fails the test. Returns the last PUT's `(code, body)`.
async fn retry_on_conflict(
    what: &str,
    mut get: impl AsyncFnMut() -> serde_json::Value,
    mut edit: impl FnMut(&mut serde_json::Value),
    mut put: impl AsyncFnMut(&serde_json::Value) -> (u16, serde_json::Value),
) -> (u16, serde_json::Value) {
    const STEPS: usize = 5;
    let mut rejected_rv: Option<String> = None;
    let mut attempt = 1;
    loop {
        let mut obj = get().await;
        let rv = obj["metadata"]["resourceVersion"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        if let Some(prev) = &rejected_rv {
            assert_ne!(
                &rv, prev,
                "{what}: 409 Conflict but resourceVersion {prev} never changed (spurious conflict)"
            );
        }
        edit(&mut obj);
        let (code, body) = put(&obj).await;
        if code != 409 || attempt == STEPS {
            return (code, body);
        }
        rejected_rv = Some(rv);
        attempt += 1;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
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

/// `RemoteClient` over HTTPS authenticating with `cert` (instead of the admin cert).
fn remote_for_cert(handle: &ServerHandle, cert: &rk_authn::SignedCertificate) -> RemoteClient {
    let mut kc = handle.pki().admin_kubeconfig(handle.server_url());
    kc.client_cert_pem.clone_from(&cert.cert_pem);
    kc.client_key_pem.clone_from(&cert.key_pem);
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

fn joined(lines: &[String]) -> String {
    let mut out = String::new();
    for l in lines {
        out.push_str(l);
        out.push('\n');
    }
    out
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

/// Build-graph node `rk-apiserver-node-proxy` through the shipped server.
mod node_proxy;
mod volume_metrics;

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
    name.clone_into(&mut csr.metadata.name);
    signer.clone_into(&mut csr.spec.signer_name);
    csr.spec.usages = usages.iter().map(|u| (*u).to_owned()).collect();
    csr.spec.request = Some(request);
    rk_controller_manager::Kube::new(csr)
}
