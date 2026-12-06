//! Integration tests for `rustkube-server-ha`:
//! 1. `--disable-agent`: control-plane-only mode starts without kubelet, proxy,
//!    or local-node registration, passes `/readyz`, and serves CRDs (`with_crds()`).
//! 2. `rk-crypto-kms`: Secrets are served transparently via K8s HTTPS API while
//!    stored ciphertext in Raft store + on-disk WAL/checkpoints contains ZERO
//!    plaintext secret bytes.
//! 3. 3-voter HA control plane (`3` real `rustkube-server-single` processes with
//!    `--ha-cluster --disable-agent --pki-dir ... --kms-key-file ...`):
//!    shared cluster PKI + SA signing key, Raft leader election, follower `503` +
//!    `Retry-After`, leader CRUD + CRD/CR + encrypted Secret creation, linearizable
//!    reads from followers, single active `kube-controller-manager` and
//!    `kube-scheduler` `Lease` holders, and leader `SIGKILL` failover (`< 5s`) with
//!    zero lost committed K8s objects and clean post-failover writes & Lease takeover.

use std::collections::BTreeMap;
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::Request;
use http_body_util::{BodyExt as _, Full};
use hyper_util::rt::TokioIo;
use rk_authn::AdminKubeconfig;
use rustkube_server_single::{ControlPlaneServer, KmsConfig, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpStream;

const BIN: &str = env!("CARGO_BIN_EXE_rustkube-server-single");

fn free_addr() -> SocketAddr {
    let l = StdTcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap()
}

fn write_kms_key(dir: &Path, name: &str, bytes: [u8; 32]) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    path
}

fn build_tls_connector(
    ca_pem: &str,
    client_cert: Option<(&str, &str)>,
) -> Result<tokio_rustls::TlsConnector, String> {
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
    let mut tls_cfg = match client_cert {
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
    Ok(tokio_rustls::TlsConnector::from(Arc::new(tls_cfg)))
}

async fn https_call(
    addr: SocketAddr,
    method: &str,
    path: &str,
    ca_pem: &str,
    client_cert: Option<(&str, &str)>,
    bearer: Option<&str>,
    body: Option<&[u8]>,
) -> Result<(u16, hyper::HeaderMap, String), String> {
    let connector = build_tls_connector(ca_pem, client_cert)?;
    let tcp = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(addr))
        .await
        .map_err(|_elapsed| "connect timeout".to_owned())?
        .map_err(|e| e.to_string())?;
    let server_name = ServerName::try_from("localhost").map_err(|e| e.to_string())?;
    let tls = tokio::time::timeout(Duration::from_secs(3), connector.connect(server_name, tcp))
        .await
        .map_err(|_elapsed| "tls timeout".to_owned())?
        .map_err(|e| e.to_string())?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        let _ignored = conn.await;
    });
    let payload = body.map_or_else(Bytes::new, Bytes::copy_from_slice);
    let mut req_b = Request::builder()
        .method(method)
        .uri(path)
        .header("host", format!("127.0.0.1:{}", addr.port()))
        .header("accept", "application/json");
    if body.is_some() {
        req_b = req_b.header("content-type", "application/json");
    }
    if let Some(tok) = bearer {
        req_b = req_b.header("authorization", format!("Bearer {tok}"));
    }
    let req = req_b.body(Full::new(payload)).map_err(|e| e.to_string())?;
    let resp = tokio::time::timeout(Duration::from_secs(10), sender.send_request(req))
        .await
        .map_err(|_elapsed| "request timeout".to_owned())?
        .map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let raw = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| e.to_string())?
        .to_bytes();
    Ok((status, headers, String::from_utf8_lossy(&raw).into_owned()))
}

fn sample_widget_crd() -> Value {
    json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": { "name": "widgets.example.com" },
        "spec": {
            "group": "example.com",
            "scope": "Namespaced",
            "names": {
                "plural": "widgets",
                "singular": "widget",
                "kind": "Widget",
                "shortNames": ["wd"]
            },
            "versions": [{
                "name": "v1",
                "served": true,
                "storage": true,
                "schema": {
                    "openAPIV3Schema": {
                        "type": "object",
                        "properties": {
                            "spec": {
                                "type": "object",
                                "properties": {
                                    "color": { "type": "string" },
                                    "size": { "type": "integer", "default": 7 }
                                }
                            }
                        }
                    }
                }
            }]
        }
    })
}

fn dir_contains_bytes(root: &Path, needle: &[u8]) -> Option<PathBuf> {
    if !root.exists() {
        return None;
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                if let Ok(data) = std::fs::read(&path) {
                    if data.windows(needle.len()).any(|w| w == needle) {
                        return Some(path);
                    }
                }
            }
        }
    }
    None
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disable_agent_serves_crds_without_node_registration_and_passes_readyz() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.disable_agent = true;
    cfg.enable_controllers = true;

    let handle = Box::pin(ControlPlaneServer::start(cfg)).await.unwrap();
    assert!(handle.disable_agent());
    assert!(handle.is_ready());
    assert!(
        handle.fake_kubelet().is_none(),
        "no kubelet in --disable-agent mode"
    );

    let kc =
        AdminKubeconfig::parse_yaml(&std::fs::read_to_string(handle.kubeconfig_path()).unwrap())
            .unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let addr = handle.local_addr();

    // 1. `/readyz` returns 200 ok.
    let (code, _, body) = https_call(addr, "GET", "/readyz", &kc.ca_cert_pem, creds, None, None)
        .await
        .unwrap();
    assert_eq!(code, 200, "/readyz body: {body}");

    // 2. Zero Nodes registered (agent disabled).
    let (code, _, body) = https_call(
        addr,
        "GET",
        "/api/v1/nodes",
        &kc.ca_cert_pem,
        creds,
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "list nodes: {body}");
    let nodes: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        nodes["items"].as_array().map_or(0, Vec::len),
        0,
        "no local Node should be registered when --disable-agent is set: {nodes}"
    );

    // 3. CRDs and Custom Resources are genuinely served (`with_crds()`).
    let crd_bytes = serde_json::to_vec(&sample_widget_crd()).unwrap();
    let (code, _, body) = https_call(
        addr,
        "POST",
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
        &kc.ca_cert_pem,
        creds,
        None,
        Some(&crd_bytes),
    )
    .await
    .unwrap();
    assert_eq!(code, 201, "create CRD: {body}");

    let cr_bytes = serde_json::to_vec(&json!({
        "apiVersion": "example.com/v1",
        "kind": "Widget",
        "metadata": { "name": "sprocket", "namespace": "default" },
        "spec": { "color": "cobalt" }
    }))
    .unwrap();
    let (code, _, body) = https_call(
        addr,
        "POST",
        "/apis/example.com/v1/namespaces/default/widgets",
        &kc.ca_cert_pem,
        creds,
        None,
        Some(&cr_bytes),
    )
    .await
    .unwrap();
    assert_eq!(code, 201, "create Widget CR: {body}");
    let created: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(created["spec"]["color"], "cobalt");
    assert_eq!(
        created["spec"]["size"], 7,
        "OpenAPI schema defaulting applied"
    );

    let (code, _, body) = https_call(
        addr,
        "GET",
        "/apis/example.com/v1/namespaces/default/widgets/sprocket",
        &kc.ca_cert_pem,
        creds,
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "get Widget CR: {body}");

    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kms_encrypts_secrets_at_rest_in_raft_store_and_wal() {
    let dir = TempDir::new().unwrap();
    let key_path = write_kms_key(dir.path(), "kms.key", [0x5Au8; 32]);

    let mut cfg = ServerConfig::for_tests(dir.path().join("data"));
    cfg.disable_agent = true;
    cfg.kms = Some(KmsConfig::key_file(&key_path));

    let handle = Box::pin(ControlPlaneServer::start(cfg)).await.unwrap();
    assert!(handle.store().is_encrypted());

    let kc =
        AdminKubeconfig::parse_yaml(&std::fs::read_to_string(handle.kubeconfig_path()).unwrap())
            .unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let addr = handle.local_addr();

    let sentinel = "rk-kms-sentinel-plaintext-9f8e7d6c5b4a";
    let secret_json = serde_json::to_vec(&json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": { "name": "kms-secret", "namespace": "default" },
        "type": "Opaque",
        "stringData": { "token": sentinel }
    }))
    .unwrap();
    let (code, _, body) = https_call(
        addr,
        "POST",
        "/api/v1/namespaces/default/secrets",
        &kc.ca_cert_pem,
        creds,
        None,
        Some(&secret_json),
    )
    .await
    .unwrap();
    assert_eq!(code, 201, "create Secret: {body}");

    // Reading back via K8s API transparently decrypts the Secret.
    let (code, _, body) = https_call(
        addr,
        "GET",
        "/api/v1/namespaces/default/secrets/kms-secret",
        &kc.ca_cert_pem,
        creds,
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "get Secret: {body}");
    let got: Value = serde_json::from_str(&body).unwrap();
    let b64 = got["data"]["token"].as_str().unwrap();
    assert!(!b64.is_empty());

    // Raw underlying RaftStore value MUST be KMS v2 ciphertext with ZERO plaintext!
    let (raw_entry, _) = handle
        .store()
        .raw_get(b"/registry/secrets/default/kms-secret", None)
        .await
        .unwrap();
    let raw_bytes = raw_entry.expect("secret entry exists in RaftStore").value;
    assert!(
        raw_bytes.starts_with(b"k8s:enc:kms:v2:local-kms:"),
        "expected KMS v2 envelope prefix, got {:?}",
        &raw_bytes[..raw_bytes.len().min(32)]
    );
    assert!(
        !raw_bytes
            .windows(sentinel.len())
            .any(|w| w == sentinel.as_bytes()),
        "raw RaftStore value must never contain plaintext secret"
    );

    // Trigger checkpoint and verify ZERO plaintext bytes exist anywhere under `<data-dir>/store`.
    let ckpt_idx = handle
        .store()
        .raw_raft()
        .unwrap()
        .checkpoint()
        .await
        .unwrap();
    assert!(ckpt_idx > 0);
    let leaked = dir_contains_bytes(&handle.data_dir().join("store"), sentinel.as_bytes());
    assert!(
        leaked.is_none(),
        "plaintext secret leaked on disk at {:?}",
        leaked
    );

    handle.shutdown().await.unwrap();
}

struct HaCluster {
    _root: TempDir,
    pki_dir: PathBuf,
    kms_key: PathBuf,
    raft_addrs: BTreeMap<u64, SocketAddr>,
    api_addrs: BTreeMap<u64, SocketAddr>,
    data_dirs: BTreeMap<u64, PathBuf>,
    procs: BTreeMap<u64, Child>,
}

impl HaCluster {
    fn start() -> Self {
        let root = TempDir::new().unwrap();
        let pki_dir = root.path().join("pki");
        let out = Command::new(BIN)
            .args(["ha-pki", "--out"])
            .arg(&pki_dir)
            .args(["--voters", "1,2,3"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "ha-pki failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let kms_key = write_kms_key(root.path(), "cluster-kms.key", [0xC3u8; 32]);

        let mut raft_addrs = BTreeMap::new();
        let mut api_addrs = BTreeMap::new();
        let mut data_dirs = BTreeMap::new();
        for id in [1u64, 2, 3] {
            raft_addrs.insert(id, free_addr());
            api_addrs.insert(id, free_addr());
            data_dirs.insert(id, root.path().join(format!("node-{id}")));
        }

        let mut cluster = Self {
            _root: root,
            pki_dir,
            kms_key,
            raft_addrs,
            api_addrs,
            data_dirs,
            procs: BTreeMap::new(),
        };
        for id in [1u64, 2, 3] {
            let child = cluster.spawn_voter(id);
            cluster.procs.insert(id, child);
        }
        cluster
    }

    /// Spawns voter `id` with the cluster's fixed flags, addresses and dirs
    /// (a restart reuses the same `--data-dir`).
    fn spawn_voter(&self, id: u64) -> Child {
        let initial_cluster = [1u64, 2, 3]
            .iter()
            .map(|id| format!("{id}={}", self.raft_addrs[id]))
            .collect::<Vec<_>>()
            .join(",");
        Command::new(BIN)
            .args([
                "server",
                "--ha-cluster",
                "--disable-agent",
                "--no-metrics",
                "--wal-fdatasync",
                "--wal-segment-mib",
                "4",
                "--wal-slots",
                "4",
                "--allow-volatile-wal",
                "--raft-tick-ms",
                "50",
                "--leader-elect-lease-duration-ms",
                "2000",
                "--leader-elect-renew-deadline-ms",
                "1500",
                "--leader-elect-retry-period-ms",
                "400",
                "--node-id",
                &id.to_string(),
                "--node-name",
                &format!("cp-{id}"),
                "--initial-cluster",
                &initial_cluster,
                "--bind-addr",
                &self.api_addrs[&id].to_string(),
            ])
            .arg("--data-dir")
            .arg(&self.data_dirs[&id])
            .arg("--pki-dir")
            .arg(&self.pki_dir)
            .arg("--kms-key-file")
            .arg(&self.kms_key)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    }

    /// SIGKILLs every voter, then restarts all of them on their existing stores.
    fn restart_all(&mut self) {
        for id in [1u64, 2, 3] {
            self.kill_node(id);
        }
        for id in [1u64, 2, 3] {
            let child = self.spawn_voter(id);
            self.procs.insert(id, child);
        }
    }

    fn kill_node(&mut self, id: u64) {
        if let Some(mut child) = self.procs.remove(&id) {
            child.kill().ok();
            child.wait().ok();
        }
    }

    fn load_admin_kubeconfig(&self, id: u64) -> AdminKubeconfig {
        let kc_path = self.data_dirs[&id].join("admin.kubeconfig");
        AdminKubeconfig::parse_yaml(&std::fs::read_to_string(kc_path).unwrap()).unwrap()
    }
}

impl Drop for HaCluster {
    fn drop(&mut self) {
        for (_, mut child) in core::mem::take(&mut self.procs) {
            child.kill().ok();
            child.wait().ok();
        }
        let _ = (&self.pki_dir, &self.kms_key, &self.raft_addrs);
    }
}

async fn raft_status(addr: SocketAddr, kc: &AdminKubeconfig) -> Option<Value> {
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let (code, _, body) = https_call(
        addr,
        "GET",
        "/raft/status",
        &kc.ca_cert_pem,
        creds,
        None,
        None,
    )
    .await
    .ok()?;
    if code != 200 {
        return None;
    }
    serde_json::from_str(&body).ok()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ha_three_voter_control_plane_crds_kms_leases_and_sigkill_failover() {
    let mut cluster = HaCluster::start();

    // Wait for node-1's admin.kubeconfig to appear, then reuse that SINGLE shared
    // CA + admin client cert against ALL 3 voters (proving shared PKI!).
    let kc_deadline = Instant::now() + Duration::from_secs(15);
    while !cluster.data_dirs[&1].join("admin.kubeconfig").exists() {
        assert!(
            Instant::now() < kc_deadline,
            "node-1 admin.kubeconfig not written"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let kc = cluster.load_admin_kubeconfig(1);
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    // 1. Wait for ALL 3 voters to reach `/readyz` == 200 and elect exactly one Raft leader.
    let ready_deadline = Instant::now() + Duration::from_secs(20);
    let leader_id = loop {
        let mut ready_count = 0usize;
        let mut leaders = Vec::new();
        for id in [1u64, 2, 3] {
            let addr = cluster.api_addrs[&id];
            if let Ok((200, _, _)) =
                https_call(addr, "GET", "/readyz", &kc.ca_cert_pem, creds, None, None).await
            {
                ready_count += 1;
            }
            if let Some(st) = raft_status(addr, &kc).await {
                if st["role"] == "leader" {
                    leaders.push(id);
                }
            }
        }
        if ready_count == 3 && leaders.len() == 1 {
            break leaders[0];
        }
        assert!(
            Instant::now() < ready_deadline,
            "3-voter HA cluster did not converge (ready={ready_count}, leaders={leaders:?})"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let followers: Vec<u64> = [1u64, 2, 3]
        .into_iter()
        .filter(|&i| i != leader_id)
        .collect();
    let leader_addr = cluster.api_addrs[&leader_id];
    let follower_addr = cluster.api_addrs[&followers[0]];

    // 2. Follower write MUST return retryable `503 ServiceUnavailable` with `Retry-After`.
    let cm_bytes = serde_json::to_vec(&json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": { "name": "ha-cm-1", "namespace": "default" },
        "data": { "k": "v1" }
    }))
    .unwrap();
    let (code, headers, body) = https_call(
        follower_addr,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        &kc.ca_cert_pem,
        creds,
        None,
        Some(&cm_bytes),
    )
    .await
    .unwrap();
    assert_eq!(code, 503, "follower write must return 503: {body}");
    assert!(
        headers.contains_key("retry-after"),
        "follower 503 must include Retry-After header: {headers:?}"
    );

    // 3. Leader CRUD + encrypted Secret + CRD + Custom Resource.
    let (code, _, body) = https_call(
        leader_addr,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        &kc.ca_cert_pem,
        creds,
        None,
        Some(&cm_bytes),
    )
    .await
    .unwrap();
    assert_eq!(code, 201, "leader create ConfigMap: {body}");

    let sentinel = "ha-cluster-secret-sentinel-774411";
    let secret_bytes = serde_json::to_vec(&json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": { "name": "ha-secret", "namespace": "default" },
        "type": "Opaque",
        "stringData": { "pw": sentinel }
    }))
    .unwrap();
    let (code, _, body) = https_call(
        leader_addr,
        "POST",
        "/api/v1/namespaces/default/secrets",
        &kc.ca_cert_pem,
        creds,
        None,
        Some(&secret_bytes),
    )
    .await
    .unwrap();
    assert_eq!(code, 201, "leader create Secret: {body}");

    let crd_bytes = serde_json::to_vec(&sample_widget_crd()).unwrap();
    let (code, _, body) = https_call(
        leader_addr,
        "POST",
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
        &kc.ca_cert_pem,
        creds,
        None,
        Some(&crd_bytes),
    )
    .await
    .unwrap();
    assert_eq!(code, 201, "leader create CRD: {body}");

    let cr_bytes = serde_json::to_vec(&json!({
        "apiVersion": "example.com/v1",
        "kind": "Widget",
        "metadata": { "name": "w1", "namespace": "default" },
        "spec": { "color": "emerald" }
    }))
    .unwrap();
    let (code, _, body) = https_call(
        leader_addr,
        "POST",
        "/apis/example.com/v1/namespaces/default/widgets",
        &kc.ca_cert_pem,
        creds,
        None,
        Some(&cr_bytes),
    )
    .await
    .unwrap();
    assert_eq!(code, 201, "leader create Widget CR: {body}");

    // 4. Shared SA signing key: mint a bound SA token on leader, verify via TokenReview on follower!
    let tr_req = serde_json::to_vec(&json!({
        "apiVersion": "authentication.k8s.io/v1",
        "kind": "TokenRequest",
        "spec": { "expirationSeconds": 600 }
    }))
    .unwrap();
    let (code, _, body) = https_call(
        leader_addr,
        "POST",
        "/api/v1/namespaces/default/serviceaccounts/default/token",
        &kc.ca_cert_pem,
        creds,
        None,
        Some(&tr_req),
    )
    .await
    .unwrap();
    assert_eq!(code, 201, "leader TokenRequest: {body}");
    let sa_token = serde_json::from_str::<Value>(&body).unwrap()["status"]["token"]
        .as_str()
        .unwrap()
        .to_owned();
    // Authenticate with that SA JWT directly on a FOLLOWER (proving shared `sa.key`!).
    let (code, _, body) = https_call(
        follower_addr,
        "GET",
        "/api/v1/namespaces/default/configmaps/ha-cm-1",
        &kc.ca_cert_pem,
        None,
        Some(&sa_token),
        None,
    )
    .await
    .unwrap();
    // `default` SA is authenticated (403 Forbidden by RBAC, NOT 401 Unauthorized!).
    assert_eq!(
        code, 403,
        "follower must verify leader-issued SA JWT (expect 403 RBAC, not 401): {body}"
    );

    // 5. Linearizable reads on BOTH followers immediately see ConfigMap, Secret, and Widget CR!
    for &fid in &followers {
        let faddr = cluster.api_addrs[&fid];
        for path in [
            "/api/v1/namespaces/default/configmaps/ha-cm-1",
            "/api/v1/namespaces/default/secrets/ha-secret",
            "/apis/example.com/v1/namespaces/default/widgets/w1",
        ] {
            let (code, _, body) =
                https_call(faddr, "GET", path, &kc.ca_cert_pem, creds, None, None)
                    .await
                    .unwrap();
            assert_eq!(code, 200, "follower {fid} linearizable GET {path}: {body}");
        }
    }

    // 6. Verify ZERO plaintext secret bytes on disk across ALL 3 voters' HA WAL/checkpoints!
    for id in [1u64, 2, 3] {
        let leaked = dir_contains_bytes(&cluster.data_dirs[&id].join("ha"), sentinel.as_bytes());
        assert!(
            leaked.is_none(),
            "voter {id} leaked plaintext secret on disk at {:?}",
            leaked
        );
    }

    // 7. Verify Lease-fenced `kube-controller-manager` and `kube-scheduler` Leases have
    //    exactly one active holder each!
    let lease_deadline = Instant::now() + Duration::from_secs(10);
    let (cm_holder_before, sched_holder_before) = loop {
        let cm = https_call(
            leader_addr,
            "GET",
            "/apis/coordination.k8s.io/v1/namespaces/kube-system/leases/kube-controller-manager",
            &kc.ca_cert_pem,
            creds,
            None,
            None,
        )
        .await;
        let sched = https_call(
            leader_addr,
            "GET",
            "/apis/coordination.k8s.io/v1/namespaces/kube-system/leases/kube-scheduler",
            &kc.ca_cert_pem,
            creds,
            None,
            None,
        )
        .await;
        if let (Ok((200, _, cm_body)), Ok((200, _, sc_body))) = (cm, sched) {
            let cm_h = serde_json::from_str::<Value>(&cm_body).unwrap()["spec"]["holderIdentity"]
                .as_str()
                .unwrap_or("")
                .to_owned();
            let sc_h = serde_json::from_str::<Value>(&sc_body).unwrap()["spec"]["holderIdentity"]
                .as_str()
                .unwrap_or("")
                .to_owned();
            if !cm_h.is_empty() && !sc_h.is_empty() {
                break (cm_h, sc_h);
            }
        }
        assert!(
            Instant::now() < lease_deadline,
            "HA Leases not acquired in time"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(
        cm_holder_before.starts_with(&format!("node-{leader_id}-")),
        "expected leader {leader_id} to hold controller-manager Lease, got {cm_holder_before:?}"
    );
    assert!(
        sched_holder_before.starts_with(&format!("node-{leader_id}-")),
        "expected leader {leader_id} to hold scheduler Lease, got {sched_holder_before:?}"
    );

    // 8. Leader SIGKILL failover (< 5s)!
    let kill_started = Instant::now();
    cluster.kill_node(leader_id);

    let failover_deadline = kill_started + Duration::from_secs(5);
    let new_leader_id = loop {
        let mut found = None;
        for &id in &followers {
            if let Some(st) = raft_status(cluster.api_addrs[&id], &kc).await {
                if st["role"] == "leader" {
                    found = Some(id);
                    break;
                }
            }
        }
        if let Some(id) = found {
            break id;
        }
        assert!(
            Instant::now() < failover_deadline,
            "new Raft leader was not elected within 5s after SIGKILL of leader {leader_id}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let failover_elapsed = kill_started.elapsed();
    assert!(
        failover_elapsed < Duration::from_secs(5),
        "failover took {failover_elapsed:?} (>= 5s)"
    );
    let new_leader_addr = cluster.api_addrs[&new_leader_id];
    let remaining_follower_id = followers
        .iter()
        .copied()
        .find(|&id| id != new_leader_id)
        .unwrap();
    let remaining_follower_addr = cluster.api_addrs[&remaining_follower_id];

    // 9. Zero lost committed objects + clean resumption of writes on the new leader!
    for path in [
        "/api/v1/namespaces/default/configmaps/ha-cm-1",
        "/api/v1/namespaces/default/secrets/ha-secret",
        "/apis/example.com/v1/namespaces/default/widgets/w1",
    ] {
        let (code, _, body) = https_call(
            new_leader_addr,
            "GET",
            path,
            &kc.ca_cert_pem,
            creds,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(code, 200, "post-failover GET {path}: {body}");
    }

    let post_cm = serde_json::to_vec(&json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": { "name": "ha-cm-after-failover", "namespace": "default" },
        "data": { "k": "v2" }
    }))
    .unwrap();
    let (code, _, body) = https_call(
        new_leader_addr,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        &kc.ca_cert_pem,
        creds,
        None,
        Some(&post_cm),
    )
    .await
    .unwrap();
    assert_eq!(code, 201, "post-failover write on new leader: {body}");

    let (code, _, body) = https_call(
        remaining_follower_addr,
        "GET",
        "/api/v1/namespaces/default/configmaps/ha-cm-after-failover",
        &kc.ca_cert_pem,
        creds,
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        code, 200,
        "remaining follower linearizable read of post-failover ConfigMap: {body}"
    );

    // 10. Controller-manager and scheduler Leases transition to the new surviving leader!
    let takeover_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let cm = https_call(
            new_leader_addr,
            "GET",
            "/apis/coordination.k8s.io/v1/namespaces/kube-system/leases/kube-controller-manager",
            &kc.ca_cert_pem,
            creds,
            None,
            None,
        )
        .await;
        let sched = https_call(
            new_leader_addr,
            "GET",
            "/apis/coordination.k8s.io/v1/namespaces/kube-system/leases/kube-scheduler",
            &kc.ca_cert_pem,
            creds,
            None,
            None,
        )
        .await;
        if let (Ok((200, _, cm_body)), Ok((200, _, sc_body))) = (cm, sched) {
            let cm_h = serde_json::from_str::<Value>(&cm_body).unwrap()["spec"]["holderIdentity"]
                .as_str()
                .unwrap_or("")
                .to_owned();
            let sc_h = serde_json::from_str::<Value>(&sc_body).unwrap()["spec"]["holderIdentity"]
                .as_str()
                .unwrap_or("")
                .to_owned();
            let prefix = format!("node-{new_leader_id}-");
            if cm_h.starts_with(&prefix) && sc_h.starts_with(&prefix) {
                break;
            }
        }
        assert!(
            Instant::now() < takeover_deadline,
            "HA Leases did not transition to new leader {new_leader_id}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // 11. Lease takeover re-publishes `default/kubernetes` for the SURVIVING
    //     leader: every voter listens on a distinct port, so the Service
    //     `targetPort` proves the takeover reconcile ran, and the (loopback-only)
    //     listeners never leave a dead bootstrap endpoint behind.
    let new_leader_port = i64::from(new_leader_addr.port());
    let svc_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let svc = https_call(
            new_leader_addr,
            "GET",
            "/api/v1/namespaces/default/services/kubernetes",
            &kc.ca_cert_pem,
            creds,
            None,
            None,
        )
        .await;
        let eps = https_call(
            new_leader_addr,
            "GET",
            "/api/v1/namespaces/default/endpoints/kubernetes",
            &kc.ca_cert_pem,
            creds,
            None,
            None,
        )
        .await;
        if let (Ok((200, _, svc_body)), Ok((200, _, ep_body))) = (svc, eps) {
            let svc_json: Value = serde_json::from_str(&svc_body).unwrap();
            let ep_json: Value = serde_json::from_str(&ep_body).unwrap();
            let target = svc_json["spec"]["ports"][0]["targetPort"].as_i64();
            let dead_port = i64::from(leader_addr.port());
            let advertises_dead = ep_json["subsets"]
                .as_array()
                .into_iter()
                .flatten()
                .flat_map(|s| s["ports"].as_array().into_iter().flatten())
                .any(|p| p["port"].as_i64() == Some(dead_port));
            if target == Some(new_leader_port) && !advertises_dead {
                break;
            }
        }
        assert!(
            Instant::now() < svc_deadline,
            "default/kubernetes was not re-published for new leader {new_leader_id}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

const SYSTEM_NODE_CRB: &str = "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/system:node";

/// `User` subjects named `system:node:*` (node credentials) on a
/// `ClusterRoleBinding` JSON body.
fn node_user_subjects(crb: &Value) -> Vec<String> {
    crb["subjects"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|s| {
            s["kind"] == "User"
                && s["name"]
                    .as_str()
                    .is_some_and(|n| n.starts_with("system:node:"))
        })
        .filter_map(|s| s["name"].as_str().map(str::to_owned))
        .collect()
}

/// Polls every voter until all three serve `/readyz` == 200 with exactly one
/// Raft leader; returns the leader id. On EVERY observation of a ready voter,
/// `on_ready(voter)` runs first (so callers can assert invariants that must
/// already hold when readiness flips).
async fn wait_ha_ready<F, Fut>(cluster: &HaCluster, kc: &AdminKubeconfig, mut on_ready: F) -> u64
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: core::future::Future<Output = ()>,
{
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let mut ready = 0usize;
        let mut leaders = Vec::new();
        for id in [1u64, 2, 3] {
            let addr = cluster.api_addrs[&id];
            if let Ok((200, _, _)) =
                https_call(addr, "GET", "/readyz", &kc.ca_cert_pem, creds, None, None).await
            {
                Box::pin(on_ready(addr)).await;
                ready += 1;
            }
            if let Some(st) = raft_status(addr, kc).await {
                if st["role"] == "leader" {
                    leaders.push(id);
                }
            }
        }
        if ready == 3 && leaders.len() == 1 {
            return leaders[0];
        }
        assert!(
            Instant::now() < deadline,
            "3-voter HA cluster did not converge (ready={ready}, leaders={leaders:?})"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Astra R2 P1 (Rule 2): an HA cluster whose store is already `v3-complete`
/// but still binds a retired `system:node:<name>` credential on
/// `ClusterRoleBinding/system:node` (an R1 cluster first bootstrapped WITHOUT
/// `--disable-agent`) is restarted through the real `server --ha-cluster`
/// startup path (`ha_server::run_ha_bringup`, `BootstrapPlan::Steady`): the
/// leader strips the node subject, operator subjects survive, and NO voter
/// reports `/readyz` 200 while the retired subject is still bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn ha_steady_restart_strips_retired_node_subject_before_readiness() {
    let mut cluster = HaCluster::start();
    let kc_deadline = Instant::now() + Duration::from_secs(15);
    while !cluster.data_dirs[&1].join("admin.kubeconfig").exists() {
        assert!(
            Instant::now() < kc_deadline,
            "node-1 admin.kubeconfig not written"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let kc = cluster.load_admin_kubeconfig(1);
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let leader = Box::pin(wait_ha_ready(&cluster, &kc, |_| async {})).await;
    let leader_addr = cluster.api_addrs[&leader];

    // Seed the R1 state on the `v3-complete` store: the retired local node's
    // credential plus an operator-added subject on `system:node`.
    let (code, _, body) = https_call(
        leader_addr,
        "GET",
        SYSTEM_NODE_CRB,
        &kc.ca_cert_pem,
        creds,
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "GET system:node binding: {body}");
    let mut crb: Value = serde_json::from_str(&body).unwrap();
    assert!(
        node_user_subjects(&crb).is_empty(),
        "fresh --disable-agent binding: {crb}"
    );
    crb["subjects"] = json!([
        { "kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "system:node:cp-1" },
        { "kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "ops-node-auditor" },
        { "kind": "Group", "apiGroup": "rbac.authorization.k8s.io", "name": "ops:node-readers" }
    ]);
    let put = serde_json::to_vec(&crb).unwrap();
    let (code, _, body) = https_call(
        leader_addr,
        "PUT",
        SYSTEM_NODE_CRB,
        &kc.ca_cert_pem,
        creds,
        None,
        Some(&put),
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "seed retired node subject: {body}");

    // Full-cluster restart on the existing (`v3-complete`) stores.
    cluster.restart_all();

    // Whenever ANY voter reports ready, the binding it serves (linearizable
    // read) must already be clean, with operator subjects intact.
    let ca = kc.ca_cert_pem.clone();
    let (cert, key) = (kc.client_cert_pem.clone(), kc.client_key_pem.clone());
    let check_clean = |addr: SocketAddr| {
        let (ca, cert, key) = (ca.clone(), cert.clone(), key.clone());
        async move {
            let (code, _, body) = https_call(
                addr,
                "GET",
                SYSTEM_NODE_CRB,
                &ca,
                Some((cert.as_str(), key.as_str())),
                None,
                None,
            )
            .await
            .unwrap();
            assert_eq!(code, 200, "GET system:node on ready voter {addr}: {body}");
            let crb: Value = serde_json::from_str(&body).unwrap();
            assert!(
                node_user_subjects(&crb).is_empty(),
                "voter {addr} reported ready while still binding a retired node credential: {crb}"
            );
            let names: Vec<&str> = crb["subjects"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|s| s["name"].as_str())
                .collect();
            assert!(
                names.contains(&"ops-node-auditor") && names.contains(&"ops:node-readers"),
                "operator subjects must survive the strip on {addr}: {crb}"
            );
        }
    };
    let _leader = Box::pin(wait_ha_ready(&cluster, &kc, check_clean)).await;

    // Every voter, after convergence: clean.
    for id in [1u64, 2, 3] {
        let (code, _, body) = https_call(
            cluster.api_addrs[&id],
            "GET",
            SYSTEM_NODE_CRB,
            &kc.ca_cert_pem,
            creds,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(code, 200, "{body}");
        let crb: Value = serde_json::from_str(&body).unwrap();
        assert!(node_user_subjects(&crb).is_empty(), "voter {id}: {crb}");
    }
}
