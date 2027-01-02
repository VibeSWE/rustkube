//! Integration tests for `rustkube-server-ha`:
//! 1. `--disable-agent`: control-plane-only mode starts without kubelet, proxy,
//!    or local-node registration, passes `/readyz`, and serves CRDs (`with_crds()`).
//! 2. `rk-crypto-kms`: Secrets are served transparently via K8s HTTPS API while
//!    stored ciphertext in Raft store + on-disk WAL/checkpoints contains ZERO
//!    plaintext secret bytes.
//! 3. 3-voter HA control plane (`3` real `rustkube-server-single` processes with
//!    `--ha-cluster --disable-agent --pki-dir ... --kms-key-file ...`):
//!    shared cluster PKI + SA signing key, Raft leader election, follower writes
//!    forwarded to the Raft leader (`201`, read-your-writes; a grant revoked on the
//!    leader never writes through a follower), leader CRUD + CRD/CR + encrypted Secret creation, linearizable
//!    reads from followers, single active `kube-controller-manager` and
//!    `kube-scheduler` `Lease` holders, and leader `SIGKILL` failover (`< 5s`) with
//!    zero lost committed K8s objects and clean post-failover writes & Lease takeover.

use std::collections::BTreeMap;
use std::net::SocketAddr;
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

mod ha_coredns;
// RC16FB-01 / RC16FB-03 in the elected controller term.
mod ha_csr_vap;
mod ha_mixed_version;
mod ha_seed;

const BIN: &str = env!("CARGO_BIN_EXE_rustkube-server-single");

/// Named-before-bound loopback address (F-188): see [`crate::free_addr_outside_ephemeral`].
fn free_addr() -> SocketAddr {
    crate::free_addr_outside_ephemeral()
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
    https_call_with(addr, method, path, ca_pem, client_cert, bearer, body, &[]).await
}

/// [`https_call`] with `extra` request headers.
#[allow(clippy::too_many_arguments)]
async fn https_call_with(
    addr: SocketAddr,
    method: &str,
    path: &str,
    ca_pem: &str,
    client_cert: Option<(&str, &str)>,
    bearer: Option<&str>,
    body: Option<&[u8]>,
    extra: &[(&str, &str)],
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
    for (k, v) in extra {
        req_b = req_b.header(*k, *v);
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

pub(super) struct HaCluster {
    pub(super) root: TempDir,
    pki_dir: PathBuf,
    kms_key: PathBuf,
    /// The `--kms-*` flags every voter is started with.
    pub(super) kms_args: Vec<std::ffi::OsString>,
    raft_addrs: BTreeMap<u64, SocketAddr>,
    api_addrs: BTreeMap<u64, SocketAddr>,
    pub(super) data_dirs: BTreeMap<u64, PathBuf>,
    procs: BTreeMap<u64, Child>,
}

impl HaCluster {
    fn start() -> Self {
        Self::start_with(|_root, key| vec!["--kms-key-file".into(), key.into()])
    }

    /// Starts the 3 voters with the `--kms-*` flags `kms(root, default_key)`
    /// returns.
    fn start_with(kms: impl FnOnce(&Path, &Path) -> Vec<std::ffi::OsString>) -> Self {
        let mut cluster = Self::prepare(kms);
        for id in [1u64, 2, 3] {
            let child = cluster.spawn_voter(id);
            cluster.procs.insert(id, child);
        }
        cluster
    }

    /// The cluster PKI, KMS key, addresses and data dirs, with no voter
    /// running yet.
    pub(super) fn prepare(kms: impl FnOnce(&Path, &Path) -> Vec<std::ffi::OsString>) -> Self {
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
        let kms_args = kms(root.path(), &kms_key);

        let mut raft_addrs = BTreeMap::new();
        let mut api_addrs = BTreeMap::new();
        let mut data_dirs = BTreeMap::new();
        for id in [1u64, 2, 3] {
            raft_addrs.insert(id, free_addr());
            api_addrs.insert(id, free_addr());
            data_dirs.insert(id, root.path().join(format!("node-{id}")));
        }

        Self {
            root,
            pki_dir,
            kms_key,
            kms_args,
            raft_addrs,
            api_addrs,
            data_dirs,
            procs: BTreeMap::new(),
        }
    }

    /// Spawns voter `id` with the cluster's fixed flags, addresses and dirs
    /// (a restart reuses the same `--data-dir`).
    fn spawn_voter(&self, id: u64) -> Child {
        // F-184: keep each voter's stderr so a non-converging
        // `wait_ha_ready` can print it.
        let err = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.root.path().join(format!("f184-voter-{id}.err")))
            .unwrap();
        self.voter_command(id, &self.kms_args)
            .stdout(Stdio::null())
            .stderr(Stdio::from(err))
            .spawn()
            .unwrap()
    }

    /// Spawns voter `id` with `kms_args` plus `extra` flags, its stdout and
    /// stderr captured to `<root>/<log>.{out,err}`.
    fn spawn_voter_logged(
        &self,
        id: u64,
        kms_args: &[std::ffi::OsString],
        extra: &[&str],
        log: &str,
    ) -> Child {
        self.spawn_voter_logged_env(id, kms_args, extra, &[], log)
    }

    /// [`Self::spawn_voter_logged`] with extra environment variables.
    fn spawn_voter_logged_env(
        &self,
        id: u64,
        kms_args: &[std::ffi::OsString],
        extra: &[&str],
        env: &[(&str, &std::ffi::OsStr)],
        log: &str,
    ) -> Child {
        let out = std::fs::File::create(self.root.path().join(format!("{log}.out"))).unwrap();
        let err = std::fs::File::create(self.root.path().join(format!("{log}.err"))).unwrap();
        self.voter_command(id, kms_args)
            .args(extra)
            .envs(env.iter().copied())
            .stdout(Stdio::from(out))
            .stderr(Stdio::from(err))
            .spawn()
            .unwrap()
    }

    /// Captured `<root>/<log>.<ext>` of [`Self::spawn_voter_logged`].
    fn log(&self, log: &str, ext: &str) -> String {
        std::fs::read_to_string(self.root.path().join(format!("{log}.{ext}"))).unwrap_or_default()
    }

    pub(super) fn voter_command(&self, id: u64, kms_args: &[std::ffi::OsString]) -> Command {
        let initial_cluster = [1u64, 2, 3]
            .iter()
            .map(|id| format!("{id}={}", self.raft_addrs[id]))
            .collect::<Vec<_>>()
            .join(",");
        let mut cmd = Command::new(BIN);
        cmd.args([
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
        .args(kms_args);
        cmd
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

    // 2. A follower write is forwarded to the Raft leader over the peer channel:
    //    the client sees `201` from the follower it talked to, and the object is
    //    immediately readable on that follower (read-your-writes) and the leader.
    let fwd_bytes = serde_json::to_vec(&json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": { "name": "ha-cm-forwarded", "namespace": "default" },
        "data": { "k": "via-follower" }
    }))
    .unwrap();
    let (code, _, body) = https_call(
        follower_addr,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        &kc.ca_cert_pem,
        creds,
        None,
        Some(&fwd_bytes),
    )
    .await
    .unwrap();
    assert_eq!(
        code, 201,
        "follower write must be forwarded to the leader: {body}"
    );
    for addr in [follower_addr, leader_addr] {
        let (code, _, body) = https_call(
            addr,
            "GET",
            "/api/v1/namespaces/default/configmaps/ha-cm-forwarded",
            &kc.ca_cert_pem,
            creds,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(code, 200, "forwarded ConfigMap readable on {addr}: {body}");
        assert!(
            body.contains("via-follower"),
            "forwarded data intact: {body}"
        );
    }
    // A duplicate create through the other follower is a definitive `409`
    // (the forwarded CAS is evaluated once, on the leader).
    let (code, _, body) = https_call(
        cluster.api_addrs[&followers[1]],
        "POST",
        "/api/v1/namespaces/default/configmaps",
        &kc.ca_cert_pem,
        creds,
        None,
        Some(&fwd_bytes),
    )
    .await
    .unwrap();
    assert_eq!(
        code, 409,
        "duplicate forwarded create must conflict: {body}"
    );

    let cm_bytes = serde_json::to_vec(&json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": { "name": "ha-cm-1", "namespace": "default" },
        "data": { "k": "v1" }
    }))
    .unwrap();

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

    // 4b. RBAC freshness (Astra R1/R3): a grant revoked on the leader — or through a
    //     follower, forwarded to the leader — never writes through the leader or a
    //     follower, however fresh the revocation, and a grant made on the leader is
    //     honored by a follower at once.
    for round in 0..6usize {
        let via = cluster.api_addrs[&followers[round % 2]];
        let role = format!("fwd-writer-{round}");
        let role_bytes = serde_json::to_vec(&json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": { "name": role, "namespace": "default" },
            "rules": [{ "apiGroups": [""], "resources": ["configmaps"], "verbs": ["create"] }]
        }))
        .unwrap();
        let rb_bytes = serde_json::to_vec(&json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": { "name": role, "namespace": "default" },
            "roleRef": { "apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": role },
            "subjects": [{ "kind": "ServiceAccount", "name": "default", "namespace": "default" }]
        }))
        .unwrap();
        for (path, bytes) in [
            (
                "/apis/rbac.authorization.k8s.io/v1/namespaces/default/roles",
                &role_bytes,
            ),
            (
                "/apis/rbac.authorization.k8s.io/v1/namespaces/default/rolebindings",
                &rb_bytes,
            ),
        ] {
            let (code, _, body) = https_call(
                leader_addr,
                "POST",
                path,
                &kc.ca_cert_pem,
                creds,
                None,
                Some(bytes),
            )
            .await
            .unwrap();
            assert_eq!(code, 201, "round {round}: leader grant {path}: {body}");
        }
        let cm = |name: String| {
            serde_json::to_vec(&json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": { "name": name, "namespace": "default" }
            }))
            .unwrap()
        };
        let (code, _, body) = https_call(
            via,
            "POST",
            "/api/v1/namespaces/default/configmaps",
            &kc.ca_cert_pem,
            None,
            Some(&sa_token),
            Some(&cm(format!("rbac-granted-{round}"))),
        )
        .await
        .unwrap();
        assert_eq!(code, 201, "round {round}: fresh grant via follower: {body}");
        // Even rounds revoke on the leader; odd rounds through the follower (a
        // revocation forwarded to and committed on the leader).
        let revoke_at = if round % 2 == 0 { leader_addr } else { via };
        let (code, _, body) = https_call(
            revoke_at,
            "DELETE",
            &format!("/apis/rbac.authorization.k8s.io/v1/namespaces/default/rolebindings/{role}"),
            &kc.ca_cert_pem,
            creds,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(code, 200, "round {round}: revoke via {revoke_at}: {body}");
        let revoked = format!("rbac-revoked-{round}");
        // Immediately after: neither the leader nor the follower honors the grant.
        for (who, addr) in [("leader", leader_addr), ("follower", via)] {
            let (code, _, body) = https_call(
                addr,
                "POST",
                "/api/v1/namespaces/default/configmaps",
                &kc.ca_cert_pem,
                None,
                Some(&sa_token),
                Some(&cm(revoked.clone())),
            )
            .await
            .unwrap();
            assert_eq!(
                code, 403,
                "round {round}: a revoked grant wrote through the {who}: {body}"
            );
        }
        let (code, _, body) = https_call(
            leader_addr,
            "GET",
            &format!("/api/v1/namespaces/default/configmaps/{revoked}"),
            &kc.ca_cert_pem,
            creds,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(code, 404, "round {round}: revoked write committed: {body}");
    }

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
    let start = Instant::now();
    let deadline = start + Duration::from_secs(30);
    // F-184: every poll's (id, role, term, leader,
    // commit) and the one leader each term has ever been seen with.
    let mut history: Vec<String> = Vec::new();
    let mut leader_of_term: BTreeMap<u64, u64> = BTreeMap::new();
    loop {
        let mut ready = 0usize;
        let mut leaders = Vec::new();
        for id in [1u64, 2, 3] {
            let addr = cluster.api_addrs[&id];
            // F-187: a voter that is not ready says why (`/readyz` code and
            // first body line, or the transport error).
            let readyz =
                https_call(addr, "GET", "/readyz", &kc.ca_cert_pem, creds, None, None).await;
            let is_ready = match &readyz {
                Ok((200, _, _)) => "ok".to_owned(),
                Ok((code, _, body)) => format!("{code}:{:?}", body.lines().next().unwrap_or("")),
                Err(e) => format!("err:{e:?}"),
            };
            if matches!(readyz, Ok((200, _, _))) {
                Box::pin(on_ready(addr)).await;
                ready += 1;
            }
            let st = raft_status(addr, kc).await;
            history.push(match &st {
                Some(s) => format!(
                    "F184 t={}ms id={id} ready={is_ready} role={} term={} leader={} commit={} applied={}",
                    start.elapsed().as_millis(),
                    s["role"],
                    s["term"],
                    s["leader"],
                    s["commit"],
                    s["applied"]
                ),
                None => format!(
                    "F184 t={}ms id={id} ready={is_ready} status=none",
                    start.elapsed().as_millis()
                ),
            });
            if let Some(st) = st {
                if st["role"] == "leader" {
                    leaders.push(id);
                    if let Some(term) = st["term"].as_u64() {
                        let first = *leader_of_term.entry(term).or_insert(id);
                        assert_eq!(
                            first,
                            id,
                            "F184 SAME-TERM DUAL LEADER: term {term} led by {first} and {id}\n{}",
                            history.join("\n")
                        );
                    }
                }
            }
        }
        if ready == 3 && leaders.len() == 1 {
            return leaders[0];
        }
        if Instant::now() >= deadline {
            let tails: Vec<String> = [1u64, 2, 3]
                .iter()
                .map(|id| {
                    let log = std::fs::read_to_string(
                        cluster.root.path().join(format!("f184-voter-{id}.err")),
                    )
                    .unwrap_or_default();
                    let lines: Vec<&str> = log.lines().collect();
                    let from = lines.len().saturating_sub(60);
                    format!("----- voter {id} stderr tail\n{}", lines[from..].join("\n"))
                })
                .collect();
            panic!(
                "3-voter HA cluster did not converge (ready={ready}, leaders={leaders:?})\nF184 leader_of_term={leader_of_term:?}\n{}\n{}",
                history.join("\n"),
                tails.join("\n")
            );
        }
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

/// Polls `child` until it exits or `within` passes.
pub(super) async fn wait_exit(
    child: &mut Child,
    within: Duration,
) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + within;
    loop {
        if let Some(st) = child.try_wait().unwrap() {
            return Some(st);
        }
        if Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Writes a `--kms-config` local keyring: `primary` writes, `previous` are
/// decrypt-only.
fn kms_keyring_config(
    root: &Path,
    name: &str,
    primary: (&str, &Path),
    previous: &[(&str, &Path)],
) -> PathBuf {
    let prev: Vec<Value> = previous
        .iter()
        .map(|(id, file)| json!({ "keyId": id, "keyFile": file }))
        .collect();
    let cfg = json!({
        "provider": "local",
        "keyId": primary.0,
        "keyFile": primary.1,
        "previousKeys": prev,
    });
    let path = root.join(name);
    std::fs::write(&path, serde_json::to_vec(&cfg).unwrap()).unwrap();
    path
}

/// Astra R3 P1 (Rule 4): a KMS write-key rotation is completed with the
/// SHIPPED binary. Boot a 3-voter cluster with key A -> restart every voter on
/// a keyring writing with B (still decrypting A): normal start fails closed
/// and names `--reseal-encryption-marker` -> run every voter once with
/// `--reseal-encryption-marker` (exit 0, no serving) -> normal start with
/// primary B succeeds and the Secret written under A is still served -> a
/// voter still WRITING with key A is now rejected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn ha_kms_rotation_reseals_canary_via_shipped_reseal_flag() {
    let mut cluster = HaCluster::start_with(|root, _| {
        let key_a = write_kms_key(root, "key-a.key", [0xA1u8; 32]);
        let cfg = kms_keyring_config(root, "kms-a.json", ("key-a", &key_a), &[]);
        vec!["--kms-config".into(), cfg.into()]
    });
    let root = cluster.root.path().to_path_buf();
    let key_a = root.join("key-a.key");
    let key_b = write_kms_key(&root, "key-b.key", [0xB2u8; 32]);
    let rotated = kms_keyring_config(&root, "kms-b.json", ("key-b", &key_b), &[("key-a", &key_a)]);
    let stale = kms_keyring_config(
        &root,
        "kms-a-stale.json",
        ("key-a", &key_a),
        &[("key-b", &key_b)],
    );
    let rotated_args: Vec<std::ffi::OsString> = vec!["--kms-config".into(), rotated.into()];
    let stale_args: Vec<std::ffi::OsString> = vec!["--kms-config".into(), stale.into()];

    // 1. Key-A cluster up; a Secret sealed under key A.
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
    let secret = serde_json::to_vec(&json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": { "name": "rotated-secret", "namespace": "default" },
        "type": "Opaque",
        "stringData": { "pw": "sealed-under-key-a" }
    }))
    .unwrap();
    let (code, _, body) = https_call(
        cluster.api_addrs[&leader],
        "POST",
        "/api/v1/namespaces/default/secrets",
        &kc.ca_cert_pem,
        creds,
        None,
        Some(&secret),
    )
    .await
    .unwrap();
    assert_eq!(code, 201, "create Secret under key A: {body}");

    // 2. Rotate every voter's keyring to write with key B: a normal start
    //    fails closed (stale canary) and names the shipped re-seal flag.
    for id in [1u64, 2, 3] {
        cluster.kill_node(id);
    }
    let mut starts: BTreeMap<u64, Child> = [1u64, 2, 3]
        .into_iter()
        .map(|id| {
            (
                id,
                cluster.spawn_voter_logged(id, &rotated_args, &[], &format!("rotated-{id}")),
            )
        })
        .collect();
    let mut failed = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(60);
    while failed.is_empty() && Instant::now() < deadline {
        for (id, child) in &mut starts {
            if let Some(st) = child.try_wait().unwrap() {
                assert!(!st.success(), "voter {id} started on a stale KMS canary");
                failed.push(*id);
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!failed.is_empty(), "no rotated voter failed closed");
    for (_, mut child) in starts {
        child.kill().ok();
        child.wait().ok();
    }
    for id in &failed {
        let err = cluster.log(&format!("rotated-{id}"), "err");
        assert!(
            err.contains("--reseal-encryption-marker"),
            "voter {id}: {err}"
        );
        assert!(err.contains("ACTIVE WRITE"), "voter {id}: {err}");
    }

    // 3. Re-seal: every voter runs ONCE with `--reseal-encryption-marker`;
    //    all exit 0 without serving, and the Raft leader re-sealed the canary.
    let mut reseals: BTreeMap<u64, Child> = [1u64, 2, 3]
        .into_iter()
        .map(|id| {
            let child = cluster.spawn_voter_logged(
                id,
                &rotated_args,
                &["--reseal-encryption-marker"],
                &format!("reseal-{id}"),
            );
            (id, child)
        })
        .collect();
    let mut resealed = 0;
    for (id, child) in &mut reseals {
        let st = wait_exit(child, Duration::from_secs(150)).await;
        let (out, err) = (
            cluster.log(&format!("reseal-{id}"), "out"),
            cluster.log(&format!("reseal-{id}"), "err"),
        );
        assert!(
            st.is_some_and(|s| s.success()),
            "reseal voter {id}: {st:?}\n{out}\n{err}"
        );
        assert!(
            out.contains("reseal-encryption-marker: RESEALED")
                || out.contains("reseal-encryption-marker: VERIFIED"),
            "{out}"
        );
        resealed += usize::from(out.contains("RESEALED"));
        assert!(!out.contains(" listening"), "reseal never serves: {out}");
    }
    // Only the Raft leader writes (an uncertain swap is confirmed as VERIFIED
    // on retry); step 4 proves the canary moved to key B.
    assert!(resealed <= 1, "only the Raft leader re-seals ({resealed})");

    // 4. Normal start with primary B: the cluster converges and still serves
    //    the Secret sealed under key A (decrypted through the keyring).
    cluster.kms_args.clone_from(&rotated_args);
    cluster.restart_all();
    let leader = Box::pin(wait_ha_ready(&cluster, &kc, |_| async {})).await;
    let (code, _, body) = https_call(
        cluster.api_addrs[&leader],
        "GET",
        "/api/v1/namespaces/default/secrets/rotated-secret",
        &kc.ca_cert_pem,
        creds,
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        code, 200,
        "Secret sealed under key A after rotation: {body}"
    );

    // 5. A voter still WRITING with key A (keyring A+B) is now the stale one.
    let laggard = [1u64, 2, 3].into_iter().find(|&id| id != leader).unwrap();
    cluster.kill_node(laggard);
    let mut child = cluster.spawn_voter_logged(laggard, &stale_args, &[], "stale");
    let st = wait_exit(&mut child, Duration::from_secs(60)).await;
    if st.is_none() {
        child.kill().ok();
        child.wait().ok();
    }
    let err = cluster.log("stale", "err");
    assert!(
        st.is_some_and(|s| !s.success()),
        "a key-A writer must be rejected: {st:?}\n{err}"
    );
    assert!(err.contains("ACTIVE WRITE"), "{err}");
}

/// LEAK-1 R4: in a 3-voter HA cluster where voter 1 runs with `--event-ttl=0`
/// and voters 2 & 3 run with `--event-ttl=2s`, an Event created through voter 1
/// (`--event-ttl=0`) has no lease and MUST survive leadership failover to a
/// `--event-ttl=2s` voter, while a positive-control Event created on the
/// `--event-ttl=2s` voter expires (404).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn ha_zero_ttl_event_survives_failover_to_positive_ttl_voter() {
    use rustkube_server_single::{HaClusterConfig, StorageMode, WalSync, WalTuning};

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

    let mut raft_addrs = BTreeMap::new();
    for id in [1u64, 2, 3] {
        raft_addrs.insert(id, free_addr());
    }

    let make_cfg = |id: u64, event_ttl: Duration| {
        let mut cfg = ServerConfig::for_tests(root.path().join(format!("node-{id}")));
        cfg.node_name = format!("cp-{id}");
        // F-188: the API listener binds `127.0.0.1:0` (`for_tests`) once; tests read `local_addr()`.
        cfg.metrics_bind_addr = None;
        cfg.disable_agent = true;
        cfg.storage = StorageMode::Durable;
        cfg.pki_dir = Some(pki_dir.clone());
        cfg.event_ttl = event_ttl;
        cfg.wal = WalTuning {
            segment_bytes: 4 << 20,
            slots: 4,
            sync: WalSync::Fdatasync,
            allow_volatile: true,
        };
        cfg.ha = Some(HaClusterConfig {
            node_id: id,
            initial_cluster: raft_addrs.clone(),
            tick: Duration::from_millis(50),
            lease_duration: Duration::from_secs(2),
            renew_deadline: Duration::from_millis(1500),
            retry_period: Duration::from_millis(400),
            ..HaClusterConfig::default()
        });
        cfg
    };

    // 1. Start all 3 voters: voter 1 with --event-ttl=0, voters 2 & 3 with --event-ttl=2s.
    let (r1, r2, r3) = tokio::join!(
        Box::pin(ControlPlaneServer::start(make_cfg(1, Duration::ZERO))),
        Box::pin(ControlPlaneServer::start(make_cfg(
            2,
            Duration::from_secs(2)
        ))),
        Box::pin(ControlPlaneServer::start(make_cfg(
            3,
            Duration::from_secs(2)
        ))),
    );
    let h1 = r1.unwrap();
    let h2 = r2.unwrap();
    let h3 = r3.unwrap();

    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let l1 = h1.ha_store().unwrap().leader_hint();
        let l2 = h2.ha_store().unwrap().leader_hint();
        let l3 = h3.ha_store().unwrap().leader_hint();
        if (1..=3).contains(&l1)
            && l1 == l2
            && l2 == l3
            && h1.is_ready()
            && h2.is_ready()
            && h3.is_ready()
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "3-voter HA cluster did not become ready (leaders={l1},{l2},{l3})"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 2. Ensure voter 1 (--event-ttl=0) leads, then POST an Event through it.
    let xfer1_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let cur = match h1.ha_store().unwrap().leader_hint() {
            1 => break,
            2 => &h2,
            3 => &h3,
            _ => {
                assert!(
                    Instant::now() < xfer1_deadline,
                    "no leader while transferring to voter 1"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        match cur.ha_store().unwrap().transfer_leadership(1).await {
            Ok(1) => break,
            Ok(_) | Err(_) if Instant::now() < xfer1_deadline => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            other => panic!("leadership transfer to voter 1 failed: {other:?}"),
        }
    }

    let kc = AdminKubeconfig::parse_yaml(&std::fs::read_to_string(h1.kubeconfig_path()).unwrap())
        .unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    let ev_json = |name: &str| {
        json!({
            "apiVersion": "v1",
            "kind": "Event",
            "metadata": { "name": name, "namespace": "default" },
            "involvedObject": {
                "apiVersion": "v1",
                "kind": "Pod",
                "name": "demo-pod",
                "namespace": "default"
            },
            "reason": "Scheduled",
            "message": "LEAK-1 HA zero-TTL failover test",
            "type": "Normal"
        })
        .to_string()
    };

    let zero_ev = "ev-ha-zero-ttl";
    let body_zero = ev_json(zero_ev);
    let (code, _, resp) = https_call(
        h1.local_addr(),
        "POST",
        "/api/v1/namespaces/default/events",
        &kc.ca_cert_pem,
        creds,
        None,
        Some(body_zero.as_bytes()),
    )
    .await
    .unwrap();
    assert_eq!(code, 201, "POST zero-TTL event on voter 1 failed: {resp}");

    // 3. Transfer leadership to voter 2 (--event-ttl=2s) and POST a positive-control Event.
    let xfer_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let cur = match h2.ha_store().unwrap().leader_hint() {
            2 => break,
            1 => &h1,
            3 => &h3,
            _ => {
                assert!(
                    Instant::now() < xfer_deadline,
                    "no leader while transferring to voter 2"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        match cur.ha_store().unwrap().transfer_leadership(2).await {
            Ok(2) => break,
            Ok(_) | Err(_) if Instant::now() < xfer_deadline => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            other => panic!("leadership transfer to voter 2 failed: {other:?}"),
        }
    }

    let leased_ev = "ev-ha-two-sec";
    let body_leased = ev_json(leased_ev);
    let (code, _, resp) = https_call(
        h2.local_addr(),
        "POST",
        "/api/v1/namespaces/default/events",
        &kc.ca_cert_pem,
        creds,
        None,
        Some(body_leased.as_bytes()),
    )
    .await
    .unwrap();
    assert_eq!(code, 201, "POST 2s-leased event on voter 2 failed: {resp}");

    // 4. Wait past 2s: the 2s-leased Event expires (404), while the --event-ttl=0
    //    Event MUST still return 200 under the --event-ttl=2s leader.
    tokio::time::sleep(Duration::from_millis(3_300)).await;

    let (code_zero, _, body_z) = https_call(
        h2.local_addr(),
        "GET",
        &format!("/api/v1/namespaces/default/events/{zero_ev}"),
        &kc.ca_cert_pem,
        creds,
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        code_zero, 200,
        "zero-TTL Event must survive failover to --event-ttl=2s voter: {body_z}"
    );

    let (code_leased, _, body_l) = https_call(
        h2.local_addr(),
        "GET",
        &format!("/api/v1/namespaces/default/events/{leased_ev}"),
        &kc.ca_cert_pem,
        creds,
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        code_leased, 404,
        "positive-control 2s-leased Event must expire on --event-ttl=2s leader: {body_l}"
    );

    let (s1, s2, s3) = tokio::join!(h1.shutdown(), h2.shutdown(), h3.shutdown());
    s1.unwrap();
    s2.unwrap();
    s3.unwrap();
}

/// Parses a JSON watch stream body (one `{"type", "object"}` event per line).
fn watch_events(body: &str) -> Vec<Value> {
    let mut out = Vec::new();
    for line in body.lines().filter(|l| !l.trim().is_empty()) {
        match serde_json::from_str(line) {
            Ok(v) => out.push(v),
            Err(e) => panic!("watch line {line:?}: {e}"),
        }
    }
    out
}

/// Whether `ev` is the KEP-3157 `k8s.io/initial-events-end` bookmark.
fn is_initial_events_end(ev: &Value) -> bool {
    ev["type"] == "BOOKMARK"
        && ev["object"]["metadata"]["annotations"]["k8s.io/initial-events-end"] == "true"
}

/// The decimal `metadata.resourceVersion` of a watch event's object.
fn event_rv(ev: &Value) -> u64 {
    ev["object"]["metadata"]["resourceVersion"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("event without a resourceVersion: {ev}"))
}

/// P1 cutover (HA watch-RV regression): a follower that has applied and
/// served revision `R` is `SIGKILL`ed (no graceful shutdown, so its durable
/// WAL commit hint may trail `R`) and restarted on the same `--data-dir`.
/// The FIRST successful `resourceVersion`-unset watch it serves (plain and
/// `sendInitialEvents=true`) must start at a revision `>= R`: its initial
/// `ADDED` set contains every object committed up to `R`, and no bookmark
/// carries a revision below `R`. `resourceVersion=0` keeps working.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ha_sigkilled_follower_unset_rv_watch_never_regresses_below_served_rv() {
    const CMS: &str = "/api/v1/namespaces/default/configmaps";
    const WRITES: usize = 24;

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
    let follower = [1u64, 2, 3].into_iter().find(|&id| id != leader).unwrap();
    let (leader_addr, follower_addr) = (cluster.api_addrs[&leader], cluster.api_addrs[&follower]);

    // 1. Advance the cluster to revision `R` with a burst of writes.
    let mut names = Vec::new();
    let mut r = 0u64;
    for i in 0..WRITES {
        let name = format!("rv-floor-{i}");
        let body = serde_json::to_vec(&json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": name, "namespace": "default" },
            "data": { "i": i.to_string() }
        }))
        .unwrap();
        let (code, _, out) = https_call(
            leader_addr,
            "POST",
            CMS,
            &kc.ca_cert_pem,
            creds,
            None,
            Some(&body),
        )
        .await
        .unwrap();
        assert_eq!(code, 201, "create {name}: {out}");
        let o: Value = serde_json::from_str(&out).unwrap();
        let rv: u64 = o["metadata"]["resourceVersion"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        r = r.max(rv);
        names.push(name);
    }

    // 2. The follower applies and serves `R` (linearizable LIST + an unset-RV
    //    watch) before it is killed.
    let (code, _, out) = https_call(
        follower_addr,
        "GET",
        CMS,
        &kc.ca_cert_pem,
        creds,
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "follower LIST: {out}");
    let list: Value = serde_json::from_str(&out).unwrap();
    let served: u64 = list["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(served >= r, "follower LIST served {served} < R={r}");
    let pre = format!("{CMS}?watch=true&timeoutSeconds=1");
    let (code, _, out) = https_call(
        follower_addr,
        "GET",
        &pre,
        &kc.ca_cert_pem,
        creds,
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "pre-kill follower watch: {out}");
    assert!(
        watch_events(&out).iter().any(|e| event_rv(e) >= r),
        "pre-kill follower watch did not serve R={r}: {out}"
    );

    // 3. SIGKILL the follower and restart it on its persisted data dir.
    cluster.kill_node(follower);
    let child = cluster.spawn_voter(follower);
    cluster.procs.insert(follower, child);

    // 4. The FIRST successful unset-RV watch(es) the restarted follower serves.
    let plain = format!("{CMS}?watch=true&timeoutSeconds=1");
    let watch_list = format!(
        "{CMS}?watch=true&timeoutSeconds=1&sendInitialEvents=true\
         &resourceVersionMatch=NotOlderThan&allowWatchBookmarks=true"
    );
    let any_rv = format!("{CMS}?watch=true&timeoutSeconds=1&resourceVersion=0");
    for (label, path) in [("plain", &plain), ("watchlist", &watch_list)] {
        let deadline = Instant::now() + Duration::from_secs(45);
        let out = loop {
            let res = https_call(
                follower_addr,
                "GET",
                path,
                &kc.ca_cert_pem,
                creds,
                None,
                None,
            )
            .await;
            match res {
                Ok((200, _, out)) => break out,
                // Not serving yet (still booting / not ready): retry. Only the
                // first successful response is asserted on.
                Ok((code, _, out)) => {
                    assert!(
                        Instant::now() < deadline,
                        "{label}: restarted follower never served the watch ({code}): {out}"
                    );
                }
                Err(e) => {
                    assert!(
                        Instant::now() < deadline,
                        "{label}: restarted follower unreachable: {e}"
                    );
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        let events = watch_events(&out);
        let added: Vec<&str> = events
            .iter()
            .filter(|e| e["type"] == "ADDED")
            .filter_map(|e| e["object"]["metadata"]["name"].as_str())
            .collect();
        for name in &names {
            assert!(
                added.contains(&name.as_str()),
                "{label}: initial ADDED set after restart is missing {name} \
                 (snapshot below R={r}): {added:?}"
            );
        }
        let max_added = events
            .iter()
            .filter(|e| e["type"] == "ADDED")
            .map(event_rv)
            .max()
            .unwrap_or(0);
        assert!(
            max_added >= r,
            "{label}: initial ADDED max RV {max_added} < R={r}"
        );
        for b in events.iter().filter(|e| e["type"] == "BOOKMARK") {
            assert!(
                event_rv(b) >= r,
                "{label}: bookmark below the pre-restart revision R={r}: {b}"
            );
        }
        if label == "watchlist" {
            let end = events.iter().any(is_initial_events_end);
            assert!(end, "watchlist: no initial-events-end bookmark: {out}");
        }
    }

    // 5. `resourceVersion=0` ("any") still works on the restarted follower.
    let (code, _, out) = https_call(
        follower_addr,
        "GET",
        &any_rv,
        &kc.ca_cert_pem,
        creds,
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "RV=0 watch on restarted follower: {out}");
    assert!(
        watch_events(&out).iter().any(|e| e["type"] == "ADDED"),
        "RV=0 watch must stream the local snapshot: {out}"
    );
}

/// Waits for voter 1's admin kubeconfig, then for all 3 voters to be ready
/// with one Raft leader; returns the kubeconfig and the leader id.
async fn ready_cluster(cluster: &HaCluster) -> (AdminKubeconfig, u64) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !cluster.data_dirs[&1].join("admin.kubeconfig").exists() {
        assert!(
            Instant::now() < deadline,
            "node-1 admin.kubeconfig not written"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let kc = cluster.load_admin_kubeconfig(1);
    let leader = Box::pin(wait_ha_ready(cluster, &kc, |_| async {})).await;
    (kc, leader)
}

/// The `(term, leader)` every voter's `/raft/status` agrees on.
async fn agreed_raft_view(cluster: &HaCluster, kc: &AdminKubeconfig) -> (u64, u64) {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let mut views = Vec::new();
        for id in [1u64, 2, 3] {
            if let Some(st) = raft_status(cluster.api_addrs[&id], kc).await {
                views.push((st["term"].as_u64(), st["leader"].as_u64()));
            }
        }
        let known = |v: &(Option<u64>, Option<u64>)| v.1.is_some_and(|l| l != 0);
        let agreed = views.len() == 3 && views.iter().all(|v| *v == views[0] && known(v));
        if let (true, Some(&(Some(term), Some(leader)))) = (agreed, views.first()) {
            return (term, leader);
        }
        assert!(Instant::now() < deadline, "voters disagree: {views:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// `event` of a `component=raft` structured log line.
fn raft_event(line: &str) -> Option<&str> {
    if !line.split_whitespace().any(|t| t == "component=raft") {
        return None;
    }
    line.split_whitespace()
        .find_map(|t| t.strip_prefix("event="))
}

/// The numeric `key=<n>` field of a structured log line.
fn log_field(line: &str, key: &str) -> Option<u64> {
    line.split_whitespace()
        .find_map(|t| t.strip_prefix(key)?.strip_prefix('=')?.parse().ok())
}

/// `fsync(2)` interposer: once `$RK_TEST_FSYNC_TRIGGER` exists, every `fsync`
/// first sleeps `$RK_TEST_FSYNC_DELAY_MS`. That is std's `File::sync_all` —
/// the HA checkpoint store's hard-state sidecar publish, once per WAL batch
/// (the WAL's own `fdatasync` is not intercepted).
#[cfg(target_os = "linux")]
const SLOW_FSYNC_C: &str = r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static void slow_down(void) {
    const char *trigger = getenv("RK_TEST_FSYNC_TRIGGER");
    const char *delay = getenv("RK_TEST_FSYNC_DELAY_MS");
    if (trigger && delay && access(trigger, F_OK) == 0) {
        long ms = atol(delay);
        struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
        while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {
        }
    }
}

/* fdatasync only on files whose path contains $RK_TEST_FDATASYNC_PATH: the
 * in-place hard-state mark slots (`hard-state.marks`), not the WAL. */
int fdatasync(int fd) {
    static int (*real)(int);
    if (!real) {
        real = (int (*)(int))dlsym(RTLD_NEXT, "fdatasync");
        if (!real) {
            errno = ENOSYS;
            return -1;
        }
    }
    const char *want = getenv("RK_TEST_FDATASYNC_PATH");
    if (want && *want) {
        char link[64];
        char path[4096];
        snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
        ssize_t n = readlink(link, path, sizeof path - 1);
        if (n > 0) {
            path[n] = 0;
            if (strstr(path, want)) {
                slow_down();
            }
        }
    }
    return real(fd);
}

int fsync(int fd) {
    static int (*real)(int);
    if (!real) {
        real = (int (*)(int))dlsym(RTLD_NEXT, "fsync");
        if (!real) {
            errno = ENOSYS;
            return -1;
        }
    }
    slow_down();
    return real(fd);
}
"#;

/// Compiles [`SLOW_FSYNC_C`] into `dir` with the C compiler Rust links with
/// (`$CC`, default `cc`); fails closed when there is none.
#[cfg(target_os = "linux")]
fn build_slow_fsync_shim(dir: &Path) -> PathBuf {
    let src = dir.join("slow_fsync.c");
    let so = dir.join("libslow_fsync.so");
    std::fs::write(&src, SLOW_FSYNC_C).unwrap();
    let cc = std::env::var_os("CC").unwrap_or_else(|| "cc".into());
    let out = Command::new(&cc)
        .args(["-shared", "-fPIC", "-O1", "-o"])
        .arg(&so)
        .arg(&src)
        .arg("-ldl")
        .output()
        .unwrap_or_else(|e| panic!("run {cc:?}: {e}"));
    assert!(
        out.status.success(),
        "{cc:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    so
}

/// Soak lane #2 (Policy 21, real binary): a `>= 1.1 s` hard-state sync on
/// every WAL batch of all 3 voters (a sidecar `fsync`, and the in-place
/// `fdatasync` of the `hard-state.marks` slots that carry the per-batch
/// watermark) never stalls the Raft event loop. Before the fix the loop took the checkpoint-store lock on every poll
/// and waited out the WAL thread's sidecar `fsync`: no heartbeats, a lost
/// leader, `503`s. Now: no `event_loop_stalled`, no step-down or new election,
/// leader and term unchanged, every write `201` and every linearizable read
/// `200`.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn ha_slow_sidecar_fsync_never_stalls_raft_or_answers_503() {
    let mut cluster = HaCluster::prepare(|_root, key| vec!["--kms-key-file".into(), key.into()]);
    let shim = build_slow_fsync_shim(cluster.root.path());
    let trigger = cluster.root.path().join("slow-fsync.trigger");
    let env = [
        ("LD_PRELOAD", shim.as_os_str()),
        ("RK_TEST_FSYNC_TRIGGER", trigger.as_os_str()),
        ("RK_TEST_FSYNC_DELAY_MS", std::ffi::OsStr::new("1150")),
        // The per-batch watermark is an in-place `fdatasync` of the mark slots
        // (`CheckpointStore::write_mark_slot`), not a sidecar `fsync`.
        ("RK_TEST_FDATASYNC_PATH", std::ffi::OsStr::new("hard-state")),
    ];
    for id in [1u64, 2, 3] {
        let log = format!("slow-{id}");
        let child = cluster.spawn_voter_logged_env(id, &cluster.kms_args, &[], &env, &log);
        cluster.procs.insert(id, child);
    }
    let (kc, _) = ready_cluster(&cluster).await;
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let before = agreed_raft_view(&cluster, &kc).await;
    let logs = |c: &HaCluster| -> Vec<String> {
        [1u64, 2, 3]
            .iter()
            .map(|id| c.log(&format!("slow-{id}"), "err"))
            .collect()
    };
    let marks: Vec<usize> = logs(&cluster).iter().map(String::len).collect();
    std::fs::write(&trigger, b"armed").unwrap();

    let ids = [1u64, 2, 3];
    let started = Instant::now();
    let (mut n, mut statuses, mut failures) = (0usize, Vec::new(), Vec::new());
    while started.elapsed() < Duration::from_secs(10) {
        let (writer, reader) = (ids[n % 3], ids[(n + 1) % 3]);
        let name = format!("slow-fsync-{n}");
        let body = serde_json::to_vec(&json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": name, "namespace": "default" },
            "data": { "n": n.to_string() }
        }))
        .unwrap();
        let path = "/api/v1/namespaces/default/configmaps";
        let addr = cluster.api_addrs[&writer];
        match https_call(
            addr,
            "POST",
            path,
            &kc.ca_cert_pem,
            creds,
            None,
            Some(&body),
        )
        .await
        {
            Ok((201, _, _)) => statuses.push(201),
            Ok((code, _, resp)) => {
                statuses.push(code);
                failures.push(format!("POST {name} via voter {writer}: {code} {resp}"));
            }
            Err(e) => failures.push(format!("POST {name} via voter {writer}: {e}")),
        }
        let path = format!("{path}/{name}");
        let addr = cluster.api_addrs[&reader];
        match https_call(addr, "GET", &path, &kc.ca_cert_pem, creds, None, None).await {
            Ok((200, _, _)) => statuses.push(200),
            Ok((code, _, resp)) => {
                statuses.push(code);
                failures.push(format!("GET {name} on voter {reader}: {code} {resp}"));
            }
            Err(e) => failures.push(format!("GET {name} on voter {reader}: {e}")),
        }
        n += 1;
    }
    std::fs::remove_file(&trigger).unwrap();
    let after = agreed_raft_view(&cluster, &kc).await;

    let (mut slow_ms, mut stalls, mut churn) = (Vec::new(), Vec::new(), Vec::new());
    for ((id, log), mark) in ids.iter().zip(logs(&cluster)).zip(marks) {
        let tail = String::from_utf8_lossy(log.as_bytes().get(mark..).unwrap_or_default());
        for line in tail.lines() {
            match raft_event(line) {
                Some("wal_slow_persist") => slow_ms.extend(log_field(line, "fsync_ms")),
                Some("event_loop_stalled") => stalls.push(format!("voter {id}: {line}")),
                Some("leader_stepped_down" | "election_started" | "pre_vote_started") => {
                    churn.push(format!("voter {id}: {line}"));
                }
                _ => {}
            }
        }
    }
    assert!(
        slow_ms.iter().any(|&ms| ms >= 1_100),
        "the slow sidecar fsync never ran (fail closed): fsync_ms {slow_ms:?}"
    );
    assert!(stalls.is_empty(), "event_loop_stalled: {stalls:#?}");
    assert!(churn.is_empty(), "leadership churned: {churn:#?}");
    assert_eq!(after, before, "(term, leader) moved under the slow sidecar");
    assert!(!statuses.contains(&503), "HTTP 503 answered: {failures:#?}");
    assert!(failures.is_empty(), "{failures:#?}");
    assert!(n >= 2, "only {n} write+read rounds ran");
}

/// A control-plane server whose Raft WAL write fails (a full disk) stays dead
/// until its process restarts, so it must exit with a failure instead of
/// answering `/readyz` 503 forever. The other two voters keep serving, and the
/// restarted server becomes ready again.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ha_server_exits_on_a_failed_wal_write_and_recovers_on_restart() {
    use crate::ha_voter::{copy_stderr, fail_writes, wait_exit, with_failable_writes};
    let mut cluster = HaCluster::prepare(|_root, key| vec!["--kms-key-file".into(), key.into()]);
    let root = cluster.root.path().to_path_buf();
    let mut logs = BTreeMap::new();
    for id in [1u64, 2, 3] {
        let mut child = with_failable_writes(&cluster.voter_command(id, &cluster.kms_args))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        logs.insert(
            id,
            copy_stderr(&mut child, &root.join(format!("fail-writes-{id}.err"))),
        );
        cluster.procs.insert(id, child);
    }
    let (kc, leader) = ready_cluster(&cluster).await;
    let victim = [1u64, 2, 3].into_iter().find(|id| *id != leader).unwrap();

    // The servers' own Lease renewals write continuously, so no request is needed.
    let mut child = cluster.procs.remove(&victim).unwrap();
    fail_writes(&child);
    let (status, log) = tokio::task::spawn_blocking(move || {
        let status = wait_exit(&mut child, Duration::from_secs(20));
        drop(child.kill());
        drop(child.wait());
        logs.remove(&victim).unwrap().join().unwrap();
        let log = root.join(format!("fail-writes-{victim}.err"));
        (status, std::fs::read_to_string(log).unwrap())
    })
    .await
    .unwrap();
    assert_eq!(
        status.and_then(|s| s.code()),
        Some(1),
        "server {victim} must exit with a failure: {status:?}\n{log}"
    );
    assert!(log.contains("event=replica_stopped"), "{log}");
    assert!(!log.contains("the stop did not finish"), "{log}");

    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let body = serde_json::to_vec(&json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": { "name": "one-voter-down", "namespace": "default" }
    }))
    .unwrap();
    let path = "/api/v1/namespaces/default/configmaps";
    let (code, _, resp) = https_call(
        cluster.api_addrs[&leader],
        "POST",
        path,
        &kc.ca_cert_pem,
        creds,
        None,
        Some(&body),
    )
    .await
    .unwrap();
    assert_eq!(code, 201, "two voters keep serving writes: {resp}");

    let child = cluster.spawn_voter(victim);
    cluster.procs.insert(victim, child);
    Box::pin(wait_ha_ready(&cluster, &kc, |_| async {})).await;
    let (code, _, resp) = https_call(
        cluster.api_addrs[&victim],
        "GET",
        &format!("{path}/one-voter-down"),
        &kc.ca_cert_pem,
        creds,
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "the restarted server caught up: {resp}");
}

/// The same while the server still starts: it waits for a quorum before it
/// serves, and must not wait forever on a replica that stopped meanwhile.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ha_server_start_fails_on_a_failed_wal_write() {
    use crate::ha_voter::{fail_writes, wait_exit, with_failable_writes};
    use std::io::{BufRead as _, Read as _};
    let mut cluster = HaCluster::prepare(|_root, key| vec!["--kms-key-file".into(), key.into()]);
    let mut child = with_failable_writes(&cluster.voter_command(1, &cluster.kms_args))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A lone voter campaigns (its store is open) but cannot get past startup.
    let mut err = std::io::BufReader::new(child.stderr.take().unwrap());
    let mut log = String::new();
    while !log.contains("event=pre_vote_started") {
        assert_ne!(err.read_line(&mut log).unwrap(), 0, "exited early: {log}");
    }
    let rest = std::thread::spawn(move || {
        let mut rest = Vec::new();
        err.read_to_end(&mut rest).unwrap();
        String::from_utf8_lossy(&rest).into_owned()
    });
    fail_writes(&child);
    for id in [2u64, 3] {
        let voter = cluster.spawn_voter(id);
        cluster.procs.insert(id, voter);
    }
    let (status, rest) = tokio::task::spawn_blocking(move || {
        let status = wait_exit(&mut child, Duration::from_secs(20));
        drop(child.kill());
        drop(child.wait());
        (status, rest.join().unwrap())
    })
    .await
    .unwrap();
    log.push_str(&rest);
    assert!(
        status.is_some_and(|s| s.code().is_some_and(|c| c != 0)),
        "the start must fail: {status:?}\n{log}"
    );
    assert!(
        log.contains("the Raft replica stopped during startup"),
        "{log}"
    );
}

/// Policy 21 (real binary): `--raft-election-ticks` at or below the 2-tick
/// heartbeat, above 600, or non-numeric fails `server --ha-cluster` and
/// `server --ha-voter` before anything starts.
#[test]
fn raft_election_ticks_out_of_range_fails_closed_on_the_real_binary() {
    let dir = TempDir::new().unwrap();
    let modes: [&[&str]; 2] = [&["--ha-cluster", "--disable-agent"], &["--ha-voter"]];
    for mode in modes {
        for bad in ["0", "2", "601", "abc"] {
            let out = Command::new(BIN)
                .arg("server")
                .args(mode)
                .args([
                    "--node-id",
                    "1",
                    "--initial-cluster",
                    "1=127.0.0.1:1",
                    "--raft-election-ticks",
                    bad,
                ])
                .arg("--data-dir")
                .arg(dir.path().join("data"))
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            let first = stderr.lines().next().unwrap_or_default();
            assert_eq!(out.status.code(), Some(2), "{mode:?} {bad}: {stderr}");
            assert!(
                first.starts_with("error:") && first.contains("--raft-election-ticks"),
                "{mode:?} {bad}: {first}"
            );
        }
    }
    assert!(
        !dir.path().join("data").exists(),
        "a refused flag wrote state"
    );
}

/// `--raft-election-ticks` reaches the running replica: with 50 ms ticks and
/// 25 election ticks no voter campaigns before 1250 ms without a leader (the
/// old fixed 10 ticks campaigned after 500..1000 ms).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn raft_election_ticks_flag_reaches_the_election_timeout() {
    let mut cluster = HaCluster::prepare(|_root, key| vec!["--kms-key-file".into(), key.into()]);
    let extra = ["--raft-election-ticks", "25"];
    for id in [1u64, 2, 3] {
        let log = format!("ticks-{id}");
        let child = cluster.spawn_voter_logged(id, &cluster.kms_args, &extra, &log);
        cluster.procs.insert(id, child);
    }
    ready_cluster(&cluster).await;
    let mut timeouts = Vec::new();
    for id in [1u64, 2, 3] {
        let log = cluster.log(&format!("ticks-{id}"), "err");
        timeouts.extend(
            log.lines()
                .filter(|l| raft_event(l) == Some("pre_vote_started"))
                .filter(|l| l.contains(" reason=election_timeout "))
                .map(|l| format!("voter {id}: {l}")),
        );
    }
    assert!(!timeouts.is_empty(), "no election-timeout pre-vote logged");
    for line in &timeouts {
        for key in ["elapsed_ms", "idle_ms"] {
            assert!(
                log_field(line, key).is_some_and(|ms| ms >= 1_250),
                "{key} < 25 ticks x 50 ms: {line}"
            );
        }
    }
}

/// F-042 (rc1 security, P0) on the real binary: voter 3 runs with a deliberately
/// lagging RBAC policy publisher (`--fault-rbac-publish-delay-ms`: its RBAC syncer
/// publishes every snapshot after its first 4 s late). A read grant on a harmless
/// ConfigMap is honored at once through every voter — GET, LIST, a new WATCH and a
/// `system:masters` caller impersonating the ServiceAccount (positive control) —
/// and once its revocation is acknowledged (quorum-committed) every later such
/// read through ANY voter, the lagging one first, is denied (`403`) or refused
/// retryably (`429` / `503`), never `200`. Two rounds: revoked through voter 1,
/// then forwarded through the lagging voter itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn ha_lagging_rbac_publisher_never_authorizes_reads_after_quorum_revocation() {
    const LAGGING: u64 = 3;
    const CMS: &str = "/api/v1/namespaces/default/configmaps";
    const CM: &str = "/api/v1/namespaces/default/configmaps/f042-harmless";
    const RBS: &str = "/apis/rbac.authorization.k8s.io/v1/namespaces/default/rolebindings";
    let mut cluster = HaCluster::prepare(|_root, key| vec!["--kms-key-file".into(), key.into()]);
    for id in [1u64, 2] {
        let child = cluster.spawn_voter(id);
        cluster.procs.insert(id, child);
    }
    let kms = cluster.kms_args.clone();
    let child = cluster.spawn_voter_logged(
        LAGGING,
        &kms,
        &["--fault-rbac-publish-delay-ms", "4000"],
        "lagging",
    );
    cluster.procs.insert(LAGGING, child);
    let (kc, _leader) = Box::pin(ready_cluster(&cluster)).await;
    let ca = kc.ca_cert_pem.as_str();
    let admin = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let addr = |id: u64| cluster.api_addrs[&id];

    let created = [
        (
            CMS,
            json!({
                "apiVersion": "v1", "kind": "ConfigMap",
                "metadata": { "name": "f042-harmless", "namespace": "default" },
                "data": { "k": "v" }
            }),
        ),
        (
            "/apis/rbac.authorization.k8s.io/v1/namespaces/default/roles",
            json!({
                "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
                "metadata": { "name": "f042-reader", "namespace": "default" },
                "rules": [{ "apiGroups": [""], "resources": ["configmaps"],
                            "verbs": ["get", "list", "watch"] }]
            }),
        ),
    ];
    for (path, obj) in created {
        let bytes = serde_json::to_vec(&obj).unwrap();
        let (code, _, body) = https_call(addr(1), "POST", path, ca, admin, None, Some(&bytes))
            .await
            .unwrap();
        assert_eq!(code, 201, "create {path}: {body}");
    }
    let tr = serde_json::to_vec(&json!({
        "apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest",
        "spec": { "expirationSeconds": 600 }
    }))
    .unwrap();
    let (code, _, body) = https_call(
        addr(1),
        "POST",
        "/api/v1/namespaces/default/serviceaccounts/default/token",
        ca,
        admin,
        None,
        Some(&tr),
    )
    .await
    .unwrap();
    assert_eq!(code, 201, "TokenRequest: {body}");
    let token = serde_json::from_str::<Value>(&body).unwrap()["status"]["token"]
        .as_str()
        .unwrap()
        .to_owned();

    let watch = format!("{CMS}?watch=true&timeoutSeconds=1");
    // `(what, path, impersonated)`: the SA's own token, or the admin impersonating it.
    let reads = [
        ("GET", CM, false),
        ("LIST", CMS, false),
        ("WATCH", watch.as_str(), false),
        ("impersonated GET", CM, true),
        ("impersonated WATCH", watch.as_str(), true),
    ];

    for (round, revoke_at) in [(0usize, 1u64), (1, LAGGING)] {
        let name = format!("f042-reader-{round}");
        let rb = serde_json::to_vec(&json!({
            "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
            "metadata": { "name": name, "namespace": "default" },
            "roleRef": { "apiGroup": "rbac.authorization.k8s.io", "kind": "Role",
                         "name": "f042-reader" },
            "subjects": [{ "kind": "ServiceAccount", "name": "default",
                           "namespace": "default" }]
        }))
        .unwrap();
        let (code, _, body) = https_call(addr(1), "POST", RBS, ca, admin, None, Some(&rb))
            .await
            .unwrap();
        assert_eq!(code, 201, "round {round}: grant: {body}");
        // Positive control: the committed grant is honored at once everywhere —
        // through the lagging voter too (its read barrier, not its syncer, made
        // the policy current).
        for id in [LAGGING, 1, 2] {
            for &(what, path, imp) in &reads {
                let (code, _, body) = read_as(addr(id), ca, admin, &token, path, imp).await;
                assert_eq!(
                    code, 200,
                    "round {round}: granted {what} via voter {id}: {body}"
                );
            }
        }
        // Revoke; `200` = acknowledged by a quorum.
        let (code, _, body) = https_call(
            addr(revoke_at),
            "DELETE",
            &format!("{RBS}/{name}"),
            ca,
            admin,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            code, 200,
            "round {round}: revoke via voter {revoke_at}: {body}"
        );
        // Every new read after the acknowledgement, through every voter (the
        // lagging one first, still inside its 4 s publish delay): never `200`.
        let until = Instant::now() + Duration::from_millis(2500);
        let mut checked = 0usize;
        while checked == 0 || Instant::now() < until {
            for id in [LAGGING, 1, 2] {
                for &(what, path, imp) in &reads {
                    let (code, hdrs, body) = read_as(addr(id), ca, admin, &token, path, imp).await;
                    let retryable =
                        matches!(code, 429 | 503) && hdrs.contains_key(http::header::RETRY_AFTER);
                    assert!(
                        code == 403 || retryable,
                        "round {round}: revoked {what} via voter {id} answered {code}: {body}"
                    );
                    checked += 1;
                }
            }
        }
    }
    // The fault hook really held voter 3's RBAC syncer back during the test.
    let log = format!(
        "{}{}",
        cluster.log("lagging", "err"),
        cluster.log("lagging", "out")
    );
    assert!(
        log.contains("fault_publish_delay"),
        "lagging voter's RBAC publisher was never delayed: {log}"
    );
}

/// F-072 on the real binary: the HA metrics listener's `/metrics` scrape passes the
/// same RBAC freshness barrier as API reads (F-042). Every voter serves a dedicated
/// metrics listener; voter 3's RBAC publisher lags 4 s. A ClusterRoleBinding to a
/// `get` grant on the nonResourceURL `/metrics` is honored at once by every voter's
/// metrics listener (token and impersonated, positive control); once its revocation
/// is quorum-acknowledged every later scrape of any voter, the lagging one first,
/// answers `403` or a retryable `429` / `503`, never `200`. Two rounds: revoked
/// through voter 1, then through the lagging voter.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn ha_lagging_rbac_publisher_never_serves_metrics_after_quorum_revocation() {
    const LAGGING: u64 = 3;
    const CRBS: &str = "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings";
    let mut cluster = HaCluster::prepare(|_root, key| vec!["--kms-key-file".into(), key.into()]);
    let metrics: BTreeMap<u64, SocketAddr> = [1u64, 2, 3].map(|id| (id, free_addr())).into();
    let kms = cluster.kms_args.clone();
    for id in [1u64, 2, LAGGING] {
        let maddr = metrics[&id].to_string();
        let mut extra = vec!["--no-metrics=false", "--metrics-bind-addr", maddr.as_str()];
        if id == LAGGING {
            extra.extend(["--fault-rbac-publish-delay-ms", "4000"]);
        }
        let child = cluster.spawn_voter_logged(id, &kms, &extra, &format!("f072-{id}"));
        cluster.procs.insert(id, child);
    }
    let (kc, _leader) = Box::pin(ready_cluster(&cluster)).await;
    let ca = kc.ca_cert_pem.as_str();
    let admin = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let api1 = cluster.api_addrs[&1];

    let role = serde_json::to_vec(&json!({
        "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
        "metadata": { "name": "f072-metrics-reader" },
        "rules": [{ "nonResourceURLs": ["/metrics"], "verbs": ["get"] }]
    }))
    .unwrap();
    let (code, _, body) = https_call(
        api1,
        "POST",
        "/apis/rbac.authorization.k8s.io/v1/clusterroles",
        ca,
        admin,
        None,
        Some(&role),
    )
    .await
    .unwrap();
    assert_eq!(code, 201, "create ClusterRole: {body}");
    let tr = serde_json::to_vec(&json!({
        "apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest",
        "spec": { "expirationSeconds": 600 }
    }))
    .unwrap();
    let (code, _, body) = https_call(
        api1,
        "POST",
        "/api/v1/namespaces/default/serviceaccounts/default/token",
        ca,
        admin,
        None,
        Some(&tr),
    )
    .await
    .unwrap();
    assert_eq!(code, 201, "TokenRequest: {body}");
    let token = serde_json::from_str::<Value>(&body).unwrap()["status"]["token"]
        .as_str()
        .unwrap()
        .to_owned();

    for (round, revoke_at) in [(0usize, 1u64), (1, LAGGING)] {
        let name = format!("f072-metrics-{round}");
        let crb = serde_json::to_vec(&json!({
            "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
            "metadata": { "name": name },
            "roleRef": { "apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole",
                         "name": "f072-metrics-reader" },
            "subjects": [{ "kind": "ServiceAccount", "name": "default",
                           "namespace": "default" }]
        }))
        .unwrap();
        let (code, _, body) = https_call(api1, "POST", CRBS, ca, admin, None, Some(&crb))
            .await
            .unwrap();
        assert_eq!(code, 201, "round {round}: grant: {body}");
        // Positive control: every voter's metrics listener honors the committed
        // grant at once (the lagging one through its read barrier).
        for id in [LAGGING, 1, 2] {
            for imp in [false, true] {
                let (code, _, body) =
                    read_as(metrics[&id], ca, admin, &token, "/metrics", imp).await;
                assert_eq!(
                    code, 200,
                    "round {round}: granted scrape (impersonated: {imp}) of voter {id}: {body}"
                );
            }
        }
        let (code, _, body) = https_call(
            cluster.api_addrs[&revoke_at],
            "DELETE",
            &format!("{CRBS}/{name}"),
            ca,
            admin,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            code, 200,
            "round {round}: revoke via voter {revoke_at}: {body}"
        );
        let until = Instant::now() + Duration::from_millis(2500);
        let mut checked = 0usize;
        while checked == 0 || Instant::now() < until {
            for id in [LAGGING, 1, 2] {
                for imp in [false, true] {
                    let (code, hdrs, body) =
                        read_as(metrics[&id], ca, admin, &token, "/metrics", imp).await;
                    let retryable =
                        matches!(code, 429 | 503) && hdrs.contains_key(http::header::RETRY_AFTER);
                    assert!(
                        code == 403 || retryable,
                        "round {round}: revoked scrape (impersonated: {imp}) of voter {id} \
                         answered {code}: {body}"
                    );
                    checked += 1;
                }
            }
        }
    }
    let log = format!(
        "{}{}",
        cluster.log(&format!("f072-{LAGGING}"), "err"),
        cluster.log(&format!("f072-{LAGGING}"), "out")
    );
    assert!(
        log.contains("fault_publish_delay"),
        "lagging voter's RBAC publisher was never delayed: {log}"
    );
}

/// One read of [`ha_lagging_rbac_publisher_never_authorizes_reads_after_quorum_revocation`]:
/// with the ServiceAccount's own `token`, or as the admin impersonating it.
async fn read_as(
    addr: SocketAddr,
    ca: &str,
    admin: Option<(&str, &str)>,
    token: &str,
    path: &str,
    impersonated: bool,
) -> (u16, hyper::HeaderMap, String) {
    let res = if impersonated {
        let imp = [("impersonate-user", "system:serviceaccount:default:default")];
        https_call_with(addr, "GET", path, ca, admin, None, None, &imp).await
    } else {
        https_call(addr, "GET", path, ca, None, Some(token), None).await
    };
    res.unwrap()
}

/// F-075 (HA): every replica opens with the shipped history budget, so a follower
/// watch from an RV older than ~3 MiB of overwrites streams instead of `410`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ha_follower_watch_from_rv_survives_large_overwrites() {
    const CMS: &str = "/api/v1/namespaces/default/configmaps";
    let cluster = HaCluster::start();
    let (kc, leader) = Box::pin(ready_cluster(&cluster)).await;
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let follower = [1u64, 2, 3].into_iter().find(|&id| id != leader).unwrap();
    let call = async |id: u64, method: &str, path: &str, body: Option<Value>| {
        let body = body.map(|b| serde_json::to_vec(&b).unwrap());
        let addr = cluster.api_addrs[&id];
        https_call(
            addr,
            method,
            path,
            &kc.ca_cert_pem,
            creds,
            None,
            body.as_deref(),
        )
        .await
        .unwrap()
    };
    let cm = |name: &str, v: String| {
        json!({"apiVersion": "v1", "kind": "ConfigMap",
               "metadata": {"name": name, "namespace": "default"}, "data": {"k": v}})
    };
    let (code, _, out) = call(leader, "POST", CMS, Some(cm("watched", "v0".into()))).await;
    assert_eq!(code, 201, "{out}");
    let rv = event_rv(&json!({ "object": serde_json::from_str::<Value>(&out).unwrap() }));
    let blob = "x".repeat(600 << 10);
    for i in 0..6 {
        let (method, path) = if i == 0 {
            ("POST", CMS.to_owned())
        } else {
            ("PUT", format!("{CMS}/big"))
        };
        let (code, _, out) =
            call(leader, method, &path, Some(cm("big", format!("{i}{blob}")))).await;
        assert!(code == 200 || code == 201, "write {i}: {code} {out:.200}");
    }
    // A linearizable LIST makes the follower apply every write first.
    let (code, _, out) = call(follower, "GET", CMS, None).await;
    assert_eq!(code, 200, "{out:.200}");
    let path = format!("{CMS}?watch=true&resourceVersion={rv}&timeoutSeconds=1");
    let (code, _, out) = call(follower, "GET", &path, None).await;
    assert_eq!(code, 200, "follower watch from rv {rv}: {out:.300}");
    let events = watch_events(&out);
    assert!(events.iter().all(|e| e["type"] != "ERROR"), "{out:.300}");
    let modified = events.iter().filter(|e| e["type"] == "MODIFIED").count();
    assert_eq!(modified, 5, "follower watch from rv {rv}");
}

/// F-320 r6 (audit2 R5-4, R5-5): HA voters install the operational WARN sink
/// in the startup they share with a single node. Voters 2 and 3 run the
/// shipped binary in their own processes; voter 1 runs in this process only
/// to seed, through its store, a stored CRD whose CEL rule does not compile
/// (an rc16 shape the server refuses to serve). A `count/events: 0` quota
/// makes the refusal's Event write fail. Each separate voter's stderr then
/// carries the `crd_not_served` and `crd_not_served_event_failed` WARN
/// lines, and neither contains the sentinel in the rule, default and enum.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn f320_r6_ha_voters_warn_on_refused_crds_and_failed_events() {
    use rk_store_api::{KvStore as _, TxnRequest};
    use rustkube_server_single::cli::{Command as Cli, parse_args};

    use crate::f320_int_or_string_crd::{LEGACY_GROUP, storage_bytes, stored_crd, valid_schema};

    let sentinel = "rk-sentinel-5f3c9";
    let mut cluster = HaCluster::prepare(|_root, key| vec!["--kms-key-file".into(), key.into()]);
    for id in [2u64, 3] {
        let child =
            cluster.spawn_voter_logged(id, &cluster.kms_args, &[], &format!("f320-voter-{id}"));
        cluster.procs.insert(id, child);
    }
    let args: Vec<String> = cluster
        .voter_command(1, &cluster.kms_args)
        .get_args()
        .map(|a| a.to_str().unwrap().to_owned())
        .collect();
    let Ok(Cli::RunSingleNode(cfg)) = parse_args(&args) else {
        panic!("voter 1 arguments: {args:?}");
    };
    let h1 = Box::pin(ControlPlaneServer::start(*cfg)).await.unwrap();
    let (kc, _leader) = ready_cluster(&cluster).await;
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let quota = json!({"apiVersion": "v1", "kind": "ResourceQuota",
        "metadata": {"name": "f320-no-events"}, "spec": {"hard": {"count/events": "0"}}});
    let (code, _, body) = https_call(
        cluster.api_addrs[&1],
        "POST",
        "/api/v1/namespaces/default/resourcequotas",
        &kc.ca_cert_pem,
        creds,
        None,
        Some(quota.to_string().as_bytes()),
    )
    .await
    .unwrap();
    assert_eq!(code, 201, "{body}");

    let schema = json!({"type": "object", "properties": {"spec": {"type": "object",
        "x-kubernetes-validations": [{"rule": format!("self.p == '{sentinel}' &&"),
            "message": sentinel}],
        "properties": {"p": {"type": "string", "default": sentinel, "enum": [sentinel]}}}}});
    let crd = stored_crd("hasentinels", "HaSentinel", &schema, &valid_schema());
    let name = format!("hasentinels.{LEGACY_GROUP}");
    let key = format!("/registry/apiextensions.k8s.io/customresourcedefinitions/{name}");
    let bytes = storage_bytes(&crd);
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match h1
            .store()
            .txn(TxnRequest::put(key.clone(), bytes.clone()))
            .await
        {
            Ok(rk_store_api::TxnOutcome::Committed { .. }) => break,
            other => {
                assert!(Instant::now() < deadline, "seed: {other:?}");
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }

    let lines = |id: u64| cluster.log(&format!("f320-voter-{id}"), "err");
    let has = |text: &str, event: &str| {
        text.lines().any(|l| {
            l.contains("component=crd-controller")
                && l.contains(&format!("event={event} "))
                && l.contains(&format!("crd={name}"))
        })
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    for id in [2u64, 3] {
        loop {
            let text = lines(id);
            if has(&text, "crd_not_served") && has(&text, "crd_not_served_event_failed") {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "voter {id}: no refusal WARN lines:\n{text}"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
    for id in [2u64, 3] {
        let text = lines(id);
        let refusal = text
            .lines()
            .find(|l| l.contains("event=crd_not_served ") && l.contains(&format!("crd={name}")))
            .unwrap_or_default();
        assert!(
            refusal.contains("x-kubernetes-validations[0].rule: Invalid value"),
            "voter {id}: {refusal}"
        );
        assert!(!text.contains(sentinel), "voter {id} stderr:\n{text}");
    }
    let (code, _, body) = https_call(
        cluster.api_addrs[&2],
        "GET",
        &format!("/apis/{LEGACY_GROUP}/v1/namespaces/default/hasentinels"),
        &kc.ca_cert_pem,
        creds,
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(code, 404, "refused CRD is not served: {body}");
    for id in [2u64, 3] {
        cluster.kill_node(id);
    }
    Box::pin(h1.shutdown()).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ha_online_snapshot_from_follower_kms_rbac_and_quorum_loss() {
    use rk_client_api::RequestContext;
    use rk_client_remote::RemoteClient;
    use rk_raft_store_snapshot::{SourceKind, load_verified, save_verified_stream};
    use rk_store_api::Revision;

    let mut cluster = HaCluster::start();
    // Wait until node 1 writes admin.kubeconfig, then wait for all 3 voters ready.
    let deadline = Instant::now() + Duration::from_secs(30);
    while !cluster.data_dirs[&1].join("admin.kubeconfig").exists() {
        assert!(Instant::now() < deadline, "admin.kubeconfig not created");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let kc = cluster.load_admin_kubeconfig(1);
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let leader = wait_ha_ready(&cluster, &kc, |_| async {}).await;
    let follower = [1u64, 2, 3].into_iter().find(|&id| id != leader).unwrap();
    let leader_addr = cluster.api_addrs[&leader];
    let follower_addr = cluster.api_addrs[&follower];

    // Create a ConfigMap and an encrypted Secret through the leader.
    let sentinel_plain = "SUPER-SECRET-ONLINE-SNAP-VALUE-9941";
    let sentinel_b64 = base64_encode(sentinel_plain.as_bytes());
    let cm_body = serde_json::to_vec(&json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": { "name": "online-snap-cm" },
        "data": { "k": "hello-world" }
    }))
    .unwrap();
    let (code, _, body) = https_call(
        leader_addr,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        &kc.ca_cert_pem,
        creds,
        None,
        Some(&cm_body),
    )
    .await
    .unwrap();
    assert_eq!(code, 201, "create cm: {body}");

    let sec_body = serde_json::to_vec(&json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": { "name": "online-snap-sec" },
        "data": { "token": sentinel_b64 }
    }))
    .unwrap();
    let (code, _, body) = https_call(
        leader_addr,
        "POST",
        "/api/v1/namespaces/default/secrets",
        &kc.ca_cert_pem,
        creds,
        None,
        Some(&sec_body),
    )
    .await
    .unwrap();
    assert_eq!(code, 201, "create secret: {body}");
    let sec_json: Value = serde_json::from_str(&body).unwrap();
    let sec_rev: u64 = sec_json["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    // 1. GET /raft/snapshot -> 405 with Allow: POST.
    let (code, hdrs, body) = https_call(
        follower_addr,
        "GET",
        "/raft/snapshot",
        &kc.ca_cert_pem,
        creds,
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(code, 405, "GET must be 405: {body}");
    assert_eq!(
        hdrs.get("allow").and_then(|v| v.to_str().ok()),
        Some("POST")
    );

    // 2. Invalid consistency -> 400.
    let (code, _, body) = https_call(
        follower_addr,
        "POST",
        "/raft/snapshot?consistency=bogus",
        &kc.ca_cert_pem,
        creds,
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(code, 400, "bogus consistency: {body}");

    // 3. minRevision above head -> 409 Conflict.
    let (code, _, body) = https_call(
        follower_addr,
        "POST",
        &format!("/raft/snapshot?minRevision={}", sec_rev + 10_000_000),
        &kc.ca_cert_pem,
        creds,
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        code,
        409,
        "minRevision too high (body len {}): {:?}",
        body.len(),
        body.get(..120)
    );

    // 4. Unprivileged impersonated user -> 403 Forbidden.
    let (code, _, body) = https_call_with(
        follower_addr,
        "POST",
        "/raft/snapshot",
        &kc.ca_cert_pem,
        creds,
        None,
        None,
        &[("Impersonate-User", "system:serviceaccount:default:default")],
    )
    .await
    .unwrap();
    assert_eq!(code, 403, "unprivileged user must be 403: {body}");

    // 5. Pull a linearizable snapshot from the FOLLOWER via RemoteClient::post_path_stream.
    let follower_kc = cluster.data_dirs[&follower].join("admin.kubeconfig");
    let client = RemoteClient::from_kubeconfig_file(&follower_kc).unwrap();
    let ctx = RequestContext {
        timeout: Some(Duration::from_secs(30)),
        ..Default::default()
    };
    let mut stream = client
        .post_path_stream(
            &ctx,
            "/raft/snapshot",
            &[("minRevision", &sec_rev.to_string())],
            Some("application/octet-stream"),
        )
        .await
        .unwrap();
    assert_eq!(
        stream.header("x-rustkube-snapshot-consistency"),
        Some("linearizable")
    );
    assert_eq!(stream.header("cache-control"), Some("no-store"));

    let mut chunks = Vec::new();
    while let Some(chunk) = stream.next_chunk().await.unwrap() {
        chunks.push(chunk);
    }
    let out_path = cluster.root.path().join("follower-live.rksnap");
    let rep = save_verified_stream(&out_path, false, Some(Revision(sec_rev)), &mut |w| {
        for c in &chunks {
            w.write_all(c).unwrap();
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(rep.header.source, SourceKind::Live);
    assert!(rep.header.head_rev.get() >= sec_rev);
    assert!(rep.header.source_term >= 1);
    assert!(rep.header.source_applied_index >= 1);
    assert_eq!(rep.header.identity.node_id, follower.to_string());
    assert_eq!(rep.header.identity.voters, vec!["1", "2", "3"]);

    // Verify encrypted Secret is opaque in the raw archive (no plaintext leak!).
    let raw_bytes = std::fs::read(&out_path).unwrap();
    assert!(
        !raw_bytes
            .windows(sentinel_plain.len())
            .any(|w| w == sentinel_plain.as_bytes()),
        "plaintext secret leaked into snapshot archive!"
    );
    let loaded = load_verified(&out_path).unwrap();
    assert!(
        loaded
            .entries
            .iter()
            .any(|e| e.key.ends_with(b"/configmaps/default/online-snap-cm")),
        "ConfigMap missing from follower snapshot"
    );
    let sec_entry = loaded
        .entries
        .iter()
        .find(|e| e.key.ends_with(b"/secrets/default/online-snap-sec"))
        .expect("Secret missing from follower snapshot");
    assert!(
        sec_entry.value.starts_with(b"k8s:enc:"),
        "Secret in snapshot is not encrypted envelope!"
    );

    // 6. Kill the other two voters so `follower` loses quorum.
    for id in [1u64, 2, 3] {
        if id != follower {
            cluster.kill_node(id);
        }
    }
    // Serializable break-glass rescue as unimpersonated system:masters succeeds.
    let mut s_stream = client
        .post_path_stream(
            &ctx,
            "/raft/snapshot",
            &[("consistency", "serializable")],
            Some("application/octet-stream"),
        )
        .await
        .unwrap();
    assert_eq!(
        s_stream.header("x-rustkube-snapshot-consistency"),
        Some("serializable")
    );
    let mut s_bytes = Vec::new();
    while let Some(c) = s_stream.next_chunk().await.unwrap() {
        s_bytes.extend_from_slice(&c);
    }
    let s_path = cluster.root.path().join("quorum-loss-rescue.rksnap");
    save_verified_stream(&s_path, false, Some(Revision(sec_rev)), &mut |w| {
        w.write_all(&s_bytes).unwrap();
        Ok(())
    })
    .unwrap();
}

fn base64_encode(input: &[u8]) -> String {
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
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}
