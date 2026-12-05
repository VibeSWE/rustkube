//! `rustkube agent`: a remote worker node joining a RustKube control plane.
//!
//! ```text
//! rustkube agent --server https://cp:6443 --ca-cert ca.crt --bootstrap-token abcdef.0123456789abcdef \
//!                --node-name worker-1 [--node-ip IP] [--data-dir DIR] [--pod-cidr CIDR] \
//!                [--fake-runtime | --runtime-socket PATH] [--cert-rotation-fraction F] \
//!                [--cert-expiration-secs N]
//! rustkube agent --bootstrap-kubeconfig bootstrap.kubeconfig --node-name worker-1 …
//! ```
//!
//! # Lifecycle
//!
//! 1. **TLS bootstrap** ([`request_node_client_certificate`]): unless a still
//!    valid `system:node:<name>` client certificate is already on disk, the
//!    agent authenticates with the bootstrap token (group
//!    `system:bootstrappers`), generates a fresh ECDSA P-256 key + PKCS#10
//!    request (`CN=system:node:<name>`, `O=system:nodes`), creates a
//!    `certificates.k8s.io/v1` CSR for `kubernetes.io/kube-apiserver-client-kubelet`
//!    and waits until the control plane's approver/signer issued it.
//! 2. The certificate **and** key are written as ONE PEM file
//!    (`<data-dir>/pki/kubelet-client-current.pem`, `0600`, atomic rename) so
//!    a reader can never pair a new certificate with an old key.
//! 3. **mTLS**: every further request (kubelet Node registration, Lease
//!    heartbeat, Pod sync and status) uses an `rk-client-remote` client
//!    whose credential source is that file, re-read live on change.
//! 4. **Rotation** ([`rotation_deadline`]): at `--cert-rotation-fraction` of the
//!    current certificate's lifetime the agent requests a new certificate,
//!    authenticated as itself (`selfnodeclient` auto-approval), and atomically
//!    replaces the file; the client swaps its connection pool on the next
//!    request, so the kubelet keeps syncing and heartbeating throughout.
//!
//! The control plane must run with `--bootstrap-token` (agent-join mode):
//! the multi-node Node authorizer and `NodeRestriction` then confine this
//! agent to its own Node, Lease and the Secrets/ConfigMaps/PVCs/PVs of Pods
//! bound to it.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rk_api_certificates::{CertificateSigningRequest, CertificateSigningRequestSpec};
use rk_authn::csr::usages;
use rk_authn::{
    SIGNER_KUBE_APISERVER_CLIENT_KUBELET, decode_pem_all, generate_node_client_csr,
    parse_certificate, write_secret_file_atomic,
};
use rk_client_api::{
    CreateOptions, GetOptions, Identity, NamespaceScope, RequestContext, RkClient,
};
use rk_client_remote::{RemoteClient, RemoteClientConfig};
use rk_cni::{CniRuntime, CniRuntimeConfig};
use rk_controller_manager::csr::CsrObj;
use rk_controller_manager::resource::Kube;
use rk_informer::{ShutdownController, ShutdownSignal};
use rk_kubelet::adapters::{CniNetwork, OciImageService};
use rk_kubelet::clock::SystemClock;
use rk_kubelet::fake::{FakeImages, FakeNetwork, FakeRuntime, FakeVolumes};
use rk_kubelet::volumes::HostVolumeManager;
use rk_kubelet::{Deps, Kubelet, KubeletConfig, KubeletEnv};
use rustkube_kubelet_rt::{RtPodRuntime, RtRuntimeConfig};
use rustkube_oci::RegistryConfig;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

/// Usage of `rustkube agent`.
pub const USAGE: &str = "\
usage: rustkube agent [OPTIONS]

Joins this host to a RustKube control plane as a worker node.

options:
  --server <URL>                  control-plane API URL (https://HOST:PORT)
  --ca-cert <PATH>                cluster CA certificate (PEM)
  --bootstrap-token <ID.SECRET>   kubelet TLS bootstrap token
  --bootstrap-kubeconfig <PATH>   kubeconfig with server, CA and bootstrap token
                                  (instead of --server/--ca-cert/--bootstrap-token)
  --node-name <NAME>              Node name (identity system:node:<NAME>)
  --node-ip <IP>                  Node InternalIP (default: 127.0.0.1)
  --data-dir <PATH>               agent state root (default: /var/lib/rustkube-agent)
  --pod-cidr <CIDR>               spec.podCIDR registered for this Node
  --fake-runtime                  in-memory fake container runtime (tests/sandboxes)
  --runtime-socket <PATH>         rustkube-rt API socket (default: /run/rustkube/rt.sock)
  --cni-conf-dir <PATH>           CNI network config dir (default: /etc/cni/net.d)
  --cni-bin-dir <PATH>            CNI plugin dir (default: /opt/cni/bin)
  --cert-rotation-fraction <F>    rotate the client cert at F of its lifetime (default: 0.7)
  --cert-expiration-secs <N>      requested client-cert lifetime (CSR expirationSeconds)
  -h, --help                      show this help
";

/// Default state root.
pub const DEFAULT_AGENT_DATA_DIR: &str = "/var/lib/rustkube-agent";
/// Default `--cert-rotation-fraction` (upstream kubelet rotates at 70-90 %).
pub const DEFAULT_ROTATION_FRACTION: f64 = 0.7;
/// File holding the current client certificate + key (one PEM).
pub const CLIENT_CERT_FILE: &str = "kubelet-client-current.pem";
/// How long a CSR may stay un-issued before bootstrap/rotation gives up.
pub const CSR_ISSUE_TIMEOUT: Duration = Duration::from_secs(60);
/// Interval of `GET` polls while waiting for issuance.
const CSR_POLL_INTERVAL: Duration = Duration::from_millis(200);
/// Retry pause after a failed rotation attempt.
const ROTATION_RETRY: Duration = Duration::from_secs(1);
/// Tokio worker threads of the `rustkube agent` process.
const AGENT_WORKER_THREADS: usize = 4;
/// Cap of Tokio's blocking pool (file I/O, image unpacking).
const AGENT_BLOCKING_THREADS: usize = 32;
/// Interval at which the mTLS client re-checks the credential file.
const CERT_RELOAD_INTERVAL: Duration = Duration::from_millis(250);

/// Agent error (one boxed message: 8 bytes on the stack).
#[derive(Debug)]
pub struct AgentError(Box<str>);

const _: () = assert!(core::mem::size_of::<AgentError>() <= 24);

impl core::fmt::Display for AgentError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AgentError {}

#[cold]
#[inline(never)]
fn agent_err(msg: impl Into<String>) -> AgentError {
    AgentError(msg.into().into_boxed_str())
}

/// Container runtime of the agent's kubelet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentRuntime {
    /// In-memory fake runtime, images, volumes and network.
    Fake,
    /// An already running `rustkube-rt` at `socket` (+ OCI images, host
    /// volumes, `rk-cni`).
    Rt {
        /// `rustkube-rt` API socket.
        socket: PathBuf,
        /// CNI config dir.
        cni_conf_dir: PathBuf,
        /// CNI plugin dir.
        cni_bin_dir: PathBuf,
    },
}

/// How the agent authenticates its TLS bootstrap.
#[derive(Clone)]
pub enum BootstrapSource {
    /// Explicit server URL + CA file + bootstrap token.
    Token {
        /// API server URL.
        server: String,
        /// Cluster CA certificate (PEM file).
        ca_cert: PathBuf,
        /// `<id>.<secret>`.
        token: Zeroizing<String>,
    },
    /// A bootstrap kubeconfig (server, CA and token inside).
    Kubeconfig(PathBuf),
}

impl core::fmt::Debug for BootstrapSource {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Token {
                server, ca_cert, ..
            } => f
                .debug_struct("Token")
                .field("server", server)
                .field("ca_cert", ca_cert)
                .field("token", &"[REDACTED]")
                .finish(),
            Self::Kubeconfig(p) => f.debug_tuple("Kubeconfig").field(p).finish(),
        }
    }
}

/// `rustkube agent` configuration.
#[derive(Clone, Debug)]
pub struct AgentConfig {
    /// TLS bootstrap credentials.
    pub bootstrap: BootstrapSource,
    /// Node name.
    pub node_name: String,
    /// Node `InternalIP`.
    pub node_ip: String,
    /// State root (`pki/`, `kubelet/`, `logs/`).
    pub data_dir: PathBuf,
    /// `spec.podCIDR`.
    pub pod_cidr: Option<String>,
    /// Kubelet runtime.
    pub runtime: AgentRuntime,
    /// Rotate at this fraction of the certificate lifetime (`0 < f < 1`).
    pub rotation_fraction: f64,
    /// Requested certificate lifetime (`None`: the signer's maximum).
    pub cert_expiration: Option<Duration>,
}

impl AgentConfig {
    /// Defaults for `node_name` bootstrapping from `bootstrap`.
    #[must_use]
    pub fn new(bootstrap: BootstrapSource, node_name: impl Into<String>) -> Self {
        Self {
            bootstrap,
            node_name: node_name.into(),
            node_ip: "127.0.0.1".to_owned(),
            data_dir: PathBuf::from(DEFAULT_AGENT_DATA_DIR),
            pod_cidr: None,
            runtime: AgentRuntime::Fake,
            rotation_fraction: DEFAULT_ROTATION_FRACTION,
            cert_expiration: None,
        }
    }

    /// Path of the combined client certificate + key PEM.
    #[must_use]
    pub fn client_cert_path(&self) -> PathBuf {
        self.data_dir.join("pki").join(CLIENT_CERT_FILE)
    }

    /// Validates the configuration.
    ///
    /// # Errors
    /// A human-readable reason.
    pub fn validate(&self) -> Result<(), AgentError> {
        if Identity::node(&self.node_name).is_err()
            || self.node_name.is_empty()
            || !self
                .node_name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        {
            return Err(agent_err(format!(
                "--node-name {:?} is not a lowercase RFC 1123 subdomain",
                self.node_name
            )));
        }
        if !(self.rotation_fraction > 0.0 && self.rotation_fraction < 1.0) {
            return Err(agent_err("--cert-rotation-fraction must be in (0, 1)"));
        }
        if self
            .cert_expiration
            .is_some_and(|d| d < Duration::from_secs(600))
        {
            return Err(agent_err("--cert-expiration-secs must be >= 600"));
        }
        if let BootstrapSource::Token { server, .. } = &self.bootstrap {
            if !server.starts_with("https://") {
                return Err(agent_err("--server must be an https:// URL"));
            }
        }
        Ok(())
    }
}

/// Parsed `rustkube agent` command line.
#[derive(Debug)]
pub enum AgentCommand {
    /// Run the agent.
    Run(Box<AgentConfig>),
    /// Print [`USAGE`].
    Help,
}

/// Parses `rustkube agent` arguments (after the `agent` word).
///
/// # Errors
/// A usage message.
#[allow(clippy::too_many_lines)]
pub fn parse_args(args: &[String]) -> Result<AgentCommand, String> {
    let mut server = None;
    let mut ca_cert = None;
    let mut token = None;
    let mut kubeconfig = None;
    let mut node_name = None;
    let mut node_ip = None;
    let mut data_dir = None;
    let mut pod_cidr = None;
    let mut fake = false;
    let mut socket = None;
    let mut cni_conf = None;
    let mut cni_bin = None;
    let mut fraction = None;
    let mut expiration = None;
    let mut i = 0;
    while let Some(arg) = args.get(i) {
        let (flag, inline) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v.to_owned())),
            _ => (arg.as_str(), None),
        };
        match flag {
            "-h" | "--help" => return Ok(AgentCommand::Help),
            "--fake-runtime" => {
                fake = true;
                i += 1;
                continue;
            }
            "--spawn-runtime" => {
                return Err(
                    "--spawn-runtime is not supported by `rustkube agent`: run rustkube-rt \
                     separately and pass --runtime-socket"
                        .to_owned(),
                );
            }
            _ => {}
        }
        let value = match inline {
            Some(v) => v,
            None => {
                i += 1;
                match args.get(i) {
                    Some(v) if !v.starts_with("--") => v.clone(),
                    _ => return Err(format!("missing value for {flag}")),
                }
            }
        };
        match flag {
            "--server" => server = Some(value),
            "--ca-cert" => ca_cert = Some(PathBuf::from(value)),
            "--bootstrap-token" => token = Some(Zeroizing::new(value)),
            "--bootstrap-kubeconfig" => kubeconfig = Some(PathBuf::from(value)),
            "--node-name" => node_name = Some(value),
            "--node-ip" => node_ip = Some(value),
            "--data-dir" => data_dir = Some(PathBuf::from(value)),
            "--pod-cidr" => pod_cidr = Some(value),
            "--runtime-socket" => socket = Some(PathBuf::from(value)),
            "--cni-conf-dir" => cni_conf = Some(PathBuf::from(value)),
            "--cni-bin-dir" => cni_bin = Some(PathBuf::from(value)),
            "--cert-rotation-fraction" => {
                fraction = Some(
                    value
                        .parse::<f64>()
                        .map_err(|e| format!("invalid --cert-rotation-fraction: {e}"))?,
                );
            }
            "--cert-expiration-secs" => {
                expiration =
                    Some(Duration::from_secs(value.parse::<u64>().map_err(|e| {
                        format!("invalid --cert-expiration-secs: {e}")
                    })?));
            }
            other => return Err(format!("unrecognized flag {other:?}")),
        }
        i += 1;
    }
    let bootstrap = match (kubeconfig, server, ca_cert, token) {
        (Some(k), None, None, None) => BootstrapSource::Kubeconfig(k),
        (None, Some(server), Some(ca_cert), Some(token)) => BootstrapSource::Token {
            server,
            ca_cert,
            token,
        },
        (Some(_), ..) => {
            return Err(
                "--bootstrap-kubeconfig excludes --server/--ca-cert/--bootstrap-token".to_owned(),
            );
        }
        _ => {
            return Err(
                "need --server, --ca-cert and --bootstrap-token (or --bootstrap-kubeconfig)"
                    .to_owned(),
            );
        }
    };
    let node_name = node_name.ok_or("missing --node-name")?;
    if fake && socket.is_some() {
        return Err("--fake-runtime excludes --runtime-socket".to_owned());
    }
    let mut cfg = AgentConfig::new(bootstrap, node_name);
    if let Some(ip) = node_ip {
        cfg.node_ip = ip;
    }
    if let Some(d) = data_dir {
        cfg.data_dir = d;
    }
    cfg.pod_cidr = pod_cidr;
    cfg.runtime = if fake {
        AgentRuntime::Fake
    } else {
        AgentRuntime::Rt {
            socket: socket.unwrap_or_else(|| PathBuf::from("/run/rustkube/rt.sock")),
            cni_conf_dir: cni_conf.unwrap_or_else(|| PathBuf::from("/etc/cni/net.d")),
            cni_bin_dir: cni_bin.unwrap_or_else(|| PathBuf::from("/opt/cni/bin")),
        }
    };
    if let Some(f) = fraction {
        cfg.rotation_fraction = f;
    }
    cfg.cert_expiration = expiration;
    cfg.validate().map_err(|e| e.to_string())?;
    Ok(AgentCommand::Run(Box::new(cfg)))
}

/// When to rotate a certificate valid `[not_before, not_after]` (unix
/// seconds): `not_before + fraction * lifetime`, never after `not_after`.
#[must_use]
pub fn rotation_deadline(not_before: i64, not_after: i64, fraction: f64) -> SystemTime {
    let lifetime = u64::try_from(not_after.saturating_sub(not_before)).unwrap_or(0);
    let start = UNIX_EPOCH + Duration::from_secs(u64::try_from(not_before).unwrap_or(0));
    let offset = Duration::from_secs(lifetime).mul_f64(fraction.clamp(0.0, 1.0));
    start + offset
}

/// Facts about the certificate currently on disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertInfo {
    /// Hex serial.
    pub serial_hex: String,
    /// `notBefore` (unix seconds).
    pub not_before: i64,
    /// `notAfter` (unix seconds).
    pub not_after: i64,
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ok = write!(s, "{b:02x}");
            s
        })
}

/// Parses the leaf of a combined PEM and checks it is a node client
/// certificate for `node`.
///
/// # Errors
/// Unparseable PEM or a certificate for another identity.
pub fn inspect_client_cert(pem: &str, node: &str) -> Result<CertInfo, AgentError> {
    let ders = decode_pem_all(pem, "CERTIFICATE").map_err(|e| agent_err(format!("{e}")))?;
    let leaf = ders
        .first()
        .ok_or_else(|| agent_err("no certificate in PEM"))?;
    let cert = parse_certificate(leaf).map_err(|e| agent_err(format!("{e}")))?;
    let want = format!("system:node:{node}");
    if cert.subject_cn.as_deref() != Some(want.as_str()) || cert.subject_orgs != ["system:nodes"] {
        return Err(agent_err(format!(
            "certificate subject is not CN={want}, O=system:nodes"
        )));
    }
    Ok(CertInfo {
        serial_hex: hex(&cert.serial),
        not_before: cert.not_before_unix,
        not_after: cert.not_after_unix,
    })
}

/// Creates a kubelet client CSR for `node` with `client`, waits until it is
/// issued, and returns `(certificate PEM, private key PEM)`.
///
/// # Errors
/// API failures, a `Denied`/`Failed` request, or no issuance within
/// [`CSR_ISSUE_TIMEOUT`].
pub async fn request_node_client_certificate<C: RkClient>(
    client: &C,
    node: &str,
    expiration: Option<Duration>,
) -> Result<(String, Zeroizing<String>), AgentError> {
    let generated =
        generate_node_client_csr(node).map_err(|e| agent_err(format!("generate CSR: {e}")))?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut csr = CertificateSigningRequest::default();
    csr.metadata.name = format!("node-csr-{node}-{nanos:x}");
    csr.spec = CertificateSigningRequestSpec {
        request: Some(generated.csr_pem.clone().into_bytes()),
        signer_name: SIGNER_KUBE_APISERVER_CLIENT_KUBELET.to_owned(),
        expiration_seconds: expiration.map(|d| i32::try_from(d.as_secs()).unwrap_or(i32::MAX)),
        usages: vec![
            usages::DIGITAL_SIGNATURE.to_owned(),
            usages::CLIENT_AUTH.to_owned(),
        ],
        ..CertificateSigningRequestSpec::default()
    };
    // The server derives the requester from the authenticated caller; the
    // context identity is informational for remote transports.
    let ctx = RequestContext::new(Identity::new("system:rustkube-agent"));
    let created = client
        .create_typed(&ctx, &Kube::new(csr), &CreateOptions::default())
        .await
        .map_err(|e| agent_err(format!("create CSR: {e}")))?;
    let name = created.0.metadata.name.clone();
    let deadline = tokio::time::Instant::now() + CSR_ISSUE_TIMEOUT;
    loop {
        let got: CsrObj = client
            .get_typed(&ctx, NamespaceScope::Cluster, &name, &GetOptions::default())
            .await
            .map_err(|e| agent_err(format!("get CSR {name}: {e}")))?;
        if let Some(c) = got
            .0
            .status
            .conditions
            .iter()
            .find(|c| (c.type_ == "Denied" || c.type_ == "Failed") && c.status == "True")
        {
            return Err(agent_err(format!(
                "CSR {name} {}: {} {}",
                c.type_, c.reason, c.message
            )));
        }
        if let Some(cert) = got.0.status.certificate.filter(|c| !c.is_empty()) {
            let pem = String::from_utf8(cert)
                .map_err(|e| agent_err(format!("CSR {name}: certificate is not UTF-8: {e}")))?;
            inspect_client_cert(&pem, node)?;
            return Ok((pem, generated.key_pem));
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(agent_err(format!(
                "CSR {name} not issued within {CSR_ISSUE_TIMEOUT:?}"
            )));
        }
        tokio::time::sleep(CSR_POLL_INTERVAL).await;
    }
}

/// Atomically writes `cert_pem` + `key_pem` to `path` (`0600`).
///
/// # Errors
/// Filesystem failures.
pub fn write_client_cert(path: &Path, cert_pem: &str, key_pem: &str) -> Result<(), AgentError> {
    let mut combined = Zeroizing::new(String::with_capacity(cert_pem.len() + key_pem.len() + 1));
    combined.push_str(cert_pem);
    if !cert_pem.ends_with('\n') {
        combined.push('\n');
    }
    combined.push_str(key_pem);
    write_secret_file_atomic(path, combined.as_bytes())
        .map_err(|e| agent_err(format!("write {}: {e}", path.display())))
}

fn bootstrap_client(src: &BootstrapSource) -> Result<RemoteClient, AgentError> {
    let cfg = match src {
        BootstrapSource::Token {
            server,
            ca_cert,
            token,
        } => RemoteClientConfig::new(server.clone())
            .map_err(|e| agent_err(format!("--server: {e}")))?
            .with_ca_file(ca_cert.clone())
            .with_bearer_token(token.as_str()),
        BootstrapSource::Kubeconfig(path) => RemoteClientConfig::from_kubeconfig_file(path)
            .map_err(|e| agent_err(format!("--bootstrap-kubeconfig: {e}")))?,
    };
    RemoteClient::from_config(cfg.with_user_agent("rustkube-agent/bootstrap"))
        .map_err(|e| agent_err(format!("bootstrap client: {e}")))
}

fn mtls_client(src: &BootstrapSource, cert_path: &Path) -> Result<RemoteClient, AgentError> {
    let base = match src {
        BootstrapSource::Token {
            server, ca_cert, ..
        } => RemoteClientConfig::new(server.clone())
            .map_err(|e| agent_err(format!("--server: {e}")))?
            .with_ca_file(ca_cert.clone()),
        BootstrapSource::Kubeconfig(path) => {
            let mut c = RemoteClientConfig::from_kubeconfig_file(path)
                .map_err(|e| agent_err(format!("--bootstrap-kubeconfig: {e}")))?;
            c.auth = rk_client_remote::ClientAuth::default();
            c
        }
    };
    let cfg = base
        .with_client_cert_files(cert_path, cert_path, CERT_RELOAD_INTERVAL)
        .with_user_agent("rustkube-agent");
    RemoteClient::from_config(cfg).map_err(|e| agent_err(format!("mTLS client: {e}")))
}

/// Live state of the certificate rotator.
#[derive(Debug, Default)]
pub struct RotationStatus {
    rotations: AtomicU64,
    failures: AtomicU64,
    current: std::sync::Mutex<Option<CertInfo>>,
}

impl RotationStatus {
    /// Successful rotations since start.
    #[must_use]
    pub fn rotations(&self) -> u64 {
        self.rotations.load(Ordering::Acquire)
    }

    /// Failed rotation attempts since start.
    #[must_use]
    pub fn failures(&self) -> u64 {
        self.failures.load(Ordering::Acquire)
    }

    /// The certificate currently in use.
    #[must_use]
    pub fn current(&self) -> Option<CertInfo> {
        self.current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn set(&self, info: CertInfo) {
        *self
            .current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(info);
    }
}

/// `KubeletCertRotator`: keeps the on-disk node client certificate fresh.
#[derive(Debug)]
pub struct KubeletCertRotator {
    node: String,
    path: PathBuf,
    fraction: f64,
    expiration: Option<Duration>,
    status: Arc<RotationStatus>,
    trigger: Arc<Notify>,
}

impl KubeletCertRotator {
    /// One rotation: request a new certificate as the node itself and
    /// atomically replace the credential file.
    ///
    /// # Errors
    /// See [`request_node_client_certificate`] / [`write_client_cert`].
    pub async fn rotate_once<C: RkClient>(&self, client: &C) -> Result<CertInfo, AgentError> {
        let (cert, key) = Box::pin(request_node_client_certificate(
            client,
            &self.node,
            self.expiration,
        ))
        .await?;
        let info = inspect_client_cert(&cert, &self.node)?;
        let path = self.path.clone();
        blocking(move || write_client_cert(&path, &cert, &key)).await?;
        self.status.set(info.clone());
        self.status.rotations.fetch_add(1, Ordering::AcqRel);
        Ok(info)
    }

    async fn run(self, client: RemoteClient, mut shutdown: ShutdownSignal) {
        loop {
            let wait = self.status.current().map_or(Duration::ZERO, |c| {
                rotation_deadline(c.not_before, c.not_after, self.fraction)
                    .duration_since(SystemTime::now())
                    .unwrap_or(Duration::ZERO)
            });
            tokio::select! {
                () = shutdown.cancelled() => return,
                () = tokio::time::sleep(wait) => {}
                () = self.trigger.notified() => {}
            }
            if Box::pin(self.rotate_once(&client)).await.is_err() {
                self.status.failures.fetch_add(1, Ordering::AcqRel);
                tokio::select! {
                    () = shutdown.cancelled() => return,
                    () = tokio::time::sleep(ROTATION_RETRY) => {}
                }
            }
        }
    }
}

/// Fake-runtime kubelet environment over the remote client.
#[derive(Debug)]
pub struct AgentFakeEnv;

impl KubeletEnv for AgentFakeEnv {
    type Client = RemoteClient;
    type Runtime = FakeRuntime;
    type Images = FakeImages;
    type Volumes = FakeVolumes;
    type Network = FakeNetwork;
}

/// `rustkube-rt` kubelet environment over the remote client.
#[derive(Debug)]
pub struct AgentRtEnv;

impl KubeletEnv for AgentRtEnv {
    type Client = RemoteClient;
    type Runtime = RtPodRuntime;
    type Images = OciImageService;
    type Volumes = HostVolumeManager;
    type Network = CniNetwork;
}

enum AgentKubelet {
    Fake(Kubelet<AgentFakeEnv>),
    Rt(Kubelet<AgentRtEnv>),
}

impl AgentKubelet {
    fn build(cfg: &AgentConfig, client: RemoteClient) -> Result<Self, AgentError> {
        let mut kcfg = KubeletConfig::new(&cfg.node_name);
        kcfg.internal_ips = vec![cfg.node_ip.clone()];
        kcfg.root_dir = cfg.data_dir.join("kubelet");
        kcfg.log_root = cfg.data_dir.join("logs");
        kcfg.pod_cidr.clone_from(&cfg.pod_cidr);
        let clock = Arc::new(SystemClock);
        let client = Arc::new(client);
        match &cfg.runtime {
            AgentRuntime::Fake => {
                let deps = Deps::<AgentFakeEnv> {
                    client,
                    runtime: Arc::new(FakeRuntime::new(clock.clone())),
                    images: Arc::new(FakeImages::default()),
                    volumes: Arc::new(FakeVolumes::default()),
                    network: Arc::new(FakeNetwork::default()),
                    clock,
                };
                Kubelet::new(deps, kcfg)
                    .map(Self::Fake)
                    .map_err(|e| agent_err(format!("init kubelet: {e}")))
            }
            AgentRuntime::Rt {
                socket,
                cni_conf_dir,
                cni_bin_dir,
            } => {
                let run_dir = socket
                    .parent()
                    .map_or_else(|| PathBuf::from("/run/rustkube"), Path::to_path_buf);
                let runtime = Arc::new(RtPodRuntime::new(RtRuntimeConfig {
                    socket: socket.clone(),
                    run_dir,
                    state_dir: cfg.data_dir.join("kubelet-rt"),
                    event_buffer: 1024,
                    pod_cgroup_parent: None,
                    pod_cgroup_root: None,
                }));
                let images = Arc::new(
                    OciImageService::new(cfg.data_dir.join("images"), RegistryConfig::default())
                        .map_err(|e| agent_err(format!("init OCI image service: {e}")))?,
                );
                let volumes = Arc::new(HostVolumeManager::new(&kcfg.root_dir, true));
                let network = Arc::new(CniNetwork::new(CniRuntime::new(CniRuntimeConfig {
                    conf_dir: cni_conf_dir.clone(),
                    bin_dirs: vec![cni_bin_dir.clone()],
                    state_dir: cfg.data_dir.join("cni"),
                    ..CniRuntimeConfig::default()
                })));
                let deps = Deps::<AgentRtEnv> {
                    client,
                    runtime,
                    images,
                    volumes,
                    network,
                    clock,
                };
                Kubelet::new(deps, kcfg)
                    .map(Self::Rt)
                    .map_err(|e| agent_err(format!("init kubelet: {e}")))
            }
        }
    }

    async fn start(&self) -> Result<(), AgentError> {
        match self {
            Self::Fake(k) => Box::pin(k.start()).await,
            Self::Rt(k) => Box::pin(k.start()).await,
        }
        .map_err(|e| agent_err(format!("start kubelet: {e}")))
    }

    async fn shutdown(&self) {
        match self {
            Self::Fake(k) => k.shutdown().await,
            Self::Rt(k) => k.shutdown().await,
        }
    }

    fn published_ready(&self) -> bool {
        match self {
            Self::Fake(k) => k.last_published_ready(),
            Self::Rt(k) => k.last_published_ready(),
        }
    }
}

/// A running agent.
pub struct AgentHandle {
    node_name: String,
    client: RemoteClient,
    kubelet: AgentKubelet,
    status: Arc<RotationStatus>,
    trigger: Arc<Notify>,
    cert_path: PathBuf,
    bg: ShutdownController,
    rotator: JoinHandle<()>,
}

impl core::fmt::Debug for AgentHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AgentHandle")
            .field("node_name", &self.node_name)
            .field("cert_path", &self.cert_path)
            .finish_non_exhaustive()
    }
}

impl AgentHandle {
    /// Node name.
    #[must_use]
    pub fn node_name(&self) -> &str {
        &self.node_name
    }

    /// The agent's mTLS client (authenticates as `system:node:<name>`).
    #[must_use]
    pub fn client(&self) -> &RemoteClient {
        &self.client
    }

    /// Certificate rotation state.
    #[must_use]
    pub fn rotation(&self) -> &Arc<RotationStatus> {
        &self.status
    }

    /// Path of the combined client certificate + key PEM.
    #[must_use]
    pub fn cert_path(&self) -> &Path {
        &self.cert_path
    }

    /// `true` once the kubelet published a Ready node status.
    #[must_use]
    pub fn kubelet_ready(&self) -> bool {
        self.kubelet.published_ready()
    }

    /// Requests an immediate certificate rotation (normally driven by
    /// `--cert-rotation-fraction`).
    pub fn rotate_now(&self) {
        self.trigger.notify_one();
    }

    /// Stops the rotator and the kubelet (pods keep running on a real runtime).
    pub async fn shutdown(self) {
        self.bg.shutdown();
        let _joined = self.rotator.await;
        self.kubelet.shutdown().await;
    }
}

/// Runs filesystem work off the async workers.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, AgentError> + Send + 'static,
) -> Result<T, AgentError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| agent_err(format!("blocking task: {e}")))?
}

/// Creates `<data-dir>/pki` (`0700`) and returns the on-disk client
/// certificate when it belongs to `node` and stays valid for another minute.
fn load_existing_cert(
    data_dir: &Path,
    cert_path: &Path,
    node: &str,
) -> Result<Option<CertInfo>, AgentError> {
    let pki_dir = data_dir.join("pki");
    std::fs::create_dir_all(&pki_dir)
        .map_err(|e| agent_err(format!("create {}: {e}", pki_dir.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&pki_dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| agent_err(format!("chmod {}: {e}", pki_dir.display())))?;
    }
    Ok(std::fs::read_to_string(cert_path)
        .ok()
        .and_then(|pem| inspect_client_cert(&pem, node).ok())
        .filter(|c| c.not_after > unix_now() + 60))
}

/// Bootstraps credentials (if needed) and starts the kubelet + rotator.
///
/// # Errors
/// Invalid configuration, bootstrap/CSR failure, or kubelet start failure.
pub async fn start_agent(cfg: AgentConfig) -> Result<AgentHandle, AgentError> {
    cfg.validate()?;
    let cert_path = cfg.client_cert_path();
    let existing = {
        let (dir, path, node) = (
            cfg.data_dir.clone(),
            cert_path.clone(),
            cfg.node_name.clone(),
        );
        blocking(move || load_existing_cert(&dir, &path, &node)).await?
    };
    let info = match existing {
        Some(info) => info,
        None => {
            let boot = bootstrap_client(&cfg.bootstrap)?;
            let (cert, key) = Box::pin(request_node_client_certificate(
                &boot,
                &cfg.node_name,
                cfg.cert_expiration,
            ))
            .await?;
            let info = inspect_client_cert(&cert, &cfg.node_name)?;
            let path = cert_path.clone();
            blocking(move || write_client_cert(&path, &cert, &key)).await?;
            info
        }
    };
    let client = mtls_client(&cfg.bootstrap, &cert_path)?;
    let status = Arc::new(RotationStatus::default());
    status.set(info);
    let trigger = Arc::new(Notify::new());
    let kubelet = AgentKubelet::build(&cfg, client.clone())?;
    kubelet.start().await?;
    let bg = ShutdownController::new();
    let rotator = KubeletCertRotator {
        node: cfg.node_name.clone(),
        path: cert_path.clone(),
        fraction: cfg.rotation_fraction,
        expiration: cfg.cert_expiration,
        status: Arc::clone(&status),
        trigger: Arc::clone(&trigger),
    };
    let rotator = tokio::spawn(rotator.run(client.clone(), bg.signal()));
    Ok(AgentHandle {
        node_name: cfg.node_name,
        client,
        kubelet,
        status,
        trigger,
        cert_path,
        bg,
        rotator,
    })
}

/// `rustkube agent …` entry point: runs until `SIGINT`/`SIGTERM`.
pub fn run(args: &[String], out: &mut dyn std::io::Write, err: &mut dyn std::io::Write) -> u8 {
    let cfg = match parse_args(args) {
        Ok(AgentCommand::Help) => return crate::help(out, USAGE),
        Ok(AgentCommand::Run(cfg)) => *cfg,
        Err(msg) => return crate::usage(err, &msg, USAGE),
    };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(AGENT_WORKER_THREADS)
        .max_blocking_threads(AGENT_BLOCKING_THREADS)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            drop(writeln!(err, "rustkube agent: tokio runtime: {e}"));
            return 1;
        }
    };
    rt.block_on(async move {
        let handle = match Box::pin(start_agent(cfg)).await {
            Ok(h) => h,
            Err(e) => {
                drop(writeln!(err, "rustkube agent: {e}"));
                return 1;
            }
        };
        drop(writeln!(
            out,
            "rustkube agent: node {} joined (cert {})",
            handle.node_name(),
            handle.cert_path().display()
        ));
        wait_for_signal().await;
        handle.shutdown().await;
        0
    })
}

#[cfg(unix)]
async fn wait_for_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    match signal(SignalKind::terminate()) {
        Ok(mut term) => {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
        }
        Err(_) => {
            drop(tokio::signal::ctrl_c().await);
        }
    }
}

#[cfg(not(unix))]
async fn wait_for_signal() {
    drop(tokio::signal::ctrl_c().await);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    #[allow(clippy::unreachable)]
    fn parses_token_bootstrap_flags() {
        let cmd = parse_args(&args(&[
            "--server",
            "https://127.0.0.1:6443",
            "--ca-cert=/tmp/ca.crt",
            "--bootstrap-token",
            "abcdef.0123456789abcdef",
            "--node-name",
            "worker-1",
            "--pod-cidr",
            "10.244.1.0/24",
            "--fake-runtime",
            "--cert-rotation-fraction",
            "0.5",
        ]));
        let Ok(AgentCommand::Run(cfg)) = cmd else {
            unreachable!("unexpected parse result: {cmd:?}");
        };
        assert_eq!(cfg.node_name, "worker-1");
        assert_eq!(cfg.runtime, AgentRuntime::Fake);
        assert_eq!(cfg.pod_cidr.as_deref(), Some("10.244.1.0/24"));
        assert!((cfg.rotation_fraction - 0.5).abs() < f64::EPSILON);
        assert!(!format!("{cfg:?}").contains("0123456789abcdef"));
    }

    #[test]
    fn rejects_bad_flags() {
        for bad in [
            &["--node-name", "w"][..],
            &[
                "--bootstrap-kubeconfig",
                "k",
                "--server",
                "https://x",
                "--node-name",
                "w",
            ],
            &["--bootstrap-kubeconfig", "k", "--node-name", "W_bad"],
            &[
                "--bootstrap-kubeconfig",
                "k",
                "--node-name",
                "w",
                "--cert-rotation-fraction",
                "1.5",
            ],
            &[
                "--bootstrap-kubeconfig",
                "k",
                "--node-name",
                "w",
                "--spawn-runtime",
            ],
            &[
                "--bootstrap-kubeconfig",
                "k",
                "--node-name",
                "w",
                "--bogus",
                "1",
            ],
        ] {
            assert!(parse_args(&args(bad)).is_err(), "{bad:?}");
        }
        assert!(matches!(
            parse_args(&args(&["--help"])),
            Ok(AgentCommand::Help)
        ));
    }

    #[test]
    fn rotation_deadline_is_a_fraction_of_lifetime() {
        let d = rotation_deadline(1_000, 2_000, 0.7);
        assert_eq!(d, UNIX_EPOCH + Duration::from_secs(1_700));
        assert_eq!(
            rotation_deadline(1_000, 2_000, 2.0),
            UNIX_EPOCH + Duration::from_secs(2_000)
        );
        assert_eq!(
            rotation_deadline(2_000, 1_000, 0.5),
            UNIX_EPOCH + Duration::from_secs(2_000)
        );
    }

    #[test]
    fn inspects_only_matching_node_certs() {
        assert!(inspect_client_cert("garbage", "a").is_err());
    }
}
