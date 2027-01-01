//! The agent's kubelet HTTPS endpoint (`--kubelet-port`): what the API
//! server dials for `kubectl logs | exec | attach | port-forward`,
//! `nodes/proxy` and `/stats/summary` of Pods on this node.
//!
//! ```text
//!  API server NodeProxy ──mTLS──▶ <node-ip>:<kubelet-port>  (this module)
//!    client cert CN=kube-apiserver-kubelet-client (client CA)
//!    verifies this endpoint's serving cert against the cluster CA + node IP SAN
//!    and that its subject is system:node:<this node>
//!                                 │ authn: X.509 client cert chained to the client CA,
//!                                 │        else a bearer token (TokenReview, cached)
//!                                 │ authz: SubjectAccessReview (nodes/<subresource>, this node, cached)
//!                                 ▼
//!  rustkube_server_single::node_kubelet_server (the SAME handlers as the embedded node)
//! ```
//!
//! * **Listener.** `<node-ip>:<kubelet-port>` is reserved before the kubelet
//!   starts, so the port actually bound (`--kubelet-port 0`: an ephemeral one)
//!   is what the Node publishes in `status.daemonEndpoints.kubeletEndpoint`.
//!   When `--node-ip` is not an address of this host nothing could dial it
//!   there either: there is then no endpoint (like `rustkube-server-single`).
//! * **Serving certificate** (upstream kubelet `serverTLSBootstrap`): a fresh
//!   ECDSA P-256 key and a `kubernetes.io/kubelet-serving` CSR
//!   (`CN=system:node:<node>`, `O=system:nodes`, SANs: exactly DNS `<node>` and
//!   IP `<node-ip>`, usages `digital signature` + `server auth`), created by
//!   the node itself over its mTLS client. As upstream, it
//!   stays pending until a cluster admin approves it (`kubectl certificate
//!   approve`), then the control plane signs it. Only a server run with
//!   `--auto-approve-serving-renewals` approves later requests for the SANs
//!   an admin approved before
//!   (transient errors while waiting are retried on the SAME request and
//!   key). Before use, the issued leaf must carry exactly the request's
//!   public key, subject, SANs and the `serverAuth` EKU, not be a
//!   CA, be valid now, AND chain to the serving trust anchor (the cluster CA
//!   the agent's credential pins) for `serverAuth` at the node IP.
//! * **Persistence.** Certificate + key are ONE `0600` PEM,
//!   `<data-dir>/pki/`[`SERVING_CERT_FILE`] (`O_NOFOLLOW` directory, atomic
//!   rename, like the client credential). On restart it is reused only if it
//!   still matches this node's name AND current node IP, its key matches the
//!   leaf, its chain verifies against the serving trust anchor, and it is
//!   not about to expire; otherwise a new one is requested before serving.
//! * **Rotation** at `--cert-rotation-fraction` of the lifetime (also with a
//!   static `--kubeconfig` client credential): new handshakes get the new
//!   pair, established streams keep theirs. Failures retry with backoff; the
//!   old certificate keeps serving until it expires.
//! * **File identity** (`--kubelet-config` with `tlsCertFile` and
//!   `tlsPrivateKeyFile`): these files, and `clientCAFile` when set, replace
//!   the certificate and client CA above on the node-IP listener, as
//!   upstream. An API server that verifies kubelet certificates, like
//!   RustKube's, then only reaches this node if they chain to the cluster CA.
//!   With `--kubelet-local-endpoint` a second listener on
//!   `127.0.0.1:<kubelet-port>` uses the files instead, and the node-IP
//!   listener keeps its cluster identity. Unusable files fail the agent's
//!   start. Later changes are picked up within about a second, all at once.
//!   An unusable set is logged and the last good one keeps serving.
//! * **Never unauthenticated.** An X.509 client certificate chaining to the
//!   CLIENT CA authenticates: `--client-ca-file`, else (bootstrap-token mode
//!   only) `--ca-cert`. Otherwise a bearer token does, reviewed by the API
//!   server (`TokenReview`, upstream `--authentication-token-webhook`,
//!   KUBELET-TOKEN-AUTHN: [`super::kubelet_webhook`]); a request with neither
//!   is refused (`401`, upstream's default `anonymous.enabled: false`). A `--bootstrap-kubeconfig` / `--kubeconfig` agent never
//!   trusts its outbound API-server CA for inbound clients (e.g. K3s signs
//!   every client with a separate CA): it serves only with BOTH an explicit
//!   `--kubelet-port` and `--client-ca-file` ([`endpoint_plan`]). Every
//!   request is then authorized by a `SubjectAccessReview` of the CALLER for
//!   `nodes/<subresource>` of THIS node (upstream
//!   `pkg/kubelet/server/auth.go`), created by the node itself and cached
//!   (allowed 5m, denied 30s). Any review error or timeout refuses.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rk_api_authorization::{ResourceAttributes, SubjectAccessReview, SubjectAccessReviewSpec};
use rk_api_certificates::{CertificateSigningRequest, CertificateSigningRequestSpec};
use rk_authn::csr::usages;
use rk_authn::{
    CaBundle, SIGNER_KUBELET_SERVING, SystemClock, X509Authenticator, decode_pem_all,
    decode_pem_single_secret, generate_node_serving_csr, parse_certificate,
};
use rk_client_api::{CreateOptions, GetOptions, Identity, NamespaceScope, RkClient};
use rk_client_remote::{CaTrust, RemoteClient, RemoteClientConfig};
use rk_controller_manager::csr::CsrObj;
use rk_controller_manager::resource::Kube;
use rk_informer::ShutdownSignal;
use rk_kubelet::KubeletPodLookup;
use rk_kubelet_streaming::auth::{
    AuthzAttrs, Credentials, KubeletAuthenticator, KubeletAuthorizer,
};
use rk_kubelet_streaming::cadvisor::CadvisorStatsSource;
use rk_kubelet_streaming::{KubeletServer, ReloadableServingCert, ServerHandle, TlsMaterial};
use rustkube_server_single::node_metrics::UsageMode;
use rustkube_server_single::{NodeKubeletSources, NodeRuntime, node_kubelet_server};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use super::kubelet_webhook::{ApiReviewer, CachedSarAuthorizer, WebhookAuthenticator};
use super::{
    AgentError, BootstrapSource, CSR_ISSUE_TIMEOUT, CSR_POLL_INTERVAL, CertInfo,
    MAX_CERT_FILE_BYTES, agent_err, blocking, combined_pem, enroll_ctx, hex, open_pki_dir,
    read_private_file, rotation_deadline, unix_now, write_private_file,
};

/// Default `--kubelet-port`: `0`, an ephemeral port, like
/// `rustkube-server-single --kubelet-port` (the bound port is published in
/// the Node's `daemonEndpoints`, which is where every client dials). A
/// worker sharing its host with another kubelet (e.g. K3s on `10250`) thus
/// never collides; pass `--kubelet-port 10250` for upstream's fixed port.
pub const DEFAULT_KUBELET_PORT: u16 = 0;
/// File (inside `<data-dir>/pki`) holding the current kubelet serving
/// certificate + key as one `0600` PEM.
pub const SERVING_CERT_FILE: &str = "kubelet-server-current.pem";
/// A serving certificate reused at startup must stay valid at least this long.
const SERVING_MIN_REMAINING_SECS: i64 = 60;
/// Poll interval once a serving CSR has been pending for
/// [`CSR_ISSUE_TIMEOUT`] (it is waited on, never re-submitted, until it is
/// issued, denied, failed or deleted).
const SERVING_SLOW_POLL: Duration = Duration::from_secs(5);
/// F-152: how long a serving CSR may stay pending before the agent says it
/// waits for an admin (a node's first `kubelet-serving` request always does).
const SERVING_PENDING_HINT_AFTER: Duration = Duration::from_secs(10);
const _: () = assert!(SERVING_PENDING_HINT_AFTER.as_secs() < CSR_ISSUE_TIMEOUT.as_secs());
/// First retry pause after a failed serving-certificate attempt (doubling).
const SERVING_RETRY_MIN: Duration = Duration::from_secs(1);
/// Largest retry pause after failed serving-certificate attempts.
const SERVING_RETRY_MAX: Duration = Duration::from_secs(300);

/// F-230: a TLS fatal `internal_error` alert record. While the endpoint has
/// no serving certificate it answers every `ClientHello` with this at once,
/// as upstream does (`pkg/kubelet/kubelet.go:962-967` v1.37.3: `GetCertificate`
/// fails with "no serving certificate available for the kubelet", so Go's
/// `crypto/tls` aborts the handshake with `alertInternalError`). The API
/// server's dial then fails at once ("error dialing backend: received fatal
/// alert: InternalError", plus the pending CSR it finds) instead of waiting
/// for its dial timeout on a socket nobody accepts on.
pub const NO_SERVING_CERT_ALERT: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x50];
/// Most connections being refused at once while pending (excess ones are
/// just closed).
const PENDING_REFUSALS_MAX: usize = 64;
/// How long a refused connection may take to send its `ClientHello`, and
/// then to close after the alert.
const PENDING_REFUSAL_IO: Duration = Duration::from_secs(2);

/// Where the endpoint stands (see [`super::AgentHandle::kubelet_endpoint`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EndpointState {
    /// No endpoint, and why (no client CA configured, or the node IP is not
    /// an address of this host).
    Disabled(String),
    /// Waiting for the first serving certificate.
    Pending,
    /// Serving on this address.
    Serving(SocketAddr),
    /// The last serving-certificate attempt failed (retried with backoff;
    /// an already serving endpoint keeps its current certificate).
    Failed(String),
}

/// Reserves `<ip>:<port>` (`0`: an ephemeral port) without accepting on it.
/// `None` when `ip` is not an address of this host.
///
/// # Errors
/// Any other bind failure (e.g. the port is in use).
pub(super) async fn reserve(ip: IpAddr, port: u16) -> Result<Option<TcpListener>, AgentError> {
    let addr = SocketAddr::new(ip, port);
    match TcpListener::bind(addr).await {
        Ok(l) => Ok(Some(l)),
        Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable => Ok(None),
        Err(e) => Err(agent_err(format!(
            "bind kubelet endpoint {addr} (--node-ip, --kubelet-port): {e}"
        ))),
    }
}

/// Reserves the `--kubelet-local-endpoint` listener beside `published`.
/// `None` when it is off, or when `published` is that address already.
///
/// # Errors
/// The endpoint it belongs to is disabled, or the bind failed.
pub(super) async fn reserve_local(
    enabled: bool,
    published: Option<&TcpListener>,
) -> Result<Option<TcpListener>, AgentError> {
    if !enabled {
        return Ok(None);
    }
    let failed = |e: String| agent_err(format!("--kubelet-local-endpoint: {e}"));
    let addr = published
        .ok_or_else(|| failed("this agent serves no kubelet endpoint".to_owned()))?
        .local_addr()
        .map_err(|e| failed(e.to_string()))?;
    let local = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, addr.port()));
    if addr == local {
        return Ok(None);
    }
    TcpListener::bind(local)
        .await
        .map(Some)
        .map_err(|e| failed(format!("bind {local}: {e}")))
}

/// The SANs a serving certificate of `node` at `ip` must carry exactly.
fn serving_sans(node: &str, ip: IpAddr) -> (Vec<String>, Vec<IpAddr>) {
    (vec![node.to_owned()], vec![ip])
}

/// Parses the leaf of `pem` and checks it is a kubelet serving certificate
/// of `node` at `ip`: subject `CN=system:node:<node>`, `O=system:nodes`, the
/// `serverAuth` EKU, not a CA, and SANs exactly DNS `<node>` + IP `<ip>`.
/// `issued_at` is `notBefore`.
///
/// # Errors
/// Unparseable PEM or any mismatch.
pub fn inspect_serving_cert(pem: &str, node: &str, ip: IpAddr) -> Result<CertInfo, AgentError> {
    Ok(serving_leaf(pem, node, ip)?.1)
}

fn serving_leaf(
    pem: &str,
    node: &str,
    ip: IpAddr,
) -> Result<(rk_authn::ParsedCertificate, CertInfo), AgentError> {
    let ders = decode_pem_all(pem, "CERTIFICATE").map_err(|e| agent_err(e.to_string()))?;
    let leaf = ders
        .first()
        .ok_or_else(|| agent_err("no certificate in PEM"))?;
    let cert = parse_certificate(leaf).map_err(|e| agent_err(e.to_string()))?;
    let want = format!("system:node:{node}");
    if cert.subject_cn.as_deref() != Some(want.as_str()) || cert.subject_orgs != ["system:nodes"] {
        return Err(agent_err(format!(
            "serving certificate subject is not CN={want}, O=system:nodes"
        )));
    }
    if !cert.has_server_auth_eku() || cert.is_ca() {
        return Err(agent_err(
            "serving certificate must carry the serverAuth EKU and not be a CA",
        ));
    }
    let (dns, ips) = serving_sans(node, ip);
    if cert.dns_names != dns || cert.ip_addresses != ips {
        return Err(agent_err(format!(
            "serving certificate SANs {:?} {:?} are not exactly {dns:?} {ips:?}",
            cert.dns_names, cert.ip_addresses
        )));
    }
    let info = CertInfo {
        serial_hex: hex(&cert.serial),
        not_before: cert.not_before_unix,
        not_after: cert.not_after_unix,
        issued_at: cert.not_before_unix,
    };
    Ok((cert, info))
}

/// [`inspect_serving_cert`] of a freshly issued certificate that must also
/// carry exactly `public_key` (the request's key) and be valid at `now`.
///
/// # Errors
/// Any mismatch.
pub fn verify_issued_serving_cert(
    pem: &str,
    node: &str,
    ip: IpAddr,
    public_key: &[u8],
    now: i64,
) -> Result<CertInfo, AgentError> {
    let (cert, mut info) = serving_leaf(pem, node, ip)?;
    if cert.subject_public_key != public_key {
        return Err(agent_err(
            "issued serving certificate does not carry the requested public key",
        ));
    }
    if now < info.not_before || now > info.not_after {
        return Err(agent_err(format!(
            "issued serving certificate is not valid now ({now} outside [{}, {}])",
            info.not_before, info.not_after
        )));
    }
    info.issued_at = now;
    Ok(info)
}

/// A serving certificate chain + key ready for TLS.
struct ServingPair {
    chain: Vec<CertificateDer<'static>>,
    key: Zeroizing<Vec<u8>>,
    info: CertInfo,
}

impl ServingPair {
    /// Splits a combined `0600` PEM (certificate chain, then the PKCS#8 key).
    fn from_pem(pem: &str, info: CertInfo) -> Result<Self, AgentError> {
        let chain = decode_pem_all(pem, "CERTIFICATE")
            .map_err(|e| agent_err(format!("serving certificate: {e}")))?
            .into_iter()
            .map(CertificateDer::from)
            .collect::<Vec<_>>();
        let key = decode_pem_single_secret(pem, "PRIVATE KEY")
            .map_err(|e| agent_err(format!("serving key: {e}")))?;
        Ok(Self { chain, key, info })
    }

    fn key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key.to_vec()))
    }
}

/// Checks that `pair` can serve as this node's endpoint at `ip`: its key
/// matches the leaf, and the chain verifies against `serving_ca` (the
/// cluster CA the API server trusts for kubelets) for `serverAuth` and the
/// IP SAN `ip` at `now` (unix seconds).
///
/// # Errors
/// A key / leaf mismatch, an unusable trust anchor, or a chain that does
/// not verify.
fn verify_serving_pair(
    pair: &ServingPair,
    serving_ca: &[Vec<u8>],
    ip: IpAddr,
    now: i64,
) -> Result<(), AgentError> {
    ReloadableServingCert::new(pair.chain.clone(), pair.key())
        .map_err(|e| agent_err(format!("serving key does not match its certificate: {e}")))?;
    verify_serving_chain(&pair.chain, serving_ca, ip, now)
}

/// Checks that `chain` verifies against `serving_ca` for `serverAuth` and the
/// IP SAN `ip` at `now`.
fn verify_serving_chain(
    chain: &[CertificateDer<'static>],
    serving_ca: &[Vec<u8>],
    ip: IpAddr,
    now: i64,
) -> Result<(), AgentError> {
    use rustls::client::danger::ServerCertVerifier as _;
    let mut roots = rustls::RootCertStore::empty();
    for der in serving_ca {
        roots
            .add(CertificateDer::from(der.clone()))
            .map_err(|e| agent_err(format!("serving trust anchor: {e}")))?;
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier =
        rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(|e| agent_err(format!("serving trust anchor: {e}")))?;
    let (leaf, intermediates) = chain
        .split_first()
        .ok_or_else(|| agent_err("serving certificate chain is empty"))?;
    let at = UnixTime::since_unix_epoch(Duration::from_secs(u64::try_from(now).unwrap_or(0)));
    verifier
        .verify_server_cert(
            leaf,
            intermediates,
            &ServerName::IpAddress(ip.into()),
            &[],
            at,
        )
        .map_err(|e| {
            agent_err(format!(
                "serving certificate does not verify against the cluster CA for {ip}: {e}"
            ))
        })?;
    Ok(())
}

/// The on-disk serving certificate when it still matches `node` at `ip`,
/// verifies against `serving_ca` ([`verify_serving_pair`]) and stays valid
/// for at least [`SERVING_MIN_REMAINING_SECS`]; anything else (absent,
/// another node / IP / CA, a mismatched key, expiring, malformed) is `None`
/// and replaced. A non-private file is refused (see `read_private_file`).
fn load_serving_cert(
    data_dir: &Path,
    node: &str,
    ip: IpAddr,
    serving_ca: &[Vec<u8>],
) -> Result<Option<ServingPair>, AgentError> {
    let (dir, pki_dir) = open_pki_dir(data_dir)?;
    let Some((pem, _mtime)) = read_private_file(&dir, &pki_dir, SERVING_CERT_FILE)? else {
        return Ok(None);
    };
    let now = unix_now();
    let Ok(info) = inspect_serving_cert(&pem, node, ip) else {
        return Ok(None);
    };
    if info.not_before > now || info.not_after.saturating_sub(now) < SERVING_MIN_REMAINING_SECS {
        return Ok(None);
    }
    let Ok(pair) = ServingPair::from_pem(&pem, info) else {
        return Ok(None);
    };
    Ok(verify_serving_pair(&pair, serving_ca, ip, now)
        .is_ok()
        .then_some(pair))
}

/// Atomically installs certificate + key as ONE `0600` PEM
/// ([`SERVING_CERT_FILE`]).
fn install_serving_cert(data_dir: &Path, cert_pem: &str, key_pem: &str) -> Result<(), AgentError> {
    let (dir, pki_dir) = open_pki_dir(data_dir)?;
    let combined = combined_pem(cert_pem, key_pem);
    write_private_file(&dir, &pki_dir, SERVING_CERT_FILE, combined.as_bytes())
}

/// The first CSR condition that ends a request without a certificate.
fn rejection(csr: &CertificateSigningRequest) -> Option<String> {
    csr.status
        .conditions
        .iter()
        .find(|c| (c.type_ == "Denied" || c.type_ == "Failed") && c.status == "True")
        .map(|c| format!("{}: {} {}", c.type_, c.reason, c.message))
}

/// Requests a kubelet serving certificate for `node` at `ip` as the node
/// itself (see the module docs) and waits for it
/// ([`await_serving_certificate`]). Nothing is persisted.
///
/// # Errors
/// A failed create, a `Denied` / `Failed` / deleted request, or an issued
/// certificate failing verification.
pub async fn request_serving_certificate<C: RkClient>(
    client: &C,
    node: &str,
    ip: IpAddr,
    expiration: Option<Duration>,
) -> Result<super::IssuedCert, AgentError> {
    let (dns, ips) = serving_sans(node, ip);
    let generated = generate_node_serving_csr(node, &dns, &ips)
        .map_err(|e| agent_err(format!("generate serving CSR: {e}")))?;
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut name = format!("node-serving-{node}-{nanos:x}");
    if name.len() > 253 {
        name = format!("node-serving-{nanos:x}");
    }
    let mut csr = CertificateSigningRequest::default();
    csr.metadata.name.clone_from(&name);
    csr.spec = CertificateSigningRequestSpec {
        request: Some(generated.csr_pem.clone().into_bytes()),
        signer_name: SIGNER_KUBELET_SERVING.to_owned(),
        expiration_seconds: expiration.map(|d| i32::try_from(d.as_secs()).unwrap_or(i32::MAX)),
        usages: vec![
            usages::DIGITAL_SIGNATURE.to_owned(),
            usages::SERVER_AUTH.to_owned(),
        ],
        ..CertificateSigningRequestSpec::default()
    };
    client
        .create_typed(&enroll_ctx(), &Kube::new(csr), &CreateOptions::default())
        .await
        .map_err(|e| agent_err(format!("create serving CSR {name}: {e}")))?;
    let pem = Box::pin(await_serving_certificate(client, &name)).await?;
    let info = verify_issued_serving_cert(&pem, node, ip, &generated.public_key, unix_now())
        .map_err(|e| agent_err(format!("serving CSR {name}: {e}")))?;
    Ok(super::IssuedCert {
        cert_pem: pem,
        key_pem: generated.key_pem,
        info,
    })
}

/// Waits until the serving request `name` is issued and returns its
/// certificate PEM: polls fast for [`CSR_ISSUE_TIMEOUT`], then every
/// [`SERVING_SLOW_POLL`] (a pending request is never re-submitted, so its
/// key is kept). A failed GET is retried on the SAME request with backoff
/// up to [`SERVING_SLOW_POLL`]; only a confirmed `404` or a `Denied` /
/// `Failed` condition ends the wait.
///
/// # Errors
/// The request was deleted, denied or failed, or its certificate is not
/// UTF-8.
pub async fn await_serving_certificate<C: RkClient>(
    client: &C,
    name: &str,
) -> Result<String, AgentError> {
    let ctx = enroll_ctx();
    let started = tokio::time::Instant::now();
    let fast_until = started + CSR_ISSUE_TIMEOUT;
    let mut hinted = false;
    let mut error_pause = CSR_POLL_INTERVAL;
    loop {
        let got: CsrObj = match client
            .get_typed(&ctx, NamespaceScope::Cluster, name, &GetOptions::default())
            .await
        {
            Ok(got) => got,
            Err(e) if e.is_not_found() => {
                return Err(agent_err(format!("serving CSR {name} was deleted: {e}")));
            }
            Err(_transient) => {
                tokio::time::sleep(error_pause).await;
                error_pause = error_pause.saturating_mul(2).min(SERVING_SLOW_POLL);
                continue;
            }
        };
        error_pause = CSR_POLL_INTERVAL;
        if let Some(why) = rejection(&got.0) {
            return Err(agent_err(format!("serving CSR {name} {why}")));
        }
        if let Some(cert) = got.0.status.certificate.filter(|c| !c.is_empty()) {
            return String::from_utf8(cert)
                .map_err(|e| agent_err(format!("serving CSR {name}: not UTF-8: {e}")));
        }
        if !hinted && started.elapsed() >= SERVING_PENDING_HINT_AFTER {
            hinted = true;
            rustkube_server_single::log::warn(
                "kubelet-endpoint",
                "serving_csr_pending",
                format!(
                    "csr={} hint={}",
                    rustkube_server_single::log::quote_value(name),
                    rustkube_server_single::log::quote_value(&pending_hint(name))
                ),
            );
        }
        let pause = if tokio::time::Instant::now() < fast_until {
            CSR_POLL_INTERVAL
        } else {
            SERVING_SLOW_POLL
        };
        tokio::time::sleep(pause).await;
    }
}

/// F-152: what a pending serving request blocks and the one command that
/// unblocks it (logged once while [`await_serving_certificate`] waits).
#[must_use]
pub fn pending_hint(name: &str) -> String {
    format!(
        "serving CSR {name} waits for a cluster admin: until it is approved, kubectl logs / exec \
         / attach / port-forward for pods on this node fail with \"error dialing backend\". \
         Check its SANs (`kubectl get csr {name} -o yaml`), then run `kubectl certificate \
         approve {name}`"
    )
}

/// Why a `--bootstrap-kubeconfig` / `--kubeconfig` agent without
/// `--client-ca-file` has no kubelet endpoint.
pub const NO_CLIENT_CA: &str = "no --client-ca-file: a --bootstrap-kubeconfig / --kubeconfig \
     agent never trusts the API server's CA for kubelet clients";
/// Why a `--bootstrap-kubeconfig` / `--kubeconfig` agent without an
/// explicit `--kubelet-port` has no kubelet endpoint.
pub const NO_KUBELET_PORT: &str = "no --kubelet-port: a --bootstrap-kubeconfig / --kubeconfig \
     agent serves the kubelet endpoint only on an explicit port";

/// The kubelet endpoint's client CA file (inbound client certificates must
/// chain to it) and port, or why there is no endpoint:
/// * bootstrap-token mode: `--client-ca-file`, else its `--ca-cert`, on
///   `--kubelet-port` (default [`DEFAULT_KUBELET_PORT`]);
/// * `--bootstrap-kubeconfig` / `--kubeconfig`: only with BOTH an explicit
///   `--kubelet-port` and `--client-ca-file` (the CA trusted for the API
///   server is never reused to authenticate clients; [`NO_CLIENT_CA`],
///   [`NO_KUBELET_PORT`]).
///
/// # Errors
/// Why there is no endpoint.
pub fn endpoint_plan(
    src: &BootstrapSource,
    client_ca_file: Option<&Path>,
    kubelet_port: Option<u16>,
) -> Result<(PathBuf, u16), &'static str> {
    match src {
        BootstrapSource::Token { ca_cert, .. } | BootstrapSource::TokenFile { ca_cert, .. } => {
            Ok((
                client_ca_file.unwrap_or(ca_cert.as_path()).to_path_buf(),
                kubelet_port.unwrap_or(DEFAULT_KUBELET_PORT),
            ))
        }
        BootstrapSource::Kubeconfig(_) | BootstrapSource::NodeKubeconfig(_) => {
            match (client_ca_file, kubelet_port) {
                (None, _) => Err(NO_CLIENT_CA),
                (Some(_), None) => Err(NO_KUBELET_PORT),
                (Some(file), Some(port)) => Ok((file.to_path_buf(), port)),
            }
        }
    }
}

/// The CA certificates (DER, PEM or raw DER file) in `path`.
///
/// # Errors
/// An unreadable or oversized file, or no / an invalid certificate.
pub fn ca_file_ders(path: &Path) -> Result<Vec<Vec<u8>>, AgentError> {
    ca_ders(read_ca_file(path)?)
}

/// The serving trust anchor: the cluster CA certificates (DER) the agent's
/// credential source pins for the API server, which also signs kubelet
/// serving certificates (the API server verifies them against it).
///
/// # Errors
/// An unreadable CA, no certificate, or a source that pins no CA (WebPKI
/// roots / insecure): no serving certificate could be verified.
pub(super) fn serving_ca_ders(src: &BootstrapSource) -> Result<Vec<Vec<u8>>, AgentError> {
    pinned_ca_ders(src)?.ok_or_else(|| {
        agent_err(
            "the credential pins no cluster CA: the kubelet serving certificate cannot be \
             verified",
        )
    })
}

/// The ONE loader of the cluster CA the credential pins (F-160): the API
/// server balancer's probes and every agent API client trust exactly these
/// certificates, read once under [`MAX_CERT_FILE_BYTES`]
/// ([`super::server_lb::ApiRoute::apply`] hands them to the clients, which
/// never re-read the file under another bound). `None`: the credential pins
/// no CA (WebPKI roots / insecure).
///
/// # Errors
/// An unreadable, oversized or invalid CA: never a silent fallback.
pub(super) fn pinned_ca_ders(src: &BootstrapSource) -> Result<Option<Vec<Vec<u8>>>, AgentError> {
    let trust = match src {
        BootstrapSource::Token { ca_cert, .. } | BootstrapSource::TokenFile { ca_cert, .. } => {
            CaTrust::File(ca_cert.clone())
        }
        BootstrapSource::Kubeconfig(p) | BootstrapSource::NodeKubeconfig(p) => {
            RemoteClientConfig::from_kubeconfig_file(p)
                .map_err(|e| agent_err(format!("kubeconfig {}: {e}", p.display())))?
                .ca_trust
        }
    };
    let raw = match trust {
        CaTrust::Pem(pem) => pem,
        CaTrust::Der(ders) => return non_empty(ders).map(Some),
        CaTrust::File(path) => read_ca_file(&path)?,
        CaTrust::WebPkiRoots | CaTrust::InsecureSkipVerify => return Ok(None),
    };
    ca_ders(raw).map(Some)
}

/// Certificates of a PEM bundle or a single raw DER certificate.
fn ca_ders(raw: Vec<u8>) -> Result<Vec<Vec<u8>>, AgentError> {
    match core::str::from_utf8(&raw) {
        Ok(text) if text.contains("-----BEGIN") => non_empty(
            decode_pem_all(text, "CERTIFICATE")
                .map_err(|e| agent_err(format!("cluster CA: {e}")))?,
        ),
        _ => non_empty(vec![raw]),
    }
}

fn non_empty(ders: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>, AgentError> {
    if ders.is_empty() {
        return Err(agent_err("cluster CA: no certificate"));
    }
    for d in &ders {
        parse_certificate(d).map_err(|e| agent_err(format!("cluster CA: {e}")))?;
    }
    Ok(ders)
}

fn read_ca_file(path: &Path) -> Result<Vec<u8>, AgentError> {
    use std::io::Read as _;
    let file = std::fs::File::open(path)
        .map_err(|e| agent_err(format!("cluster CA {}: {e}", path.display())))?;
    let mut raw = Vec::new();
    file.take(MAX_CERT_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| agent_err(format!("cluster CA {}: {e}", path.display())))?;
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > MAX_CERT_FILE_BYTES {
        return Err(agent_err(format!(
            "cluster CA {} exceeds {MAX_CERT_FILE_BYTES} bytes",
            path.display()
        )));
    }
    Ok(raw)
}

/// Authenticates ONLY an X.509 client certificate chaining to the cluster
/// CA (`clientAuth` EKU, valid now); bearer tokens are refused (`401`).
pub struct ClientCertAuthenticator(X509Authenticator);

impl core::fmt::Debug for ClientCertAuthenticator {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ClientCertAuthenticator")
    }
}

impl ClientCertAuthenticator {
    /// Trusts exactly the `ca` certificates (DER).
    ///
    /// # Errors
    /// An invalid CA certificate.
    pub fn new(ca: &[Vec<u8>]) -> Result<Self, AgentError> {
        let refs: Vec<&[u8]> = ca.iter().map(Vec::as_slice).collect();
        let bundle =
            CaBundle::from_der_certs(&refs).map_err(|e| agent_err(format!("cluster CA: {e}")))?;
        Ok(Self(X509Authenticator::new(bundle)))
    }
}

impl KubeletAuthenticator for ClientCertAuthenticator {
    fn authenticate(&self, creds: &Credentials<'_>) -> Result<Identity, String> {
        let Some((leaf, intermediates)) = creds.client_cert_chain.split_first() else {
            return Err(if creds.authorization_header.is_some() {
                "bearer tokens are not accepted by this kubelet: present a client certificate"
                    .to_owned()
            } else {
                "a client certificate is required".to_owned()
            });
        };
        // F-244: through the TLS connection's memo when the listener hands
        // one (exact chain, CA snapshot and validity window; failures are
        // never memoized), like the API server and the embedded node.
        match creds.x509_cache {
            Some(memo) => self.0.authenticate_der_cached(
                memo,
                leaf,
                intermediates,
                &SystemClock,
                core::convert::identity,
            ),
            None => self.0.authenticate_der(leaf, intermediates, &SystemClock),
        }
        .map_err(|e| e.to_string())
    }
}

/// The `SubjectAccessReview` of `identity` performing `attrs`.
#[must_use]
pub fn kubelet_sar(identity: &Identity, attrs: &AuthzAttrs<'_>) -> SubjectAccessReview {
    SubjectAccessReview {
        spec: SubjectAccessReviewSpec {
            user: identity.username.clone(),
            uid: identity.uid.clone(),
            groups: identity.groups.clone(),
            extra: (!identity.extra.is_empty()).then(|| {
                identity
                    .extra
                    .iter()
                    .map(|(k, v)| (k.clone(), Some(v.clone())))
                    .collect()
            }),
            resource_attributes: Some(Box::new(ResourceAttributes {
                verb: attrs.verb.to_owned(),
                version: "v1".to_owned(),
                resource: "nodes".to_owned(),
                subresource: attrs.subresource.to_owned(),
                name: attrs.node_name.to_owned(),
                ..ResourceAttributes::default()
            })),
            ..SubjectAccessReviewSpec::default()
        },
        ..SubjectAccessReview::default()
    }
}

/// Everything the endpoint task needs (see [`spawn`]).
#[derive(Clone)]
pub(super) struct EndpointParams {
    pub(super) node: String,
    pub(super) ip: IpAddr,
    pub(super) data_dir: PathBuf,
    pub(super) fraction: f64,
    pub(super) expiration: Option<Duration>,
    pub(super) client: RemoteClient,
    /// Trust anchors inbound client certificates must chain to.
    pub(super) client_ca: Vec<Vec<u8>>,
    /// Trust anchors this endpoint's own serving certificate must chain to.
    pub(super) serving_ca: Vec<Vec<u8>>,
    pub(super) runtime: NodeRuntime,
    pub(super) usage: UsageMode,
    pub(super) pods: KubeletPodLookup,
    pub(super) log_root: PathBuf,
    /// Replaces the node's own `/metrics/cadvisor` source.
    pub(super) cadvisor: Option<Arc<dyn CadvisorStatsSource>>,
    /// The `/configz` document of the agent's kubelet
    /// (`rustkube_server_single::kubelet_configz::render`).
    pub(super) configz: Vec<u8>,
    /// The identity files of `--kubelet-config` (see the module docs).
    pub(super) files: Option<rk_kubelet::config::ServingFiles>,
    /// Serve node log queries (`--enable-system-log-query`).
    pub(super) node_log_query: bool,
    /// Memory-footprint tuning preset (`--memory-profile`).
    pub(super) memory_profile: rustkube_server_single::config::MemoryProfile,
}

/// The current serving pair: the on-disk one when still usable, else a
/// freshly requested one, verified ([`verify_serving_pair`]) BEFORE it is
/// installed (and served).
async fn obtain(p: &EndpointParams, reuse: bool) -> Result<ServingPair, AgentError> {
    if reuse {
        let (dir, node, ip, ca) = (
            p.data_dir.clone(),
            p.node.clone(),
            p.ip,
            p.serving_ca.clone(),
        );
        if let Some(pair) = blocking(move || load_serving_cert(&dir, &node, ip, &ca)).await? {
            return Ok(pair);
        }
    }
    let issued = Box::pin(request_serving_certificate(
        &p.client,
        &p.node,
        p.ip,
        p.expiration,
    ))
    .await?;
    let pair = ServingPair::from_pem(
        &combined_pem(&issued.cert_pem, &issued.key_pem),
        issued.info,
    )?;
    verify_serving_pair(&pair, &p.serving_ca, p.ip, unix_now())?;
    let (dir, cert_pem, key_pem) = (p.data_dir.clone(), issued.cert_pem, issued.key_pem);
    blocking(move || install_serving_cert(&dir, &cert_pem, &key_pem)).await?;
    Ok(pair)
}

/// Sleeps `d` unless shutdown comes first (`false` then).
async fn pause(d: Duration, shutdown: &mut ShutdownSignal) -> bool {
    tokio::select! {
        () = shutdown.cancelled() => false,
        () = tokio::time::sleep(d) => true,
    }
}

fn next_backoff(cur: Duration) -> Duration {
    cur.saturating_mul(2).min(SERVING_RETRY_MAX)
}

/// Starts the endpoint task on `listener`, and on `local`
/// (`--kubelet-local-endpoint`): obtains the first serving identity (retrying
/// with backoff), serves, and renews it until `shutdown`, then drains the
/// server. Its state is published on the returned channel.
pub(super) fn spawn(
    p: EndpointParams,
    listener: TcpListener,
    local: Option<TcpListener>,
    mut shutdown: ShutdownSignal,
) -> (JoinHandle<()>, watch::Receiver<EndpointState>) {
    let (tx, rx) = watch::channel(EndpointState::Pending);
    let task = tokio::spawn(async move {
        match (p.files.clone(), local) {
            (Some(files), Some(local)) => {
                let (cluster_tx, cluster) = watch::channel(EndpointState::Pending);
                let (local_tx, local_state) = watch::channel(EndpointState::Pending);
                let mut local_stop = shutdown.clone();
                tokio::join!(
                    serve_files(p.clone(), files, local, false, local_tx, &mut local_stop),
                    serve_cluster(p, listener, None, cluster_tx, shutdown),
                    merge_states(cluster, local_state, &tx),
                );
            }
            (Some(files), None) => {
                serve_files(p, files, listener, true, tx, &mut shutdown).await;
            }
            (None, local) => serve_cluster(p, listener, local, tx, shutdown).await,
        }
    });
    (task, rx)
}

/// The state of two listeners as one: the published one's, unless only the
/// local one failed.
fn merged_state(published: &EndpointState, local: &EndpointState) -> EndpointState {
    match (published, local) {
        (EndpointState::Failed(_), _) => published.clone(),
        (_, EndpointState::Failed(e)) => EndpointState::Failed(format!("local endpoint: {e}")),
        _ => published.clone(),
    }
}

/// Publishes [`merged_state`] on `tx` until both listeners stop.
async fn merge_states(
    mut published: watch::Receiver<EndpointState>,
    mut local: watch::Receiver<EndpointState>,
    tx: &watch::Sender<EndpointState>,
) {
    let (mut published_open, mut local_open) = (true, true);
    loop {
        let next = merged_state(&published.borrow_and_update(), &local.borrow_and_update());
        tx.send_if_modified(|state| {
            let changed = *state != next;
            *state = next;
            changed
        });
        tokio::select! {
            r = published.changed(), if published_open => published_open = r.is_ok(),
            r = local.changed(), if local_open => local_open = r.is_ok(),
            else => return,
        }
    }
}

async fn serve_cluster(
    p: EndpointParams,
    listener: TcpListener,
    local: Option<TcpListener>,
    tx: watch::Sender<EndpointState>,
    mut shutdown: ShutdownSignal,
) {
    let Some((handle, serving, mut info)) = start(&p, listener, local, &tx, &mut shutdown).await
    else {
        return;
    };
    let mut retry = SERVING_RETRY_MIN;
    // `Some` after a failed rotation: retry then (the current
    // certificate keeps serving meanwhile).
    let mut retry_in: Option<Duration> = None;
    loop {
        let due = retry_in
            .take()
            .unwrap_or_else(|| {
                rotation_deadline(info.issued_at, info.not_after, p.fraction)
                    .duration_since(SystemTime::now())
                    .unwrap_or(Duration::ZERO)
            })
            .max(super::MIN_ROTATION_INTERVAL);
        if !pause(due, &mut shutdown).await {
            break;
        }
        let rotated = tokio::select! {
            () = shutdown.cancelled() => break,
            r = Box::pin(obtain(&p, false)) => r,
        };
        match rotated.and_then(|pair| {
            serving
                .replace(pair.chain.clone(), pair.key())
                .map_err(|e| agent_err(format!("rotate serving certificate: {e}")))?;
            Ok(pair.info)
        }) {
            Ok(next) => {
                info = next;
                retry = SERVING_RETRY_MIN;
                tx.send_replace(EndpointState::Serving(handle.local_addr()));
            }
            Err(e) => {
                tx.send_replace(EndpointState::Failed(e.to_string()));
                retry_in = Some(retry);
                retry = next_backoff(retry);
            }
        }
    }
    handle.shutdown().await;
}

/// The TLS material presenting `chain` and trusting exactly `client_ca` for
/// client certificates, with the authenticator that matches it.
fn identity(
    client: &RemoteClient,
    client_ca: &[Vec<u8>],
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<(TlsMaterial, Arc<dyn KubeletAuthenticator>), AgentError> {
    let authn = Arc::new(WebhookAuthenticator::new(
        ClientCertAuthenticator::new(client_ca)?,
        ApiReviewer(client.clone()),
    )?);
    let tls = TlsMaterial {
        cert_chain: chain,
        key,
        client_ca: client_ca
            .iter()
            .map(|d| CertificateDer::from(d.clone()))
            .collect(),
    };
    Ok((tls, authn))
}

/// The endpoint server presenting `pair` (rotatable), trusting exactly the
/// client CA for client certificates, reviewing bearer tokens (TokenReview)
/// and authorizing (SubjectAccessReview) through the API server, cached.
fn build_server(
    p: &EndpointParams,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<(KubeletServer, Arc<ReloadableServingCert>), AgentError> {
    let serving = Arc::new(
        ReloadableServingCert::new(chain.clone(), key.clone_key())
            .map_err(|e| agent_err(format!("serving certificate: {e}")))?,
    );
    let (tls, authn) = identity(&p.client, &p.client_ca, chain, key)?;
    let authz: Arc<dyn KubeletAuthorizer> =
        Arc::new(CachedSarAuthorizer::new(ApiReviewer(p.client.clone())));
    let server = node_kubelet_server(
        NodeKubeletSources {
            node_name: &p.node,
            data_dir: &p.data_dir,
            usage: p.usage.clone(),
            runtime: p.runtime.clone(),
            pods: p.pods.clone(),
            log_root: p.log_root.clone(),
        },
        tls,
        authn,
        authz,
    )
    .map_err(|e| agent_err(format!("kubelet endpoint: {e}")))?
    .with_limits(p.memory_profile.kubelet_streaming_limits())
    .with_serving_cert(Arc::clone(&serving))
    .with_configz(p.configz.clone());
    let server = match &p.cadvisor {
        Some(source) => server.with_cadvisor(Arc::clone(source)),
        None => server,
    };
    let server = if p.node_log_query {
        server.with_node_log_query(rk_kubelet_streaming::NodeLogQuery::default())
    } else {
        server
    };
    Ok((server, serving))
}

// File-backed identities replace the verifier and the request authenticator
// together. Never fall back to the cluster CA on a failed client CA reload.
#[derive(Eq, PartialEq)]
struct FileIdentity {
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    ca: Vec<Vec<u8>>,
}

impl FileIdentity {
    fn read(
        files: &rk_kubelet::config::ServingFiles,
        default_ca: &[Vec<u8>],
    ) -> Result<Self, AgentError> {
        use rustls_pki_types::pem::PemObject as _;
        let chain = ca_file_ders(&files.cert)?
            .into_iter()
            .map(CertificateDer::from)
            .collect::<Vec<_>>();
        let bytes = Zeroizing::new(read_ca_file(&files.key)?);
        let key = PrivateKeyDer::from_pem_slice(&bytes)
            .map_err(|e| agent_err(format!("TLS key: {e}")))?;
        let ca = match &files.client_ca {
            Some(path) => ca_file_ders(path)?,
            None => default_ca.to_vec(),
        };
        // A key written before or after its certificate does not match it.
        ReloadableServingCert::new(chain.clone(), key.clone_key())
            .map_err(|e| agent_err(format!("{}: {e}", files.cert.display())))?;
        ClientCertAuthenticator::new(&ca)?;
        Ok(Self { chain, key, ca })
    }
}

/// Refuses to start with `tlsCertFile` where no endpoint (`enabled`) serves it,
/// or with files it could not serve.
///
/// # Errors
/// As above.
pub(super) async fn check_serving(
    kubelet: &rk_kubelet::KubeletConfig,
    enabled: bool,
) -> Result<(), AgentError> {
    let Some(files) = kubelet.serving_files.clone() else {
        return Ok(());
    };
    if !enabled {
        return Err(agent_err(
            "--kubelet-config sets tlsCertFile, but this agent serves no kubelet endpoint",
        ));
    }
    blocking(move || check_files(&files))
        .await
        .map_err(|e| agent_err(format!("--kubelet-config: {e}")))
}

/// Refuses identity files the endpoint could not serve with.
///
/// # Errors
/// An unreadable or invalid file, or a key that is not the certificate's.
fn check_files(files: &rk_kubelet::config::ServingFiles) -> Result<(), AgentError> {
    FileIdentity::read(files, &[]).map(drop)
}

/// How often the identity files are read again.
const FILE_RELOAD_INTERVAL: Duration = Duration::from_secs(1);

/// Reads `files` on a blocking thread.
async fn read_files(
    files: &rk_kubelet::config::ServingFiles,
    default_ca: &[Vec<u8>],
) -> Result<FileIdentity, AgentError> {
    let (files, ca) = (files.clone(), default_ca.to_vec());
    blocking(move || FileIdentity::read(&files, &ca)).await
}

/// Logs and publishes why the identity files cannot be used, once per cause.
fn report_files(
    tx: &watch::Sender<EndpointState>,
    last: &mut Option<String>,
    error: String,
    serving: bool,
) {
    if last.as_ref() == Some(&error) {
        return;
    }
    let action = if serving {
        "keeping the previous identity"
    } else {
        "refusing connections"
    };
    rustkube_server_single::log::warn(
        "kubelet-endpoint",
        "identity_files_rejected",
        format!("{action}: {error}"),
    );
    tx.send_replace(EndpointState::Failed(error.clone()));
    *last = Some(error);
}

/// Warns when an API server verifying kubelet certificates, as RustKube's
/// does, would refuse `identity` on the published listener.
fn warn_if_untrusted(p: &EndpointParams, identity: &FileIdentity) {
    if let Err(e) = verify_serving_chain(&identity.chain, &p.serving_ca, p.ip, unix_now()) {
        rustkube_server_single::log::warn(
            "kubelet-endpoint",
            "identity_files_not_cluster_signed",
            format!(
                "tlsCertFile: {e}. An API server verifying kubelet certificates cannot reach this \
                 node (logs, exec, port-forward); --kubelet-local-endpoint keeps the files on \
                 127.0.0.1"
            ),
        );
    }
}

/// Serves `files` on `listener`, following their changes. `published`: this
/// is the address the Node advertises.
async fn serve_files(
    p: EndpointParams,
    files: rk_kubelet::config::ServingFiles,
    listener: TcpListener,
    published: bool,
    tx: watch::Sender<EndpointState>,
    shutdown: &mut ShutdownSignal,
) {
    let mut last_error = None;
    // The start checked the files, but they may have changed since.
    let (mut current, server) = loop {
        let built = read_files(&files, &p.client_ca).await.and_then(|current| {
            let mut p = p.clone();
            p.client_ca.clone_from(&current.ca);
            let (server, _) = build_server(&p, current.chain.clone(), current.key.clone_key())?;
            Ok((current, server))
        });
        match built {
            Ok(ready) => break ready,
            Err(e) => report_files(&tx, &mut last_error, e.to_string(), false),
        }
        tokio::select! {
            more = pause(FILE_RELOAD_INTERVAL, shutdown) => if !more { return },
            never = refuse_while_pending(&listener) => match never {},
        }
    };
    let handle = match server.serve_on(listener) {
        Ok(handle) => handle,
        Err(e) => return report_files(&tx, &mut last_error, e.to_string(), false),
    };
    if published {
        warn_if_untrusted(&p, &current);
    }
    last_error = None;
    tx.send_replace(EndpointState::Serving(handle.local_addr()));
    while pause(FILE_RELOAD_INTERVAL, shutdown).await {
        let loaded = read_files(&files, &p.client_ca).await.and_then(|next| {
            if next == current {
                return Ok(None);
            }
            let (tls, authn) = identity(
                &p.client,
                &next.ca,
                next.chain.clone(),
                next.key.clone_key(),
            )?;
            handle
                .replace_identity(tls, authn)
                .map_err(|e| agent_err(e.to_string()))?;
            Ok(Some(next))
        });
        match loaded {
            Ok(next) => {
                if let Some(next) = next {
                    rustkube_server_single::log::info(
                        "kubelet-endpoint",
                        "identity_files_reloaded",
                        format!("tlsCertFile={}", files.cert.display()),
                    );
                    if published {
                        warn_if_untrusted(&p, &next);
                    }
                    current = next;
                }
                if last_error.take().is_some() {
                    tx.send_replace(EndpointState::Serving(handle.local_addr()));
                }
            }
            // A writer may be half way through: the last good set serves on.
            Err(e) => report_files(&tx, &mut last_error, e.to_string(), true),
        }
    }
    handle.shutdown().await;
}

/// F-230: until the first serving certificate is installed, answers every
/// connection on `listener` with [`NO_SERVING_CERT_ALERT`] (after reading
/// its `ClientHello`, so the close never resets the connection under the
/// alert). No TLS session is ever established and nothing else is sent.
/// Runs until dropped.
pub(super) async fn refuse_while_pending(listener: &TcpListener) -> core::convert::Infallible {
    let slots = Arc::new(tokio::sync::Semaphore::new(PENDING_REFUSALS_MAX));
    loop {
        let Ok((conn, _peer)) = listener.accept().await else {
            // e.g. out of file descriptors: retry shortly.
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
            continue;
        };
        // PERF-ALLOW(spawn-in-loop): TCP accept loop bounded by PENDING_REFUSALS_MAX Semaphore above.
        tokio::spawn(async move {
            refuse_one(conn).await;
            drop(slot);
        });
    }
}

async fn refuse_one(mut conn: TcpStream) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut buf = [0_u8; 2048];
    if tokio::time::timeout(PENDING_REFUSAL_IO, conn.read(&mut buf))
        .await
        .is_err()
    {
        return;
    }
    if conn.write_all(&NO_SERVING_CERT_ALERT).await.is_err() {
        return;
    }
    drop(conn.shutdown().await);
    let drain = async { while matches!(conn.read(&mut buf).await, Ok(n) if n > 0) {} };
    drop(tokio::time::timeout(PENDING_REFUSAL_IO, drain).await);
}

/// The first serving pair (with backoff); `None` on shutdown.
async fn first_pair(
    p: &EndpointParams,
    tx: &watch::Sender<EndpointState>,
    shutdown: &mut ShutdownSignal,
) -> Option<ServingPair> {
    let mut retry = SERVING_RETRY_MIN;
    loop {
        let got = tokio::select! {
            () = shutdown.cancelled() => return None,
            r = Box::pin(obtain(p, true)) => r,
        };
        match got {
            Ok(pair) => return Some(pair),
            Err(e) => {
                tx.send_replace(EndpointState::Failed(e.to_string()));
                if !pause(retry, shutdown).await {
                    return None;
                }
                retry = next_backoff(retry);
            }
        }
    }
}

/// Obtains the first certificate (with backoff; meanwhile every connection
/// is refused at once, [`refuse_while_pending`]), builds and starts the
/// server. `None` on shutdown or a non-retryable server construction error.
async fn start(
    p: &EndpointParams,
    listener: TcpListener,
    local: Option<TcpListener>,
    tx: &watch::Sender<EndpointState>,
    shutdown: &mut ShutdownSignal,
) -> Option<(ServerHandle, Arc<ReloadableServingCert>, CertInfo)> {
    let pair = tokio::select! {
        pair = Box::pin(first_pair(p, tx, shutdown)) => pair?,
        never = refuse_while_pending(&listener) => match never {},
        never = async {
            match &local {
                Some(local) => refuse_while_pending(local).await,
                None => core::future::pending().await,
            }
        } => match never {},
    };
    let (server, serving) = match build_server(p, pair.chain.clone(), pair.key()) {
        Ok(b) => b,
        Err(e) => {
            tx.send_replace(EndpointState::Failed(e.to_string()));
            return None;
        }
    };
    match server.serve_on_listeners(std::iter::once(listener).chain(local).collect()) {
        Ok(handle) => {
            tx.send_replace(EndpointState::Serving(handle.local_addr()));
            Some((handle, serving, pair.info))
        }
        Err(e) => {
            tx.send_replace(EndpointState::Failed(format!(
                "serve kubelet endpoint: {e}"
            )));
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ca() -> rk_authn::ClusterCa {
        rk_authn::ClusterCa::generate(&rk_authn::CaBootstrapConfig::default(), &SystemClock)
            .expect("ca")
    }

    /// F-230: while the serving certificate is pending, a TLS client is
    /// refused at once with upstream's `internal_error` alert, never left
    /// hanging until its own dial timeout (and never handed a session).
    #[tokio::test]
    async fn pending_endpoint_refuses_tls_at_once() {
        let listener = reserve(IpAddr::from([127, 0, 0, 1]), 0)
            .await
            .expect("bind")
            .expect("loopback");
        let addr = listener.local_addr().expect("addr");
        let refusing = tokio::spawn(async move { refuse_while_pending(&listener).await });
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca().cert_der().to_vec()))
            .expect("root");
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        for attempt in 1..=3 {
            let started = tokio::time::Instant::now();
            let tcp = TcpStream::connect(addr).await.expect("connect");
            let name = ServerName::IpAddress(addr.ip().into());
            let res =
                tokio::time::timeout(Duration::from_secs(5), connector.connect(name, tcp)).await;
            let waited = started.elapsed();
            let err = match res {
                Err(_elapsed) => panic!(
                    "a pending kubelet endpoint must refuse the TLS handshake at once, not hang \
                     (attempt {attempt}, waited {waited:?})"
                ),
                Ok(Ok(_)) => panic!("no TLS session may be established without a serving cert"),
                Ok(Err(e)) => e,
            };
            assert!(
                waited < Duration::from_secs(2),
                "refused only after {waited:?} (attempt {attempt})"
            );
            assert!(err.to_string().contains("InternalError"), "{err}");
        }
        refusing.abort();
    }

    /// F-152: a pending serving request names what it blocks and the
    /// exact approve command.
    #[test]
    fn pending_serving_csr_hint_names_the_approve_command() {
        let h = pending_hint("node-serving-rkd-1a2b");
        for want in [
            "kubectl certificate approve node-serving-rkd-1a2b",
            "kubectl get csr node-serving-rkd-1a2b -o yaml",
            "kubectl logs / exec",
            "error dialing backend",
        ] {
            assert!(h.contains(want), "{want:?} missing: {h}");
        }
    }

    /// The exact-SAN / subject / EKU / key checks of an issued serving
    /// certificate, and a serving cert is never accepted for another IP or
    /// node (restart after an IP change requests a new one).
    #[test]
    fn issued_serving_certificate_is_verified_strictly() {
        let ca = ca();
        let ip: IpAddr = "10.0.0.7".parse().expect("ip");
        let (dns, ips) = serving_sans("node-a", ip);
        let generated = generate_node_serving_csr("node-a", &dns, &ips).expect("csr");
        let parsed = rk_authn::parse_csr_pem(generated.csr_pem.as_bytes()).expect("parse");
        let sign = |cn: &str, dns: Vec<String>, ips: Vec<IpAddr>, server: bool| {
            let mut spec = if server {
                rk_authn::LeafCertSpec::server(cn.to_owned(), dns, ips)
                    .with_usages(rk_authn::LeafKeyUsage::ServerAuth)
            } else {
                rk_authn::LeafCertSpec::client(cn.to_owned(), Vec::new())
            };
            spec.organizations = vec!["system:nodes".to_owned()];
            ca.sign_spki(&spec, &parsed.spki_der, &SystemClock)
                .expect("sign")
                .cert_pem
        };
        let now = unix_now();
        let good = sign("system:node:node-a", dns.clone(), ips.clone(), true);
        let info = verify_issued_serving_cert(&good, "node-a", ip, &generated.public_key, now)
            .expect("ok");
        assert_eq!(info.issued_at, now);
        assert!(inspect_serving_cert(&good, "node-a", ip).is_ok());
        // Another IP (node IP changed) or node: not reusable.
        assert!(inspect_serving_cert(&good, "node-a", "10.0.0.8".parse().expect("ip")).is_err());
        assert!(inspect_serving_cert(&good, "node-b", ip).is_err());
        // Extra / missing SANs, another subject, client-only: refused.
        for bad in [
            sign(
                "system:node:node-a",
                dns.clone(),
                vec![ip, "10.0.0.9".parse().expect("ip")],
                true,
            ),
            sign("system:node:node-a", Vec::new(), ips.clone(), true),
            sign("system:node:node-b", dns.clone(), ips.clone(), true),
            sign("system:node:node-a", dns.clone(), ips.clone(), false),
        ] {
            assert!(
                verify_issued_serving_cert(&bad, "node-a", ip, &generated.public_key, now).is_err()
            );
        }
        // Another key: refused.
        let other = generate_node_serving_csr("node-a", &dns, &ips).expect("csr");
        assert!(verify_issued_serving_cert(&good, "node-a", ip, &other.public_key, now).is_err());
        // Not valid at `now`: refused.
        assert!(verify_issued_serving_cert(&good, "node-a", ip, &generated.public_key, 0).is_err());
    }

    /// A serving certificate of `node-a` at `ip` for the key of `generated`,
    /// signed by `ca`.
    fn signed_serving(
        ca: &rk_authn::ClusterCa,
        generated: &rk_authn::GeneratedCsr,
        ip: IpAddr,
    ) -> String {
        let (dns, ips) = serving_sans("node-a", ip);
        let parsed = rk_authn::parse_csr_pem(generated.csr_pem.as_bytes()).expect("parse");
        let mut spec = rk_authn::LeafCertSpec::server("system:node:node-a".to_owned(), dns, ips)
            .with_usages(rk_authn::LeafKeyUsage::ServerAuth);
        spec.organizations = vec!["system:nodes".to_owned()];
        ca.sign_spki(&spec, &parsed.spki_der, &SystemClock)
            .expect("sign")
            .cert_pem
    }

    fn temp_data_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        std::env::temp_dir().join(format!(
            "rk-agent-serving-{tag}-{}-{nanos:x}",
            std::process::id()
        ))
    }

    #[test]
    fn file_identity_requires_a_matching_key_and_valid_client_ca() {
        let dir = temp_data_dir("file-identity");
        std::fs::create_dir(&dir).unwrap();
        let ca_path = dir.join("ca.crt");
        let paths = rk_kubelet::config::ServingFiles {
            cert: dir.join("server.crt"),
            key: dir.join("server.key"),
            client_ca: Some(ca_path.clone()),
        };
        let ip = IpAddr::from([127, 0, 0, 1]);
        let (dns, ips) = serving_sans("node-a", ip);
        let mut prev = None;
        for _ in 0..2 {
            let issuer = ca();
            let generated = generate_node_serving_csr("node-a", &dns, &ips).unwrap();
            std::fs::write(&paths.cert, signed_serving(&issuer, &generated, ip)).unwrap();
            std::fs::write(&ca_path, issuer.cert_der()).unwrap();
            if prev.is_some() {
                let e = check_files(&paths).expect_err("another key").to_string();
                assert!(e.contains("server.crt"), "{e}");
            }
            std::fs::write(&paths.key, generated.key_pem.as_bytes()).unwrap();
            let identity = FileIdentity::read(&paths, &[]).unwrap();
            assert_eq!(identity.ca, vec![issuer.cert_der().to_vec()]);
            assert!(prev.as_ref() != Some(&identity));
            ReloadableServingCert::new(identity.chain.clone(), identity.key.clone_key()).unwrap();
            prev = Some(identity);
            std::fs::write(&ca_path, "invalid").unwrap();
            assert!(FileIdentity::read(&paths, &[issuer.cert_der().to_vec()]).is_err());
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// `--kubelet-local-endpoint` adds `127.0.0.1` at the published port. Only
    /// the flag does, and it is refused where there is nothing to add it to.
    #[tokio::test]
    async fn the_local_listener_is_opt_in() {
        let published = reserve(IpAddr::from([127, 0, 0, 2]), 0)
            .await
            .expect("bind")
            .expect("loopback alias");
        let port = published.local_addr().expect("addr").port();
        let off = reserve_local(false, Some(&published)).await.expect("off");
        assert!(off.is_none());
        let local = reserve_local(true, Some(&published))
            .await
            .expect("on")
            .expect("another address");
        let addr = local.local_addr().expect("addr");
        assert_eq!(addr, SocketAddr::from(([127, 0, 0, 1], port)));
        let same = reserve_local(true, Some(&local)).await.expect("same");
        assert!(same.is_none(), "already published there");
        // In use, and no endpoint at all.
        for published in [Some(&published), None] {
            let e = reserve_local(true, published).await.expect_err("refused");
            assert!(e.to_string().contains("--kubelet-local-endpoint"), "{e}");
        }
    }

    /// A failure of either listener shows; the published one's comes first.
    #[test]
    fn a_failed_local_listener_is_not_hidden() {
        let serving = EndpointState::Serving(SocketAddr::from(([10, 0, 0, 7], 10250)));
        let failed = |e: &str| EndpointState::Failed(e.to_owned());
        assert_eq!(merged_state(&serving, &EndpointState::Pending), serving);
        assert_eq!(
            merged_state(&serving, &failed("bad key")),
            failed("local endpoint: bad key")
        );
        assert_eq!(merged_state(&failed("csr"), &failed("key")), failed("csr"));
        assert_eq!(
            merged_state(&EndpointState::Pending, &serving),
            EndpointState::Pending
        );
    }

    /// A persisted serving pair is reused only while it matches node + IP,
    /// its key matches the leaf, it chains to the serving trust anchor and it
    /// stays valid; the file is written `0600`. Anything else is a cache
    /// miss (a fresh certificate is requested).
    #[test]
    fn persisted_serving_certificate_reuse_is_node_ip_ca_and_key_bound() {
        let ca = ca();
        let trust = vec![ca.cert_der().to_vec()];
        let data = temp_data_dir("reuse");
        let ip: IpAddr = "10.0.0.7".parse().expect("ip");
        let (dns, ips) = serving_sans("node-a", ip);
        let generated = generate_node_serving_csr("node-a", &dns, &ips).expect("csr");
        let cert = signed_serving(&ca, &generated, ip);
        assert!(
            load_serving_cert(&data, "node-a", ip, &trust)
                .expect("load")
                .is_none()
        );
        install_serving_cert(&data, &cert, &generated.key_pem).expect("install");
        let path = data.join("pki").join(SERVING_CERT_FILE);
        let mode = {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::metadata(&path).expect("stat").permissions().mode() & 0o777
        };
        assert_eq!(mode, 0o600);
        let pair = load_serving_cert(&data, "node-a", ip, &trust)
            .expect("load")
            .expect("reused");
        assert_eq!(pair.chain.len(), 1);
        assert!(verify_serving_pair(&pair, &trust, ip, unix_now()).is_ok());
        for (node, at) in [("node-a", "10.0.0.8"), ("node-b", "10.0.0.7")] {
            assert!(
                load_serving_cert(&data, node, at.parse().expect("ip"), &trust)
                    .expect("load")
                    .is_none(),
                "{node} {at}"
            );
        }
        // Signed by another CA (e.g. the cluster CA was replaced): miss.
        let other = tests::ca();
        install_serving_cert(
            &data,
            &signed_serving(&other, &generated, ip),
            &generated.key_pem,
        )
        .expect("install");
        assert!(
            load_serving_cert(&data, "node-a", ip, &trust)
                .expect("load")
                .is_none(),
            "foreign CA"
        );
        // The right certificate with ANOTHER key: miss.
        let stranger = generate_node_serving_csr("node-a", &dns, &ips).expect("csr");
        install_serving_cert(&data, &cert, &stranger.key_pem).expect("install");
        assert!(
            load_serving_cert(&data, "node-a", ip, &trust)
                .expect("load")
                .is_none(),
            "mismatched key"
        );
        // Restored: reused again.
        install_serving_cert(&data, &cert, &generated.key_pem).expect("install");
        assert!(
            load_serving_cert(&data, "node-a", ip, &trust)
                .expect("load")
                .is_some()
        );
        drop(std::fs::remove_dir_all(&data));
    }

    /// A transient `GET` error keeps waiting on the SAME request (and key);
    /// only a confirmed `404` ends the wait.
    #[tokio::test]
    async fn serving_csr_wait_survives_transient_get_errors() {
        use rk_client_api::mock::MockClient;
        use rk_client_api::{ClientError, ObjectRef, RawObject, ResourceObject as _};
        let client = MockClient::new();
        let target = ObjectRef::new(
            <CsrObj as rk_client_api::ResourceObject>::gvr(),
            NamespaceScope::Cluster,
            "serving-1",
        );
        let path = target.api_path().expect("path");
        let mut csr = CertificateSigningRequest::default();
        csr.metadata.name = "serving-1".to_owned();
        csr.status.certificate = Some(b"-----BEGIN CERTIFICATE-----".to_vec());
        let body = Kube::new(csr)
            .encode(rk_client_api::ContentFormat::Protobuf)
            .expect("encode");
        client
            .seed_object(&target, RawObject::from_body(body))
            .expect("seed");
        client.inject_error(path, ClientError::transport("connection reset"));
        let pem = await_serving_certificate(&client, "serving-1")
            .await
            .expect("issued after a transient error");
        assert_eq!(pem, "-----BEGIN CERTIFICATE-----");
        // A confirmed 404 aborts (a new request is created by the caller).
        let gone = await_serving_certificate(&client, "missing").await;
        assert!(gone.is_err_and(|e| e.to_string().contains("deleted")));
    }

    /// The SAR names the caller and `nodes/<subresource>` of this node.
    #[test]
    fn sar_names_the_caller_and_this_nodes_subresource() {
        let id = Identity::new("kube-apiserver-kubelet-client")
            .with_group("system:authenticated")
            .with_extra("k", vec!["v".to_owned()]);
        let sar = kubelet_sar(
            &id,
            &AuthzAttrs {
                verb: "create",
                subresource: "proxy",
                node_name: "node-a",
            },
        );
        assert_eq!(sar.spec.user, "kube-apiserver-kubelet-client");
        assert_eq!(sar.spec.groups, vec!["system:authenticated".to_owned()]);
        assert_eq!(
            sar.spec
                .extra
                .as_ref()
                .and_then(|e| e.get("k"))
                .cloned()
                .flatten(),
            Some(vec!["v".to_owned()])
        );
        let ra = sar.spec.resource_attributes.expect("resource attributes");
        assert_eq!(
            (
                ra.verb.as_str(),
                ra.group.as_str(),
                ra.resource.as_str(),
                ra.subresource.as_str(),
                ra.name.as_str(),
                ra.namespace.as_str()
            ),
            ("create", "", "nodes", "proxy", "node-a", "")
        );
    }
}
