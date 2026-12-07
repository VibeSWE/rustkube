//! The agent's kubelet HTTPS endpoint (`--kubelet-port`): what the API
//! server dials for `kubectl logs | exec | attach | port-forward`,
//! `nodes/proxy` and `/stats/summary` of Pods on this node.
//!
//! ```text
//!  API server NodeProxy ──mTLS──▶ <node-ip>:<kubelet-port>  (this module)
//!    client cert CN=kube-apiserver-kubelet-client (cluster CA)
//!    verifies this endpoint's serving cert against the cluster CA + node IP SAN
//!                                 │ authn: X.509 client cert chained to the cluster CA
//!                                 │ authz: SubjectAccessReview (nodes/<subresource>, this node)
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
//!   the node itself over its mTLS client. The control plane approves only a
//!   node's own request whose SANs are that node's own name / addresses and
//!   no other node's (`rk_controller_manager::csr` module docs). Before use the
//!   issued leaf must carry exactly the request's public key, subject, SANs
//!   and the `serverAuth` EKU, not be a CA, and be valid now.
//! * **Persistence.** Certificate + key are ONE `0600` PEM,
//!   `<data-dir>/pki/`[`SERVING_CERT_FILE`] (`O_NOFOLLOW` directory, atomic
//!   rename, like the client credential). On restart it is reused only if it
//!   still matches this node's name AND current node IP and is not about to
//!   expire; otherwise a new one is requested before serving.
//! * **Rotation** at `--cert-rotation-fraction` of the lifetime (also with a
//!   static `--kubeconfig` client credential): new handshakes get the new
//!   pair, established streams keep theirs. Failures retry with backoff; the
//!   old certificate keeps serving until it expires.
//! * **Never unauthenticated.** Only an X.509 client certificate chaining to
//!   the cluster CA authenticates (bearer tokens are refused: there is no
//!   TokenReview here); every request is then authorized by a
//!   `SubjectAccessReview` of the CALLER for `nodes/<subresource>` of THIS
//!   node (upstream `pkg/kubelet/server/auth.go`), created by the node
//!   itself. Any SAR error or timeout denies.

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
use rk_kubelet_streaming::backend::BoxFuture;
use rk_kubelet_streaming::{KubeletServer, ReloadableServingCert, ServerHandle, TlsMaterial};
use rustkube_server_single::node_metrics::UsageMode;
use rustkube_server_single::{NodeKubeletSources, NodeRuntime, node_kubelet_server};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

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
/// Longest one `SubjectAccessReview` may take before the request is denied.
const SAR_TIMEOUT: Duration = Duration::from_secs(10);
/// Poll interval once a serving CSR has been pending for
/// [`CSR_ISSUE_TIMEOUT`] (it is waited on, never re-submitted, until it is
/// issued, denied, failed or deleted).
const SERVING_SLOW_POLL: Duration = Duration::from_secs(5);
/// First retry pause after a failed serving-certificate attempt (doubling).
const SERVING_RETRY_MIN: Duration = Duration::from_secs(1);
/// Largest retry pause after failed serving-certificate attempts.
const SERVING_RETRY_MAX: Duration = Duration::from_secs(300);

/// Where the endpoint stands (see [`super::AgentHandle::kubelet_endpoint`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EndpointState {
    /// No endpoint (the node IP is not an address of this host).
    Disabled,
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

/// The on-disk serving certificate when it still matches `node` at `ip` and
/// stays valid for at least [`SERVING_MIN_REMAINING_SECS`]; anything else
/// (absent, another node / IP, expiring, malformed) is `None` and replaced.
/// A non-private file is refused (see `read_private_file`).
fn load_serving_cert(
    data_dir: &Path,
    node: &str,
    ip: IpAddr,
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
    Ok(ServingPair::from_pem(&pem, info).ok())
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
/// itself (see the module docs), waits until the control plane issued it
/// (polling fast for [`CSR_ISSUE_TIMEOUT`], then every
/// [`SERVING_SLOW_POLL`]: a pending request is never re-submitted), and
/// verifies it ([`verify_issued_serving_cert`]). Nothing is persisted.
///
/// # Errors
/// API failures, a `Denied` / `Failed` / deleted request, or an issued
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
    let ctx = enroll_ctx();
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
        .create_typed(&ctx, &Kube::new(csr), &CreateOptions::default())
        .await
        .map_err(|e| agent_err(format!("create serving CSR {name}: {e}")))?;
    let fast_until = tokio::time::Instant::now() + CSR_ISSUE_TIMEOUT;
    loop {
        let got: CsrObj = client
            .get_typed(&ctx, NamespaceScope::Cluster, &name, &GetOptions::default())
            .await
            .map_err(|e| agent_err(format!("get serving CSR {name}: {e}")))?;
        if let Some(why) = rejection(&got.0) {
            return Err(agent_err(format!("serving CSR {name} {why}")));
        }
        if let Some(cert) = got.0.status.certificate.filter(|c| !c.is_empty()) {
            let pem = String::from_utf8(cert)
                .map_err(|e| agent_err(format!("serving CSR {name}: not UTF-8: {e}")))?;
            let info =
                verify_issued_serving_cert(&pem, node, ip, &generated.public_key, unix_now())
                    .map_err(|e| agent_err(format!("serving CSR {name}: {e}")))?;
            return Ok(super::IssuedCert {
                cert_pem: pem,
                key_pem: generated.key_pem,
                info,
            });
        }
        let pause = if tokio::time::Instant::now() < fast_until {
            CSR_POLL_INTERVAL
        } else {
            SERVING_SLOW_POLL
        };
        tokio::time::sleep(pause).await;
    }
}

/// The cluster CA certificates (DER) of the agent's credential source: the
/// trust anchors client certificates must chain to.
///
/// # Errors
/// An unreadable CA, no certificate, or a source that pins no CA (WebPKI
/// roots / insecure): such an endpoint could not authenticate anyone.
pub(super) fn cluster_ca_ders(src: &BootstrapSource) -> Result<Vec<Vec<u8>>, AgentError> {
    let trust = match src {
        BootstrapSource::Token { ca_cert, .. } => CaTrust::File(ca_cert.clone()),
        BootstrapSource::Kubeconfig(p) | BootstrapSource::NodeKubeconfig(p) => {
            RemoteClientConfig::from_kubeconfig_file(p)
                .map_err(|e| agent_err(format!("kubeconfig {}: {e}", p.display())))?
                .ca_trust
        }
    };
    let raw = match trust {
        CaTrust::Pem(pem) => pem,
        CaTrust::Der(ders) => return non_empty(ders),
        CaTrust::File(path) => read_ca_file(&path)?,
        CaTrust::WebPkiRoots | CaTrust::InsecureSkipVerify => {
            return Err(agent_err(
                "the credential pins no cluster CA: the kubelet endpoint cannot verify clients",
            ));
        }
    };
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
        self.0
            .authenticate_der(leaf, intermediates, &SystemClock)
            .map_err(|e| e.to_string())
    }
}

/// Authorizes each request by a `SubjectAccessReview` of the caller for
/// `nodes/<subresource>` of this node, created by the node itself over its
/// own mTLS client (upstream kubelet `--authorization-mode=Webhook`).
/// Errors and timeouts deny.
pub struct SarAuthorizer {
    client: RemoteClient,
}

impl core::fmt::Debug for SarAuthorizer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SarAuthorizer")
    }
}

impl SarAuthorizer {
    /// Reviews over `client` (the node's own credential).
    #[must_use]
    pub const fn new(client: RemoteClient) -> Self {
        Self { client }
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

impl KubeletAuthorizer for SarAuthorizer {
    fn authorize(&self, _identity: &Identity, _attrs: &AuthzAttrs<'_>) -> bool {
        // Only the async path can ask the API server; never allow blindly.
        false
    }

    fn authorize_async<'a>(
        &'a self,
        identity: &'a Identity,
        attrs: AuthzAttrs<'a>,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let (ctx, sar) = (enroll_ctx(), Kube::new(kubelet_sar(identity, &attrs)));
            let review = self
                .client
                .create_typed(&ctx, &sar, &CreateOptions::default());
            match tokio::time::timeout(SAR_TIMEOUT, review).await {
                Ok(Ok(reply)) => reply.0.status.allowed && !reply.0.status.denied,
                _ => false,
            }
        })
    }
}

/// Everything the endpoint task needs (see [`spawn`]).
pub(super) struct EndpointParams {
    pub(super) node: String,
    pub(super) ip: IpAddr,
    pub(super) data_dir: PathBuf,
    pub(super) fraction: f64,
    pub(super) expiration: Option<Duration>,
    pub(super) client: RemoteClient,
    pub(super) client_ca: Vec<Vec<u8>>,
    pub(super) runtime: NodeRuntime,
    pub(super) usage: UsageMode,
    pub(super) pods: KubeletPodLookup,
    pub(super) log_root: PathBuf,
}

/// The current serving pair: the on-disk one when still usable, else a
/// freshly requested + installed one.
async fn obtain(p: &EndpointParams, reuse: bool) -> Result<ServingPair, AgentError> {
    if reuse {
        let (dir, node, ip) = (p.data_dir.clone(), p.node.clone(), p.ip);
        if let Some(pair) = blocking(move || load_serving_cert(&dir, &node, ip)).await? {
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
    let (dir, cert_pem, key_pem) = (
        p.data_dir.clone(),
        issued.cert_pem.clone(),
        issued.key_pem.clone(),
    );
    blocking(move || install_serving_cert(&dir, &cert_pem, &key_pem)).await?;
    ServingPair::from_pem(
        &combined_pem(&issued.cert_pem, &issued.key_pem),
        issued.info,
    )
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

/// Starts the endpoint task on `listener`: obtains the first serving
/// certificate (retrying with backoff), serves, and rotates it until
/// `shutdown`, then drains the server. Its state is published on the
/// returned channel.
pub(super) fn spawn(
    p: EndpointParams,
    listener: TcpListener,
    mut shutdown: ShutdownSignal,
) -> (JoinHandle<()>, watch::Receiver<EndpointState>) {
    let (tx, rx) = watch::channel(EndpointState::Pending);
    let task = tokio::spawn(async move {
        let Some((handle, serving, mut info)) = start(&p, listener, &tx, &mut shutdown).await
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
    });
    (task, rx)
}

/// The endpoint server presenting `pair` (rotatable), trusting exactly the
/// cluster CA for client certificates, authorizing through SAR.
fn build_server(
    p: &EndpointParams,
    pair: &ServingPair,
) -> Result<(KubeletServer, Arc<ReloadableServingCert>), AgentError> {
    let serving = Arc::new(
        ReloadableServingCert::new(pair.chain.clone(), pair.key())
            .map_err(|e| agent_err(format!("serving certificate: {e}")))?,
    );
    let authn: Arc<dyn KubeletAuthenticator> =
        Arc::new(ClientCertAuthenticator::new(&p.client_ca)?);
    let authz: Arc<dyn KubeletAuthorizer> = Arc::new(SarAuthorizer::new(p.client.clone()));
    let tls = TlsMaterial {
        cert_chain: pair.chain.clone(),
        key: pair.key(),
        client_ca: p
            .client_ca
            .iter()
            .map(|d| CertificateDer::from(d.clone()))
            .collect(),
    };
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
    .with_serving_cert(Arc::clone(&serving));
    Ok((server, serving))
}

/// Obtains the first certificate (with backoff), builds and starts the
/// server. `None` on shutdown or a non-retryable server construction error.
async fn start(
    p: &EndpointParams,
    listener: TcpListener,
    tx: &watch::Sender<EndpointState>,
    shutdown: &mut ShutdownSignal,
) -> Option<(ServerHandle, Arc<ReloadableServingCert>, CertInfo)> {
    let mut retry = SERVING_RETRY_MIN;
    let pair = loop {
        let got = tokio::select! {
            () = shutdown.cancelled() => return None,
            r = Box::pin(obtain(p, true)) => r,
        };
        match got {
            Ok(pair) => break pair,
            Err(e) => {
                tx.send_replace(EndpointState::Failed(e.to_string()));
                if !pause(retry, shutdown).await {
                    return None;
                }
                retry = next_backoff(retry);
            }
        }
    };
    let (server, serving) = match build_server(p, &pair) {
        Ok(b) => b,
        Err(e) => {
            tx.send_replace(EndpointState::Failed(e.to_string()));
            return None;
        }
    };
    match server.serve_on(listener) {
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

    /// A persisted serving pair is reused only while it matches node + IP
    /// and stays valid; the file is written `0600`.
    #[test]
    fn persisted_serving_certificate_reuse_is_node_and_ip_bound() {
        let ca = ca();
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let data =
            std::env::temp_dir().join(format!("rk-agent-serving-{}-{nanos:x}", std::process::id()));
        let ip: IpAddr = "10.0.0.7".parse().expect("ip");
        let (dns, ips) = serving_sans("node-a", ip);
        let generated = generate_node_serving_csr("node-a", &dns, &ips).expect("csr");
        let parsed = rk_authn::parse_csr_pem(generated.csr_pem.as_bytes()).expect("parse");
        let mut spec = rk_authn::LeafCertSpec::server("system:node:node-a".to_owned(), dns, ips)
            .with_usages(rk_authn::LeafKeyUsage::ServerAuth);
        spec.organizations = vec!["system:nodes".to_owned()];
        let cert = ca
            .sign_spki(&spec, &parsed.spki_der, &SystemClock)
            .expect("sign")
            .cert_pem;
        assert!(
            load_serving_cert(&data, "node-a", ip)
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
        let pair = load_serving_cert(&data, "node-a", ip)
            .expect("load")
            .expect("reused");
        assert_eq!(pair.chain.len(), 1);
        assert!(ReloadableServingCert::new(pair.chain.clone(), pair.key()).is_ok());
        assert!(
            load_serving_cert(&data, "node-a", "10.0.0.8".parse().expect("ip"))
                .expect("load")
                .is_none()
        );
        assert!(
            load_serving_cert(&data, "node-b", ip)
                .expect("load")
                .is_none()
        );
        drop(std::fs::remove_dir_all(&data));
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
